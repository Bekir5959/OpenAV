// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Recovery assistant acceptance on a real Windows host (Phase 8 WP E, D-153, D-151).
//!
//! Runs only in the blocking Windows CI step "Recovery and boot-record acceptance" on the
//! disposable runner (elevated administrator): it creates one client-accessible shadow copy of
//! `C:` (a system change, removed again by the test), and reads `\\.\C:` raw and read-only. It
//! never runs on a developer machine by accident (`#[ignore]`).
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::path::Path;
use std::process::Command;

use av_ransom::recovery::undelete::{
    Filter, NtfsVolume, RecordView, RecoveryState, UndeleteError, UndeleteLimits,
};
use av_ransom::recovery::volume::FileVolume;
use av_ransom::recovery::vss;

fn random_bytes(n: usize, salt: u64) -> Vec<u8> {
    let mut x = salt ^ 0x9E37_79B9_7F4A_7C15 ^ u64::from(std::process::id());
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn powershell(script: &str) -> String {
    let o = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

/// Deletes the shadow copy on drop (also when an assertion fails).
struct Shadow(String);

impl Drop for Shadow {
    fn drop(&mut self) {
        let _ = Command::new("vssadmin")
            .args([
                "delete",
                "shadows",
                &format!("/shadow={}", self.0),
                "/quiet",
            ])
            .status();
    }
}

#[test]
#[ignore = "Windows CI only: creates and deletes a shadow copy of C: (elevated administrator)"]
fn shadow_copy_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report-v1.docx");
    let v1 = random_bytes(200_000, 1);
    std::fs::write(&file, &v1).unwrap();

    let out = powershell(
        "$r = Get-CimClass -ClassName Win32_ShadowCopy | Invoke-CimMethod -MethodName Create \
         -Arguments @{Volume='C:\\'; Context='ClientAccessible'}; \
         \"$($r.ReturnValue) $($r.ShadowID)\"",
    );
    let (code, id) = out.split_once(' ').unwrap();
    assert_eq!(code, "0", "Win32_ShadowCopy.Create failed: {out}");
    let _guard = Shadow(id.to_owned());

    // The file changes after the snapshot (as ransomware would encrypt it).
    std::fs::write(&file, random_bytes(200_000, 2)).unwrap();

    let list = vss::list().unwrap();
    let shadow = list
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id))
        .unwrap_or_else(|| panic!("created shadow {id} not listed: {list:?}"));
    assert!(vss::valid_device_object(&shadow.device_object));
    assert!(shadow.client_accessible);

    let (volume, relative) = vss::locate(&file).unwrap();
    assert!(
        volume.eq_ignore_ascii_case(&shadow.volume_name),
        "{volume} vs {}",
        shadow.volume_name
    );
    let restored = dir.path().join("restored.docx");
    let n = vss::copy_out(
        &shadow.device_object,
        &relative,
        &restored,
        vss::DEFAULT_MAX_COPY,
    )
    .unwrap();
    assert_eq!(n, 200_000);
    assert_eq!(
        std::fs::read(&restored).unwrap(),
        v1,
        "the snapshot holds the pre-change content"
    );
    // create-new: never overwrites.
    assert!(
        vss::copy_out(
            &shadow.device_object,
            &relative,
            &restored,
            vss::DEFAULT_MAX_COPY
        )
        .is_err()
    );
    // The CLI lists it too.
    let o = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(["recover", "shadows", "--jsonl"])
        .output()
        .unwrap();
    assert!(o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stdout)
            .to_lowercase()
            .contains(&id.to_lowercase())
    );
}

/// FlushFileBuffers on the volume handle, so the on-disk `$MFT` matches what the file system
/// did (nothing is written by the test itself).
fn flush_c() {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\C:")
        .unwrap()
        .sync_all()
        .unwrap();
}

fn open_c() -> NtfsVolume<FileVolume> {
    NtfsVolume::open(FileVolume::open_device(Path::new(r"\\.\C:")).unwrap()).unwrap()
}

/// Deleted files tried before the test gives up on reaching the `Deleted` outcome.
const ATTEMPTS: u64 = 5;

#[test]
#[ignore = "Windows CI only: reads \\\\.\\C: raw (elevated administrator)"]
fn undelete_on_the_system_volume_is_honest() {
    let dir = tempfile::tempdir().unwrap();
    // The temp directory must be on C:, the volume that is read raw.
    let canon = std::fs::canonicalize(dir.path()).unwrap();
    let canon = canon.to_string_lossy().to_ascii_uppercase();
    assert!(
        canon.starts_with(r"\\?\C:\") || canon.starts_with(r"C:\"),
        "temp dir not on C:: {canon}"
    );
    let limits = UndeleteLimits::default();
    let mut outcomes = Vec::new();
    for attempt in 0..ATTEMPTS {
        let name = format!("openav-undelete-{}-{attempt}.bin", std::process::id());
        let path = dir.path().join(&name);
        let original = random_bytes(96 * 1024, 3 + attempt);
        std::fs::write(&path, &original).unwrap();
        // The file's NTFS file reference: MFT record (low 48 bits) and sequence (high 16).
        let id = {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            f.sync_all().unwrap();
            av_fs::file_id(&f).unwrap()
        };
        let reference = id.index as u64;
        let record = reference & 0x0000_FFFF_FFFF_FFFF;
        let live_sequence = (reference >> 48) as u16;
        flush_c();
        let mut vol = open_c();
        // The file is on the volume that is read (FILE_ID_INFO carries the 64-bit NTFS serial,
        // the fallback its low 32 bits).
        let serial = vol.boot().volume_serial;
        assert!(
            id.volume == serial || id.volume == serial & 0xFFFF_FFFF,
            "file volume {:#x} is not C: ({serial:#x})",
            id.volume
        );
        assert!(
            record >= 16 && record < vol.record_count(),
            "record {record}"
        );
        // Positive, race-free evidence before the deletion: the reader maps this record number
        // to the live file with its own name and sequence on the real $MFT.
        assert_eq!(
            vol.inspect(record, &limits).unwrap(),
            RecordView::InUse {
                sequence: live_sequence,
                name: Some(name.clone())
            },
            "record {record} as read raw before the deletion"
        );
        drop(vol);

        std::fs::remove_file(&path).unwrap();
        flush_c();
        let mut vol = open_c();
        let mut out = Vec::new();
        match vol.inspect(record, &limits).unwrap() {
            RecordView::Deleted(found) if found.name == name => {
                assert_eq!(found.record, record);
                assert_eq!(found.size, original.len() as u64);
                match &found.state {
                    RecoveryState::ClustersFree | RecoveryState::Resident => {
                        match vol.extract(found.record, found.sequence, &mut out, &limits) {
                            Ok(x) => {
                                // Either the original bytes, or an honest "all zero" (trimmed)
                                // — never other bytes presented as the original.
                                assert!(
                                    out == original || x.all_zero,
                                    "extracted bytes differ and are not flagged"
                                );
                                println!(
                                    "undelete on C:: record {record}, state {:?}, all_zero {}",
                                    found.state, x.all_zero
                                );
                            }
                            Err(UndeleteError::NotDeleted) => {
                                // Honest only if the record was really reused in between. NTFS
                                // bumps the sequence when it frees a record, so a file reusing
                                // it keeps `found.sequence`: an in-use record counts as reuse by
                                // its other name; a freed-again record by its other sequence.
                                let now = vol.inspect(record, &limits).unwrap();
                                let reused = match &now {
                                    RecordView::InUse { name: n, .. } => {
                                        n.as_deref() != Some(name.as_str())
                                    }
                                    RecordView::Deleted(f) => f.sequence != found.sequence,
                                    RecordView::Other { sequence } => *sequence != found.sequence,
                                    RecordView::Empty => false,
                                };
                                assert!(
                                    reused,
                                    "extract said NotDeleted but the record shows no reuse: {now:?}"
                                );
                                assert!(out.is_empty(), "nothing written");
                                println!(
                                    "undelete on C:: record {record} reused between inspection and extraction: {now:?}"
                                );
                            }
                            Err(e) => panic!("unexpected extraction error: {e}"),
                        }
                    }
                    RecoveryState::PartlyReused { .. } => {
                        assert!(matches!(
                            vol.extract(found.record, found.sequence, &mut out, &limits),
                            Err(UndeleteError::NotRecoverable(_))
                        ));
                        assert!(out.is_empty(), "nothing written");
                        println!(
                            "undelete on C:: clusters already reused (reported, extraction refused)"
                        );
                    }
                    RecoveryState::Unsupported { reason } => {
                        panic!("unexpected unsupported state: {reason}")
                    }
                }
                // The volume-wide scan completes on the real system volume, and lists the file
                // if its record still holds it after the scan (re-checked: race-free).
                let scan = vol
                    .scan(
                        &Filter {
                            name_contains: Some(name.clone()),
                            ..Filter::default()
                        },
                        &limits,
                    )
                    .unwrap();
                assert_eq!(scan.stopped_by, None);
                assert!(scan.records_examined > 1000);
                let mut listing = "record reused during scan, listing not checked";
                if matches!(vol.inspect(record, &limits).unwrap(), RecordView::Deleted(ref f) if f.sequence == found.sequence)
                {
                    let listed = scan
                        .files
                        .iter()
                        .find(|f| f.record == record)
                        .unwrap_or_else(|| {
                            panic!("record {record} still deleted but not listed: {scan:?}")
                        });
                    assert_eq!(listed.name, name);
                    assert_eq!(listed.size, original.len() as u64);
                    listing = "listing verified";
                }
                println!(
                    "scan of C:: {} records, {} damaged, {} listed (attempt {attempt}): {listing}",
                    scan.records_examined,
                    scan.records_damaged,
                    scan.files.len()
                );
                return;
            }
            RecordView::InUse {
                name: now,
                sequence,
            } => {
                // The deletion reached the disk (flushed), so an in-use record must be a reuse
                // by another file: NTFS bumps the sequence when it frees a record.
                assert_ne!(
                    now.as_deref(),
                    Some(name.as_str()),
                    "the deleted file's record is still in use after a volume flush"
                );
                assert_ne!(
                    sequence, live_sequence,
                    "record {record} in use with the deleted file's sequence"
                );
                outcomes.push(format!(
                    "attempt {attempt}: record {record} reused by {now:?} (sequence {sequence})"
                ));
            }
            // Reused by another file and freed again (temp-file churn): not our file any more.
            RecordView::Deleted(other) => outcomes.push(format!(
                "attempt {attempt}: record {record} reused and freed again by {:?}",
                other.name
            )),
            RecordView::Other { sequence } => outcomes.push(format!(
                "attempt {attempt}: record {record} reused and freed again (sequence {sequence})"
            )),
            RecordView::Empty => {
                panic!("record {record} held the file before the deletion but reads as never used")
            }
        }
    }
    panic!("no attempt reached a deleted record (every record reused at once): {outcomes:?}");
}
