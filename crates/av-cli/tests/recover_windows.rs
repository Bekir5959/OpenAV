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

use av_ransom::recovery::undelete::{Filter, NtfsVolume, RecoveryState, UndeleteLimits};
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

#[test]
#[ignore = "Windows CI only: reads \\\\.\\C: raw (elevated administrator)"]
fn undelete_on_the_system_volume_is_honest() {
    let dir = tempfile::tempdir().unwrap();
    let name = format!("openav-undelete-{}.bin", std::process::id());
    let path = dir.path().join(&name);
    let original = random_bytes(96 * 1024, 3);
    std::fs::write(&path, &original).unwrap();
    std::fs::remove_file(&path).unwrap();
    // Flush the volume so the on-disk $MFT shows the deletion (FlushFileBuffers on the volume
    // handle; nothing is written by the test itself).
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\C:")
        .unwrap()
        .sync_all()
        .unwrap();

    let dev = FileVolume::open_device(Path::new(r"\\.\C:")).unwrap();
    let mut vol = NtfsVolume::open(dev).unwrap();
    assert!(vol.record_count() > 1000);
    let filter = Filter {
        name_contains: Some(name.clone()),
        ..Filter::default()
    };
    let limits = UndeleteLimits::default();
    let scan = vol.scan(&filter, &limits).unwrap();
    assert_eq!(scan.stopped_by, None);
    let found = scan
        .files
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("deleted test file not found: {scan:?}"));
    assert_eq!(found.size, original.len() as u64);
    let mut out = Vec::new();
    match &found.state {
        RecoveryState::ClustersFree | RecoveryState::Resident => {
            let x = vol
                .extract(found.record, found.sequence, &mut out, &limits)
                .unwrap();
            // Either the original bytes, or an honest "all zero" (trimmed) — never other bytes
            // presented as the original.
            assert!(
                out == original || x.all_zero,
                "extracted bytes differ and are not flagged"
            );
            println!(
                "undelete on C:: state {:?}, all_zero {}",
                found.state, x.all_zero
            );
        }
        RecoveryState::PartlyReused { .. } => {
            assert!(
                vol.extract(found.record, found.sequence, &mut out, &limits)
                    .is_err()
            );
            println!("undelete on C:: clusters already reused (reported, extraction refused)");
        }
        RecoveryState::Unsupported { reason } => panic!("unexpected unsupported state: {reason}"),
    }
}
