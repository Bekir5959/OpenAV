// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! NTFS undelete over synthetic volume images (Phase 8 WP E, D-150, D-151). Nothing is mounted;
//! the images are only parsed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::io::Cursor;

use av_ransom::recovery::undelete::{
    Filter, NtfsVolume, RecordView, RecoveryState, UndeleteError, UndeleteLimits,
};
use av_testkit::ntfs::{FileSpec, ImageBuilder, RECORD};

fn content(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

struct Fixture {
    img: Vec<u8>,
    deleted_doc: (u64, u16),
    doc: Vec<u8>,
}

fn fixture(split: bool) -> Fixture {
    let mut b = ImageBuilder::new();
    if split {
        b = b.split_mft();
    }
    let docs = b.add(FileSpec::dir("Documents", 5));
    let doc = content(10_000, 1);
    b.add(FileSpec::file("report.docx", docs, &doc).deleted());
    b.add(FileSpec::file(
        "report.docx.locked",
        docs,
        &content(10_016, 9),
    ));
    b.add(
        FileSpec::file("small.txt", docs, b"tiny original text")
            .resident()
            .deleted(),
    );
    let mut reused = FileSpec::file("photo.jpg", docs, &content(9000, 3)).deleted();
    reused.reused = true;
    b.add(reused);
    let mut trimmed = FileSpec::file("trimmed.pdf", docs, &content(5000, 4)).deleted();
    trimmed.trimmed = true;
    b.add(trimmed);
    let mut comp = FileSpec::file("packed.bin", docs, &content(4096, 5)).deleted();
    comp.compressed = true;
    b.add(comp);
    b.add(FileSpec::file("live.txt", 5, &content(100, 6)));
    // Record 24: a deleted directory (not a file: never listed, `RecordView::Other`).
    b.add(FileSpec::dir("OldFolder", docs).deleted());
    let (img, placed) = b.build();
    Fixture {
        img,
        deleted_doc: (placed[1].record, placed[1].sequence),
        doc,
    }
}

fn open(img: &[u8]) -> NtfsVolume<Cursor<Vec<u8>>> {
    NtfsVolume::open(Cursor::new(img.to_vec())).unwrap()
}

#[test]
fn lists_deleted_files_with_honest_states() {
    for split in [false, true] {
        let f = fixture(split);
        let mut vol = open(&f.img);
        let out = vol
            .scan(&Filter::default(), &UndeleteLimits::default())
            .unwrap();
        assert_eq!(out.stopped_by, None);
        assert_eq!(out.records_damaged, 0, "split={split}");
        let by_name = |n: &str| {
            out.files
                .iter()
                .find(|d| d.name == n)
                .unwrap_or_else(|| panic!("{n} missing: {out:?}"))
        };
        assert_eq!(by_name("report.docx").state, RecoveryState::ClustersFree);
        assert_eq!(by_name("report.docx").path, r"\Documents\report.docx");
        assert_eq!(by_name("report.docx").size, 10_000);
        assert_eq!(
            by_name("report.docx").modified.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(by_name("small.txt").state, RecoveryState::Resident);
        assert_eq!(
            by_name("photo.jpg").state,
            RecoveryState::PartlyReused {
                reused: 1,
                total: 3
            }
        );
        assert!(matches!(
            by_name("packed.bin").state,
            RecoveryState::Unsupported { .. }
        ));
        // Live files and directories are never listed.
        assert!(out.files.iter().all(|d| d.name != "live.txt"
            && d.name != "report.docx.locked"
            && d.name != "Documents"));
        assert_eq!(out.files.len(), 5);
    }
}

#[test]
fn extracts_free_and_resident_files_byte_identically() {
    let f = fixture(true);
    let mut vol = open(&f.img);
    let mut out = Vec::new();
    let x = vol
        .extract(
            f.deleted_doc.0,
            f.deleted_doc.1,
            &mut out,
            &UndeleteLimits::default(),
        )
        .unwrap();
    assert_eq!(out, f.doc);
    assert_eq!(x.bytes, 10_000);
    assert_eq!(x.sha256, sha(&f.doc));
    assert!(!x.all_zero);

    let scan = vol
        .scan(&Filter::default(), &UndeleteLimits::default())
        .unwrap();
    let small = scan.files.iter().find(|d| d.name == "small.txt").unwrap();
    let mut out = Vec::new();
    vol.extract(
        small.record,
        small.sequence,
        &mut out,
        &UndeleteLimits::default(),
    )
    .unwrap();
    assert_eq!(out, b"tiny original text");
}

#[test]
fn trimmed_clusters_are_reported_as_zeros() {
    let f = fixture(false);
    let mut vol = open(&f.img);
    let scan = vol
        .scan(&Filter::default(), &UndeleteLimits::default())
        .unwrap();
    let t = scan.files.iter().find(|d| d.name == "trimmed.pdf").unwrap();
    let mut out = Vec::new();
    let x = vol
        .extract(t.record, t.sequence, &mut out, &UndeleteLimits::default())
        .unwrap();
    assert!(
        x.all_zero,
        "a trimmed file must be flagged, not presented as recovered"
    );
}

#[test]
fn refuses_reused_unsupported_live_and_changed_records() {
    let f = fixture(false);
    let mut vol = open(&f.img);
    let scan = vol
        .scan(&Filter::default(), &UndeleteLimits::default())
        .unwrap();
    let lim = UndeleteLimits::default();
    for name in ["photo.jpg", "packed.bin"] {
        let d = scan.files.iter().find(|d| d.name == name).unwrap();
        let mut out = Vec::new();
        assert!(
            matches!(
                vol.extract(d.record, d.sequence, &mut out, &lim),
                Err(UndeleteError::NotRecoverable(_))
            ),
            "{name}"
        );
        assert!(out.is_empty(), "nothing written for {name}");
    }
    // Wrong sequence (the record was reused since the listing).
    let mut out = Vec::new();
    assert!(matches!(
        vol.extract(f.deleted_doc.0, f.deleted_doc.1 + 1, &mut out, &lim),
        Err(UndeleteError::NotDeleted)
    ));
    // A live file (record of live.txt = 16 + 7).
    assert!(matches!(
        vol.extract(23, 3, &mut out, &lim),
        Err(UndeleteError::NotDeleted)
    ));
    // Size limit.
    let small = UndeleteLimits {
        max_extract: 100,
        ..UndeleteLimits::default()
    };
    assert!(matches!(
        vol.extract(f.deleted_doc.0, f.deleted_doc.1, &mut out, &small),
        Err(UndeleteError::Limit(_))
    ));
    assert!(out.is_empty());
}

#[test]
fn filter_and_limits() {
    let f = fixture(false);
    let mut vol = open(&f.img);
    let filter = Filter {
        extensions: vec!["DOCX".into()],
        ..Filter::default()
    };
    let out = vol.scan(&filter, &UndeleteLimits::default()).unwrap();
    assert_eq!(
        out.files
            .iter()
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>(),
        ["report.docx"]
    );
    let filter = Filter {
        name_contains: Some("TRIM".into()),
        ..Filter::default()
    };
    assert_eq!(
        vol.scan(&filter, &UndeleteLimits::default())
            .unwrap()
            .files
            .len(),
        1
    );
    let lim = UndeleteLimits {
        max_listed: 2,
        ..UndeleteLimits::default()
    };
    let out = vol.scan(&Filter::default(), &lim).unwrap();
    assert_eq!((out.files.len(), out.not_listed), (2, 3));
    let lim = UndeleteLimits {
        max_records: 3,
        ..UndeleteLimits::default()
    };
    let out = vol.scan(&Filter::default(), &lim).unwrap();
    assert!(out.stopped_by.is_some());
    assert_eq!(out.records_examined, 3);
}

#[test]
fn torn_records_are_counted_not_fatal() {
    let f = fixture(false);
    let mut img = f.img.clone();
    // Break the sector tail of the deleted document's record (record 17, unsplit MFT at LCN 4).
    let at = 4 * 4096 + 17 * RECORD + 510;
    img[at] ^= 0xFF;
    let mut vol = open(&img);
    let out = vol
        .scan(&Filter::default(), &UndeleteLimits::default())
        .unwrap();
    assert_eq!(out.records_damaged, 1);
    assert!(out.files.iter().all(|d| d.name != "report.docx"));
}

#[test]
fn rejects_non_ntfs_and_broken_metadata() {
    assert!(matches!(
        NtfsVolume::open(Cursor::new(vec![0_u8; 4096])),
        Err(UndeleteError::Ntfs(_))
    ));
    let f = fixture(false);
    let mut img = f.img.clone();
    img[4 * 4096] = b'X'; // $MFT record 0 signature
    assert!(matches!(
        NtfsVolume::open(Cursor::new(img)),
        Err(UndeleteError::Ntfs(_))
    ));
    // Truncated image: reads past the end are I/O errors, not panics.
    assert!(NtfsVolume::open(Cursor::new(f.img[..8192].to_vec())).is_err());
}

#[test]
fn inspect_reports_each_record_state() {
    let f = fixture(false);
    let mut vol = open(&f.img);
    assert_eq!(vol.boot().volume_serial, 0x1122_3344_5566_7788);
    let lim = UndeleteLimits::default();
    match vol.inspect(f.deleted_doc.0, &lim).unwrap() {
        RecordView::Deleted(d) => {
            assert_eq!(d.name, "report.docx");
            assert_eq!(d.sequence, f.deleted_doc.1);
            assert_eq!(d.state, RecoveryState::ClustersFree);
        }
        other => panic!("{other:?}"),
    }
    // live.txt (record 23), the Documents directory (16), an unused record (60).
    assert_eq!(
        vol.inspect(23, &lim).unwrap(),
        RecordView::InUse {
            sequence: 3,
            name: Some("live.txt".into())
        }
    );
    assert_eq!(
        vol.inspect(16, &lim).unwrap(),
        RecordView::InUse {
            sequence: 3,
            name: Some("Documents".into())
        }
    );
    assert_eq!(vol.inspect(60, &lim).unwrap(), RecordView::Empty);
    assert_eq!(
        vol.inspect(24, &lim).unwrap(),
        RecordView::Other { sequence: 3 }
    );
    // A torn record (sector tail no longer equals the update sequence number) is an error, not
    // a guessed state.
    let mut torn = f.img.clone();
    torn[4 * 4096 + 23 * RECORD + 510] ^= 0xFF;
    let mut vol2 = open(&torn);
    assert!(matches!(
        vol2.inspect(23, &lim),
        Err(UndeleteError::Ntfs(_))
    ));
    assert!(vol.inspect(1_000_000, &lim).is_err(), "beyond $MFT");
}
