// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tests for `archive::walk`. EICAR comes only from `av_testkit::eicar()`; nothing here is ever
//! executed and extracted content never touches the disk (only compressed RAR containers do).

#![allow(clippy::cast_possible_truncation)]

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use av_core::{Budget, LimitHit, ScanLimits, ScanStatus};
use av_testkit as kit;

use super::*;

const MIB: u64 = 1024 * 1024;

/// What the sink saw for one entry.
#[derive(Debug)]
struct Seen {
    name: String,
    data: Vec<u8>,
    hit: Option<LimitHit>,
    error: Option<String>,
    declared: Option<u64>,
}

struct Run {
    outcome: ArchiveOutcome,
    seen: Vec<Seen>,
    budget: Budget,
}

impl Run {
    fn ids(&self) -> Vec<&str> {
        self.outcome.signals.iter().map(|s| s.id.as_str()).collect()
    }

    fn count(&self, id: &str) -> usize {
        self.ids().iter().filter(|i| **i == id).count()
    }

    fn is_partial(&self) -> bool {
        matches!(self.outcome.status, ScanStatus::Partial { .. })
    }

    fn is_unscanned(&self) -> bool {
        matches!(self.outcome.status, ScanStatus::Unscanned { .. })
    }

    fn find(&self, name: &str) -> &Seen {
        self.seen
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("entry {name} not delivered; got {:?}", self.names()))
    }

    fn names(&self) -> Vec<&str> {
        self.seen.iter().map(|s| s.name.as_str()).collect()
    }
}

fn small_limits() -> ScanLimits {
    ScanLimits {
        max_file_size: 64 * MIB,
        max_total_unpacked: 8 * MIB,
        max_entry_size: 2 * MIB,
        max_depth: 4,
        max_entries: 100,
        max_ratio: 200,
        ratio_floor: 64 * 1024,
        max_duration: Duration::from_secs(60),
    }
}

/// Runs `walk`, recording every sink call; the sink stops after `stop_after` calls (0 = never).
fn run_full(
    kind: FileType,
    data: &[u8],
    path: Option<&Path>,
    limits: ScanLimits,
    stop_after: usize,
) -> Run {
    let mut budget = Budget::new(limits);
    let mut seen = Vec::new();
    let outcome = walk(kind, data, path, &mut budget, &mut |meta, read, _budget| {
        assert!(!meta.is_dir, "directories must not reach the sink");
        assert!(!meta.encrypted, "encrypted entries must not reach the sink");
        assert_eq!(meta.name.is_empty(), meta.name_raw.is_empty());
        seen.push(Seen {
            name: meta.name.clone(),
            data: read.data,
            hit: read.hit,
            error: read.error,
            declared: meta.declared_size,
        });
        if stop_after != 0 && seen.len() >= stop_after {
            Flow::Stop
        } else {
            Flow::Continue
        }
    });
    Run {
        outcome,
        seen,
        budget,
    }
}

fn run(kind: FileType, data: &[u8]) -> Run {
    run_full(kind, data, None, small_limits(), 0)
}

fn temp_file(data: &[u8]) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(data).unwrap();
    f.flush().unwrap();
    f
}

fn assert_eicar_found(r: &Run, name: &str) {
    let e = r.find(name);
    assert_eq!(e.data, kit::eicar(), "sink must receive the exact bytes");
    assert_eq!((e.hit, e.error.as_deref()), (None, None));
    assert!(r.outcome.signals.is_empty(), "{:?}", r.outcome.signals);
    assert_eq!(r.outcome.status, ScanStatus::Complete);
    assert_eq!(r.budget.unpacked(), 68);
    assert_eq!(r.budget.entries(), 1);
}

// ----------------------------------------------------------------------------------------------
// EICAR in every container kind
// ----------------------------------------------------------------------------------------------

#[test]
fn eicar_in_zip() {
    let r = run(FileType::Zip, &kit::zip(&[("eicar.com", &kit::eicar())]));
    assert_eicar_found(&r, "eicar.com");
    assert_eq!(r.find("eicar.com").declared, Some(68));
}

#[test]
fn eicar_in_stored_zip() {
    let r = run(
        FileType::Zip,
        &kit::zip_stored(&[("eicar.com", &kit::eicar())]),
    );
    assert_eicar_found(&r, "eicar.com");
}

#[test]
fn eicar_in_zip_based_kinds() {
    let z = kit::zip(&[("word/document.xml", &kit::eicar())]);
    for kind in [
        FileType::Ooxml,
        FileType::Jar,
        FileType::Apk,
        FileType::Msix,
    ] {
        assert_eicar_found(&run(kind, &z), "word/document.xml");
    }
}

#[test]
fn eicar_in_7z() {
    let r = run(
        FileType::SevenZip,
        &kit::sevenz(&[("eicar.com", &kit::eicar())], None),
    );
    assert_eicar_found(&r, "eicar.com");
}

#[test]
fn eicar_in_tar() {
    let r = run(FileType::Tar, &kit::tar(&[("eicar.com", &kit::eicar())]));
    assert_eicar_found(&r, "eicar.com");
}

#[test]
fn eicar_in_gzip() {
    let r = run(FileType::Gzip, &kit::gzip(&kit::eicar()));
    assert_eicar_found(&r, "<gzip>");
    assert_eq!(r.find("<gzip>").declared, None);
}

#[test]
fn gzip_entry_is_named_from_the_header() {
    let r = run(FileType::Gzip, &kit::gzip_named("eicar.com", &kit::eicar()));
    assert_eicar_found(&r, "eicar.com");
}

#[test]
fn multi_member_gzip_is_one_concatenated_entry() {
    let e = kit::eicar();
    let (a, b) = e.split_at(30);
    let r = run(FileType::Gzip, &kit::gzip_multi(&[a, b]));
    assert_eicar_found(&r, "<gzip>");
}

#[test]
fn tar_gz_is_walked_one_level_only() {
    let tar = kit::tar(&[("eicar.com", &kit::eicar())]);
    let r = run(
        FileType::Gzip,
        &kit::tar_gz(&[("eicar.com", &kit::eicar())]),
    );
    // The gzip layer yields the tar; recursion is the engine's job.
    assert_eq!(r.seen.len(), 1);
    assert_eq!(r.seen[0].data, tar);
    assert_eq!(r.outcome.status, ScanStatus::Complete);
    // ... and feeding that entry back finds the test string.
    assert_eicar_found(&run(FileType::Tar, &r.seen[0].data), "eicar.com");
}

#[test]
fn eicar_in_rar5_by_path() {
    let rar = kit::rar5_stored("eicar.com", &kit::eicar());
    let file = temp_file(&rar);
    let r = run_full(FileType::Rar5, &rar, Some(file.path()), small_limits(), 0);
    assert_eicar_found(&r, "eicar.com");
    assert_eq!(r.find("eicar.com").declared, Some(68));
    assert!(
        file.path().exists(),
        "the caller's file must not be removed"
    );
}

#[test]
fn eicar_in_rar5_spooled_without_path() {
    let rar = kit::rar5_stored("eicar.com", &kit::eicar());
    assert_eicar_found(&run(FileType::Rar5, &rar), "eicar.com");
    // The Rar4 kind goes through the same UnRAR code path.
    assert_eicar_found(&run(FileType::Rar4, &rar), "eicar.com");
}

#[test]
fn rar_path_that_is_not_the_container_is_ignored() {
    let rar = kit::rar5_stored("eicar.com", &kit::eicar());
    // Different length: must not be trusted as the container; the data is spooled instead.
    let other = temp_file(b"not the container");
    let r = run_full(FileType::Rar5, &rar, Some(other.path()), small_limits(), 0);
    assert_eicar_found(&r, "eicar.com");
    let missing = Path::new("/nonexistent/dir/a.rar");
    let r = run_full(FileType::Rar5, &rar, Some(missing), small_limits(), 0);
    assert_eicar_found(&r, "eicar.com");
}

#[test]
fn rar_spool_file_is_private_and_removed() {
    let rar = kit::rar5_stored("eicar.com", &kit::eicar());
    let file = super::rar::spool_container(&rar).unwrap();
    let path = file.path().to_path_buf();
    assert_eq!(std::fs::read(&path).unwrap(), rar, "only the container");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    drop(file);
    assert!(!path.exists(), "spool file must be deleted");
}

// ----------------------------------------------------------------------------------------------
// Encrypted content
// ----------------------------------------------------------------------------------------------

fn assert_encrypted_only(r: &Run) {
    assert!(
        r.seen.is_empty(),
        "sink must not be called: {:?}",
        r.names()
    );
    assert_eq!(r.ids(), [ID_ENCRYPTED]);
    let s = &r.outcome.signals[0];
    assert_eq!(s.source, SignalSource::Archive);
    assert_eq!(s.direction, av_core::Direction::Suspicious);
    // D-44: exactly the Suspicious threshold (was 25 under D-33).
    assert_eq!((s.confidence.get(), s.score), (60, 40));
    assert_eq!(s.attack, ["T1027.013"]);
    assert_eq!(r.budget.unpacked(), 0);
}

#[test]
fn encrypted_zip_is_reported_once() {
    let z = kit::zip_encrypted(
        &[("a.com", &kit::eicar()), ("b.com", &kit::eicar())],
        "infected",
    );
    let r = run(FileType::Zip, &z);
    assert_encrypted_only(&r);
    assert!(r.is_partial());
    assert_eq!(r.budget.entries(), 2);
}

#[test]
fn encrypted_7z_is_reported_once() {
    let z = kit::sevenz(
        &[("a.com", &kit::eicar()), ("b.com", &kit::eicar())],
        Some("infected"),
    );
    let r = run(FileType::SevenZip, &z);
    assert_encrypted_only(&r);
    assert!(r.is_partial() || r.is_unscanned());
}

#[test]
fn encrypted_rar_entry_is_skipped_and_the_rest_is_scanned() {
    let secret = kit::Rar5Entry {
        encrypted: true,
        ..kit::Rar5Entry::file("secret.bin", b"opaque bytes")
    };
    let eicar = kit::eicar();
    let rar = kit::rar5(&[secret, kit::Rar5Entry::file("eicar.com", &eicar)]);
    let r = run(FileType::Rar5, &rar);
    assert_eq!(r.names(), ["eicar.com"]);
    assert_eq!(r.find("eicar.com").data, eicar);
    assert_eq!(r.ids(), [ID_ENCRYPTED]);
    assert!(r.is_partial());
}

// ----------------------------------------------------------------------------------------------
// Limits
// ----------------------------------------------------------------------------------------------

#[test]
fn zip_bomb_hits_the_ratio_limit() {
    let limits = ScanLimits {
        max_total_unpacked: 128 * MIB,
        max_entry_size: 64 * MIB,
        max_ratio: 100,
        ratio_floor: MIB,
        ..small_limits()
    };
    let size = 200 * 1024 * 1024;
    let bomb = kit::zip_zeros("zeros.bin", size);
    assert!(bomb.len() < 400 * 1024, "fixture must be highly compressed");
    let r = run_full(FileType::Zip, &bomb, None, limits.clone(), 0);
    assert_eq!(r.ids(), ["LIMIT-RATIO"]);
    assert!(r.is_partial());
    assert_eq!(r.find("zeros.bin").hit, Some(LimitHit::Ratio));
    // Stopped long before the entry-size limit, and far below the bomb's real size.
    assert!(r.budget.unpacked() < limits.max_entry_size);
    assert_eq!(r.budget.unpacked(), r.find("zeros.bin").data.len() as u64);
}

#[test]
fn gzip_and_7z_bombs_hit_the_ratio_limit() {
    let zeros = vec![0u8; 16 * 1024 * 1024];
    let limits = ScanLimits {
        max_ratio: 50,
        ..small_limits()
    };
    for (kind, data) in [
        (FileType::Gzip, kit::gzip(&zeros)),
        (FileType::SevenZip, kit::sevenz(&[("z", &zeros)], None)),
    ] {
        let r = run_full(kind, &data, None, limits.clone(), 0);
        assert_eq!(r.ids(), ["LIMIT-RATIO"], "{kind:?}");
        assert!(r.is_partial(), "{kind:?}");
        assert!(r.budget.unpacked() <= limits.max_entry_size, "{kind:?}");
    }
}

#[test]
fn entry_size_hit_on_a_bomb_also_reports_ratio() {
    // The ratio floor is above the entry limit, so the reader itself can never report `Ratio`:
    // the entry stops at `EntrySize` and the declared/observed ratio classifies it as a bomb.
    let limits = ScanLimits {
        max_entry_size: MIB,
        ratio_floor: 4 * MIB,
        max_ratio: 100,
        ..small_limits()
    };
    let r = run_full(
        FileType::Zip,
        &kit::zip_zeros("z", 8 * 1024 * 1024),
        None,
        limits,
        0,
    );
    assert_eq!(r.find("z").hit, Some(LimitHit::EntrySize));
    assert_eq!(r.find("z").data.len() as u64, MIB);
    assert_eq!(r.ids(), ["LIMIT-RATIO"]);
    assert!(r.is_partial());
}

#[test]
fn unknown_compressed_size_uses_the_container_length() {
    // M-2: no compressed size → ratio against the container length.
    let mut budget = Budget::new(ScanLimits {
        max_entry_size: MIB,
        ratio_floor: 4 * MIB,
        max_ratio: 100,
        ..small_limits()
    });
    let mut sink = |_: &EntryMeta<'_>, _: BoundedRead, _: &mut Budget| Flow::Continue;
    let mut w = Walker {
        budget: &mut budget,
        sink: &mut sink,
        container_len: 1000,
        signals: Vec::new(),
        reasons: Vec::new(),
        unscanned: false,
        in_sink: false,
    };
    assert_eq!(w.ratio_base(None), Some(1000));
    assert_eq!(w.ratio_base(Some(10)), Some(10));
    assert_eq!(w.ratio_base(Some(1_000_000)), Some(1000), "lying header");
    let meta = EntryMeta {
        name_raw: b"x",
        name: "x".to_owned(),
        declared_size: None,
        compressed_size: None,
        encrypted: false,
        is_dir: false,
    };
    let read = BoundedRead {
        data: vec![0; 1024 * 1024],
        hit: Some(LimitHit::EntrySize),
        error: None,
    };
    assert_eq!(w.deliver(&meta, read), Next::SkipRest);
    let outcome = w.finish();
    assert_eq!(outcome.signals.len(), 1);
    assert_eq!(outcome.signals[0].id, "LIMIT-RATIO");

    // A merely large entry (ratio 1) is operational: status only, no signal.
    let mut budget = Budget::new(small_limits());
    let mut w = Walker {
        budget: &mut budget,
        sink: &mut sink,
        container_len: 4 * MIB,
        signals: Vec::new(),
        reasons: Vec::new(),
        unscanned: false,
        in_sink: false,
    };
    let read = BoundedRead {
        data: vec![0; 1024 * 1024],
        hit: Some(LimitHit::EntrySize),
        error: None,
    };
    assert_eq!(w.deliver(&meta, read), Next::SkipRest);
    let outcome = w.finish();
    assert!(outcome.signals.is_empty());
    assert!(matches!(outcome.status, ScanStatus::Partial { .. }));
}

#[test]
fn entry_flood_stops_at_the_entry_limit() {
    let limits = ScanLimits {
        max_entries: 10,
        ..small_limits()
    };
    let r = run_full(FileType::Zip, &kit::zip_many(50), None, limits, 0);
    assert_eq!(r.ids(), ["LIMIT-ENTRIES"]);
    assert_eq!(r.seen.len(), 10, "walk must stop at the limit");
    assert!(r.is_partial());

    let entries: Vec<(String, Vec<u8>)> = (0..30).map(|i| (format!("f{i}"), vec![1])).collect();
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let limits = ScanLimits {
        max_entries: 10,
        ..small_limits()
    };
    for (kind, data) in [
        (FileType::Tar, kit::tar(&refs)),
        (FileType::SevenZip, kit::sevenz(&refs, None)),
    ] {
        let r = run_full(kind, &data, None, limits.clone(), 0);
        assert_eq!(r.ids(), ["LIMIT-ENTRIES"], "{kind:?}");
        assert_eq!(r.seen.len(), 10, "{kind:?}");
        assert!(r.is_partial(), "{kind:?}");
    }
    let rar_entries: Vec<kit::Rar5Entry<'_>> = refs
        .iter()
        .map(|(n, d)| kit::Rar5Entry::file(n, d))
        .collect();
    let r = run_full(FileType::Rar5, &kit::rar5(&rar_entries), None, limits, 0);
    assert_eq!(r.ids(), ["LIMIT-ENTRIES"]);
    assert_eq!(r.seen.len(), 10);
}

/// Incompressible-looking filler (so that no ratio limit interferes).
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn total_bytes_limit_stops_the_walk() {
    let big = noise(3 * 1024 * 1024 / 2);
    let entries: [(&str, &[u8]); 4] = [("a", &big), ("b", &big), ("c", &big), ("d", &big)];
    let limits = ScanLimits {
        max_total_unpacked: 4 * MIB,
        ..small_limits()
    };
    for (kind, data) in [
        (FileType::Zip, kit::zip_stored(&entries)),
        (FileType::Tar, kit::tar(&entries)),
        (FileType::SevenZip, kit::sevenz(&entries, None)),
        (
            FileType::Rar5,
            kit::rar5(&entries.map(|(n, d)| kit::Rar5Entry::file(n, d))),
        ),
    ] {
        let r = run_full(kind, &data, None, limits.clone(), 0);
        assert_eq!(r.ids(), ["LIMIT-TOTAL-BYTES"], "{kind:?}");
        assert!(r.is_partial(), "{kind:?}");
        assert_eq!(r.budget.unpacked(), 4 * MIB, "{kind:?}");
        assert_eq!(r.names(), ["a", "b", "c"], "{kind:?}");
        assert_eq!(r.seen[2].hit, Some(LimitHit::TotalBytes), "{kind:?}");
        assert_eq!(r.seen[2].data.len() as u64, MIB, "{kind:?}");
    }
}

#[test]
fn entry_size_limit_truncates_and_the_walk_continues() {
    let big = noise(3 * 1024 * 1024);
    let eicar = kit::eicar();
    let entries: [(&str, &[u8]); 3] = [("big1", &big), ("big2", &big), ("eicar.com", &eicar)];
    for (kind, data) in [
        (FileType::Zip, kit::zip_stored(&entries)),
        (FileType::Tar, kit::tar(&entries)),
        // The testkit writes one block per entry, so later 7z blocks stay reachable.
        (FileType::SevenZip, kit::sevenz(&entries, None)),
        // Non-solid RAR: the archive is reopened after each aborted entry.
        (
            FileType::Rar5,
            kit::rar5(&entries.map(|(n, d)| kit::Rar5Entry::file(n, d))),
        ),
    ] {
        let r = run(kind, &data);
        assert_eq!(r.names(), ["big1", "big2", "eicar.com"], "{kind:?}");
        for name in ["big1", "big2"] {
            assert_eq!(r.find(name).hit, Some(LimitHit::EntrySize), "{kind:?}");
            assert_eq!(r.find(name).data.len() as u64, 2 * MIB, "{kind:?}");
            assert_eq!(r.find(name).data, big[..2 * 1024 * 1024], "{kind:?}");
        }
        assert_eq!(r.find("eicar.com").data, eicar, "{kind:?}");
        // A large file is operational: no signal, but the status says so (D-21).
        assert!(r.outcome.signals.is_empty(), "{kind:?}: {:?}", r.ids());
        assert!(r.is_partial(), "{kind:?}");
        assert_eq!(r.budget.entries(), 3, "{kind:?}");
    }
}

#[test]
fn expired_deadline_is_operational() {
    let limits = ScanLimits {
        max_duration: Duration::ZERO,
        ..small_limits()
    };
    let eicar = kit::eicar();
    for (kind, data) in fixtures(&eicar) {
        let mut budget = Budget::new(limits.clone());
        std::thread::sleep(Duration::from_millis(2));
        let mut calls = 0;
        let outcome = walk(kind, &data, None, &mut budget, &mut |_, _, _| {
            calls += 1;
            Flow::Continue
        });
        assert_eq!(calls, 0, "{kind:?}");
        assert!(outcome.signals.is_empty(), "{kind:?}");
        assert!(!outcome.status.is_complete(), "{kind:?}");
    }
}

// ----------------------------------------------------------------------------------------------
// Names, directories, flow control
// ----------------------------------------------------------------------------------------------

#[test]
fn name_tricks_are_recognized() {
    for bad in [
        "../evil.exe",
        "a/../../evil.exe",
        "a\\..\\evil.exe",
        "/etc/cron.d/x",
        "\\\\server\\share\\x",
        "C:\\Windows\\x.dll",
        "c:evil",
        "doc.txt:hidden.exe",
        "dir/NUL",
        "dir/nul.txt",
        "COM1",
        "a/LPT9 .txt",
        "CONOUT$",
    ] {
        assert!(name_trick(bad).is_some(), "{bad}");
    }
    for good in [
        "a.txt",
        "dir/sub/file.tar.gz",
        "./relative/ok",
        "..hidden",
        "a..b/c",
        "console.log",
        "nullable.rs",
        "com10.txt",
        "word/document.xml",
        "",
    ] {
        assert_eq!(name_trick(good), None, "{good}");
    }
}

#[test]
fn path_traversal_names_emit_one_signal() {
    let e = kit::eicar();
    let zip = kit::zip(&[("../../evil.com", &e), ("C:\\x\\y.com", &e), ("ok.com", &e)]);
    let tar = kit::tar_raw_names(&[("../evil.com", &e), ("/abs.com", &e)]);
    let sevenz = kit::sevenz(&[("a/../../evil.com", &e)], None);
    let rar = kit::rar5(&[kit::Rar5Entry::file("../evil.com", &e)]);
    let gz = kit::gzip_named("..\\evil.com", &e);
    for (kind, data, entries) in [
        (FileType::Zip, zip, 3),
        (FileType::Tar, tar, 2),
        (FileType::SevenZip, sevenz, 1),
        (FileType::Rar5, rar, 1),
        (FileType::Gzip, gz, 1),
    ] {
        let r = run(kind, &data);
        assert_eq!(r.ids(), [ID_PATH_TRAVERSAL], "{kind:?}");
        let s = &r.outcome.signals[0];
        assert_eq!(s.direction, av_core::Direction::Suspicious, "{kind:?}");
        assert!(s.score > 0 && s.score < 40, "{kind:?}");
        // The content is still scanned; the name is only reported.
        assert_eq!(r.seen.len(), entries, "{kind:?}");
        assert!(r.seen.iter().all(|s| s.data == e), "{kind:?}");
        assert_eq!(r.outcome.status, ScanStatus::Complete, "{kind:?}");
    }
}

#[test]
fn directories_are_skipped() {
    let e = kit::eicar();
    let files: [(&str, &[u8]); 1] = [("dir/eicar.com", &e)];
    let rar = kit::rar5(&[
        kit::Rar5Entry::dir("dir"),
        kit::Rar5Entry::file("dir/eicar.com", &e),
    ]);
    for (kind, data) in [
        (FileType::Zip, kit::zip_with_dirs(&["dir/"], &files)),
        (FileType::Tar, kit::tar_with_dirs(&["dir/"], &files)),
        (FileType::SevenZip, kit::sevenz_with_dirs(&["dir"], &files)),
        (FileType::Rar5, rar),
    ] {
        let r = run(kind, &data);
        assert_eq!(r.names(), ["dir/eicar.com"], "{kind:?}");
        assert_eq!(r.seen[0].data, e, "{kind:?}");
        assert_eq!(r.outcome.status, ScanStatus::Complete, "{kind:?}");
        assert!(r.outcome.signals.is_empty(), "{kind:?}");
        assert_eq!(
            r.budget.entries(),
            2,
            "{kind:?}: directories count as entries"
        );
    }
}

fn three_entries(kind: FileType) -> Vec<u8> {
    let e = kit::eicar();
    let entries: [(&str, &[u8]); 3] = [("a", &e), ("b", &e), ("c", &e)];
    match kind {
        FileType::Zip => kit::zip(&entries),
        FileType::Tar => kit::tar(&entries),
        FileType::SevenZip => kit::sevenz(&entries, None),
        FileType::Rar5 => kit::rar5(&entries.map(|(n, d)| kit::Rar5Entry::file(n, d))),
        other => panic!("no fixture for {other:?}"),
    }
}

#[test]
fn flow_stop_is_honored() {
    for kind in [
        FileType::Zip,
        FileType::Tar,
        FileType::SevenZip,
        FileType::Rar5,
    ] {
        let data = three_entries(kind);
        // Stop after the first entry: two remain → Partial.
        let r = run_full(kind, &data, None, small_limits(), 1);
        assert_eq!(r.names(), ["a"], "{kind:?}");
        assert!(r.is_partial(), "{kind:?}");
        assert!(r.outcome.signals.is_empty(), "{kind:?}");
        // Stop on the last entry: nothing remained → Complete.
        let r = run_full(kind, &data, None, small_limits(), 3);
        assert_eq!(r.names(), ["a", "b", "c"], "{kind:?}");
        assert_eq!(r.outcome.status, ScanStatus::Complete, "{kind:?}");
    }
    // Single-entry gzip: a stop can never leave entries behind.
    let r = run_full(
        FileType::Gzip,
        &kit::gzip(&kit::eicar()),
        None,
        small_limits(),
        1,
    );
    assert_eq!(r.outcome.status, ScanStatus::Complete);
}

#[test]
fn sink_panic_is_not_swallowed() {
    let z = kit::zip(&[("a", b"x")]);
    let result = std::panic::catch_unwind(|| {
        let mut budget = Budget::new(small_limits());
        walk(FileType::Zip, &z, None, &mut budget, &mut |_, _, _| {
            panic!("sink failure")
        })
    });
    assert!(result.is_err());
}

// ----------------------------------------------------------------------------------------------
// Malformed / unsupported input
// ----------------------------------------------------------------------------------------------

#[test]
fn non_container_kinds_are_unscanned() {
    for kind in [
        FileType::Pe,
        FileType::Pdf,
        FileType::Cab,
        FileType::Unknown,
    ] {
        let r = run(kind, b"MZ whatever");
        assert!(r.is_unscanned(), "{kind:?}");
        assert!(r.seen.is_empty() && r.outcome.signals.is_empty());
        assert_eq!(r.budget.entries(), 0);
    }
}

#[test]
fn lying_declared_size_is_malformed() {
    let mut data = vec![b'A'; 4096];
    data.extend_from_slice(&kit::eicar());
    // Declared smaller than the real stream: the strict reader refuses the entry, the lenient
    // second pass still hands the whole real content to the sink (no hiding behind a lie).
    let r = run(FileType::Zip, &kit::zip_lying_size("liar", &data, 100));
    assert_eq!(r.ids(), [ID_MALFORMED]);
    assert!(r.is_partial());
    let e = r.find("liar");
    assert!(
        e.error
            .as_deref()
            .unwrap()
            .contains("larger than its declared")
    );
    assert_eq!(e.data, data);
    // Declared larger than the real stream.
    let r = run(FileType::Zip, &kit::zip_lying_size("liar", &data, 1 << 30));
    assert_eq!(r.ids(), [ID_MALFORMED]);
    assert!(r.is_partial());
    assert_eq!(r.find("liar").data, data);
    assert!(r.budget.unpacked() <= 2 * data.len() as u64);
    // A lying-size bomb is still bounded by the budget.
    let bomb = kit::zip_lying_size("liar", &vec![0u8; 8 * 1024 * 1024], 100);
    let limits = ScanLimits {
        max_ratio: 50,
        ..small_limits()
    };
    let r = run_full(FileType::Zip, &bomb, None, limits, 0);
    assert_eq!(r.ids(), ["LIMIT-RATIO", ID_MALFORMED]);
    assert!(r.budget.unpacked() <= small_limits().max_entry_size + 64 * 1024);
}

#[test]
fn overlapping_zip_entries_are_flagged() {
    let z = kit::zip_overlapping("a", &vec![7u8; 10_000], 5);
    let r = run(FileType::Zip, &z);
    assert_eq!(r.ids(), [ID_OVERLAP]);
    assert_eq!(r.seen.len(), 6);
    // A normal archive is not flagged.
    assert!(
        run(FileType::Zip, &three_entries(FileType::Zip))
            .ids()
            .is_empty()
    );
}

#[test]
fn garbage_is_reported_never_complete_with_content() {
    let junk = noise(4096);
    for kind in [
        FileType::Zip,
        FileType::SevenZip,
        FileType::Tar,
        FileType::Gzip,
        FileType::Rar4,
        FileType::Rar5,
    ] {
        let r = run(kind, &junk);
        assert!(r.seen.is_empty(), "{kind:?}");
        assert!(r.is_unscanned(), "{kind:?}: {:?}", r.outcome.status);
        assert_eq!(r.ids(), [ID_MALFORMED], "{kind:?}");
        let empty = run(kind, &[]);
        assert!(empty.seen.is_empty(), "{kind:?}");
    }
}

#[test]
fn truncated_archives_are_malformed_but_keep_what_was_read() {
    let e = kit::eicar();
    // Tar cut inside the second entry: the first is delivered, the cut is reported.
    let tar = kit::tar(&[("a", &e), ("b", &noise(4000))]);
    let r = run(FileType::Tar, &tar[..512 + 512 + 512 + 100]);
    assert_eq!(r.find("a").data, e);
    assert_eq!(r.ids(), [ID_MALFORMED]);
    assert!(r.is_partial());
    // Gzip cut in the middle: partial data plus a signal.
    let gz = kit::gzip(&noise(100_000));
    let r = run(FileType::Gzip, &gz[..gz.len() / 2]);
    assert_eq!(r.ids(), [ID_MALFORMED]);
    assert!(r.is_partial());
    assert!(!r.seen[0].data.is_empty() && r.seen[0].error.is_some());
}

#[test]
fn rar_dictionary_above_the_limit_is_refused() {
    let e = kit::eicar();
    let huge = kit::Rar5Entry {
        dict_log: 10, // 128 KiB << 10 = 128 MiB
        ..kit::Rar5Entry::file("huge-dict.bin", b"data")
    };
    let rar = kit::rar5(&[huge, kit::Rar5Entry::file("eicar.com", &e)]);
    let r = run(FileType::Rar5, &rar);
    assert_eq!(r.names(), ["eicar.com"]);
    assert!(r.outcome.signals.is_empty(), "operational: {:?}", r.ids());
    assert!(r.is_partial());
    assert!(
        r.outcome
            .status
            .reasons()
            .iter()
            .any(|x| x.starts_with(ID_UNSUPPORTED_METHOD))
    );
    // 64 MiB itself is still accepted.
    let ok = kit::Rar5Entry {
        dict_log: 9,
        ..kit::Rar5Entry::file("eicar.com", &e)
    };
    assert_eicar_found(&run(FileType::Rar5, &kit::rar5(&[ok])), "eicar.com");
}

#[test]
fn corrupt_rar_data_is_malformed() {
    let payload = noise(5000);
    let mut rar = kit::rar5_stored("x.bin", &payload);
    let at = rar.len() - 200;
    rar[at] ^= 0xff; // inside the stored data: CRC mismatch
    let r = run(FileType::Rar5, &rar);
    assert_eq!(r.ids(), [ID_MALFORMED]);
    assert!(r.is_partial());
    assert_eq!(r.seen.len(), 1);
    assert!(r.seen[0].error.is_some());
}

#[test]
fn status_reasons_are_capped() {
    // Many distinct corrupt entries must not produce an unbounded report.
    let limits = ScanLimits {
        max_entries: 10_000,
        ..small_limits()
    };
    let mut z = kit::zip_many(200);
    // Break every stored byte's CRC by flipping the payloads ("x" → "y").
    for i in 0..z.len() - 1 {
        if z[i] == b'x' && z[i + 1] == b'P' {
            z[i] = b'y';
        }
    }
    let r = run_full(FileType::Zip, &z, None, limits, 0);
    assert_eq!(r.ids(), [ID_MALFORMED], "one signal per id");
    assert!(r.outcome.status.reasons().len() <= MAX_REASONS + 1);
}

// ----------------------------------------------------------------------------------------------
// UnRAR wrapper
// ----------------------------------------------------------------------------------------------

/// `count` stored entries with a wrong CRC32 followed by an EICAR entry.
fn rar_bad_crc_then_eicar(count: usize) -> (Vec<String>, Vec<u8>) {
    let names: Vec<String> = (0..count).map(|i| format!("junk{i:02}.bin")).collect();
    let eicar = kit::eicar();
    let mut entries: Vec<kit::Rar5Entry<'_>> = names
        .iter()
        .map(|name| kit::Rar5Entry::file_bad_crc(name, b"junk"))
        .collect();
    entries.push(kit::Rar5Entry::file("eicar.com", &eicar));
    let rar = kit::rar5(&entries);
    (names, rar)
}

#[test]
fn rar_bad_crc_entries_do_not_hide_what_follows() {
    // Regression: a checksum mismatch used to count as "read position lost" and the walk gave up
    // after 8 of them, so a few junk entries in front made the payload invisible (→ Clean).
    for count in [10, 60] {
        let (names, rar) = rar_bad_crc_then_eicar(count);
        let file = temp_file(&rar);
        for path in [None, Some(file.path())] {
            let r = run_full(FileType::Rar5, &rar, path, small_limits(), 0);
            assert_eq!(r.seen.len(), count + 1, "every entry reaches the sink");
            for name in &names {
                let junk = r.find(name);
                assert_eq!(junk.data, b"junk");
                assert!(junk.error.is_some(), "{name}: checksum mismatch reported");
            }
            let eicar = r.find("eicar.com");
            assert_eq!(eicar.data, kit::eicar());
            assert_eq!((eicar.hit, eicar.error.as_deref()), (None, None));
            assert_eq!(r.ids(), [ID_MALFORMED], "one signal for all of them");
            assert!(r.is_partial());
            assert_eq!(r.budget.entries(), count as u64 + 1);
        }
        // Position kept: the archive is opened once, not once per damaged entry.
        let _ = super::rar::take_opened_paths();
        let r = run_full(FileType::Rar5, &rar, Some(file.path()), small_limits(), 0);
        assert_eq!(r.seen.len(), count + 1);
        let opened = super::rar::take_opened_paths();
        assert_eq!(opened.len(), 1, "{opened:?}");
        assert_ne!(opened[0], file.path(), "D-35: never the caller's path");
        assert!(!opened[0].exists(), "D-35: spool copy removed afterwards");
    }
}

#[test]
fn rar_truncated_entries_do_not_hide_what_follows() {
    // Each entry above the entry-size limit aborts UnRAR mid-entry, which does lose the read
    // position: the archive is reopened and fast-forwarded. That is bounded by the budget, not
    // by a small fixed number of reopens.
    let limits = ScanLimits {
        max_entry_size: 1024,
        ..small_limits()
    };
    let big = noise(4096);
    let eicar = kit::eicar();
    let names: Vec<String> = (0..40).map(|i| format!("big{i:02}.bin")).collect();
    let mut entries: Vec<kit::Rar5Entry<'_>> = names
        .iter()
        .map(|name| kit::Rar5Entry::file(name, &big))
        .collect();
    entries.push(kit::Rar5Entry::file("eicar.com", &eicar));
    let r = run_full(FileType::Rar5, &kit::rar5(&entries), None, limits, 0);
    assert_eq!(r.seen.len(), 41);
    for name in &names {
        assert_eq!(r.find(name).hit, Some(LimitHit::EntrySize));
        assert_eq!(r.find(name).data, big[..1024]);
    }
    assert_eq!(r.find("eicar.com").data, eicar);
    assert!(r.outcome.signals.is_empty(), "{:?}", r.ids());
    assert!(r.is_partial());
}

#[test]
fn rar_position_after_an_entry() {
    use super::rar::{Position, position_after};
    use unrar_sys::{
        ERAR_BAD_DATA, ERAR_NO_MEMORY, ERAR_SUCCESS, ERAR_UNKNOWN, ERAR_UNKNOWN_FORMAT,
    };
    for solid in [false, true] {
        assert_eq!(position_after(ERAR_SUCCESS, false, solid), Position::Next);
        // Checksum mismatch: UnRAR finished the entry.
        assert_eq!(
            position_after(ERAR_BAD_DATA, false, solid),
            Position::NextAfterError
        );
        // The same code after our callback aborted the entry: nothing is known.
        assert_eq!(position_after(ERAR_BAD_DATA, true, solid), Position::Lost);
        assert_eq!(position_after(ERAR_UNKNOWN, true, solid), Position::Lost);
        assert_eq!(position_after(ERAR_UNKNOWN, false, solid), Position::Lost);
        assert_eq!(position_after(ERAR_NO_MEMORY, false, solid), Position::Lost);
        assert_eq!(
            position_after(ERAR_UNKNOWN_FORMAT, true, solid),
            Position::Lost
        );
    }
    assert_eq!(
        position_after(ERAR_UNKNOWN_FORMAT, false, false),
        Position::NextAfterError
    );
    assert_eq!(
        position_after(ERAR_UNKNOWN_FORMAT, false, true),
        Position::Lost
    );
}

#[test]
fn rar_private_copy_decision() {
    use super::rar::needs_private_copy;
    // (source is already private, volume hint) → move to a private copy?
    assert!(needs_private_copy(false, true), "caller path + volume");
    assert!(!needs_private_copy(false, false), "caller path, no volume");
    assert!(!needs_private_copy(true, true), "already private");
    assert!(!needs_private_copy(true, false));
}

/// A directory holding `name` (the scanned container) and `sibling` (what UnRAR would take for
/// the next volume). The sibling is a valid archive with an EICAR entry.
fn volume_dir(name: &str, sibling: &str, container: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), container).unwrap();
    let next = kit::rar5_volume(&[kit::Rar5Entry::file("from-sibling.com", &kit::eicar())]);
    std::fs::write(dir.path().join(sibling), next).unwrap();
    dir
}

#[test]
fn rar_volume_is_walked_from_a_private_copy() {
    // UnRAR opens the next volume before the callback can refuse, so a volume must not be
    // processed where its siblings live.
    let eicar = kit::eicar();
    let rar = kit::rar5_volume(&[kit::Rar5Entry::file("eicar.com", &eicar)]);
    let dir = volume_dir("x.part1.rar", "x.part2.rar", &rar);
    let path = dir.path().join("x.part1.rar");

    let _ = super::rar::take_opened_paths();
    let r = run_full(FileType::Rar5, &rar, Some(&path), small_limits(), 0);
    let opened = super::rar::take_opened_paths();
    // D-35: only the spool copy is ever opened; it lives elsewhere and is gone afterwards.
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert_ne!(opened[0], path);
    assert_ne!(opened[0].parent(), Some(dir.path()));
    assert!(!opened[0].exists(), "spool file removed");
    assert_eq!(r.names(), ["eicar.com"], "nothing comes from the sibling");
    assert_eq!(r.find("eicar.com").data, eicar);

    // Without a path the container is spooled from the start.
    let r = run(FileType::Rar5, &rar);
    assert_eq!(r.names(), ["eicar.com"]);
    let opened = super::rar::take_opened_paths();
    assert_eq!(opened.len(), 1, "{opened:?}");
}

#[test]
fn rar_split_entry_moves_the_walk_to_a_private_copy() {
    // Not flagged as a volume, but the second entry claims to continue in the next volume:
    // UnRAR's data reader would go and open `x.part2.rar` for it.
    let eicar = kit::eicar();
    let split = kit::Rar5Entry {
        split_after: true,
        ..kit::Rar5Entry::file("split.bin", b"first half")
    };
    let rar = kit::rar5(&[kit::Rar5Entry::file("eicar.com", &eicar), split]);
    let dir = volume_dir("x.part1.rar", "x.part2.rar", &rar);
    let path = dir.path().join("x.part1.rar");

    let _ = super::rar::take_opened_paths();
    let r = run_full(FileType::Rar5, &rar, Some(&path), small_limits(), 0);
    let opened = super::rar::take_opened_paths();
    // D-35: only the private spool copy is opened — once for the walk and once more when the
    // split entry ends the first pass and the (non-solid) archive is reopened to continue — never
    // the caller's path or anything next to it, and the copy is gone afterwards.
    assert_eq!(opened.len(), 2, "{opened:?}");
    assert_eq!(opened.first(), opened.last(), "same spool copy: {opened:?}");
    for p in &opened {
        assert_ne!(p.as_path(), path.as_path(), "{opened:?}");
        assert_ne!(p.parent(), Some(dir.path()), "{opened:?}");
        assert!(!p.exists(), "spool copy removed: {opened:?}");
    }
    // The entry before the split one is delivered exactly once (not again after the switch).
    assert_eq!(
        r.names().iter().filter(|n| **n == "eicar.com").count(),
        1,
        "{:?}",
        r.names()
    );
    assert_eq!(r.find("eicar.com").data, eicar);
    assert!(!r.names().contains(&"from-sibling.com"));
    assert!(r.is_partial(), "the split entry is incomplete");
    assert_eq!(r.budget.entries(), 2);
}

#[test]
fn rar_header_layout_matches_the_packed_c_struct() {
    // Canary for the FFI layout (see `RawHeader`): a stored RAR5 entry declares the minimum
    // dictionary of 128 KiB. With an unpacked struct this field would read the hash type (1).
    let rar = kit::rar5_stored("eicar.com", &kit::eicar());
    let file = temp_file(&rar);
    let r = run_full(FileType::Rar5, &rar, Some(file.path()), small_limits(), 0);
    assert_eicar_found(&r, "eicar.com");
    assert_eq!(super::rar::first_header_dict_kb(file.path()), Some(128));
    let big = kit::Rar5Entry {
        dict_log: 4,
        ..kit::Rar5Entry::file("a", b"b")
    };
    let file = temp_file(&kit::rar5(&[big]));
    assert_eq!(super::rar::first_header_dict_kb(file.path()), Some(2048));
}

#[test]
fn concurrent_rar_walks_are_serialized() {
    let rar = kit::rar5_stored("eicar.com", &kit::eicar());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..20 {
                    assert_eicar_found(&run(FileType::Rar5, &rar), "eicar.com");
                }
            });
        }
    });
}

#[test]
fn nested_rar_walk_from_the_sink_does_not_deadlock() {
    let inner = kit::rar5_stored("eicar.com", &kit::eicar());
    let outer = kit::rar5_stored("inner.rar", &inner);
    let mut budget = Budget::new(small_limits());
    let mut found = Vec::new();
    let outcome = walk(
        FileType::Rar5,
        &outer,
        None,
        &mut budget,
        &mut |_, read, b| {
            let nested = walk(FileType::Rar5, &read.data, None, b, &mut |m, r, _| {
                found.push((m.name.clone(), r.data));
                Flow::Continue
            });
            assert_eq!(nested.status, ScanStatus::Complete);
            Flow::Continue
        },
    );
    assert_eq!(outcome.status, ScanStatus::Complete);
    assert_eq!(found, [("eicar.com".to_owned(), kit::eicar())]);
    assert_eq!(budget.entries(), 2, "the budget is shared across levels");
}

// ----------------------------------------------------------------------------------------------
// Robustness: truncations and bit flips of every fixture
// ----------------------------------------------------------------------------------------------

fn fixtures(e: &[u8]) -> Vec<(FileType, Vec<u8>)> {
    let two: [(&str, &[u8]); 2] = [("dir/eicar.com", e), ("b.txt", b"hello world")];
    vec![
        (FileType::Zip, kit::zip(&two)),
        (FileType::Zip, kit::zip_stored(&two)),
        (FileType::Ooxml, kit::zip_with_dirs(&["dir/"], &two)),
        (FileType::Zip, kit::zip_encrypted(&two, "pw")),
        (FileType::SevenZip, kit::sevenz(&two, None)),
        (FileType::SevenZip, kit::sevenz(&two, Some("pw"))),
        (FileType::Tar, kit::tar(&two)),
        (FileType::Gzip, kit::gzip_named("eicar.com", e)),
        (FileType::Gzip, kit::tar_gz(&two)),
        (
            FileType::Rar5,
            kit::rar5(&[
                kit::Rar5Entry::dir("dir"),
                kit::Rar5Entry::file("dir/eicar.com", e),
                kit::Rar5Entry::file("b.txt", b"hello world"),
            ]),
        ),
    ]
}

/// Walks a mutated container and checks the invariants that must hold for *any* input.
fn check_invariants(kind: FileType, data: &[u8], what: &str) {
    let limits = ScanLimits {
        max_total_unpacked: 4 * MIB,
        max_entry_size: MIB,
        max_entries: 32,
        max_duration: Duration::from_secs(20),
        ..small_limits()
    };
    let r = run_full(kind, data, None, limits.clone(), 0);
    assert!(
        r.budget.unpacked() <= limits.max_total_unpacked,
        "{kind:?} {what}: total budget exceeded"
    );
    assert!(r.seen.len() as u64 <= limits.max_entries, "{kind:?} {what}");
    let mut problems = false;
    for s in &r.seen {
        assert!(
            s.data.len() as u64 <= limits.max_entry_size,
            "{kind:?} {what}: entry budget exceeded"
        );
        problems |= s.hit.is_some() || s.error.is_some();
    }
    if problems {
        assert!(
            !r.outcome.status.is_complete(),
            "{kind:?} {what}: problem reported as complete"
        );
    }
    for id in r.ids() {
        assert!(
            id.starts_with("ARCHIVE-") || id.starts_with("LIMIT-"),
            "{kind:?} {what}: unexpected id {id}"
        );
        assert_eq!(r.count(id), 1, "{kind:?} {what}: duplicate {id}");
    }
}

#[test]
fn every_truncation_is_handled() {
    let e = kit::eicar();
    for (kind, data) in fixtures(&e) {
        for len in 0..data.len() {
            check_invariants(kind, &data[..len], &format!("truncated to {len}"));
        }
    }
}

#[test]
fn deterministic_bit_flips_are_handled() {
    let e = kit::eicar();
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for (kind, data) in fixtures(&e) {
        for round in 0..300 {
            let mut mutated = data.clone();
            // One to three flipped bits per round.
            for _ in 0..=(round % 3) {
                let pos = (next() % mutated.len() as u64) as usize;
                mutated[pos] ^= 1 << (next() % 8);
            }
            check_invariants(kind, &mutated, &format!("bit flips, round {round}"));
        }
    }
}

/// Not a test: writes a seed corpus for the `archive_walk` fuzz target.
/// `AV_FUZZ_SEED_DIR=fuzz/corpus/archive_walk cargo test -p av-scan write_fuzz_seeds -- --ignored`
#[test]
#[ignore = "helper that writes fuzz seeds; needs AV_FUZZ_SEED_DIR"]
fn write_fuzz_seeds() {
    let Ok(dir) = std::env::var("AV_FUZZ_SEED_DIR") else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    // Byte 0 selects the kind (index into the fuzz target's KINDS table), byte 1 the stop count.
    let selector = |kind: FileType| -> u8 {
        match kind {
            FileType::Zip => 0,
            FileType::SevenZip => 1,
            FileType::Rar4 => 2,
            FileType::Rar5 => 3,
            FileType::Gzip => 4,
            FileType::Tar => 5,
            FileType::Ooxml => 6,
            other => panic!("no selector for {other:?}"),
        }
    };
    // The fuzz seeds use a harmless marker instead of the EICAR string.
    let marker = b"harmless fuzz seed payload";
    let mut all = fixtures(marker);
    all.push((FileType::Zip, kit::zip_overlapping("a", &[7u8; 300], 3)));
    all.push((FileType::Zip, kit::zip_lying_size("a", &[7u8; 300], 10)));
    all.push((FileType::Gzip, kit::gzip_multi(&[b"ab", b"cd"])));
    let secret = kit::Rar5Entry {
        encrypted: true,
        ..kit::Rar5Entry::file("s", b"opaque")
    };
    all.push((FileType::Rar5, kit::rar5(&[secret])));
    all.push((FileType::Rar4, kit::rar5_stored("a", marker)));
    for (i, (kind, data)) in all.iter().enumerate() {
        let mut seed = vec![selector(*kind), 0];
        seed.extend_from_slice(data);
        std::fs::write(Path::new(&dir).join(format!("seed-{i:02}")), seed).unwrap();
    }
}
