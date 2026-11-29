// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tests for `archive::walk`. EICAR comes only from `av_testkit::eicar()`; nothing here is ever
//! executed and extracted content never touches the disk (only compressed RAR containers do,
//! inside the RAR worker). RAR containers go through the real `av-rar-worker` program
//! ([`kit::rar_worker_program`]); the tests of the UnRAR wrapper's internals moved to that crate
//! with the code (D-80).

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

/// The built worker program.
fn rar_worker() -> RarWorker {
    RarWorker::Program(kit::rar_worker_program())
}

/// Runs `walk`, recording every sink call; the sink stops after `stop_after` calls (0 = never).
fn run_full(
    kind: FileType,
    data: &[u8],
    path: Option<&Path>,
    limits: ScanLimits,
    stop_after: usize,
) -> Run {
    run_worker(&rar_worker(), kind, data, path, limits, stop_after)
}

/// [`run_full`] with an explicit RAR worker.
fn run_worker(
    worker: &RarWorker,
    kind: FileType,
    data: &[u8],
    path: Option<&Path>,
    limits: ScanLimits,
    stop_after: usize,
) -> Run {
    let mut budget = Budget::new(limits);
    let mut seen = Vec::new();
    let outcome = walk_with(
        kind,
        data,
        path,
        &mut budget,
        worker,
        &mut |meta, read, _budget| {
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
        },
    );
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
// RAR through the worker (the wrapper's internals are tested in av-rar-worker)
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
        // "Opened once, never the caller's path, spool removed": asserted on the worker's own
        // open calls in av-rar-worker (`rar_bad_crc_entries_do_not_hide_what_follows`).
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

    // D-35, D-80: the path never leaves this process; the worker opens only its own spool copy
    // (its open calls are asserted in av-rar-worker, `rar_volume_is_walked_from_the_private_copy`).
    let r = run_full(FileType::Rar5, &rar, Some(&path), small_limits(), 0);
    assert_eq!(r.names(), ["eicar.com"], "nothing comes from the sibling");
    assert_eq!(r.find("eicar.com").data, eicar);
    assert!(path.exists() && dir.path().join("x.part2.rar").exists());

    // Without a path the container is spooled from the start.
    let r = run(FileType::Rar5, &rar);
    assert_eq!(r.names(), ["eicar.com"]);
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

    // D-35, D-80: only the worker's private spool copy is opened (twice: the split entry loses
    // the read position and the archive is reopened) — asserted in av-rar-worker
    // (`rar_split_entry_is_walked_from_the_private_copy`).
    let r = run_full(FileType::Rar5, &rar, Some(&path), small_limits(), 0);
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
    // The dictionary sizes read through the packed struct (128 and 2048 KiB) are asserted on
    // the wrapper itself in av-rar-worker.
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
    let worker = rar_worker();
    let outcome = walk_with(
        FileType::Rar5,
        &outer,
        None,
        &mut budget,
        &worker,
        &mut |_, read, b| {
            let nested = walk_with(
                FileType::Rar5,
                &read.data,
                None,
                b,
                &worker,
                &mut |m, r, _| {
                    found.push((m.name.clone(), r.data));
                    Flow::Continue
                },
            );
            assert_eq!(nested.status, ScanStatus::Complete);
            Flow::Continue
        },
    );
    assert_eq!(outcome.status, ScanStatus::Complete);
    assert_eq!(found, [("eicar.com".to_owned(), kit::eicar())]);
    assert_eq!(budget.entries(), 2, "the budget is shared across levels");
}

// ----------------------------------------------------------------------------------------------
// RAR worker: unavailable, crashing, hanging and hostile workers (D-80)
// ----------------------------------------------------------------------------------------------

mod worker_fallback {
    use std::io::{BufReader, PipeReader, PipeWriter};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use std::time::Instant;

    use av_rar_proto::{
        Done, DoneStatus, Entry, EntryEnd, Event, EventKind, FromWorker, MAX_DATA, Next, Open,
        ToWorker, VERSION, read_message, write_message,
    };

    use super::*;

    /// An in-process stand-in for the worker program: a thread speaking the protocol over
    /// `std::io::pipe`s, following a script. Killing it makes [`FakeWorker::hang`] return, after
    /// which its pipe ends close (like a killed process's).
    #[derive(Debug)]
    struct Scripted(Script);

    struct FakeWorker {
        input: BufReader<PipeReader>,
        output: PipeWriter,
        killed: Arc<AtomicBool>,
    }

    impl FakeWorker {
        fn recv(&mut self) -> Option<ToWorker> {
            read_message(&mut self.input).ok()
        }

        fn send(&mut self, msg: FromWorker) {
            let _ = write_message(&mut self.output, &msg);
        }

        fn send_raw(&mut self, bytes: &[u8]) {
            let _ = std::io::Write::write_all(&mut self.output, bytes);
        }

        /// Handshake and container; returns the limits the client sent.
        fn accept(&mut self) -> Option<Open> {
            let Some(ToWorker::Hello { .. }) = self.recv() else {
                return None;
            };
            self.send(FromWorker::HelloAck {
                version: VERSION,
                worker_version: "fake".to_owned(),
            });
            let Some(ToWorker::Open(open)) = self.recv() else {
                return None;
            };
            loop {
                match self.recv()? {
                    ToWorker::Data(_) => {}
                    ToWorker::End => return Some(open),
                    _ => return None,
                }
            }
        }

        fn hang(&self) {
            while !self.killed.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn entry(&mut self, index: u64, name: &str) {
            self.send(FromWorker::Entry(Entry {
                index,
                name: name.as_bytes().to_vec(),
                is_dir: false,
                encrypted: false,
                split_before: false,
                split_after: false,
                compressed_size: Some(68),
            }));
        }

        fn data(&mut self, bytes: &[u8]) {
            for chunk in bytes.chunks(MAX_DATA) {
                self.send(FromWorker::Data(chunk.to_vec()));
            }
        }

        fn delivered(&mut self, declared: Option<u64>) -> Option<Next> {
            self.send(FromWorker::EntryEnd(EntryEnd::Delivered {
                declared_size: declared,
                hit: None,
                error: None,
            }));
            match self.recv()? {
                ToWorker::Next(next) => Some(next),
                _ => None,
            }
        }

        fn done(&mut self, status: DoneStatus) {
            self.send(FromWorker::Done(Done {
                status,
                entries_remained: false,
                reopens: 0,
                lock_wait_ms: 0,
            }));
        }
    }

    struct FakeControl {
        killed: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl WorkerControl for FakeControl {
        fn try_wait(&mut self) -> Option<String> {
            self.handle
                .as_ref()
                .is_none_or(JoinHandle::is_finished)
                .then(|| self.wait())
        }

        fn kill(&mut self) {
            self.killed.store(true, Ordering::SeqCst);
        }

        fn wait(&mut self) -> String {
            match self.handle.take().map(JoinHandle::join) {
                Some(Err(_)) => "fake worker panicked".to_owned(),
                _ => "fake worker ended".to_owned(),
            }
        }
    }

    thread_local! {
        /// The spool directory of the last fake worker started on this thread (D-89).
        static LAST_SPOOL: std::cell::RefCell<Option<std::path::PathBuf>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The spool directory the last fake worker on this thread was given; it holds the fake
    /// worker's "spool file" (like a real worker's container copy) until the client removes it.
    fn last_spool() -> std::path::PathBuf {
        LAST_SPOOL
            .with_borrow(Clone::clone)
            .expect("a fake worker was started")
    }

    impl RarWorkerLauncher for Scripted {
        fn launch(&self, spool_dir: &Path) -> std::io::Result<WorkerConnection> {
            // A killed process cannot clean up: the fake's spool file is never removed by it.
            std::fs::write(spool_dir.join("av-spool-fake.bin"), b"container copy")?;
            LAST_SPOOL.with_borrow_mut(|last| *last = Some(spool_dir.to_path_buf()));
            let (to_worker_r, to_worker_w) = std::io::pipe()?;
            let (from_worker_r, from_worker_w) = std::io::pipe()?;
            let killed = Arc::new(AtomicBool::new(false));
            let script = self.0;
            let flag = Arc::clone(&killed);
            let handle = std::thread::spawn(move || {
                let mut fake = FakeWorker {
                    input: BufReader::new(to_worker_r),
                    output: from_worker_w,
                    killed: flag,
                };
                script(&mut fake);
            });
            Ok(WorkerConnection {
                to_worker: Box::new(to_worker_w),
                from_worker: Box::new(from_worker_r),
                control: Box::new(FakeControl {
                    killed,
                    handle: Some(handle),
                }),
            })
        }
    }

    fn scripted(script: Script) -> RarWorker {
        RarWorker::Launcher(Arc::new(Scripted(script)))
    }

    fn container() -> Vec<u8> {
        kit::rar5_stored("eicar.com", &kit::eicar())
    }

    fn run_script(script: Script, limits: ScanLimits) -> Run {
        run_worker(
            &scripted(script),
            FileType::Rar5,
            &container(),
            None,
            limits,
            0,
        )
    }

    fn has_reason(r: &Run, needle: &str) -> bool {
        r.outcome
            .status
            .reasons()
            .iter()
            .any(|x| x.contains(needle))
    }

    fn assert_unavailable(r: &Run, needle: &str) {
        assert!(r.is_unscanned(), "{:?}", r.outcome.status);
        assert!(r.seen.is_empty());
        assert!(r.outcome.signals.is_empty(), "operational: {:?}", r.ids());
        assert!(
            has_reason(r, "RAR worker unavailable") && has_reason(r, needle),
            "{:?}",
            r.outcome.status
        );
        assert_eq!((r.budget.entries(), r.budget.unpacked()), (0, 0));
    }

    #[test]
    fn missing_worker_is_unscanned_with_a_reason() {
        let missing = std::env::temp_dir()
            .join("no-such-dir-av")
            .join("av-rar-worker");
        for kind in [FileType::Rar4, FileType::Rar5] {
            let r = run_worker(
                &RarWorker::Program(missing.clone()),
                kind,
                &container(),
                None,
                small_limits(),
                0,
            );
            assert_unavailable(&r, "cannot start");
        }
        let r = run_worker(
            &RarWorker::Program("av-rar-worker".into()),
            FileType::Rar5,
            &container(),
            None,
            small_limits(),
            0,
        );
        assert_unavailable(&r, "not absolute");
        let r = run_worker(
            &RarWorker::Unavailable("not configured".into()),
            FileType::Rar5,
            &container(),
            None,
            small_limits(),
            0,
        );
        assert_unavailable(&r, "not configured");
    }

    #[test]
    fn default_location_is_next_to_the_executable_only() {
        // Test binaries live in target/<profile>/deps, the worker one level up: the default
        // location (next to the running executable) has no worker, and nothing else is tried.
        let mut budget = Budget::new(small_limits());
        let outcome = walk(
            FileType::Rar5,
            &container(),
            None,
            &mut budget,
            &mut |_, _, _| panic!("no entry may be delivered without a worker"),
        );
        assert!(matches!(outcome.status, ScanStatus::Unscanned { .. }));
        assert!(
            outcome.status.reasons()[0].starts_with("RAR worker unavailable: cannot start"),
            "{:?}",
            outcome.status
        );
    }

    #[test]
    fn failed_handshakes_are_unscanned() {
        // Ends at once (e.g. not a worker at all).
        assert_unavailable(&run_script(|_| {}, small_limits()), "handshake failed");
        // Answers with another protocol version.
        let r = run_script(
            |fake| {
                let _ = fake.recv();
                fake.send(FromWorker::HelloAck {
                    version: VERSION + 1,
                    worker_version: String::new(),
                });
            },
            small_limits(),
        );
        assert_unavailable(&r, "protocol version 2 is not supported");
        // Answers with garbage.
        let r = run_script(
            |fake| {
                let _ = fake.recv();
                fake.send_raw(b"this is not a frame");
            },
            small_limits(),
        );
        assert_unavailable(&r, "handshake failed");
    }

    #[test]
    fn worker_killed_mid_walk_is_partial_and_malformed() {
        let r = run_script(
            |fake| {
                if fake.accept().is_none() {
                    return;
                }
                fake.entry(0, "first.com");
                fake.data(&kit::eicar());
                let _ = fake.delivered(Some(68));
                // Dies before the next entry (a crash, an out-of-memory kill, …).
            },
            small_limits(),
        );
        assert_eq!(r.names(), ["first.com"], "what was delivered is kept");
        assert_eq!(r.find("first.com").data, kit::eicar());
        assert!(r.is_partial(), "{:?}", r.outcome.status);
        assert_eq!(r.ids(), [ID_MALFORMED]);
        assert!(
            r.outcome.signals[0]
                .reason
                .contains("the archive parser failed unexpectedly"),
            "{:?}",
            r.outcome.signals
        );
        assert!(
            has_reason(&r, "RAR worker ended unexpectedly"),
            "{:?}",
            r.outcome.status
        );
        // Dies inside an entry: nothing of the cut entry reaches the sink.
        let r = run_script(
            |fake| {
                if fake.accept().is_none() {
                    return;
                }
                fake.entry(0, "cut.com");
                fake.data(b"half of it");
            },
            small_limits(),
        );
        assert!(r.seen.is_empty());
        assert!(r.is_partial());
        assert_eq!(r.ids(), [ID_MALFORMED]);
    }

    #[test]
    fn hanging_worker_is_killed_at_the_deadline() {
        let limits = ScanLimits {
            max_duration: Duration::from_millis(300),
            ..small_limits()
        };
        let start = Instant::now();
        let r = run_script(
            |fake| {
                if fake.accept().is_some() {
                    fake.hang();
                }
            },
            limits.clone(),
        );
        let took = start.elapsed();
        assert!(r.is_partial(), "{:?}", r.outcome.status);
        assert!(r.outcome.signals.is_empty(), "operational: {:?}", r.ids());
        assert!(
            has_reason(&r, "time limit exceeded"),
            "{:?}",
            r.outcome.status
        );
        assert!(
            has_reason(&r, "RAR worker stopped at the deadline"),
            "{:?}",
            r.outcome.status
        );
        assert!(took >= limits.max_duration, "{took:?}");
        assert!(
            took < limits.max_duration + RAR_WORKER_GRACE + Duration::from_secs(10),
            "killed promptly: {took:?}"
        );
        // A worker that never answers the handshake.
        let r = run_script(|fake| fake.hang(), limits);
        assert!(r.is_unscanned(), "{:?}", r.outcome.status);
        assert!(has_reason(&r, "time limit exceeded"));
        assert!(has_reason(&r, "RAR worker unavailable"));
    }

    static HALT_SEEN: AtomicBool = AtomicBool::new(false);

    #[test]
    fn every_byte_and_entry_is_charged_again() {
        // An honest worker with a stale budget: between its entries the sink uses the shared
        // budget (as nested walks do), so the next entry hits the total limit on this side. The
        // entry is cut at the remaining allowance, the walk halts, and the worker is told so.
        let limits = ScanLimits {
            max_total_unpacked: 3 * MIB,
            ..small_limits()
        };
        let worker = scripted(|fake| {
            let Some(open) = fake.accept() else {
                return;
            };
            assert_eq!(open.max_total, 3 * MIB, "the remaining budget is sent");
            let mib = vec![7u8; 1024 * 1024];
            for i in 0..3 {
                fake.entry(i, &format!("e{i}"));
                fake.data(&mib);
                match fake.delivered(Some(MIB)) {
                    Some(Next::Continue) => {}
                    Some(Next::Halt) => {
                        HALT_SEEN.store(true, Ordering::SeqCst);
                        break;
                    }
                    _ => return,
                }
            }
            fake.done(DoneStatus::Complete);
        });
        let mut budget = Budget::new(limits);
        let mut seen = Vec::new();
        let outcome = walk_with(
            FileType::Rar5,
            &container(),
            None,
            &mut budget,
            &worker,
            &mut |meta, read, b| {
                seen.push((meta.name.clone(), read.data.len(), read.hit));
                // A nested walk inside the first entry used 1.5 MiB of the shared budget.
                if seen.len() == 1 {
                    b.charge_bytes(3 * MIB / 2).unwrap();
                }
                Flow::Continue
            },
        );
        assert_eq!(
            seen,
            [
                ("e0".to_owned(), 1024 * 1024, None),
                ("e1".to_owned(), 512 * 1024, Some(LimitHit::TotalBytes)),
            ]
        );
        assert_eq!(
            budget.unpacked(),
            3 * MIB,
            "never more than the total budget"
        );
        assert_eq!(budget.entries(), 2);
        assert!(
            HALT_SEEN.load(Ordering::SeqCst),
            "the worker was told to halt"
        );
        assert!(matches!(outcome.status, ScanStatus::Partial { .. }));
        let ids: Vec<&str> = outcome.signals.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["LIMIT-TOTAL-BYTES"]);

        // A worker announcing more entries than are left: the walk stops at the limit.
        let limits = ScanLimits {
            max_entries: 2,
            ..small_limits()
        };
        let r = run_script(
            |fake| {
                if fake.accept().is_none() {
                    return;
                }
                for i in 0..5 {
                    fake.entry(i, &format!("e{i}"));
                    fake.data(b"x");
                    if fake.delivered(Some(1)) != Some(Next::Continue) {
                        return;
                    }
                }
                fake.done(DoneStatus::Complete);
            },
            limits,
        );
        assert_eq!(r.names(), ["e0", "e1"]);
        assert_eq!(r.ids(), ["LIMIT-ENTRIES"]);
        assert!(r.is_partial());
    }

    /// One hostile worker per case; each must end the walk with a protocol violation.
    /// A worker script.
    type Script = fn(&mut FakeWorker);

    const VIOLATIONS: [(&str, Script); 10] = [
        ("an entry larger than the entry size limit", |fake| {
            let Some(open) = fake.accept() else {
                return;
            };
            fake.entry(0, "big");
            let too_much = usize::try_from(open.max_entry).unwrap() + 1;
            fake.data(&vec![0u8; too_much]);
            let _ = fake.delivered(None);
        }),
        ("data outside an entry", |fake| {
            if fake.accept().is_some() {
                fake.data(b"loose");
            }
        }),
        ("data for a skipped entry", |fake| {
            if fake.accept().is_some() {
                fake.entry(0, "a");
                fake.data(b"sneaky");
                fake.send(FromWorker::EntryEnd(EntryEnd::Skipped));
            }
        }),
        ("an entry inside an entry", |fake| {
            if fake.accept().is_some() {
                fake.entry(0, "a");
                fake.entry(1, "b");
            }
        }),
        ("entry indexes out of order", |fake| {
            if fake.accept().is_some() {
                fake.entry(5, "a");
            }
        }),
        ("an entry end outside an entry", |fake| {
            if fake.accept().is_some() {
                fake.send(FromWorker::EntryEnd(EntryEnd::Skipped));
            }
        }),
        ("nothing read, after entries were announced", |fake| {
            if fake.accept().is_some() {
                fake.entry(0, "a");
                fake.send(FromWorker::EntryEnd(EntryEnd::Skipped));
                fake.send(FromWorker::Event(Event {
                    kind: EventKind::Unscanned,
                    detail: String::new(),
                }));
            }
        }),
        ("a second handshake", |fake| {
            if fake.accept().is_some() {
                fake.send(FromWorker::HelloAck {
                    version: VERSION,
                    worker_version: String::new(),
                });
            }
        }),
        ("too many events", |fake| {
            if let Some(open) = fake.accept() {
                for _ in 0..open.max_entries * 4 + 65 {
                    fake.send(FromWorker::Event(Event {
                        kind: EventKind::Incomplete,
                        detail: "again".to_owned(),
                    }));
                }
            }
        }),
        ("bad frame magic", |fake| {
            if fake.accept().is_some() {
                fake.send_raw(b"XXXX\x82\x00\x00\x00\x00");
            }
        }),
    ];

    #[test]
    fn protocol_violations_are_malformed_and_partial() {
        for (needle, script) in VIOLATIONS {
            let r = run_script(script, small_limits());
            assert!(r.is_partial(), "{needle}: {:?}", r.outcome.status);
            assert_eq!(r.ids(), [ID_MALFORMED], "{needle}");
            assert!(
                has_reason(&r, "RAR worker protocol violation") && has_reason(&r, needle),
                "{needle}: {:?}",
                r.outcome.status
            );
            assert!(r.seen.is_empty(), "{needle}: {:?}", r.names());
            assert!(
                r.budget.unpacked() <= small_limits().max_entry_size,
                "{needle}"
            );
        }
    }

    /// Found by `rar_proto_decode`: an entry after the worker reported that nothing could be
    /// read is a violation; the container stays `Unscanned` (nothing was delivered) and gets
    /// the malformed signal with the violation as reason.
    #[test]
    fn entry_after_unscanned_is_a_violation() {
        let r = run_script(
            |fake| {
                if fake.accept().is_some() {
                    fake.send(FromWorker::Event(Event {
                        kind: EventKind::Unscanned,
                        detail: "nothing".to_owned(),
                    }));
                    fake.entry(0, "eicar.com");
                    fake.data(&kit::eicar());
                    let _ = fake.delivered(Some(68));
                    fake.done(DoneStatus::Complete);
                }
            },
            small_limits(),
        );
        assert!(r.is_unscanned(), "{:?}", r.outcome.status);
        assert!(r.seen.is_empty(), "{:?}", r.names());
        assert_eq!(r.budget.unpacked(), 0);
        assert_eq!(r.ids(), [ID_MALFORMED]);
        assert!(
            has_reason(&r, "RAR worker protocol violation")
                && has_reason(&r, "an entry after nothing could be read"),
            "{:?}",
            r.outcome.status
        );
    }

    #[test]
    fn worker_text_is_bounded_and_cleaned() {
        let r = run_script(
            |fake| {
                if fake.accept().is_some() {
                    fake.send(FromWorker::Event(Event {
                        kind: EventKind::Malformed,
                        detail: "line\nbreak \u{202E}gpj.exe".to_owned(),
                    }));
                    fake.done(DoneStatus::Partial);
                }
            },
            small_limits(),
        );
        assert_eq!(r.ids(), [ID_MALFORMED]);
        assert!(
            has_reason(&r, "line?break ?gpj.exe"),
            "{:?}",
            r.outcome.status
        );
    }
    fn assert_spool_removed(what: &str) {
        let dir = last_spool();
        assert!(
            !dir.exists(),
            "{what}: spool directory {} was left behind",
            dir.display()
        );
    }

    /// M-1 (D-89): however the conversation ends — done, stopped by this side, deadline,
    /// protocol violation, a lost worker, or the walk unwinding through a panicking sink — the
    /// client removes the worker's private spool directory after reaping the worker. The fake
    /// never removes its "spool file" itself, like a killed process.
    #[test]
    fn spool_directory_is_removed_on_every_path() {
        // Completed.
        let r = run_script(
            |fake| {
                if fake.accept().is_none() {
                    return;
                }
                fake.entry(0, "a.txt");
                fake.data(b"x");
                let _ = fake.delivered(Some(1));
                fake.done(DoneStatus::Complete);
            },
            small_limits(),
        );
        assert_eq!(r.outcome.status, ScanStatus::Complete);
        assert_spool_removed("done");

        // Stopped by this side: the entry limit of the shared budget is reached.
        let limits = ScanLimits {
            max_entries: 1,
            ..small_limits()
        };
        let r = run_script(
            |fake| {
                if fake.accept().is_none() {
                    return;
                }
                for i in 0..3 {
                    fake.entry(i, &format!("e{i}"));
                    fake.data(b"x");
                    if fake.delivered(Some(1)).is_none() {
                        return;
                    }
                }
                fake.done(DoneStatus::Complete);
            },
            limits,
        );
        assert_eq!(r.names(), ["e0"]);
        assert!(!r.outcome.status.is_complete(), "{:?}", r.outcome.status);
        assert_spool_removed("stopped");

        // Deadline: the watchdog kills a hanging worker.
        let limits = ScanLimits {
            max_duration: Duration::from_millis(200),
            ..small_limits()
        };
        let r = run_script(
            |fake| {
                if fake.accept().is_some() {
                    fake.hang();
                }
            },
            limits,
        );
        assert!(has_reason(&r, "RAR worker stopped at the deadline"));
        assert_spool_removed("deadline");

        // Protocol violations.
        for (needle, script) in VIOLATIONS {
            let r = run_script(script, small_limits());
            assert!(has_reason(&r, "RAR worker protocol violation"), "{needle}");
            assert_spool_removed(needle);
        }

        // Lost worker (dies mid-walk).
        let r = run_script(
            |fake| {
                if fake.accept().is_some() {
                    fake.entry(0, "cut.com");
                    fake.data(b"half");
                }
            },
            small_limits(),
        );
        assert!(has_reason(&r, "RAR worker ended unexpectedly"));
        assert_spool_removed("lost");

        // Unwinding: the sink panics; the guard kills and reaps the worker, then the
        // directory goes.
        let worker = scripted(|fake| {
            if fake.accept().is_none() {
                return;
            }
            fake.entry(0, "a.txt");
            fake.data(b"x");
            let _ = fake.delivered(Some(1));
            fake.done(DoneStatus::Complete);
        });
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut budget = Budget::new(small_limits());
            walk_with(
                FileType::Rar5,
                &container(),
                None,
                &mut budget,
                &worker,
                &mut |_, _, _| panic!("the sink fails"),
            )
        }));
        assert!(unwound.is_err(), "the sink's panic is not swallowed");
        assert_spool_removed("unwinding");
    }

    /// The real worker program, recording its spool directory.
    #[derive(Debug)]
    struct RecordedProgram;

    impl RarWorkerLauncher for RecordedProgram {
        fn launch(&self, spool_dir: &Path) -> std::io::Result<WorkerConnection> {
            LAST_SPOOL.with_borrow_mut(|last| *last = Some(spool_dir.to_path_buf()));
            super::super::rar::launch_program(&kit::rar_worker_program(), spool_dir)
        }
    }

    /// The audit's M-1 probe with the real program: a RAR whose first entry is a zip of 8
    /// members, `max_entries = 9`. The nested walk uses the shared entry budget, so this side
    /// stops at the next RAR entry while the worker still holds its spool (a full copy of the
    /// container). The private spool directory — and with it any spool file — is gone after the
    /// walk, every time.
    #[test]
    fn real_worker_stopped_early_leaves_no_spool() {
        let members: Vec<(String, Vec<u8>)> = (0..8)
            .map(|i| {
                (
                    format!("m{i}.txt"),
                    vec![b'a' + u8::try_from(i).unwrap(); 64],
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let inner = kit::zip(&refs);
        let big = vec![7u8; 256 * 1024];
        let rar = kit::rar5(&[
            kit::Rar5Entry::file("first.zip", &inner),
            kit::Rar5Entry::file("second.bin", &big),
            kit::Rar5Entry::file("third.bin", &big),
        ]);
        let worker = RarWorker::Launcher(Arc::new(RecordedProgram));
        for round in 0..5 {
            let limits = ScanLimits {
                max_entries: 9,
                ..small_limits()
            };
            let mut budget = Budget::new(limits);
            let mut seen = Vec::new();
            let outcome = walk_with(
                FileType::Rar5,
                &rar,
                None,
                &mut budget,
                &worker,
                &mut |meta, read, b| {
                    seen.push(meta.name.clone());
                    if meta.name == "first.zip" {
                        // What the nested zip walk of its 8 members costs.
                        assert!(read.data.starts_with(b"PK"));
                        assert!(b.try_charge(8, 0));
                    }
                    Flow::Continue
                },
            );
            assert_eq!(seen, ["first.zip"], "round {round}");
            assert!(!outcome.status.is_complete(), "{:?}", outcome.status);
            assert_spool_removed(&format!("round {round}"));
        }
    }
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
