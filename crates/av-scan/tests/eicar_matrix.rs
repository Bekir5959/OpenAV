// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 1 acceptance: EICAR is detected in every variant, bombs are bounded, and partial scans
//! are never reported as complete. Uses only `av_testkit` (EICAR assembled at run time).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use av_core::{Direction, ScanLimits, ScanStatus, SignalSource, Verdict};
use av_scan::archive::RarWorker;
use av_scan::engine::{Engine, EngineConfig, ObjectReport, Origin};
use av_scan::hashdb::HashDb;
use av_scan::yara::RuleSet;
use av_testkit as tk;

fn engine_with(limits: ScanLimits) -> Engine {
    let cfg = EngineConfig {
        limits,
        // RAR goes through the built worker program (D-80).
        rar_worker: RarWorker::Program(tk::rar_worker_program()),
        ..EngineConfig::default()
    };
    Engine::new(cfg, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn engine() -> Engine {
    engine_with(ScanLimits::default())
}

fn scan(name: &str, data: &[u8]) -> ObjectReport {
    let e = engine();
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

/// Container path (names) of every object whose own reasons include `id`.
fn paths_with(report: &ObjectReport, id: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    report.walk(&mut |path, node| {
        if node.reasons.iter().any(|r| r == id) {
            out.push(path.iter().map(|s| (*s).to_string()).collect());
        }
    });
    out
}

fn assert_eicar_at(report: &ObjectReport, path: &[&str]) {
    assert_eq!(
        report.verdict,
        Verdict::Malicious,
        "verdict for {path:?}: {report:#?}"
    );
    let found = paths_with(report, "EICAR_TEST_FILE");
    assert!(
        found
            .iter()
            .any(|p| p.iter().map(String::as_str).eq(path.iter().copied())),
        "EICAR not found at {path:?}; found at {found:?}"
    );
}

#[test]
fn plain() {
    assert_eicar_at(&scan("eicar.com", &tk::eicar()), &["eicar.com"]);
}

#[test]
fn zip_deflate_and_stored() {
    let e = tk::eicar();
    assert_eicar_at(
        &scan("a.zip", &tk::zip(&[("eicar.com", &e)])),
        &["a.zip", "eicar.com"],
    );
    assert_eicar_at(
        &scan("s.zip", &tk::zip_stored(&[("eicar.com", &e)])),
        &["s.zip", "eicar.com"],
    );
}

#[test]
fn nested_zip_three_levels() {
    let r = scan("n.zip", &tk::nested_zip("eicar.com", &tk::eicar(), 3));
    assert_eicar_at(&r, &["n.zip", "level2.zip", "level1.zip", "eicar.com"]);
}

#[test]
fn sevenz() {
    let r = scan("a.7z", &tk::sevenz(&[("eicar.com", &tk::eicar())], None));
    assert_eicar_at(&r, &["a.7z", "eicar.com"]);
}

#[test]
fn tar_gz() {
    let tar = tk::tar(&[("dir/eicar.com", &tk::eicar())]);
    let r = scan("a.tar.gz", &tk::gzip(&tar));
    assert_eq!(r.verdict, Verdict::Malicious, "{r:#?}");
    assert!(!paths_with(&r, "EICAR_TEST_FILE").is_empty());
}

#[test]
fn rar5_stored_by_path() {
    let dir = std::env::temp_dir().join(format!("av-scan-rar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.rar");
    let bytes = tk::rar5_stored("eicar.com", &tk::eicar());
    std::fs::write(&path, &bytes).unwrap();
    let e = engine();
    let mut sc = e.scanner();
    let origin = Origin {
        path: Some(Path::new(&path)),
        file: None,
        parent_dir: None,
    };
    let r = e.scan_bytes(&mut sc, "a.rar", &bytes, origin);
    assert_eicar_at(&r, &["a.rar", "eicar.com"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rar5_stored_in_memory_spools_container() {
    // Nested RAR (no path): the walker must spool the compressed container (D-19).
    let rar = tk::rar5_stored("eicar.com", &tk::eicar());
    let r = scan("outer.zip", &tk::zip(&[("inner.rar", &rar)]));
    assert_eicar_at(&r, &["outer.zip", "inner.rar", "eicar.com"]);
}

#[test]
fn padded_eicar_is_strict_embedded_is_suspicious() {
    let mut padded = tk::eicar();
    padded.extend_from_slice(b"   \r\n");
    assert_eicar_at(&scan("p.com", &padded), &["p.com"]);

    let mut embedded = b"prefix-".to_vec();
    embedded.extend_from_slice(&tk::eicar());
    let r = scan("data.db", &embedded);
    assert_eq!(
        r.verdict,
        Verdict::Suspicious,
        "planted bytes must not condemn a data file"
    );
}

#[test]
fn many_identical_entries_do_not_add_up() {
    let e = tk::eicar();
    let entries: Vec<(String, Vec<u8>)> = (0..50)
        .map(|i| (format!("x{i}.txt"), b"same benign content".to_vec()))
        .collect();
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let r = scan("many.zip", &tk::zip(&refs));
    assert_eq!(r.verdict, Verdict::Clean, "{r:#?}");
    assert_eq!(r.children.len(), 50);
    // And a single malicious child makes the container malicious (worst child, not sum).
    let r = scan("one.zip", &tk::zip(&[("a.txt", b"ok"), ("eicar.com", &e)]));
    assert_eq!(r.verdict, Verdict::Malicious);
}

#[test]
fn zip_bomb_is_bounded_and_flagged() {
    let limits = ScanLimits {
        max_total_unpacked: 32 * 1024 * 1024,
        max_entry_size: 16 * 1024 * 1024,
        ..ScanLimits::default()
    };
    let e = engine_with(limits);
    let mut sc = e.scanner();
    let bomb = tk::zip_zeros("zeros.bin", 200 * 1024 * 1024);
    let r = e.scan_bytes(&mut sc, "bomb.zip", &bomb, Origin::default());
    assert!(r.incomplete(), "bomb must not be reported complete");
    let mut ids = Vec::new();
    r.walk(&mut |_, n| ids.extend(n.signals.iter().map(|s| s.id.clone())));
    assert!(
        ids.iter().any(|i| i.starts_with("LIMIT-")),
        "expected a LIMIT-* signal, got {ids:?}"
    );
}

#[test]
fn depth_limit_is_flagged() {
    let limits = ScanLimits {
        max_depth: 2,
        ..ScanLimits::default()
    };
    let e = engine_with(limits);
    let mut sc = e.scanner();
    let r = e.scan_bytes(
        &mut sc,
        "deep.zip",
        &tk::nested_zip("a.txt", b"x", 5),
        Origin::default(),
    );
    assert!(r.incomplete());
    let mut ids = Vec::new();
    r.walk(&mut |_, n| ids.extend(n.signals.iter().map(|s| s.id.clone())));
    assert!(ids.iter().any(|i| i == "LIMIT-DEPTH"), "{ids:?}");
}

#[test]
fn encrypted_7z_is_suspicious_and_incomplete() {
    // D-44 (supersedes the "stays below Suspicious" part of D-33/D-43): a password-protected
    // archive is Suspicious on its own — ARCHIVE-ENCRYPTED scores exactly the Suspicious
    // threshold (40) — and it must never look completely scanned (D-21): the archive's own bytes
    // are scanned, its content is not, so the object is Partial. Every value is asserted exactly
    // so that a policy change has to change this test visibly (CLAUDE.md §5, test integrity).
    let r = scan(
        "enc.7z",
        &tk::sevenz(&[("eicar.com", &tk::eicar())], Some("pw")),
    );
    assert_eq!(r.verdict, Verdict::Suspicious, "{r:#?}");
    assert_eq!(r.score, 40, "{r:#?}");
    assert_eq!(r.reasons, ["ARCHIVE-ENCRYPTED"], "{r:#?}");
    let enc: Vec<_> = r
        .signals
        .iter()
        .filter(|s| s.id == "ARCHIVE-ENCRYPTED")
        .collect();
    assert_eq!(enc.len(), 1, "{r:#?}");
    let sig = enc.first().copied().expect("one signal");
    assert_eq!(sig.source, SignalSource::Archive);
    assert_eq!(sig.score, 40);
    assert_eq!(sig.direction, Direction::Suspicious);
    match &r.status {
        ScanStatus::Partial { reasons } => assert!(
            reasons.iter().any(|x| x.contains("encrypted")),
            "{reasons:?}"
        ),
        other => panic!("expected Partial, got {other:?}"),
    }
    assert!(r.incomplete());
}

#[test]
fn clean_archive_is_clean_and_complete() {
    let r = scan(
        "ok.zip",
        &tk::zip(&[("readme.txt", b"hello"), ("b.txt", b"world")]),
    );
    assert_eq!(r.verdict, Verdict::Clean, "{r:#?}");
    assert!(matches!(r.status, ScanStatus::Complete), "{:?}", r.status);
}

#[test]
fn malformed_mz_is_partial_never_malicious() {
    let mut data = b"MZ".to_vec();
    data.extend(std::iter::repeat_n(0xAB, 300));
    let r = scan("broken.exe", &data);
    assert_ne!(r.verdict, Verdict::Malicious);
    assert!(
        r.status
            .reasons()
            .iter()
            .any(|x| x.starts_with("PE analysis:")),
        "{:?}",
        r.status
    );
}

#[test]
fn container_verdict_is_worst_child_not_sum() {
    // Ten children each carrying an embedded (Suspicious) EICAR: the container stays Suspicious
    // and its own score is 0 — child scores never add up into a Malicious container.
    let mut embedded = b"prefix ".to_vec();
    embedded.extend_from_slice(&tk::eicar());
    let names: Vec<String> = (0..10).map(|i| format!("doc{i}.db")).collect();
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), embedded.as_slice()))
        .collect();
    let r = scan("many.zip", &tk::zip(&entries));
    assert_eq!(r.verdict, Verdict::Suspicious, "{r:#?}");
    assert_eq!(r.score, 0);
    assert!(r.children.iter().all(|c| c.verdict == Verdict::Suspicious));
}

#[test]
fn malicious_grandchild_under_clean_child() {
    let inner = tk::zip(&[("ok.txt", b"fine"), ("eicar.com", &tk::eicar())]);
    let r = scan(
        "outer.zip",
        &tk::zip(&[("readme.txt", b"hi"), ("inner.zip", &inner)]),
    );
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eicar_at(&r, &["outer.zip", "inner.zip", "eicar.com"]);
}

#[test]
fn expired_deadline_is_incomplete() {
    let limits = ScanLimits {
        max_duration: std::time::Duration::ZERO,
        ..ScanLimits::default()
    };
    let e = engine_with(limits);
    let mut sc = e.scanner();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let r = e.scan_bytes(
        &mut sc,
        "a.zip",
        &tk::zip(&[("a.txt", b"x")]),
        Origin::default(),
    );
    assert!(r.incomplete(), "{r:#?}");
}

#[test]
fn truncated_entry_makes_parent_incomplete() {
    // gzip of a large stream, cut in half, inside a zip: the child cannot be fully decompressed.
    let mut gz = tk::gzip(&vec![b'a'; 200_000]);
    gz.truncate(gz.len() / 2);
    let r = scan("outer.zip", &tk::zip(&[("broken.gz", &gz)]));
    assert!(r.incomplete(), "{r:#?}");
    assert!(!r.children.is_empty());
    assert!(r.children.iter().any(ObjectReport::incomplete));
}

#[test]
fn gzip_only_and_plain_tar() {
    assert_eicar_at(
        &scan("eicar.com.gz", &tk::gzip(&tk::eicar())),
        &["eicar.com.gz", "eicar.com"],
    );
    let r = scan("a.tar", &tk::tar(&[("eicar.com", &tk::eicar())]));
    assert_eicar_at(&r, &["a.tar", "eicar.com"]);
}
