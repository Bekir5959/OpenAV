// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 1.5 work package B: identical objects scanned once (H-10, D-59) and match byte ranges
//! as evidence (H-11, D-60). Uses only `av_testkit` (EICAR assembled at run time, synthetic PE
//! images, in-memory archives); nothing is executed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use av_core::{
    Evidence, MAX_EVIDENCE_PER_OBJECT, MAX_EVIDENCE_PER_SIGNAL, ScanLimits, ScanStatus, Signal,
    Verdict,
};
use av_scan::engine::{DedupLimits, Engine, EngineConfig, ObjectReport, Origin, ScanStats};
use av_scan::hashdb::HashDb;
use av_scan::names::{BIDI_CONTROL_ID, DOUBLE_EXT_ID};
use av_scan::pe::{BLOAT_ID, OVERLAY_ID};
use av_scan::yara::{RuleSet, RuleSource};
use av_testkit as tk;

const EICAR_ID: &str = "EICAR_TEST_FILE";
const EICAR_EMBEDDED_ID: &str = "EICAR_EMBEDDED";

fn engine_with(config: EngineConfig) -> Engine {
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn scan_with(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn scan(name: &str, data: &[u8]) -> ObjectReport {
    scan_with(&engine_with(EngineConfig::default()), name, data)
}

fn stats(r: &ObjectReport) -> &ScanStats {
    r.stats
        .as_ref()
        .expect("the top-level report carries stats")
}

fn depth_limited(max_depth: u32) -> Engine {
    engine_with(EngineConfig {
        limits: ScanLimits {
            max_depth,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    })
}

fn signal<'a>(r: &'a ObjectReport, id: &str) -> &'a Signal {
    r.signals
        .iter()
        .find(|s| s.id == id)
        .unwrap_or_else(|| panic!("{} has no {id}: {:?}", r.name, r.signals))
}

fn path(names: &[&str]) -> Option<Vec<String>> {
    Some(names.iter().map(|s| (*s).to_string()).collect())
}

/// H-10 acceptance: 1,000 identical members cost one YARA scan of that content; the other 999
/// are listed as duplicates of the first.
#[test]
fn zip_with_1000_identical_clean_members_is_scanned_once() {
    let names: Vec<String> = (0..1000).map(|i| format!("f{i:04}.txt")).collect();
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), &b"identical clean content"[..]))
        .collect();
    let r = scan("top.zip", &tk::zip(&entries));
    assert_eq!(r.children.len(), 1000);
    assert_eq!(
        stats(&r),
        &ScanStats {
            yara_scans: 2, // the zip itself and the first member
            duplicates: 999,
            dedup_rescans: 0,
            dedup_uncached: 0,
        }
    );
    assert_eq!(r.children[0].duplicate_of, None);
    for child in &r.children[1..] {
        assert_eq!(child.duplicate_of, path(&["top.zip", "f0000.txt"]));
        assert_eq!(child.sha256, r.children[0].sha256);
        assert_eq!(child.verdict, Verdict::Clean);
        assert!(child.status.is_complete(), "{:?}", child.status);
    }
    assert_eq!(r.verdict, Verdict::Clean);
    assert!(!r.incomplete());
    assert!(
        r.children.iter().all(|c| c.stats.is_none()),
        "stats only on top"
    );
}

/// Duplicates inherit the content verdict: every EICAR member is Malicious with the YARA
/// signal (and its evidence), although YARA ran once.
#[test]
fn zip_with_1000_eicar_members_reports_every_member_malicious() {
    let eicar = tk::eicar();
    let names: Vec<String> = (0..1000).map(|i| format!("e{i:04}.com")).collect();
    let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &eicar[..])).collect();
    let r = scan("top.zip", &tk::zip(&entries));
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(stats(&r).yara_scans, 2);
    assert_eq!(stats(&r).duplicates, 999);
    assert_eq!(r.children.len(), 1000);
    for child in &r.children {
        assert_eq!(child.verdict, Verdict::Malicious, "{}", child.name);
        assert_eq!(child.reasons, vec![EICAR_ID.to_string()]);
        assert_eq!(
            signal(child, EICAR_ID).evidence,
            vec![Evidence::pattern(0, 68, "$eicar")]
        );
        assert!(child.status.is_complete());
    }
    assert_eq!(
        r.children
            .iter()
            .filter(|c| c.duplicate_of.is_some())
            .count(),
        999
    );
}

/// A full cache never skips anything: objects whose result does not fit are scanned normally
/// and counted.
#[test]
fn full_dedup_cache_scans_normally_and_counts() {
    let eicar = tk::eicar();
    let clean = b"clean member".as_slice();
    let entries: Vec<(&str, &[u8])> = vec![
        ("a.txt", clean),
        ("b.com", &eicar),
        ("c.txt", clean),
        ("d.com", &eicar),
    ];
    let data = tk::zip(&entries);

    // One entry: `a` is remembered, `b` does not fit (scanned, counted), `c` is a duplicate of
    // `a`, `d` is scanned again and again does not fit.
    let one = engine_with(EngineConfig {
        dedup: DedupLimits {
            max_entries: 1,
            ..DedupLimits::default()
        },
        ..EngineConfig::default()
    });
    let r = scan_with(&one, "top.zip", &data);
    assert_eq!(
        stats(&r),
        &ScanStats {
            yara_scans: 4,
            duplicates: 1,
            dedup_rescans: 0,
            dedup_uncached: 2,
        }
    );
    let verdicts: Vec<Verdict> = r.children.iter().map(|c| c.verdict).collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Clean,
            Verdict::Malicious,
            Verdict::Clean,
            Verdict::Malicious
        ]
    );
    assert_eq!(r.children[2].duplicate_of, path(&["top.zip", "a.txt"]));
    assert_eq!(r.children[3].duplicate_of, None);

    // A byte budget too small for any result: nothing is remembered, everything is scanned.
    let tiny = engine_with(EngineConfig {
        dedup: DedupLimits {
            max_bytes: 1,
            ..DedupLimits::default()
        },
        ..EngineConfig::default()
    });
    let r = scan_with(&tiny, "top.zip", &data);
    assert_eq!(stats(&r).yara_scans, 5);
    assert_eq!(stats(&r).duplicates, 0);
    assert_eq!(stats(&r).dedup_uncached, 4);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert!(r.children.iter().all(|c| c.duplicate_of.is_none()));
}

/// Name checks depend on the name, not the content: a duplicate gets its own name signals and
/// never inherits the first object's.
#[test]
fn duplicate_under_another_name_gets_its_own_name_signals() {
    let content = b"same bytes under three names".as_slice();
    let rtlo = "photo\u{202E}gpj.exe";
    let entries: Vec<(&str, &[u8])> = vec![
        ("readme.txt", content),
        ("invoice.pdf.exe", content),
        (rtlo, content),
        ("plain.txt", content),
    ];
    let r = scan("top.zip", &tk::zip(&entries));
    assert_eq!(stats(&r).duplicates, 3);
    let ids = |c: &ObjectReport| c.signals.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
    assert!(ids(&r.children[0]).is_empty(), "{:?}", ids(&r.children[0]));
    assert!(
        ids(&r.children[1]).contains(&DOUBLE_EXT_ID.to_string()),
        "{:?}",
        ids(&r.children[1])
    );
    assert!(
        ids(&r.children[2]).contains(&BIDI_CONTROL_ID.to_string()),
        "{:?}",
        ids(&r.children[2])
    );
    assert!(
        ids(&r.children[3]).is_empty(),
        "a clean name must not inherit another copy's name signals: {:?}",
        ids(&r.children[3])
    );
    for c in &r.children[1..] {
        assert_eq!(c.duplicate_of, path(&["top.zip", "readme.txt"]));
    }

    // The reverse order: the first object's name signal stays with the first object.
    let entries: Vec<(&str, &[u8])> = vec![("invoice.pdf.exe", content), ("plain.txt", content)];
    let r = scan("top.zip", &tk::zip(&entries));
    assert!(ids(&r.children[0]).contains(&DOUBLE_EXT_ID.to_string()));
    assert!(ids(&r.children[1]).is_empty(), "{:?}", ids(&r.children[1]));
    assert_eq!(
        r.children[1].duplicate_of,
        path(&["top.zip", "invoice.pdf.exe"])
    );
}

/// A first occurrence that was only partly scanned (here: the depth budget) makes its
/// duplicates Partial too, with the same reasons — never Complete.
#[test]
fn duplicate_of_a_partial_first_occurrence_is_partial() {
    let inner = tk::zip(&[("eicar.com", &tk::eicar())]);
    let entries: Vec<(&str, &[u8])> = vec![("in1.zip", &inner), ("in2.zip", &inner)];
    let r = scan_with(&depth_limited(1), "top.zip", &tk::zip(&entries));
    let (first, dup) = (&r.children[0], &r.children[1]);
    assert!(matches!(first.status, ScanStatus::Partial { .. }));
    assert_eq!(dup.status, first.status);
    assert_eq!(dup.duplicate_of, path(&["top.zip", "in1.zip"]));
    assert_eq!(dup.reasons, first.reasons);
    assert_eq!(dup.verdict, first.verdict);
    assert!(r.incomplete());
    assert_eq!(stats(&r).yara_scans, 2);
}

/// A first occurrence whose own status is complete but whose descendants are not: the
/// duplicate (which has no children of its own) carries a Partial reason, so the tree is
/// never reported more complete than it is.
#[test]
fn duplicate_of_an_incomplete_subtree_is_partial() {
    let d2 = tk::zip(&[("x.txt", b"x".as_slice())]);
    let d1 = tk::zip(&[("d2.zip", &d2)]);
    let entries: Vec<(&str, &[u8])> = vec![("d1a.zip", &d1), ("d1b.zip", &d1)];
    let r = scan_with(&depth_limited(2), "top.zip", &tk::zip(&entries));
    let (first, dup) = (&r.children[0], &r.children[1]);
    assert!(first.status.is_complete(), "{:?}", first.status);
    assert!(first.incomplete(), "its d2.zip could not be extracted");
    assert!(dup.children.is_empty());
    assert!(
        dup.status
            .reasons()
            .join(" ")
            .contains("identical to top.zip / d1a.zip, whose contents were not completely scanned"),
        "{:?}",
        dup.status
    );
    assert!(dup.incomplete());
}

/// Cache poisoning by depth: a copy that was only partly scanned deep in the tree does not
/// stand in for a copy higher up, where the depth budget lets the walk reach the payload.
#[test]
fn partial_result_from_deeper_does_not_hide_a_shallower_copy() {
    let x = tk::zip(&[("eicar.com", &tk::eicar())]);
    let a = tk::zip(&[("x.zip", &x)]);
    let entries: Vec<(&str, &[u8])> = vec![("a.zip", &a), ("x.zip", &x)];
    let r = scan_with(&depth_limited(2), "top.zip", &tk::zip(&entries));
    assert_eq!(stats(&r).dedup_rescans, 1);
    assert_eq!(stats(&r).duplicates, 0);
    let deep = &r.children[0].children[0];
    assert!(matches!(deep.status, ScanStatus::Partial { .. }));
    let shallow = &r.children[1];
    assert_eq!(shallow.duplicate_of, None);
    assert!(!shallow.incomplete(), "{:?}", shallow.status);
    assert_eq!(shallow.children[0].reasons, vec![EICAR_ID.to_string()]);
    assert_eq!(r.verdict, Verdict::Malicious);
}

/// A complete result is reused at any depth (a shallower copy cannot do better).
#[test]
fn complete_result_is_reused_at_a_shallower_depth() {
    let x = tk::zip(&[("eicar.com", &tk::eicar())]);
    let a = tk::zip(&[("x.zip", &x)]);
    let entries: Vec<(&str, &[u8])> = vec![("a.zip", &a), ("x.zip", &x)];
    let r = scan("top.zip", &tk::zip(&entries));
    assert_eq!(stats(&r).dedup_rescans, 0);
    assert_eq!(
        r.children[1].duplicate_of,
        path(&["top.zip", "a.zip", "x.zip"])
    );
    assert_eq!(
        r.children[1].verdict,
        Verdict::Malicious,
        "worst child inherited"
    );
    assert!(!r.incomplete());
}

/// Identical carved children are scanned once as well.
#[test]
fn identical_carved_objects_are_duplicates() {
    let member = tk::zip(&[("eicar.com", &tk::eicar())]);
    let mut overlay = b"x".to_vec();
    overlay.extend_from_slice(&member);
    overlay.extend_from_slice(b"yy");
    overlay.extend_from_slice(&member);
    let r = scan("x.exe", &tk::pe(&overlay));
    let carved: Vec<&ObjectReport> = r.children[1..].iter().collect();
    assert_eq!(
        carved.len(),
        2,
        "{:?}",
        r.children.iter().map(|c| &c.name).collect::<Vec<_>>()
    );
    assert_eq!(carved[0].duplicate_of, None);
    assert_eq!(carved[1].duplicate_of, path(&["x.exe", &carved[0].name]));
    assert_eq!(carved[1].verdict, Verdict::Malicious);
    assert_ne!(
        carved[0].carved, carved[1].carved,
        "positions stay per object"
    );
    assert_eq!(stats(&r).duplicates, 1);
}

/// H-11 acceptance: the bare EICAR file shows offset 0 / length 68 with its pattern id.
#[test]
fn bare_eicar_evidence_is_offset_0_length_68() {
    let r = scan("eicar.com", &tk::eicar());
    assert_eq!(r.file_offset, Some(0));
    let s = signal(&r, EICAR_ID);
    assert_eq!(s.evidence, vec![Evidence::pattern(0, 68, "$eicar")]);
    assert_eq!(s.evidence_truncated, 0);
}

/// EICAR at offset N inside an overlay: the evidence of the overlay child is N (relative to
/// the child), the child's `file_offset` is its position in the file, and their sum equals the
/// absolute offset the top-level object's own match reports.
#[test]
fn eicar_in_overlay_evidence_is_relative_to_the_child() {
    const N: usize = 37;
    let mut overlay = vec![b'.'; N];
    overlay.extend_from_slice(&tk::eicar());
    let r = scan("x.exe", &tk::pe(&overlay));
    let child = &r.children[0];
    assert_eq!(
        child.name,
        format!("<overlay:0x{:X}>", tk::PE_OVERLAY_OFFSET)
    );
    assert_eq!(child.file_offset, Some(tk::PE_OVERLAY_OFFSET as u64));
    let ev = &signal(child, EICAR_EMBEDDED_ID).evidence;
    assert_eq!(ev, &vec![Evidence::pattern(N as u64, 68, "$eicar")]);
    let absolute = child.file_offset.unwrap() + ev[0].offset;
    let top = &signal(&r, EICAR_EMBEDDED_ID).evidence;
    assert_eq!(top[0].offset, absolute);
    assert_eq!(absolute, (tk::PE_OVERLAY_OFFSET + N) as u64);
    assert_eq!(child.carved.unwrap().offset, tk::PE_OVERLAY_OFFSET as u64);
    // The PE overlay heuristic points at the same range.
    let overlay_ev = &signal(&r, OVERLAY_ID).evidence;
    assert_eq!(overlay_ev[0].offset, tk::PE_OVERLAY_OFFSET as u64);
    assert_eq!(overlay_ev[0].length, (N + 68) as u64);
    assert_eq!(overlay_ev[0].label.as_deref(), Some("overlay"));
}

/// `file_offset` follows the carved chain through `<trimmed>` and is absent below an archive
/// member (decompressed bytes have no position in the file).
#[test]
fn file_offset_chain_through_trimmed_and_archives() {
    let mut cfg = EngineConfig::default();
    cfg.carve.min_padding = 4096;
    let e = engine_with(cfg);
    let mut padded = tk::pe(&tk::eicar());
    let content = padded.len() as u64;
    padded.resize(padded.len() + 8192, 0);
    let r = scan_with(&e, "x.exe", &padded);
    let bloat = &signal(&r, BLOAT_ID).evidence;
    assert_eq!(bloat, &vec![Evidence::range(content, 8192, "padding")]);
    let trimmed = &r.children[0];
    assert_eq!(trimmed.file_offset, Some(0));
    let overlay = &trimmed.children[0];
    assert_eq!(overlay.file_offset, Some(tk::PE_OVERLAY_OFFSET as u64));
    assert_eq!(
        signal(overlay, EICAR_ID).evidence,
        vec![Evidence::pattern(0, 68, "$eicar")]
    );

    let zipped = tk::zip(&[("x.exe", &tk::pe(&tk::eicar()))]);
    let r = scan_with(&e, "top.zip", &zipped);
    let member = &r.children[0];
    assert_eq!(member.file_offset, None);
    assert_eq!(member.children[0].file_offset, None);
    assert_eq!(
        signal(&member.children[0], EICAR_ID).evidence,
        vec![Evidence::pattern(0, 68, "$eicar")],
        "offsets stay relative to the object"
    );
}

/// Evidence is capped per signal and per object; every dropped entry is counted.
#[test]
fn evidence_caps_count_truncation() {
    let rules: String = (0..5)
        .map(|i| {
            format!(
                r#"rule r{i} {{ meta: id = "R{i}" verdict = "info" confidence = 1 score = 0 attack = "" description = "" strings: $a = "ab" condition: $a }}
"#
            )
        })
        .collect();
    let set = RuleSet::compile(&[RuleSource {
        origin: "t.yar".into(),
        text: rules,
    }])
    .unwrap();
    let e = Engine::new(EngineConfig::default(), set, HashDb::new()).unwrap();
    let data = "ab".repeat(30);
    let r = scan_with(&e, "x.txt", data.as_bytes());
    assert_eq!(r.signals.len(), 5);
    let kept: usize = r.signals.iter().map(|s| s.evidence.len()).sum();
    let dropped: u64 = r.signals.iter().map(|s| s.evidence_truncated).sum();
    assert_eq!(kept, MAX_EVIDENCE_PER_OBJECT);
    assert!(
        r.signals
            .iter()
            .all(|s| s.evidence.len() <= MAX_EVIDENCE_PER_SIGNAL)
    );
    assert_eq!(dropped, 5 * 30 - MAX_EVIDENCE_PER_OBJECT as u64);
}
