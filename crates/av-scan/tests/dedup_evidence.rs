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
use av_scan::filetype::EXT_MISMATCH_ID;
use av_scan::hashdb::HashDb;
use av_scan::names::{BIDI_CONTROL_ID, DOUBLE_EXT_ID};
use av_scan::pe::{BLOAT_ID, OVERLAY_ID};
use av_scan::yara::{RuleSet, RuleSource};
use av_testkit as tk;

#[path = "support/fake_emu.rs"]
mod fake_emu;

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
            yara_scans: 2,        // the zip itself and the first member
            nested_yara_scans: 1, // exactly one scan of the member content (D-62)
            duplicates: 999,
            dedup_rescans: 0,
            dedup_uncached: 0,
            emulations: 0,
        }
    );
    assert_eq!(r.children[0].duplicate_of, None);
    assert_eq!(r.children[0].duplicate_of_index, None);
    for child in &r.children[1..] {
        assert_eq!(child.duplicate_of, path(&["top.zip", "f0000.txt"]));
        assert_eq!(
            child.duplicate_of_index,
            Some(1),
            "pre-order position of f0000.txt"
        );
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
            nested_yara_scans: 3,
            duplicates: 1,
            dedup_rescans: 0,
            dedup_uncached: 2,
            emulations: 0,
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
    // D-62: the reason names the first object by its report position and its bounded path.
    assert_eq!(
        dup.status.reasons(),
        ["identical to object #1 (top.zip / d1a.zip), whose contents were not completely scanned"],
        "{:?}",
        dup.status
    );
    assert_eq!(dup.duplicate_of_index, Some(1));
    assert_eq!(r.object_at(1).unwrap().name, "d1a.zip");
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

// ---------------------------------------------------------------------------------------------
// Independent-audit fixes of WP B (D-62).
// ---------------------------------------------------------------------------------------------

/// L-4: busy YARA rules cannot use up the per-object evidence cap: the PE overlay range is
/// still reported next to four rules with a full per-signal list each.
#[test]
fn pe_evidence_survives_busy_yara_rules() {
    let rules: String = (0..4)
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
    let overlay = "ab".repeat(30);
    let r = scan_with(&e, "x.exe", &tk::pe(overlay.as_bytes()));
    let kept: usize = r.signals.iter().map(|s| s.evidence.len()).sum();
    assert_eq!(kept, MAX_EVIDENCE_PER_OBJECT);
    assert_eq!(
        signal(&r, OVERLAY_ID).evidence,
        vec![Evidence::range(
            tk::PE_OVERLAY_OFFSET as u64,
            overlay.len() as u64,
            "overlay"
        )]
    );
    for i in 0..4 {
        let s = signal(&r, &format!("R{i}"));
        assert!(s.evidence.len() >= 15, "{}: {}", s.id, s.evidence.len());
        assert_eq!(
            s.evidence.len() as u64 + s.evidence_truncated,
            30,
            "every match kept or counted"
        );
    }
}

fn no_dedup(mut config: EngineConfig) -> EngineConfig {
    config.dedup = DedupLimits {
        max_entries: 0,
        ..DedupLimits::default()
    };
    config
}

fn json_len(r: &ObjectReport) -> usize {
    serde_json::to_vec(r).unwrap().len()
}

/// Dedup is only a performance optimisation (D-62). Compared with a scan without the cache,
/// every object has the same name, content, verdict, score, signals (evidence included),
/// trim, carving position and subtree completeness. A non-duplicate has the same status; a
/// duplicate has the copy's status plus at most the "identical to …" reason, lists no children,
/// and the children of the object it references (found by `duplicate_of_index`) stand for the
/// copy's children: they must equal, recursively, the children the scan without the cache
/// lists for the copy (only `file_offset` below a duplicate is the first object's).
fn assert_same_as_without_dedup(config: &EngineConfig, name: &str, data: &[u8]) -> ObjectReport {
    let on = scan_with(&engine_with(config.clone()), name, data);
    let off = scan_with(&engine_with(no_dedup(config.clone())), name, data);
    compare_trees(&on, &on, &off, false, &mut vec![on.name.clone()]);
    assert_eq!(stats(&off).duplicates, 0);
    assert_eq!(
        stats(&off).dedup_uncached,
        0,
        "a disabled cache counts nothing"
    );
    on
}

fn compare_trees(
    root: &ObjectReport,
    on: &ObjectReport,
    off: &ObjectReport,
    below_duplicate: bool,
    path: &mut Vec<String>,
) {
    assert_eq!(on.name, off.name, "{path:?}");
    assert_eq!(on.sha256, off.sha256, "{path:?}");
    assert_eq!(on.verdict, off.verdict, "{path:?}");
    assert_eq!(on.score, off.score, "{path:?}");
    assert_eq!(on.reasons, off.reasons, "{path:?}");
    assert_eq!(on.signals, off.signals, "{path:?}");
    assert_eq!(on.incomplete(), off.incomplete(), "{path:?}");
    assert_eq!(on.trim, off.trim, "{path:?}");
    assert_eq!(on.carved, off.carved, "{path:?}");
    if !below_duplicate {
        assert_eq!(on.file_offset, off.file_offset, "{path:?}");
    }
    assert_eq!(off.duplicate_of, None);
    let (children, below) = if let Some(index) = on.duplicate_of_index {
        assert!(on.duplicate_of.is_some(), "{path:?}");
        assert!(on.children.is_empty(), "{path:?}");
        let (have, want) = (on.status.reasons(), off.status.reasons());
        assert!(
            want.iter().all(|r| have.contains(r)),
            "{path:?}: {have:?} vs {want:?}"
        );
        assert!(
            have.iter()
                .filter(|r| !want.contains(r))
                .all(|r| r.starts_with("identical to object #")),
            "{path:?}: {have:?} vs {want:?}"
        );
        let first = root.object_at(index).expect("duplicate_of_index exists");
        assert_eq!(first.sha256, on.sha256, "{path:?}");
        assert_eq!(
            first.duplicate_of, None,
            "the referenced object was scanned"
        );
        (&first.children, true)
    } else {
        assert_eq!(on.duplicate_of, None, "{path:?}");
        assert_eq!(on.status, off.status, "{path:?}");
        (&on.children, below_duplicate)
    };
    assert_eq!(children.len(), off.children.len(), "{path:?}");
    for (a, b) in children.iter().zip(&off.children) {
        path.push(a.name.clone());
        compare_trees(root, a, b, below, path);
        path.pop();
    }
}

/// H-1: a duplicate references the first object compactly; a long first name is not copied
/// into every duplicate, so the report stays proportional to the input.
#[test]
fn duplicate_of_a_long_named_object_does_not_amplify_the_report() {
    let long = "n".repeat(60_000);
    let names: Vec<String> = (0..2000).map(|i| format!("{i}")).collect();
    let mut entries: Vec<(&str, &[u8])> = vec![(long.as_str(), b"x".as_slice())];
    entries.extend(names.iter().map(|n| (n.as_str(), b"x".as_slice())));
    let data = tk::zip(&entries);
    let on = assert_same_as_without_dedup(&EngineConfig::default(), "top.zip", &data);
    let off = scan_with(
        &engine_with(no_dedup(EngineConfig::default())),
        "top.zip",
        &data,
    );
    assert_eq!(stats(&on).duplicates, 2000);
    let (on_len, off_len) = (json_len(&on), json_len(&off));
    // A member costs at least ~85 input bytes here (local and central header, its name twice,
    // the deflated byte) and ~250 report bytes without the cache; a duplicate reference adds
    // ~110 bytes for these ASCII names. Before the fix the report was ~120 MB (the 60,000-byte
    // name copied twice into each of the 2,000 duplicates).
    assert!(
        on_len <= 4 * data.len(),
        "report of {on_len} bytes for {} input bytes",
        data.len()
    );
    assert!(
        on_len <= 2 * off_len,
        "{on_len} vs {off_len} without the cache"
    );
    let dup = &on.children[1];
    assert_eq!(dup.duplicate_of_index, Some(1));
    let names = dup.duplicate_of.as_ref().unwrap();
    assert_eq!(names[0], "top.zip");
    assert_eq!(names[1], format!("{}…", "n".repeat(64)));
    assert!(
        on_len <= off_len + 2000 * DUPLICATE_REFERENCE_MAX_JSON,
        "{on_len} vs {off_len}"
    );
}

/// Upper bound of what a duplicate reference adds to a report compared with a scan without the
/// cache: `duplicate_of` (at most 4 names of at most 64 bytes, JSON-escaped at most 6 bytes per
/// byte), `duplicate_of_index` and the "identical to …" reason quoting the same bounded path.
const DUPLICATE_REFERENCE_MAX_JSON: usize = 4096;

/// M-1: a gzip without a stored name names its member after itself; the cached result of one
/// copy must not stand in for a copy under another name (both orders).
#[test]
fn gzip_member_named_after_its_container_is_not_shared_across_names() {
    let gz = tk::gzip(&tk::pe(b""));
    for order in [["a.gz", "photo.jpg.gz"], ["photo.jpg.gz", "a.gz"]] {
        let entries: Vec<(&str, &[u8])> = order.iter().map(|n| (*n, gz.as_slice())).collect();
        let r =
            assert_same_as_without_dedup(&EngineConfig::default(), "top.zip", &tk::zip(&entries));
        let photo = r
            .children
            .iter()
            .find(|c| c.name == "photo.jpg.gz")
            .unwrap();
        assert_eq!(photo.children.len(), 1, "{order:?}");
        assert_eq!(photo.children[0].name, "photo.jpg");
        assert!(
            photo.children[0]
                .signals
                .iter()
                .any(|s| s.id == EXT_MISMATCH_ID),
            "{order:?}: {:?}",
            photo.children[0].signals
        );
        let plain = r.children.iter().find(|c| c.name == "a.gz").unwrap();
        assert_eq!(plain.children.len(), 1, "{order:?}");
        assert_eq!(plain.children[0].name, "a");
        assert!(
            plain.children[0]
                .signals
                .iter()
                .all(|s| s.id != EXT_MISMATCH_ID)
        );
    }
    let entries: Vec<(&str, &[u8])> = vec![("a.gz", &gz), ("invoice.pdf.exe.gz", &gz)];
    let r = assert_same_as_without_dedup(&EngineConfig::default(), "top.zip", &tk::zip(&entries));
    assert!(
        r.children[1].children[0]
            .signals
            .iter()
            .any(|s| s.id == DOUBLE_EXT_ID)
    );
    // Copies whose derived member names differ are scanned separately; copies under the same
    // name still share one result.
    let entries: Vec<(&str, &[u8])> = vec![("d1/a.gz", &gz), ("d2/a.gz", &gz)];
    let r = scan("top.zip", &tk::zip(&entries));
    assert_eq!(
        stats(&r).duplicates,
        1,
        "only the members (d1/a, d2/a) are shared"
    );
    let entries: Vec<(&str, &[u8])> = vec![("x.gz", &gz), ("x.gz", &gz)];
    let r = scan("top.tar", &tk::tar(&entries));
    assert_eq!(stats(&r).duplicates, 1);
    assert!(r.children[1].duplicate_of.is_some());
}

/// Self-similar bomb: 16 identical archives nested three levels deep exceed the entry budget.
fn self_similar_bomb() -> Vec<u8> {
    let mut level = tk::zip(&[("x.txt", b"x".as_slice())]);
    for _ in 0..3 {
        let names: Vec<String> = (0..16).map(|i| format!("m{i:02}.zip")).collect();
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), level.as_slice()))
            .collect();
        level = tk::zip(&entries);
    }
    level
}

fn has_signal(r: &ObjectReport, id: &str) -> bool {
    let mut found = false;
    r.walk(&mut |_, n| found |= n.signals.iter().any(|s| s.id == id));
    found
}

/// L-1: duplicates are charged to the budget like the subtree they stand for, so a bomb made
/// of identical members still trips the entry limit (`LIMIT-ENTRIES`, incomplete).
#[test]
fn self_similar_bomb_still_trips_the_entry_limit() {
    let config = EngineConfig {
        limits: ScanLimits {
            max_entries: 1000,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    };
    let data = self_similar_bomb();
    let r = assert_same_as_without_dedup(&config, "bomb.zip", &data);
    assert!(r.incomplete());
    assert!(has_signal(&r, "LIMIT-ENTRIES"), "LIMIT-ENTRIES expected");
    assert!(
        stats(&r).duplicates > 0,
        "the cache is still used while the budget allows"
    );
}

/// L-1: a complete result is not reused deeper than its own walk allows: the copy below the
/// depth limit gets `LIMIT-DEPTH` exactly like a fresh scan.
#[test]
fn complete_result_is_not_reused_beyond_the_depth_limit() {
    let x = tk::zip(&[("eicar.com", &tk::eicar())]);
    let a = tk::zip(&[("x.zip", &x)]);
    let entries: Vec<(&str, &[u8])> = vec![("x.zip", &x), ("a.zip", &a)];
    let r = assert_same_as_without_dedup(&depth_limited_config(2), "top.zip", &tk::zip(&entries));
    assert!(!r.children[0].incomplete());
    let deep = &r.children[1].children[0];
    assert_eq!(deep.duplicate_of, None);
    assert!(
        deep.signals.iter().any(|s| s.id == "LIMIT-DEPTH"),
        "{:?}",
        deep.signals
    );
    assert!(deep.incomplete());
}

fn depth_limited_config(max_depth: u32) -> EngineConfig {
    EngineConfig {
        limits: ScanLimits {
            max_depth,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    }
}

/// Differential check over a set of fixtures and limits: dedup never changes a verdict, a
/// signal, a status or the completeness.
#[test]
fn dedup_on_and_off_agree_on_fixtures() {
    let eicar = tk::eicar();
    let x = tk::zip(&[("eicar.com", &eicar)]);
    let a = tk::zip(&[("x.zip", &x)]);
    let gz = tk::gzip(&tk::pe(&eicar));
    let mut overlay = b"x".to_vec();
    overlay.extend_from_slice(&x);
    overlay.extend_from_slice(b"yy");
    overlay.extend_from_slice(&x);
    let pe = tk::pe(&overlay);
    let fixtures: Vec<(&str, Vec<u8>)> = vec![
        (
            "a.zip",
            tk::zip(&[("a.zip", &a), ("x.zip", &x), ("y.zip", &x)]),
        ),
        (
            "b.zip",
            tk::zip(&[("x.zip", &x), ("a.zip", &a), ("b.zip", &a)]),
        ),
        (
            "c.zip",
            tk::zip(&[
                ("p.exe", &pe),
                ("q.exe", &pe),
                ("r.gz", &gz),
                ("s.tgz", &gz),
            ]),
        ),
        ("x.exe", pe.clone()),
        ("bomb.zip", self_similar_bomb()),
    ];
    for depth in [1, 2, 3, 8] {
        for entries in [3, 40, 1000, 10_000] {
            let mut config = depth_limited_config(depth);
            config.limits.max_entries = entries;
            for (name, data) in &fixtures {
                assert_same_as_without_dedup(&config, name, data);
            }
        }
    }
}

/// A packed-looking PE (the testkit write → execute PE: W+X section), distinct per `tag`.
fn packed_pe(tag: u8) -> Vec<u8> {
    let mut pe = tk::emu::write_execute_pe(tk::authenticode::Bits::Pe64);
    pe[tk::authenticode::SECTION_OFFSET + tk::emu::STUB_LEN + 1] = tag;
    pe
}

/// Fake emulation facts: a dump that is EICAR for odd tags and clean bytes otherwise, plus a
/// dump holding a zip with the sample itself (a packed PE inside a dump, which is never
/// emulated, while the same bytes outside a dump are).
fn varied_dumps(sample: &[u8]) -> fake_emu::Facts {
    let tag = sample
        .get(tk::authenticode::SECTION_OFFSET + tk::emu::STUB_LEN + 1)
        .copied()
        .unwrap_or(0);
    let first: Vec<u8> = if tag % 2 == 1 {
        tk::eicar()
    } else {
        b"clean unpacked bytes".to_vec()
    };
    let second = tk::zip(&[("in.exe", sample)]);
    let mut facts = fake_emu::Facts::unpacked(0x1000, &first);
    let more = fake_emu::Facts::unpacked(0x2000, &second);
    facts.events.extend(more.events);
    facts.dumps.extend(more.dumps);
    facts
}

/// D-110 (Phase 6.5 WP C): with the emulation stage on, dedup still changes nothing but the
/// duplicate references and the statistics — emulation results (signals, `<emu-dump:…>`
/// children, `Partial` reasons of the per-scan cap) are content results, and the cap is
/// charged for a duplicate exactly as a fresh scan would use it.
#[test]
fn dedup_on_and_off_agree_with_emulation() {
    let (p0, p1, p2) = (packed_pe(0), packed_pe(1), packed_pe(2));
    let infected_entry =
        tk::emu::infected_host(tk::authenticode::Bits::Pe64, tk::emu::Infection::EntryPoint);
    let infected_epo =
        tk::emu::infected_host(tk::authenticode::Bits::Pe32, tk::emu::Infection::Epo);
    let inner = tk::zip(&[("p0.exe", &p0), ("p2.exe", &p2)]);
    let six: Vec<(String, Vec<u8>)> = (0..6)
        .map(|i| (format!("m{i}.exe"), packed_pe(i % 3)))
        .collect();
    let six_refs: Vec<(&str, &[u8])> = six
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let fixtures: Vec<(&str, Vec<u8>)> = vec![
        ("p0.exe", p0.clone()),
        ("p1.exe", p1.clone()),
        (
            "mix.zip",
            tk::zip(&[
                ("a.exe", &p0),
                ("b.exe", &p0),
                ("c.exe", &p1),
                ("inner.zip", &inner),
                ("d.zip", &inner),
            ]),
        ),
        ("six.zip", tk::zip(&six_refs)),
        // Phase 6.5 WP E: file-infector candidates (entry point and EPO), duplicated, next to a
        // packed member; their dumps also hold a zip with the host itself.
        (
            "infected.zip",
            tk::zip(&[
                ("e.exe", &infected_entry),
                ("f.exe", &infected_entry),
                ("g.exe", &infected_epo),
                ("p.exe", &p1),
            ]),
        ),
    ];
    let mut emulated = 0;
    for depth in [1, 2, 3, 8] {
        for max_per_scan in [1, 2, 4] {
            for entries in [3, 1000] {
                let (worker, _) = fake_emu::fake_worker(varied_dumps);
                let mut config = depth_limited_config(depth);
                config.limits.max_entries = entries;
                config.emu_worker = worker;
                config.emulation = Some(av_scan::engine::EmulationConfig {
                    max_per_scan,
                    ..av_scan::engine::EmulationConfig::default()
                });
                for (name, data) in &fixtures {
                    let on = assert_same_as_without_dedup(&config, name, data);
                    assert!(stats(&on).emulations <= u64::from(max_per_scan));
                    emulated += stats(&on).emulations;
                    // Nothing below a dump is ever emulated.
                    on.walk(&mut |path, n| {
                        if path.iter().any(|p| p.starts_with("<emu-dump:")) {
                            assert!(
                                n.signals.iter().all(|s| !s.id.starts_with("EMU-")
                                    && s.id != av_scan::emu::VIRUS_SELF_DECRYPT_ID),
                                "{path:?}"
                            );
                        }
                    });
                }
            }
        }
    }
    assert!(emulated > 0, "the fixtures were emulated");
}

/// Fake emulation facts with an API trace that the dynamic test rule of
/// [`dedup_on_and_off_agree_with_capabilities`] matches for odd tags only.
fn traced_dumps(sample: &[u8]) -> fake_emu::Facts {
    let mut facts = varied_dumps(sample);
    let tag = sample
        .get(tk::authenticode::SECTION_OFFSET + tk::emu::STUB_LEN + 1)
        .copied()
        .unwrap_or(0);
    facts
        .trace
        .push((0x1000, "kernel32!VirtualAlloc".to_owned()));
    if tag % 2 == 1 {
        facts
            .trace
            .push((0x1010, "kernel32!CreateThread".to_owned()));
    }
    facts
}

/// D-114 (Phase 6.5 WP D): capability matches (static and over the emulation trace) are
/// content results: dedup on and off give the same signals and statuses, with the vendored
/// rules and with own static and dynamic test rules.
#[test]
fn dedup_on_and_off_agree_with_capabilities() {
    let dynamic_rule = "rule:\n  meta:\n    name: alloc then thread\n    authors: [t]\n    \
                        scopes:\n      static: unsupported\n      dynamic: span of calls\n  \
                        features:\n    - and:\n      - api: VirtualAlloc\n      - api: \
                        CreateThread\n";
    let static_rule = "rule:\n  meta:\n    name: text section\n    authors: [t]\n    scopes:\n      \
                       static: file\n      dynamic: file\n  features:\n    - section: .text\n";
    let own = av_scan::capa::CapaRules::from_sources(vec![
        ("d.yml".to_owned(), dynamic_rule.to_owned()),
        ("s.yml".to_owned(), static_rule.to_owned()),
    ]);
    assert_eq!(own.len(), 2, "{:?}", own.report());
    let (p0, p1) = (packed_pe(0), packed_pe(1));
    let plain = tk::pe(b"overlay");
    let inner = tk::zip(&[("p1.exe", &p1), ("plain.exe", &plain)]);
    let fixtures: Vec<(&str, Vec<u8>)> = vec![
        ("p1.exe", p1.clone()),
        (
            "mix.zip",
            tk::zip(&[
                ("a.exe", &p0),
                ("b.exe", &p1),
                ("c.exe", &p1),
                ("d.exe", &plain),
                ("e.exe", &plain),
                ("inner.zip", &inner),
                ("f.zip", &inner),
            ]),
        ),
    ];
    let mut matched = 0usize;
    for rules in [own, av_scan::capa::CapaRules::bundled()] {
        for depth in [1, 3, 8] {
            for max_per_scan in [1, 4] {
                let (worker, _) = fake_emu::fake_worker(traced_dumps);
                let mut config = depth_limited_config(depth);
                config.emu_worker = worker;
                config.emulation = Some(av_scan::engine::EmulationConfig {
                    max_per_scan,
                    ..av_scan::engine::EmulationConfig::default()
                });
                config.capabilities = rules.clone();
                for (name, data) in &fixtures {
                    let on = assert_same_as_without_dedup(&config, name, data);
                    on.walk(&mut |_, n| {
                        matched += n
                            .signals
                            .iter()
                            .filter(|s| s.id.starts_with("CAPA-"))
                            .count();
                    });
                }
            }
        }
    }
    assert!(matched > 0, "the fixtures matched capability rules");
}
