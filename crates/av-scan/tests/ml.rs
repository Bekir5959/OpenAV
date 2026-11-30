// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 7 work package D: the static ML stage of the engine (D-130..D-132).
//!
//! Fixtures are synthetic (testkit PEs, archives built in memory, the EICAR string assembled at
//! run time); the models are the committed ones ([`MlModels::bundled`]) or, to reach a band on a
//! harmless fixture, the same models with test thresholds. Nothing is executed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use av_core::{ScanLimits, SignalSource, Verdict};
use av_scan::engine::{AllowSource, Engine, EngineConfig, ObjectReport, Origin, Stage};
use av_scan::hashdb::{HashDb, sha256};
use av_scan::ml::{
    BUNDLED_THRESHOLDS, HIGH_SCORE, MAIN_MODEL, MEDIUM_SCORE, ML_MALWARE_HIGH_ID,
    ML_MALWARE_MEDIUM_ID, MONOTONE_MODEL, MlBand, MlModels, Thresholds, classify,
};
use av_scan::pe::DOTNET_ID;
use av_scan::yara::RuleSet;
use av_testkit as tk;

fn engine_with(ml: Option<MlModels>, limits: ScanLimits) -> Engine {
    let config = EngineConfig {
        ml,
        limits,
        ..EngineConfig::default()
    };
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn engine() -> Engine {
    engine_with(Some(MlModels::bundled().unwrap()), ScanLimits::default())
}

/// The committed models with thresholds every finite margin reaches (`high`: both models;
/// otherwise only the medium band) — to exercise the signal path on a harmless fixture.
fn always(high: bool) -> MlModels {
    let t = if high {
        Thresholds {
            high_main: -1.0e9,
            high_monotone: -1.0e9,
            medium_main: -1.0e9,
        }
    } else {
        Thresholds {
            high_main: 1.0e9,
            high_monotone: -1.0e9,
            medium_main: -1.0e9,
        }
    };
    MlModels::from_bytes(MAIN_MODEL, MONOTONE_MODEL, t).unwrap()
}

fn scan(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn ml_ids(r: &ObjectReport) -> Vec<&str> {
    r.signals
        .iter()
        .filter(|s| s.source == SignalSource::Ml)
        .map(|s| s.id.as_str())
        .collect()
}

/// A testkit PE with a minimal CLR runtime header (COR20 header, `BSJB` metadata root, no
/// streams) in its section and the directory pointing at it: a .NET image to the PE analysis.
fn dotnet_pe() -> Vec<u8> {
    const SECTION_RVA: u32 = 0x1000;
    let mut section = Vec::new();
    section.extend_from_slice(&72u32.to_le_bytes()); // cb
    section.extend_from_slice(&2u16.to_le_bytes()); // major runtime version
    section.extend_from_slice(&5u16.to_le_bytes()); // minor runtime version
    section.extend_from_slice(&(SECTION_RVA + 72).to_le_bytes()); // metadata RVA
    section.extend_from_slice(&32u32.to_le_bytes()); // metadata size
    section.extend_from_slice(&1u32.to_le_bytes()); // flags: IL only
    section.resize(72, 0);
    section.extend_from_slice(b"BSJB");
    section.extend_from_slice(&1u16.to_le_bytes());
    section.extend_from_slice(&1u16.to_le_bytes());
    section.extend_from_slice(&0u32.to_le_bytes());
    section.extend_from_slice(&12u32.to_le_bytes());
    section.extend_from_slice(b"v4.0.30319\0\0");
    section.extend_from_slice(&[0, 0, 0, 0]); // storage header: flags, reserved, 0 streams
    let mut pe = tk::pe_with_section(&section, &[]);
    let lfanew = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let clr = lfanew + 24 + 112 + 14 * 8;
    pe[clr..clr + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
    pe[clr + 4..clr + 8].copy_from_slice(&72u32.to_le_bytes());
    pe
}

/// A whole PE gets both margins and exactly the signal of its band (the committed models and
/// thresholds); the stage leaves the object complete.
#[test]
fn pe_gets_an_ml_result() {
    let e = engine();
    for (name, data) in [
        ("plain.exe", tk::pe(&[])),
        ("overlay.exe", tk::pe(b"some appended bytes")),
        ("section.exe", tk::pe_with_section(&[0x90; 300], &[])),
    ] {
        let r = scan(&e, name, &data);
        let ml = r.ml.unwrap_or_else(|| panic!("{name}: no ML result"));
        assert!(ml.main_margin.is_finite() && ml.monotone_margin.is_finite());
        assert_eq!(
            ml.band,
            classify(ml.main_margin, ml.monotone_margin, &BUNDLED_THRESHOLDS)
        );
        let expected: Vec<&str> = match ml.band {
            Some(MlBand::High) => vec![ML_MALWARE_HIGH_ID],
            Some(MlBand::Medium) => vec![ML_MALWARE_MEDIUM_ID],
            None => vec![],
        };
        assert_eq!(ml_ids(&r), expected, "{name}");
        assert!(r.status.is_complete(), "{name}: {:?}", r.status);
        assert!(r.skipped_stages.is_empty());
        // The margins are deterministic.
        assert_eq!(scan(&e, name, &data).ml, Some(ml));
    }
}

/// The signal path with test thresholds: HIGH alone is `Suspicious` (40 points), MEDIUM alone
/// stays `Clean` (15 points); both keep source `Ml` and appear in the JSON report with the
/// margins.
#[test]
fn bands_emit_their_signals() {
    let pe = tk::pe(&[]);
    let r = scan(
        &engine_with(Some(always(true)), ScanLimits::default()),
        "x.exe",
        &pe,
    );
    assert_eq!(ml_ids(&r), [ML_MALWARE_HIGH_ID]);
    let s = r
        .signals
        .iter()
        .find(|s| s.id == ML_MALWARE_HIGH_ID)
        .unwrap();
    assert_eq!(s.score, i32::from(HIGH_SCORE));
    assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.reasons);
    assert_eq!(r.ml.unwrap().band, Some(MlBand::High));
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["ml"]["band"], "high");
    assert!(json["ml"]["main_margin"].is_f64());
    assert!(json["ml"]["monotone_margin"].is_f64());

    let r = scan(
        &engine_with(Some(always(false)), ScanLimits::default()),
        "x.exe",
        &pe,
    );
    assert_eq!(ml_ids(&r), [ML_MALWARE_MEDIUM_ID]);
    let s = r
        .signals
        .iter()
        .find(|s| s.id == ML_MALWARE_MEDIUM_ID)
        .unwrap();
    assert_eq!(s.score, i32::from(MEDIUM_SCORE));
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.reasons);
    assert_eq!(serde_json::to_value(&r).unwrap()["ml"]["band"], "medium");
}

/// Objects that are not native PEs skip the stage: text, archives, a DOS `MZ`, a .NET image.
/// PE members of an archive and carved PEs are scored.
#[test]
fn only_native_pe_objects_are_scored() {
    let e = engine_with(Some(always(true)), ScanLimits::default());
    let r = scan(&e, "a.txt", b"just some text, not an executable");
    assert_eq!((r.ml, ml_ids(&r).len()), (None, 0));
    assert!(r.status.is_complete());
    let mut dos = b"MZ".to_vec();
    dos.resize(256, 0);
    let r = scan(&e, "dos.exe", &dos);
    assert_eq!(r.file_type, av_scan::filetype::FileType::Mz);
    assert_eq!((r.ml, ml_ids(&r).len()), (None, 0));
    let r = scan(&e, "managed.exe", &dotnet_pe());
    assert!(
        r.signals.iter().any(|s| s.id == DOTNET_ID),
        "{:?}",
        r.signals
    );
    assert_eq!((r.ml, ml_ids(&r).len()), (None, 0));
    assert!(r.status.is_complete(), "{:?}", r.status);

    let zip = tk::zip(&[("readme.txt", b"hello"), ("tool.exe", &tk::pe(&[]))]);
    let r = scan(&e, "bundle.zip", &zip);
    assert_eq!(r.ml, None);
    let txt = r.children.iter().find(|c| c.name == "readme.txt").unwrap();
    assert_eq!(txt.ml, None);
    let exe = r.children.iter().find(|c| c.name == "tool.exe").unwrap();
    assert_eq!(exe.ml.unwrap().band, Some(MlBand::High));
    assert_eq!(ml_ids(exe), [ML_MALWARE_HIGH_ID]);
    assert_eq!(r.verdict, Verdict::Suspicious);

    // A PE appended to a PE is carved and scored on its own.
    let inner = tk::pe_with_section(&[0xCC; 64], &[]);
    let outer = tk::pe(&inner);
    let r = scan(&e, "dropper.exe", &outer);
    assert!(r.ml.is_some());
    let carved = r
        .children
        .iter()
        .find(|c| {
            c.name.starts_with("<overlay:0x") && c.file_type == av_scan::filetype::FileType::Pe
        })
        .unwrap_or_else(|| panic!("no carved PE: {:#?}", r.children));
    assert!(carved.ml.is_some(), "{}", carved.name);
}

/// A feature extraction stopped by the budget makes the object `Partial` with the reason and
/// leaves it without a score: an archive member larger than the file-size cap (members are
/// bounded by the entry-size cap) is not featurized.
#[test]
fn budget_stop_is_partial() {
    let mut big = tk::pe(&[]);
    big.resize(64 * 1024, 0);
    let zip = tk::zip(&[("big.exe", &big)]);
    let limits = ScanLimits {
        max_file_size: 32 * 1024,
        ..ScanLimits::default()
    };
    assert!(zip.len() < 32 * 1024);
    let r = scan(&engine_with(Some(always(true)), limits), "big.zip", &zip);
    let member = &r.children[0];
    assert_eq!(member.name, "big.exe");
    assert_eq!(member.ml, None);
    assert!(ml_ids(member).is_empty());
    let reasons = member.status.reasons().join(" | ");
    assert!(
        reasons.contains("ML stage not completed") && reasons.contains("file size"),
        "{reasons}"
    );
    assert!(r.incomplete());
}

/// `EngineConfig::ml = None` (the engine default) turns the stage off: no result, no signal,
/// nothing incomplete, and nothing reported as skipped.
#[test]
fn stage_can_be_turned_off() {
    assert_eq!(EngineConfig::default().ml, None);
    let e = engine_with(None, ScanLimits::default());
    let r = scan(&e, "x.exe", &tk::pe(&[]));
    assert_eq!(r.ml, None);
    assert!(ml_ids(&r).is_empty());
    assert!(r.status.is_complete(), "{:?}", r.status);
    assert!(serde_json::to_value(&r).unwrap().get("ml").is_none());
}

/// The definitions fingerprint changes with the stage, the models and the thresholds.
#[test]
fn fingerprint_changes_with_the_models() {
    let off = engine_with(None, ScanLimits::default()).definitions_fingerprint();
    let on = engine().definitions_fingerprint();
    let other_thresholds = engine_with(
        Some(
            MlModels::from_bytes(
                MAIN_MODEL,
                MONOTONE_MODEL,
                Thresholds {
                    high_main: 5.0,
                    ..BUNDLED_THRESHOLDS
                },
            )
            .unwrap(),
        ),
        ScanLimits::default(),
    )
    .definitions_fingerprint();
    let other_model = engine_with(
        Some(MlModels::from_bytes(MONOTONE_MODEL, MONOTONE_MODEL, BUNDLED_THRESHOLDS).unwrap()),
        ScanLimits::default(),
    )
    .definitions_fingerprint();
    assert_ne!(off, on);
    assert_ne!(on, other_thresholds);
    assert_ne!(on, other_model);
    assert_ne!(other_thresholds, other_model);
    assert_eq!(on, engine().definitions_fingerprint());
}

/// The allow-only early exit skips the stage (H-1): an allow-listed PE has no ML result even
/// with thresholds that flag everything, and `ml` is listed among the skipped stages.
#[test]
fn early_exit_skips_the_stage() {
    let pe = tk::pe(&[]);
    let mut clean = HashDb::new();
    clean.insert(sha256(&pe), "clean 0");
    let e = engine_with(Some(always(true)), ScanLimits::default()).with_clean_hashdb(clean);
    let r = scan(&e, "listed.exe", &pe);
    assert_eq!(r.ml, None);
    assert!(ml_ids(&r).is_empty());
    assert_eq!(r.verdict, Verdict::Clean);
    assert!(
        r.skipped_stages
            .iter()
            .any(|s| s.stage == Stage::Ml && s.allow == AllowSource::CleanHash),
        "{:?}",
        r.skipped_stages
    );
}

/// A duplicate (D-59) takes the first object's ML result over: same margins, same signal.
#[test]
fn duplicates_take_the_result_over() {
    let pe = tk::pe(&[]);
    let zip = tk::zip(&[("a.exe", &pe), ("b.exe", &pe)]);
    let r = scan(
        &engine_with(Some(always(true)), ScanLimits::default()),
        "two.zip",
        &zip,
    );
    let (a, b) = (&r.children[0], &r.children[1]);
    assert!(b.duplicate_of.is_some(), "{b:?}");
    assert!(a.ml.is_some());
    assert_eq!(a.ml, b.ml);
    assert_eq!(ml_ids(a), ml_ids(b));
    assert_eq!(b.verdict, Verdict::Suspicious);
}
