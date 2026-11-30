// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 1.5 work package D part 2: cost-ordered stages and the allow-only early exit (H-1,
//! D-84..D-86; design `docs/PHASE1_5_DESIGN_CDE.md` §2.6, §2.7).
//!
//! Fixtures are synthetic: seeded PEs, a PE whose main icon is drawn at run time, synthetic
//! Authenticode images (`av_testkit::authenticode`, the OS decision injected through
//! [`TrustProvider`]) and the EICAR string assembled at run time. The clean-hash lists, signer
//! lists, family lists and icon reference sets are the tests' own. Nothing is executed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::fs::File;
use std::sync::Arc;

use av_core::{Direction, ScanLimits, Verdict};
use av_scan::carve::CarveLimits;
use av_scan::engine::{
    AllowSource, DedupLimits, Engine, EngineConfig, ObjectReport, Origin, SkippedStage, Stage,
    TrustProvider,
};
use av_scan::fuzzy::{FUZZY_TLSH_NEAR, FamilyList};
use av_scan::hashdb::{HASH_SHA256, HashDb, sha256};
use av_scan::icon::{self, ICON_MASQUERADE_ID, IconReferences, Rgba};
use av_scan::names::DOUBLE_EXT_ID;
use av_scan::yara::RuleSet;
use av_sig::{OsTrust, SIG_SIGNER_TRUSTED, SignerList};
use av_testkit as tk;
use av_testkit::authenticode::{self as testpe, Bits, SignerSpec};
use av_testkit::icons::{self as ik, PngOptions};

const RED: [u8; 3] = [220, 30, 30];

/// A fixed OS trust decision (the test seam).
struct Fixed(Option<OsTrust>);

impl TrustProvider for Fixed {
    fn verify(&self, _file: &File) -> Result<Option<OsTrust>, String> {
        Ok(self.0.clone())
    }
}

fn os_signed(thumbprint: &str) -> Arc<Fixed> {
    Arc::new(Fixed(Some(OsTrust::Signed {
        signer: Some("Synthetic Test Signer".into()),
        catalog: false,
        microsoft_root: false,
        thumbprint_sha256: Some(thumbprint.to_owned()),
        timestamp_unix: None,
    })))
}

fn signer_list(entries: &[(&str, &str, &str)]) -> SignerList {
    let mut text = String::from("schema = 1\n");
    for (id, category, sha256) in entries {
        text.push_str(&format!(
            "[[signer]]\nid = \"{id}\"\ncategory = \"{category}\"\nsha256 = \"{sha256}\"\n\
             reason = \"test list entry\"\n"
        ));
    }
    SignerList::parse(&text).unwrap()
}

/// The PE whose main icon is a PDF-like document icon: with [`lists`] it gets
/// `FUZZY-TLSH-NEAR` (its own digest is listed) and `PE-ICON-MASQUERADE`.
fn masquerade_exe() -> Vec<u8> {
    let png = ik::png(&ik::pdf_like(48, RED), PngOptions::default());
    ik::pe_with_icon(&png, 48, 48, 32)
}

/// A family list holding the digest of `data` and the reference set of the PDF-like icon.
fn lists(data: &[u8]) -> (FamilyList, IconReferences) {
    let plain = Engine::new(
        EngineConfig::default(),
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap();
    let digest = scan(&plain, "probe.exe", data).tlsh.expect("TLSH digest");
    let families = FamilyList::parse(&format!(
        "schema = 1\n[[family]]\nid = \"F-0001\"\nfamily = \"Test.Family\"\ntlsh = \"{digest}\"\n\
         reference = \"synthetic fixture\"\n"
    ))
    .unwrap();
    let img = ik::pdf_like(48, RED);
    let hash = icon::phash(&Rgba {
        width: img.width,
        height: img.height,
        pixels: img.rgba,
    })
    .unwrap();
    let icons = IconReferences::parse(&format!(
        "schema = 1\n[[icon]]\nid = \"I-0001\"\nlabel = \"pdf-document\"\nclass = \"document\"\n\
         phash = \"{}\"\nsource = \"synthetic test icon\"\n",
        icon::phash_hex(hash)
    ))
    .unwrap();
    (families, icons)
}

fn clean_list(objects: &[&[u8]]) -> HashDb {
    let mut db = HashDb::new();
    for (i, data) in objects.iter().enumerate() {
        db.insert(sha256(data), format!("clean {i}"));
    }
    db
}

/// An engine with the fuzzy and icon lists of `exe`, optional signers and clean list.
fn engine_for(exe: &[u8], signers: SignerList, clean: HashDb) -> Engine {
    let (fuzzy_families, icon_references) = lists(exe);
    let config = EngineConfig {
        fuzzy_families,
        icon_references,
        signers,
        ..EngineConfig::default()
    };
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new())
        .unwrap()
        .with_clean_hashdb(clean)
}

fn scan(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

/// Scans `data` through a file handle, so the engine's trust provider is consulted.
fn scan_as_file(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, data).unwrap();
    let file = File::open(&path).unwrap();
    let mut sc = e.scanner();
    e.scan_file(&mut sc, name, &file, Some(&path), None)
        .unwrap()
}

/// A signed image without any harmful signal of its own (low-entropy code section).
fn signed(specs: &[SignerSpec]) -> Vec<u8> {
    testpe::sign_image(
        Bits::Pe64,
        &testpe::minimal_pe_low_entropy(Bits::Pe64),
        specs,
    )
    .0
}

fn ids(r: &ObjectReport) -> Vec<&str> {
    r.signals.iter().map(|s| s.id.as_str()).collect()
}

fn skipped(allow: AllowSource) -> Vec<SkippedStage> {
    [
        Stage::Fuzzy,
        Stage::Icon,
        Stage::Ml,
        Stage::Emulation,
        Stage::Capabilities,
    ]
    .into_iter()
    .map(|stage| SkippedStage { stage, allow })
    .collect()
}

/// No fuzzy or icon result at all: the stages did not run.
fn assert_not_run(r: &ObjectReport) {
    assert_eq!((&r.tlsh, &r.icon_phash), (&None, &None), "{}", r.name);
    assert!(
        !ids(r)
            .iter()
            .any(|i| i.starts_with("FUZZY-") || *i == ICON_MASQUERADE_ID),
        "{}: {:?}",
        r.name,
        r.signals
    );
}

/// Both stages ran (the fixture has a digest and an icon) and found their test-list match.
fn assert_ran(r: &ObjectReport) {
    assert!(
        r.skipped_stages.is_empty(),
        "{}: {:?}",
        r.name,
        r.skipped_stages
    );
    assert!(r.tlsh.is_some() && r.icon_phash.is_some(), "{}", r.name);
    assert!(
        ids(r).contains(&FUZZY_TLSH_NEAR),
        "{}: {:?}",
        r.name,
        r.signals
    );
    assert!(
        ids(r).contains(&ICON_MASQUERADE_ID),
        "{}: {:?}",
        r.name,
        r.signals
    );
}

// ---------------------------------------------------------------------------------------------
// Stage model
// ---------------------------------------------------------------------------------------------

/// The fixed stage order and the skippable set (design §2.6): carving and the container walk
/// are never skippable in Phase 1.5; ML (Phase 7 WP D, D-130, implemented in its reserved
/// place), emulation (Phase 6.5 WP C, D-110) and the capability rules (WP D, D-114) are skipped
/// together with fuzzy and icon.
#[test]
fn stage_order_and_skippable_set() {
    let names: Vec<&str> = Stage::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        names,
        [
            "hash",
            "file_type",
            "names",
            "yara",
            "pe",
            "signature",
            "carve",
            "container",
            "fuzzy",
            "icon",
            "ml",
            "emulation",
            "capabilities"
        ]
    );
    let mut sorted = Stage::ALL;
    sorted.sort();
    assert_eq!(sorted, Stage::ALL, "declaration order is the cost order");
    let skippable: Vec<Stage> = Stage::ALL.into_iter().filter(|s| s.skippable()).collect();
    assert_eq!(
        skippable,
        [
            Stage::Fuzzy,
            Stage::Icon,
            Stage::Ml,
            Stage::Emulation,
            Stage::Capabilities
        ]
    );
    // Phase 7 WP D (D-130): every skippable stage exists now, ML included.
    assert_eq!(
        Stage::SKIPPABLE_NOW,
        [
            Stage::Fuzzy,
            Stage::Icon,
            Stage::Ml,
            Stage::Emulation,
            Stage::Capabilities
        ]
    );
    // Every never-skippable stage comes before every skippable one.
    let first_skippable = Stage::ALL.iter().position(|s| s.skippable()).unwrap();
    assert!(Stage::ALL[first_skippable..].iter().all(|s| s.skippable()));
    for s in Stage::ALL {
        assert_eq!(
            serde_json::to_value(s).unwrap(),
            serde_json::json!(s.as_str())
        );
    }
    assert_eq!(AllowSource::CleanHash.as_str(), "clean_hash");
    assert_eq!(AllowSource::TrustedSigner.as_str(), "trusted_signer");
}

// ---------------------------------------------------------------------------------------------
// Gate: passes
// ---------------------------------------------------------------------------------------------

/// Plan §4 / WP D: a clean allow-listed file skips the skippable stages — no FUZZY / ICON
/// signal even with a family list and reference set that match it — and nothing else changes:
/// same verdict class, status, and every other signal identical; no Benign signal is added.
#[test]
fn clean_listed_file_skips_fuzzy_and_icon() {
    let exe = masquerade_exe();
    let listed = engine_for(&exe, SignerList::new(), clean_list(&[&exe]));
    let unlisted = engine_for(&exe, SignerList::new(), HashDb::new());
    let without = scan(&unlisted, "viewer.exe", &exe);
    assert_ran(&without);
    let with = scan(&listed, "viewer.exe", &exe);
    assert_eq!(with.skipped_stages, skipped(AllowSource::CleanHash));
    assert_not_run(&with);
    assert_eq!(with.status, without.status);
    assert!(with.status.is_complete());
    let kept: Vec<_> = without
        .signals
        .iter()
        .filter(|s| !s.id.starts_with("FUZZY-") && s.id != ICON_MASQUERADE_ID)
        .cloned()
        .collect();
    assert_eq!(
        with.signals, kept,
        "the skip removes nothing but the skipped stages' results"
    );
    assert!(
        with.signals
            .iter()
            .all(|s| s.direction != Direction::Benign)
    );
    assert_eq!(with.verdict, Verdict::Clean);
}

/// A trusted signer (OS-verified through the injected provider) is the second allow source;
/// the pure path alone and a signed-but-not-listed signer are not.
#[test]
fn trusted_signer_skips_only_with_the_os_decision() {
    let spec = SignerSpec::default();
    let pe = signed(std::slice::from_ref(&spec));
    let list = signer_list(&[("SL-T", "trusted", &spec.thumbprint_hex())]);
    let trusted = engine_for(&masquerade_exe(), list.clone(), HashDb::new())
        .with_trust_provider(os_signed(&spec.thumbprint_hex()));
    let r = scan_as_file(&trusted, "signed.exe", &pe);
    assert!(ids(&r).contains(&SIG_SIGNER_TRUSTED), "{:?}", r.signals);
    assert_eq!(r.skipped_stages, skipped(AllowSource::TrustedSigner));
    assert_eq!(r.verdict, Verdict::Clean);
    // Pure path only (no handle): never an allow source.
    let r = scan(&trusted, "signed.exe", &pe);
    assert!(r.skipped_stages.is_empty(), "{:?}", r.skipped_stages);
    // OS-verified but not on the trusted list: reputation Known, but no allow source.
    let untrusted = engine_for(&masquerade_exe(), SignerList::new(), HashDb::new())
        .with_trust_provider(os_signed(&spec.thumbprint_hex()));
    let r = scan_as_file(&untrusted, "signed.exe", &pe);
    assert_eq!(r.reputation, av_core::Reputation::Known);
    assert!(r.skipped_stages.is_empty(), "{:?}", r.skipped_stages);
    // Both sources: the clean-hash hit is named.
    let both = engine_for(&masquerade_exe(), list, clean_list(&[&pe]))
        .with_trust_provider(os_signed(&spec.thumbprint_hex()));
    let r = scan_as_file(&both, "signed.exe", &pe);
    assert_eq!(r.skipped_stages, skipped(AllowSource::CleanHash));
}

// ---------------------------------------------------------------------------------------------
// Gate: refusals
// ---------------------------------------------------------------------------------------------

/// Plan §4 / WP D: EICAR inside a clean-listed file, or inside a file signed by a trusted
/// signer, is still Malicious and nothing is skipped (the harmful score so far is not 0, and
/// the carved child is not Clean).
#[test]
fn eicar_in_an_allow_listed_file_is_malicious_and_skips_nothing() {
    let eicar = tk::eicar();
    let exe = masquerade_exe();
    let carrier = tk::pe(&eicar);
    let e = engine_for(&exe, SignerList::new(), clean_list(&[&carrier]));
    let r = scan(&e, "carrier.exe", &carrier);
    assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
    assert_eq!(
        r.reputation_basis,
        Some(av_core::ReputationBasis::CleanHash)
    );
    r.walk(&mut |_, n| assert!(n.skipped_stages.is_empty(), "{}", n.name));

    // A trusted signer's image with EICAR appended after its certificate table.
    let spec = SignerSpec::default();
    let mut pe = signed(std::slice::from_ref(&spec));
    pe.extend_from_slice(&eicar);
    let e = engine_for(
        &exe,
        signer_list(&[("SL-T", "trusted", &spec.thumbprint_hex())]),
        HashDb::new(),
    )
    .with_trust_provider(os_signed(&spec.thumbprint_hex()));
    let r = scan_as_file(&e, "signed.exe", &pe);
    assert!(ids(&r).contains(&SIG_SIGNER_TRUSTED), "{:?}", r.signals);
    assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
    r.walk(&mut |_, n| assert!(n.skipped_stages.is_empty(), "{}", n.name));
}

/// A digest in both databases has a harmful score (`HASH-SHA256`), so nothing is skipped.
#[test]
fn digest_in_both_databases_skips_nothing() {
    let exe = masquerade_exe();
    let mut malicious = HashDb::new();
    malicious.insert(sha256(&exe), "Test.Listed");
    let (fuzzy_families, icon_references) = lists(&exe);
    let e = Engine::new(
        EngineConfig {
            fuzzy_families,
            icon_references,
            ..EngineConfig::default()
        },
        RuleSet::builtin().unwrap(),
        malicious,
    )
    .unwrap()
    .with_clean_hashdb(clean_list(&[&exe]));
    let r = scan(&e, "viewer.exe", &exe);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert!(ids(&r).contains(&HASH_SHA256));
    assert_ran(&r);
}

/// Plan §4 / WP D: an allow-listed file with a harmful name signal skips nothing.
#[test]
fn harmful_name_signal_cancels_the_skip() {
    let exe = masquerade_exe();
    let e = engine_for(&exe, SignerList::new(), clean_list(&[&exe]));
    let r = scan(&e, "invoice.pdf.exe", &exe);
    assert!(ids(&r).contains(&DOUBLE_EXT_ID), "{:?}", r.signals);
    assert_ran(&r);
}

/// Plan §4 / WP D: a `Partial` object skips nothing (here: carving stopped by its cap).
#[test]
fn partial_status_cancels_the_skip() {
    let exe = masquerade_exe();
    let with_overlay = [
        exe.as_slice(),
        &tk::zip(&[("a.txt", b"harmless".as_slice())]),
    ]
    .concat();
    let (fuzzy_families, icon_references) = lists(&exe);
    let e = Engine::new(
        EngineConfig {
            fuzzy_families,
            icon_references,
            carve: CarveLimits {
                max_objects: 0,
                ..CarveLimits::default()
            },
            ..EngineConfig::default()
        },
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap()
    .with_clean_hashdb(clean_list(&[&with_overlay]));
    let r = scan(&e, "viewer.exe", &with_overlay);
    assert!(!r.status.is_complete(), "{:?}", r.status);
    assert_eq!(
        r.reputation_basis,
        Some(av_core::ReputationBasis::CleanHash)
    );
    assert!(r.skipped_stages.is_empty(), "{:?}", r.skipped_stages);
    assert!(r.tlsh.is_some(), "the fuzzy stage ran");
}

/// D-66 / P-VK-1 (a): a listed `pua` or `revoked-malicious` signer — bound or merely claimed —
/// cancels the skip even with a clean-hash hit and an OS-verified trusted primary signer.
#[test]
fn flagged_signer_with_a_clean_hash_skips_nothing() {
    let primary = SignerSpec::default();
    let secondary = SignerSpec {
        subject: "CN=second signer".into(),
        serial: vec![0x42],
        public_key: vec![0x5A; 16],
        ..SignerSpec::default()
    };
    let claimed = SignerSpec {
        wrong_digest: true,
        ..secondary.clone()
    };
    for spec in [secondary, claimed] {
        let pe = signed(&[primary.clone(), spec.clone()]);
        let clean = clean_list(&[&pe]);
        // Control: without the listed entry the same file skips.
        let control = engine_for(
            &masquerade_exe(),
            signer_list(&[("SL-T", "trusted", &primary.thumbprint_hex())]),
            clean.clone(),
        )
        .with_trust_provider(os_signed(&primary.thumbprint_hex()));
        let r = scan_as_file(&control, "dual.exe", &pe);
        assert_eq!(
            r.skipped_stages,
            skipped(AllowSource::CleanHash),
            "{:?}",
            r.signals
        );
        for category in ["pua", "revoked-malicious"] {
            let e = engine_for(
                &masquerade_exe(),
                signer_list(&[
                    ("SL-T", "trusted", &primary.thumbprint_hex()),
                    ("SL-X", category, &spec.thumbprint_hex()),
                ]),
                clean.clone(),
            )
            .with_trust_provider(os_signed(&primary.thumbprint_hex()));
            for (os, r) in [
                (true, scan_as_file(&e, "dual.exe", &pe)),
                (false, scan(&e, "dual.exe", &pe)),
            ] {
                assert!(
                    r.skipped_stages.is_empty(),
                    "{category}: {:?} {:?}",
                    r.skipped_stages,
                    r.signals
                );
                assert!(!ids(&r).contains(&SIG_SIGNER_TRUSTED));
                // With the OS verdict, an unbound `pua` claim emits no signal of its own
                // (D-66 (c)): here the signer-list flag alone cancels the skip.
                if os && category == "pua" && spec.wrong_digest {
                    assert!(
                        r.signals.iter().all(|s| !matches!(
                            s.direction,
                            Direction::Malicious | Direction::Suspicious
                        )),
                        "{:?}",
                        r.signals
                    );
                }
            }
        }
    }
}

/// A prefix scan (a file larger than `max_file_size`) is never allow-listed, even when the
/// prefix's own digest and the whole file's digest are both in the clean list.
#[test]
fn prefix_scan_is_never_skipped() {
    let exe = masquerade_exe();
    let big = [exe.as_slice(), &vec![0x5Au8; 4096]].concat();
    let (fuzzy_families, icon_references) = lists(&exe);
    let e = Engine::new(
        EngineConfig {
            fuzzy_families,
            icon_references,
            limits: ScanLimits {
                max_file_size: exe.len() as u64,
                ..ScanLimits::default()
            },
            carve: CarveLimits {
                // Keep the trailing run from being removed as padding.
                min_padding: 1 << 20,
                ..CarveLimits::default()
            },
            ..EngineConfig::default()
        },
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap()
    .with_clean_hashdb(clean_list(&[&exe, &big]));
    let r = scan(&e, "big.exe", &big);
    assert_eq!(r.hashed_bytes, Some(exe.len() as u64));
    assert_eq!(r.reputation, av_core::Reputation::Unknown);
    r.walk(&mut |_, n| assert!(n.skipped_stages.is_empty(), "{}", n.name));
    // Read through a handle (`Engine::scan_file`): the same.
    let r = scan_as_file(&e, "big.exe", &big);
    assert_eq!(r.hashed_bytes, Some(exe.len() as u64));
    r.walk(&mut |_, n| assert!(n.skipped_stages.is_empty(), "{}", n.name));
}

// ---------------------------------------------------------------------------------------------
// Children: an allow never propagates
// ---------------------------------------------------------------------------------------------

/// Carved and `<trimmed>` children are gated on their own digest: a listed parent does not
/// make its children skip, and a listed child skips on its own.
#[test]
fn allow_never_propagates_to_children() {
    let exe = masquerade_exe();
    // A carrier PE with the masquerade PE carved out of its overlay.
    let carrier = tk::pe_with_section(&[0x90; 64], &exe);
    let carried = |r: &ObjectReport| -> ObjectReport {
        r.children
            .iter()
            .find(|c| c.sha256 == av_scan::hashdb::to_hex(&sha256(&exe)))
            .cloned()
            .expect("the embedded PE is carved")
    };
    let parent_listed = engine_for(&exe, SignerList::new(), clean_list(&[&carrier]));
    let r = scan(&parent_listed, "carrier.exe", &carrier);
    let child = carried(&r);
    assert_eq!(child.reputation, av_core::Reputation::Unknown);
    assert_ran(&child);
    let child_listed = engine_for(&exe, SignerList::new(), clean_list(&[&exe]));
    let r = scan(&child_listed, "carrier.exe", &carrier);
    let child = carried(&r);
    assert_eq!(child.skipped_stages, skipped(AllowSource::CleanHash));
    assert_not_run(&child);
    assert!(r.skipped_stages.is_empty(), "the parent is not listed");

    // A padded PE: the padded object has no skippable stages of its own; `<trimmed>` is gated
    // on the content's digest only.
    let padded = [exe.as_slice(), &vec![0xFFu8; 128 * 1024]].concat();
    let small_padding = |clean: HashDb| {
        let (fuzzy_families, icon_references) = lists(&exe);
        Engine::new(
            EngineConfig {
                fuzzy_families,
                icon_references,
                carve: CarveLimits {
                    min_padding: 64 * 1024,
                    ..CarveLimits::default()
                },
                ..EngineConfig::default()
            },
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap()
        .with_clean_hashdb(clean)
    };
    let r = scan(
        &small_padding(clean_list(&[&padded])),
        "padded.exe",
        &padded,
    );
    assert!(r.trim.is_some());
    assert!(r.skipped_stages.is_empty());
    assert_eq!(
        r.reputation_basis,
        Some(av_core::ReputationBasis::CleanHash)
    );
    assert_ran(&r.children[0]);
    let r = scan(&small_padding(clean_list(&[&exe])), "padded.exe", &padded);
    assert!(r.skipped_stages.is_empty());
    assert_eq!(
        r.children[0].skipped_stages,
        skipped(AllowSource::CleanHash)
    );
}

// ---------------------------------------------------------------------------------------------
// Dedup (D-59, D-62)
// ---------------------------------------------------------------------------------------------

fn compare(on: &ObjectReport, off: &ObjectReport, root_on: &ObjectReport) {
    assert_eq!(on.name, off.name);
    assert_eq!(on.signals, off.signals, "{}", on.name);
    assert_eq!(
        (on.verdict, on.score),
        (off.verdict, off.score),
        "{}",
        on.name
    );
    assert_eq!(on.tlsh, off.tlsh, "{}", on.name);
    assert_eq!(on.icon_phash, off.icon_phash, "{}", on.name);
    assert_eq!(on.skipped_stages, off.skipped_stages, "{}", on.name);
    assert_eq!(on.reputation_basis, off.reputation_basis, "{}", on.name);
    assert_eq!(on.incomplete(), off.incomplete(), "{}", on.name);
    let children = match on.duplicate_of_index {
        Some(i) => &root_on.object_at(i).unwrap().children,
        None => &on.children,
    };
    assert_eq!(children.len(), off.children.len(), "{}", on.name);
    for (a, b) in children.iter().zip(&off.children) {
        compare(a, b, root_on);
    }
}

fn scan_on_and_off(exe: &[u8], clean: HashDb, name: &str, data: &[u8]) -> ObjectReport {
    let on = scan(
        &engine_for(exe, SignerList::new(), clean.clone()),
        name,
        data,
    );
    let (fuzzy_families, icon_references) = lists(exe);
    let off_engine = Engine::new(
        EngineConfig {
            fuzzy_families,
            icon_references,
            dedup: DedupLimits {
                max_entries: 0,
                ..DedupLimits::default()
            },
            ..EngineConfig::default()
        },
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap()
    .with_clean_hashdb(clean);
    let off = scan(&off_engine, name, data);
    compare(&on, &off, &on);
    on
}

/// Plan §4 / design §2.6: a duplicate with a harmful name of a cached skipped result is scanned
/// again (`dedup_rescans`) and runs the stages; a copy with a harmless name reuses the skipped
/// result. In the other order (the harmful-named copy first, not skipped), a harmless copy is
/// scanned again too, because a fresh scan of it would skip. Reports equal the cache-off scan.
#[test]
fn duplicate_with_a_harmful_name_of_a_skipped_result_is_rescanned() {
    let exe = masquerade_exe();
    let clean = clean_list(&[&exe]);
    let zip = tk::zip(&[
        ("a.exe", exe.as_slice()),
        ("b.pdf.exe", exe.as_slice()),
        ("c.exe", exe.as_slice()),
    ]);
    let r = scan_on_and_off(&exe, clean.clone(), "set.zip", &zip);
    let stats = r.stats.clone().unwrap();
    let (a, b, c) = (&r.children[0], &r.children[1], &r.children[2]);
    assert_eq!(a.skipped_stages, skipped(AllowSource::CleanHash));
    assert!(b.duplicate_of.is_none(), "b is scanned again");
    assert_ran(b);
    assert!(ids(b).contains(&DOUBLE_EXT_ID));
    assert!(c.duplicate_of.is_some(), "c reuses a's result");
    assert_eq!(c.skipped_stages, skipped(AllowSource::CleanHash));
    assert_not_run(c);
    assert_eq!((stats.duplicates, stats.dedup_rescans), (1, 1), "{stats:?}");

    let zip = tk::zip(&[("b.pdf.exe", exe.as_slice()), ("a.exe", exe.as_slice())]);
    let r = scan_on_and_off(&exe, clean, "set.zip", &zip);
    let stats = r.stats.clone().unwrap();
    assert_ran(&r.children[0]);
    assert!(r.children[1].duplicate_of.is_none());
    assert_eq!(
        r.children[1].skipped_stages,
        skipped(AllowSource::CleanHash)
    );
    assert_eq!((stats.duplicates, stats.dedup_rescans), (0, 1), "{stats:?}");
}

/// D-62 extended to allow-listed inputs: listed and unlisted copies under harmless and harmful
/// names, nested archives and carved copies give the same report with the cache on and off.
#[test]
fn allow_listed_inputs_are_identical_with_dedup_on_and_off() {
    let exe = masquerade_exe();
    let other = tk::pe_with_section(&[0x90; 600], &[]);
    let carrier = tk::pe_with_section(&[0xCC; 64], &exe);
    let inner = tk::zip(&[
        ("x.exe", exe.as_slice()),
        ("y.doc.exe", exe.as_slice()),
        ("o.exe", other.as_slice()),
    ]);
    let archive = tk::zip(&[
        ("y.doc.exe", exe.as_slice()),
        ("x.exe", exe.as_slice()),
        ("o.exe", other.as_slice()),
        ("carrier.exe", carrier.as_slice()),
        ("carrier2.exe", carrier.as_slice()),
        ("inner.zip", inner.as_slice()),
        ("inner2.zip", inner.as_slice()),
        ("eicar.com", tk::eicar().as_slice()),
    ]);
    for clean in [
        clean_list(&[&exe]),
        clean_list(&[&exe, &other, &carrier]),
        clean_list(&[&carrier, &inner]),
        HashDb::new(),
    ] {
        let r = scan_on_and_off(&exe, clean, "top.zip", &archive);
        assert!(r.stats.as_ref().unwrap().duplicates >= 2, "{:?}", r.stats);
    }
}

// ---------------------------------------------------------------------------------------------
// Report and definitions identity
// ---------------------------------------------------------------------------------------------

/// `skipped_stages` is additive in the JSON report (schema 2): present only when non-empty.
#[test]
fn skipped_stages_are_serialized_only_when_present() {
    let exe = masquerade_exe();
    let e = engine_for(&exe, SignerList::new(), clean_list(&[&exe]));
    let v = serde_json::to_value(scan(&e, "viewer.exe", &exe)).unwrap();
    assert_eq!(
        v["skipped_stages"],
        serde_json::json!([
            {"stage": "fuzzy", "allow": "clean_hash"},
            {"stage": "icon", "allow": "clean_hash"},
            {"stage": "ml", "allow": "clean_hash"},
            {"stage": "emulation", "allow": "clean_hash"},
            {"stage": "capabilities", "allow": "clean_hash"}
        ])
    );
    let v = serde_json::to_value(scan(&e, "other.exe", &masquerade_exe()[..512])).unwrap();
    assert!(v.get("skipped_stages").is_none());
    let v = serde_json::to_value(scan(&e, "notes.txt", b"plain")).unwrap();
    assert!(v.get("skipped_stages").is_none());
}

/// D-86: the engine's definitions identity changes with each list and database (and the rule
/// pack and policy), and is equal for equal definitions — what the `av-rt` verdict cache keys
/// on to rescan entries made with skipped stages after an update.
#[test]
fn definitions_fingerprint_tracks_every_list() {
    let exe = masquerade_exe();
    let (families, icons) = lists(&exe);
    let build = |rules: RuleSet, config: EngineConfig, malicious: HashDb, clean: HashDb| {
        Engine::new(config, rules, malicious)
            .unwrap()
            .with_clean_hashdb(clean)
            .definitions_fingerprint()
    };
    let rules = || RuleSet::builtin().unwrap();
    let base = build(
        rules(),
        EngineConfig::default(),
        HashDb::new(),
        HashDb::new(),
    );
    assert_eq!(
        base,
        build(
            rules(),
            EngineConfig::default(),
            HashDb::new(),
            HashDb::new()
        ),
        "equal definitions, equal identity"
    );
    let mut variants = vec![
        (
            "rule pack",
            build(
                RuleSet::compile(&[av_scan::yara::RuleSource {
                    origin: "extra.yar".into(),
                    text: "rule T { meta: id = \"T-1\" verdict = \"suspicious\" confidence = 50 \
                           score = 10 attack = \"\" description = \"t\" condition: false }"
                        .into(),
                }])
                .unwrap(),
                EngineConfig::default(),
                HashDb::new(),
                HashDb::new(),
            ),
        ),
        (
            "malicious DB",
            build(
                rules(),
                EngineConfig::default(),
                clean_list(&[b"x"]),
                HashDb::new(),
            ),
        ),
        (
            "clean DB",
            build(
                rules(),
                EngineConfig::default(),
                HashDb::new(),
                clean_list(&[b"x"]),
            ),
        ),
        (
            "signer list",
            build(
                rules(),
                EngineConfig {
                    signers: signer_list(&[("SL-1", "trusted", &"ab".repeat(32))]),
                    ..EngineConfig::default()
                },
                HashDb::new(),
                HashDb::new(),
            ),
        ),
        (
            "family list",
            build(
                rules(),
                EngineConfig {
                    fuzzy_families: families,
                    ..EngineConfig::default()
                },
                HashDb::new(),
                HashDb::new(),
            ),
        ),
        (
            "icon set",
            build(
                rules(),
                EngineConfig {
                    icon_references: icons,
                    ..EngineConfig::default()
                },
                HashDb::new(),
                HashDb::new(),
            ),
        ),
    ];
    let mut policy = EngineConfig::default();
    policy.policy.suspicious_threshold += 1;
    variants.push((
        "policy",
        build(rules(), policy, HashDb::new(), HashDb::new()),
    ));
    for (what, id) in &variants {
        assert_ne!(*id, base, "{what} changes the identity");
    }
    for (i, (a, x)) in variants.iter().enumerate() {
        for (b, y) in &variants[i + 1..] {
            assert_ne!(x, y, "{a} vs {b}");
        }
    }
    // Replacing the clean list on an existing engine updates the identity.
    let e = Engine::new(
        EngineConfig::default(),
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap();
    let before = e.definitions_fingerprint();
    let e = e.with_clean_hashdb(clean_list(&[b"y"]));
    assert_ne!(e.definitions_fingerprint(), before);
}
