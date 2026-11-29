// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 1.5 work package C: the reputation axis (H-2) and signer lists (H-5), D-64.
//!
//! Signed images are synthetic (`av_testkit::authenticode`: structurally valid CMS with the
//! right Authenticode digest and a meaningless certificate); the OS trust decision is injected
//! through [`TrustProvider`] on platforms without one. Nothing here is executed; the only
//! "malware" is the EICAR string assembled at run time.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::fs::File;
use std::sync::Arc;

use av_core::{Reputation, ReputationBasis, ScanLimits, ScanStatus, SignalSource, Verdict};
use av_scan::engine::{Engine, EngineConfig, ObjectReport, Origin, TrustProvider};
use av_scan::hashdb::{HashDb, sha256, to_hex};
use av_scan::yara::RuleSet;
use av_sig::{
    OsTrust, SIG_HASH_MISMATCH, SIG_SIGNER_BLOCKLIST, SIG_SIGNER_BLOCKLIST_CLAIMED, SIG_SIGNER_PUA,
    SIG_SIGNER_TRUSTED, SIG_VALID, SIG_VALID_MICROSOFT, SignerList,
};
use av_testkit as tk;
use av_testkit::authenticode::{self as testpe, Bits, SignerSpec};

/// A fixed OS trust decision (the test seam).
struct Fixed(Result<Option<OsTrust>, String>);

impl TrustProvider for Fixed {
    fn verify(&self, _file: &File) -> Result<Option<OsTrust>, String> {
        self.0.clone()
    }
}

fn os_signed(thumbprint: &str, timestamp: Option<i64>) -> OsTrust {
    OsTrust::Signed {
        signer: Some("Synthetic Test Signer".into()),
        catalog: false,
        microsoft_root: false,
        thumbprint_sha256: Some(thumbprint.to_owned()),
        timestamp_unix: timestamp,
    }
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

fn engine(signers: SignerList) -> Engine {
    let config = EngineConfig {
        signers,
        ..EngineConfig::default()
    };
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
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

fn ids(r: &ObjectReport) -> Vec<&str> {
    r.signals.iter().map(|s| s.id.as_str()).collect()
}

fn assert_unknown(r: &ObjectReport) {
    assert_eq!(
        r.reputation,
        Reputation::Unknown,
        "{}: {:?}",
        r.name,
        r.signals
    );
    assert_eq!(r.reputation_basis, None);
}

/// Plan §4 / WP C: unsigned clean file → Clean + Unknown (text and PE).
#[test]
fn unsigned_clean_files_are_clean_and_unknown() {
    let e = engine(SignerList::new());
    for (name, data) in [
        ("notes.txt", b"just some text".to_vec()),
        ("tool.exe", tk::pe(b"")),
        ("tiny.exe", testpe::minimal_pe(Bits::Pe64)),
    ] {
        for r in [scan(&e, name, &data), scan_as_file(&e, name, &data)] {
            assert_eq!(r.verdict, Verdict::Clean, "{name}: {:?}", r.signals);
            assert_unknown(&r);
        }
    }
}

/// Plan §4 / WP C: signed clean → Clean + Known (OS decision injected on this platform).
#[test]
fn os_verified_signature_is_known_and_never_changes_the_verdict() {
    let spec = SignerSpec::default();
    let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
    let plain = scan(&engine(SignerList::new()), "signed.exe", &pe);
    assert_eq!(plain.verdict, Verdict::Clean, "{:?}", plain.signals);
    assert_unknown(&plain);

    let e = engine(SignerList::new()).with_trust_provider(Arc::new(Fixed(Ok(Some(os_signed(
        &spec.thumbprint_hex(),
        None,
    ))))));
    let r = scan_as_file(&e, "signed.exe", &pe);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.signals);
    assert_eq!(r.reputation, Reputation::Known);
    assert_eq!(r.reputation_basis, Some(ReputationBasis::OsSignature));
    assert!(ids(&r).contains(&SIG_VALID));

    // Reputation is independent of the verdict: a signed file that is Malicious (here by the
    // hash database) stays Known, and a non-PE never gets a signature check.
    let r = scan_as_file(&e, "eicar.com", &tk::eicar());
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(
        r.reputation,
        Reputation::Unknown,
        "not a PE: no signature check"
    );
    let mut bad = HashDb::new();
    bad.insert(sha256(&pe), "test entry");
    let e = Engine::new(EngineConfig::default(), RuleSet::builtin().unwrap(), bad)
        .unwrap()
        .with_trust_provider(Arc::new(Fixed(Ok(Some(os_signed(
            &spec.thumbprint_hex(),
            None,
        ))))));
    let r = scan_as_file(&e, "signed-but-listed.exe", &pe);
    assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
    assert_eq!(r.reputation, Reputation::Known);
    assert_eq!(r.reputation_basis, Some(ReputationBasis::OsSignature));
}

#[test]
fn trusted_signer_needs_the_os_and_has_no_score_effect() {
    let spec = SignerSpec::default();
    let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
    let list = signer_list(&[("SL-T", "trusted", &spec.thumbprint_hex())]);

    // Pure path only (no handle, or no OS provider result): never trusted, Unknown.
    let r = scan(&engine(list.clone()), "signed.exe", &pe);
    assert!(!ids(&r).contains(&SIG_SIGNER_TRUSTED), "{:?}", r.signals);
    assert_unknown(&r);
    let r = scan_as_file(
        &engine(list.clone()).with_trust_provider(Arc::new(Fixed(Ok(None)))),
        "signed.exe",
        &pe,
    );
    assert!(!ids(&r).contains(&SIG_SIGNER_TRUSTED));
    assert_unknown(&r);

    // OS-verified: Info signal, trusted basis, same verdict and score as without the list.
    let provider = Arc::new(Fixed(Ok(Some(os_signed(&spec.thumbprint_hex(), None)))));
    let with = scan_as_file(
        &engine(list).with_trust_provider(provider.clone()),
        "signed.exe",
        &pe,
    );
    let without = scan_as_file(
        &engine(SignerList::new()).with_trust_provider(provider),
        "signed.exe",
        &pe,
    );
    assert!(ids(&with).contains(&SIG_SIGNER_TRUSTED));
    assert_eq!(with.reputation_basis, Some(ReputationBasis::TrustedSigner));
    assert_eq!(
        (with.verdict, with.score, with.reasons.clone()),
        (without.verdict, without.score, without.reasons.clone())
    );
}

/// Plan §4 / WP C: block-listed test signer → Malicious, decided by the signer list alone.
#[test]
fn block_listed_signer_is_malicious_on_the_pure_path() {
    let spec = SignerSpec::default();
    let (pe, _) = testpe::pe_authenticode(Bits::Pe32, &spec);
    let e = engine(signer_list(&[(
        "SL-B",
        "revoked-malicious",
        &spec.thumbprint_hex(),
    )]));
    let r = scan(&e, "stolen-cert.exe", &pe);
    assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
    assert_eq!(r.reasons, [SIG_SIGNER_BLOCKLIST]);
    let block = r
        .signals
        .iter()
        .find(|s| s.id == SIG_SIGNER_BLOCKLIST)
        .unwrap();
    assert_eq!(block.source, SignalSource::SignerList);
    assert_eq!(block.attack, ["T1553.002"]);
    assert_unknown(&r);

    // The same image as an archive member (pure path only, no handle) is found too.
    let zip = tk::zip(&[("inner/stolen-cert.exe", &pe)]);
    let r = scan(&e, "bundle.zip", &zip);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(r.children[0].reasons, [SIG_SIGNER_BLOCKLIST]);
}

/// The same image with one byte flipped: the signature no longer binds the file →
/// Suspicious (claimed + mismatch, capped), never Malicious.
#[test]
fn flipped_byte_is_suspicious_not_malicious() {
    let spec = SignerSpec::default();
    let (mut pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
    pe[testpe::SECTION_OFFSET + 7] ^= 0x01;
    let e = engine(signer_list(&[(
        "SL-B",
        "revoked-malicious",
        &spec.thumbprint_hex(),
    )]));
    let r = scan(&e, "patched.exe", &pe);
    assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.signals);
    assert!(ids(&r).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED));
    assert!(ids(&r).contains(&SIG_HASH_MISMATCH));
    assert!(!ids(&r).contains(&SIG_SIGNER_BLOCKLIST));
    assert!(
        !r.signals
            .iter()
            .any(|s| s.source == SignalSource::SignerList)
    );
}

/// PUA signer with an OS-verified signature → Suspicious, the benign SIG-VALID suppressed (K-2),
/// reputation Unknown.
#[test]
fn pua_signer_with_valid_signature_is_suspicious() {
    let spec = SignerSpec::default();
    let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
    let e = engine(signer_list(&[("SL-P", "pua", &spec.thumbprint_hex())])).with_trust_provider(
        Arc::new(Fixed(Ok(Some(OsTrust::Signed {
            signer: None,
            catalog: false,
            microsoft_root: true,
            thumbprint_sha256: Some(spec.thumbprint_hex()),
            timestamp_unix: None,
        })))),
    );
    let r = scan_as_file(&e, "adware.exe", &pe);
    assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.signals);
    assert!(ids(&r).contains(&SIG_SIGNER_PUA));
    assert!(
        !ids(&r)
            .iter()
            .any(|i| *i == SIG_VALID || *i == SIG_VALID_MICROSOFT)
    );
    assert_unknown(&r);
}

/// Same subject, issuer and serial with a different key (thumbprint): no hit.
#[test]
fn lookalike_certificate_is_not_a_hit() {
    let listed = SignerSpec::default();
    let lookalike = SignerSpec {
        public_key: vec![0x77; 16],
        ..SignerSpec::default()
    };
    let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &lookalike);
    let e = engine(signer_list(&[
        ("SL-B", "revoked-malicious", &listed.thumbprint_hex()),
        ("SL-P", "pua", &"ab".repeat(32)),
    ]));
    let r = scan(&e, "lookalike.exe", &pe);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.signals);
    assert!(!ids(&r).iter().any(|i| i.starts_with("SIG-SIGNER")));
}

/// §6.6: a block-list entry with `not_before` spares a signature whose OS-verified timestamp
/// is earlier; without a trustworthy time it applies.
#[test]
fn not_before_spares_only_verified_earlier_signatures() {
    let spec = SignerSpec::default();
    let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
    let list = SignerList::parse(&format!(
        "schema = 1\n[[signer]]\nid = \"SL-B\"\ncategory = \"revoked-malicious\"\n\
         sha256 = \"{}\"\nreason = \"stolen in 2025\"\nnot_before = \"2025-01-01\"\n",
        spec.thumbprint_hex()
    ))
    .unwrap();
    let day = av_sig::Date::parse("2025-01-01").unwrap().unix_start();
    let with_time = |t: Option<i64>| {
        let e = engine(list.clone()).with_trust_provider(Arc::new(Fixed(Ok(Some(os_signed(
            &spec.thumbprint_hex(),
            t,
        ))))));
        scan_as_file(&e, "old.exe", &pe)
    };
    let early = with_time(Some(day - 86_400));
    assert_eq!(early.verdict, Verdict::Clean, "{:?}", early.signals);
    assert_eq!(early.reputation, Reputation::Known);
    for late in [
        with_time(Some(day)),
        with_time(None),
        scan(&engine(list.clone()), "old.exe", &pe),
    ] {
        assert_eq!(late.verdict, Verdict::Malicious, "{:?}", late.signals);
        assert_eq!(late.reasons, [SIG_SIGNER_BLOCKLIST]);
        assert_unknown(&late);
    }
}

/// Clean-hash list: Known with basis `clean_hash` for whole objects, archive members and their
/// duplicates; never a signal, never a verdict change; not for a prefix scan.
#[test]
fn clean_hash_list_gives_known_without_signals() {
    let text = b"a well-known clean file".to_vec();
    let eicar = tk::eicar();
    let mut clean = HashDb::new();
    clean.insert(sha256(&text), "test");
    clean.insert(sha256(&eicar), "listed by mistake");
    let e = engine(SignerList::new()).with_clean_hashdb(clean.clone());
    assert_eq!(e.clean_hashdb().len(), 2);

    let r = scan(&e, "known.txt", &text);
    assert_eq!(
        (r.verdict, r.reputation),
        (Verdict::Clean, Reputation::Known)
    );
    assert_eq!(r.reputation_basis, Some(ReputationBasis::CleanHash));
    let plain = scan(&engine(SignerList::new()), "known.txt", &text);
    assert_eq!(r.signals, plain.signals, "no signal from the clean list");

    let r = scan(&e, "eicar.com", &eicar);
    assert_eq!(
        r.verdict,
        Verdict::Malicious,
        "the clean list never lowers a verdict"
    );
    assert_eq!(r.reputation, Reputation::Known);

    // Archive members, and the duplicate of the first one (D-59: identity recomputed).
    let zip = tk::zip(&[("a.txt", &text), ("b.txt", &text), ("c.txt", b"other")]);
    let r = scan(&e, "set.zip", &zip);
    assert_unknown(&r);
    let (a, b, c) = (&r.children[0], &r.children[1], &r.children[2]);
    assert_eq!(a.reputation_basis, Some(ReputationBasis::CleanHash));
    assert!(b.duplicate_of.is_some(), "b is a duplicate of a");
    assert_eq!(b.reputation_basis, Some(ReputationBasis::CleanHash));
    assert_unknown(c);

    // Prefix scan: the hash does not cover the object, so no clean-hash lookup.
    let big = [text.as_slice(), &[b'x'; 64]].concat();
    let mut clean_big = clean;
    clean_big.insert(sha256(&big[..32]), "prefix");
    clean_big.insert(sha256(&big), "whole");
    let small = EngineConfig {
        limits: ScanLimits {
            max_file_size: 32,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    };
    let e = Engine::new(small, RuleSet::builtin().unwrap(), HashDb::new())
        .unwrap()
        .with_clean_hashdb(clean_big);
    let r = scan(&e, "big.txt", &big);
    assert_eq!(r.hashed_bytes, Some(32));
    assert_unknown(&r);
}

/// A primary signer the OS verified (and listed as `trusted`) next to a second signature by a
/// listed `pua` / `revoked-malicious` certificate.
fn primary_and_listed_secondary() -> (Vec<u8>, SignerSpec, SignerSpec) {
    let primary = SignerSpec::default();
    let secondary = SignerSpec {
        subject: "CN=second signer".into(),
        serial: vec![0x42],
        public_key: vec![0x5A; 16],
        ..SignerSpec::default()
    };
    let (pe, thumbprints) =
        testpe::pe_authenticode_multi(Bits::Pe64, &[primary.clone(), secondary.clone()]);
    assert_eq!(thumbprints[0], primary.thumbprint());
    assert_eq!(thumbprints[1], secondary.thumbprint());
    (pe, primary, secondary)
}

fn assert_no_trust(r: &ObjectReport) {
    assert_unknown(r);
    assert!(!ids(r).contains(&SIG_SIGNER_TRUSTED), "{:?}", r.signals);
    assert!(
        !ids(r)
            .iter()
            .any(|i| *i == SIG_VALID || *i == SIG_VALID_MICROSOFT),
        "{:?}",
        r.signals
    );
    assert!(
        r.signals
            .iter()
            .all(|s| s.direction != av_core::Direction::Benign),
        "{:?}",
        r.signals
    );
}

/// Design review (D-66 (a)): a listed `pua` / `revoked-malicious` certificate on **any** of the
/// file's signatures — not only on the OS-verified primary one — removes `Known`, the
/// `SIG-SIGNER-TRUSTED` signal and the benign `SIG-VALID*` signals.
#[test]
fn listed_secondary_signer_removes_trust() {
    let (pe, primary, secondary) = primary_and_listed_secondary();
    for microsoft_root in [false, true] {
        let provider = Arc::new(Fixed(Ok(Some(OsTrust::Signed {
            signer: Some("Primary".into()),
            catalog: false,
            microsoft_root,
            thumbprint_sha256: Some(primary.thumbprint_hex()),
            timestamp_unix: None,
        }))));
        // Control: the primary signer alone is trusted, Known and benign.
        let control = scan_as_file(
            &engine(signer_list(&[(
                "SL-T",
                "trusted",
                &primary.thumbprint_hex(),
            )]))
            .with_trust_provider(provider.clone()),
            "dual.exe",
            &pe,
        );
        assert_eq!(
            control.reputation_basis,
            Some(ReputationBasis::TrustedSigner)
        );
        assert!(ids(&control).contains(&SIG_SIGNER_TRUSTED));
        assert!(
            control
                .signals
                .iter()
                .any(|s| s.direction == av_core::Direction::Benign)
        );
        for (category, expected, signal) in [
            ("pua", Verdict::Suspicious, SIG_SIGNER_PUA),
            (
                "revoked-malicious",
                Verdict::Malicious,
                SIG_SIGNER_BLOCKLIST,
            ),
        ] {
            let e = engine(signer_list(&[
                ("SL-T", "trusted", &primary.thumbprint_hex()),
                ("SL-X", category, &secondary.thumbprint_hex()),
            ]))
            .with_trust_provider(provider.clone());
            let r = scan_as_file(&e, "dual.exe", &pe);
            assert_eq!(r.verdict, expected, "{category}: {:?}", r.signals);
            assert!(ids(&r).contains(&signal), "{category}: {:?}", r.signals);
            assert_no_trust(&r);
        }
    }
}

/// Design review (D-66 (b)): a clean-hash hit does not restore trust in a file to which a
/// `pua` / `revoked-malicious` entry applies — at the top level (OS-verified and pure path),
/// for archive members, for their duplicates (D-59) and for a padded file whose `<trimmed>`
/// content carries the listed signature. Without the listed entry the same files are Known.
#[test]
fn clean_hash_does_not_restore_trust_for_flagged_signers() {
    let (pe, primary, secondary) = primary_and_listed_secondary();
    let mut clean = HashDb::new();
    clean.insert(sha256(&pe), "listed as clean");
    let provider = Arc::new(Fixed(Ok(Some(os_signed(&primary.thumbprint_hex(), None)))));
    let zip = tk::zip(&[("a/dual.exe", &pe), ("b/dual.exe", &pe)]);
    // 0xFF, not 0x00: the certificate table ends in zero alignment bytes, which a zero run
    // would swallow (the `<trimmed>` content would then lose its signature).
    let mut padded = pe.clone();
    padded.resize(pe.len() + 128 * 1024, 0xFF);
    clean.insert(sha256(&padded), "padded copy listed as clean");
    let padding = EngineConfig {
        carve: av_scan::carve::CarveLimits {
            min_padding: 64 * 1024,
            ..av_scan::carve::CarveLimits::default()
        },
        ..EngineConfig::default()
    };
    let build = |signers: SignerList| {
        Engine::new(
            EngineConfig {
                signers,
                ..padding.clone()
            },
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap()
        .with_clean_hashdb(clean.clone())
    };

    // Control: no list → every copy is Known through the clean-hash list.
    let e = build(SignerList::new());
    let r = scan(&e, "dual.exe", &pe);
    assert_eq!(r.reputation_basis, Some(ReputationBasis::CleanHash));
    let r = scan(&e, "set.zip", &zip);
    assert_eq!(r.children.len(), 2);
    assert!(
        r.children[1].duplicate_of.is_some(),
        "second member is a duplicate"
    );
    for child in &r.children {
        assert_eq!(child.reputation_basis, Some(ReputationBasis::CleanHash));
    }
    let r = scan(&e, "padded.exe", &padded);
    assert!(r.trim.is_some(), "the padding is removed: {:?}", r.signals);
    assert_eq!(r.reputation_basis, Some(ReputationBasis::CleanHash));

    for category in ["pua", "revoked-malicious"] {
        let list = signer_list(&[("SL-X", category, &secondary.thumbprint_hex())]);
        let e = build(list);
        let r = scan(&e, "dual.exe", &pe);
        assert_no_trust(&r);
        let r = scan_as_file(
            &e.clone().with_trust_provider(provider.clone()),
            "dual.exe",
            &pe,
        );
        assert_no_trust(&r);
        let r = scan(&e, "set.zip", &zip);
        assert_eq!(r.children.len(), 2);
        assert!(
            r.children[1].duplicate_of.is_some(),
            "second member is a duplicate"
        );
        for child in &r.children {
            assert_no_trust(child);
        }
        let r = scan(&e, "padded.exe", &padded);
        assert!(r.trim.is_some());
        assert_eq!(
            r.children[0].sha256,
            to_hex(&sha256(&pe)),
            "<trimmed> is the image"
        );
        assert_unknown(&r);
        assert_no_trust(&r.children[0]);
    }
}

/// Design review (D-66 (c)): a block-listed certificate whose signature does **not** bind the
/// file (`SIG-SIGNER-BLOCKLIST-CLAIMED`) removes trust as well: no `Known` (not even through
/// the OS signature of another signer or a clean-hash hit), no `SIG-SIGNER-TRUSTED`, no benign
/// `SIG-VALID*`.
#[test]
fn claimed_block_listed_signer_removes_trust() {
    let primary = SignerSpec::default();
    let copied = SignerSpec {
        subject: "CN=copied stolen signer".into(),
        serial: vec![0x66],
        public_key: vec![0x3C; 16],
        wrong_digest: true,
        ..SignerSpec::default()
    };
    let (pe, _) = testpe::pe_authenticode_multi(Bits::Pe64, &[primary.clone(), copied.clone()]);
    let mut clean = HashDb::new();
    clean.insert(sha256(&pe), "listed as clean");
    let e = engine(signer_list(&[
        ("SL-T", "trusted", &primary.thumbprint_hex()),
        ("SL-B", "revoked-malicious", &copied.thumbprint_hex()),
    ]))
    .with_clean_hashdb(clean)
    .with_trust_provider(Arc::new(Fixed(Ok(Some(OsTrust::Signed {
        signer: None,
        catalog: false,
        microsoft_root: true,
        thumbprint_sha256: Some(primary.thumbprint_hex()),
        timestamp_unix: None,
    })))));
    for r in [
        scan_as_file(&e, "copied.exe", &pe),
        scan(&e, "copied.exe", &pe),
    ] {
        assert!(
            ids(&r).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED),
            "{:?}",
            r.signals
        );
        assert!(!ids(&r).contains(&SIG_SIGNER_BLOCKLIST));
        assert_ne!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
        assert!(
            r.signals
                .iter()
                .all(|s| s.source != SignalSource::SignerList)
        );
        assert_no_trust(&r);
    }
}

/// A failing trust provider is an operational problem (Partial), never evidence or reputation.
#[test]
fn trust_provider_failures_are_partial_and_unknown() {
    let spec = SignerSpec::default();
    let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
    for provider in [
        Fixed(Err("cannot resolve handle path: test".into())),
        Fixed(Ok(Some(OsTrust::Error {
            hresult: 0x8007_0005_u32.cast_signed(),
        }))),
    ] {
        let r = scan_as_file(
            &engine(SignerList::new()).with_trust_provider(Arc::new(provider)),
            "x.exe",
            &pe,
        );
        assert!(
            matches!(r.status, ScanStatus::Partial { .. }),
            "{:?}",
            r.status
        );
        assert_unknown(&r);
        assert!(
            r.signals
                .iter()
                .all(|s| s.direction != av_core::Direction::Benign)
        );
    }
}

/// The report carries the reputation of every object (JSON, additive).
#[test]
fn reputation_is_serialized() {
    let e = engine(SignerList::new());
    let r = scan(&e, "a.txt", b"x");
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["reputation"], "unknown");
    assert!(v.get("reputation_basis").is_none());
    let mut clean = HashDb::new();
    clean.insert(sha256(b"x"), "");
    let r = scan(&e.clone().with_clean_hashdb(clean), "a.txt", b"x");
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["reputation"], "known");
    assert_eq!(v["reputation_basis"], "clean_hash");
    assert_eq!(v["sha256"], to_hex(&sha256(b"x")));
}

/// Windows: a real System32 binary verified by the OS is Clean + Known (the default
/// `OsTrustProvider`).
#[cfg(windows)]
#[test]
fn system32_binary_is_known_on_windows() {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let path = std::path::Path::new(&root)
        .join("System32")
        .join("notepad.exe");
    let e = Engine::new(
        EngineConfig {
            signers: SignerList::bundled().unwrap(),
            ..EngineConfig::default()
        },
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap();
    let file = File::open(&path).unwrap();
    let mut sc = e.scanner();
    let r = e
        .scan_file(&mut sc, "notepad.exe", &file, Some(&path), None)
        .unwrap();
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.signals);
    assert_eq!(r.reputation, Reputation::Known, "{:?}", r.signals);
    assert!(matches!(
        r.reputation_basis,
        Some(ReputationBasis::OsSignature | ReputationBasis::TrustedSigner)
    ));
}

// ---------------------------------------------------------------------------------------------
// Audit finding H-1 (D-88): padding removal must not skip the signature stage
// ---------------------------------------------------------------------------------------------

/// Padding added inside the certificate table in these tests (above `MIN_PADDING`).
const PAD: usize = 256 * 1024;
const MIN_PADDING: u64 = 64 * 1024;

/// An engine with `signers`, a small padding threshold and optionally a small file size limit
/// (which sends files through the large-file path, `Engine::scan_file` → padded reader).
fn padding_engine(signers: SignerList, max_file_size: Option<u64>) -> Engine {
    let mut limits = ScanLimits::default();
    if let Some(max) = max_file_size {
        limits.max_file_size = max;
    }
    Engine::new(
        EngineConfig {
            signers,
            limits,
            carve: av_scan::carve::CarveLimits {
                min_padding: MIN_PADDING,
                ..av_scan::carve::CarveLimits::default()
            },
            ..EngineConfig::default()
        },
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap()
}

/// `spec`'s signed low-entropy image and the same image with `PAD` zero bytes appended inside
/// its certificate table (security directory size and `dwLength` enlarged): the Authenticode
/// digest excludes the table, so the signature still binds the padded image.
fn cert_padded(spec: &SignerSpec) -> (Vec<u8>, Vec<u8>) {
    let unsigned = testpe::minimal_pe_low_entropy(Bits::Pe64);
    let (signed, _) = testpe::sign_image(Bits::Pe64, &unsigned, std::slice::from_ref(spec));
    let padded = testpe::pad_certificate_table(Bits::Pe64, &signed, PAD, 0);
    let info = av_sig::inspect_embedded(&padded);
    assert_eq!(info.digest_match, Some(true), "fixture: {info:?}");
    (signed, padded)
}

fn assert_trimmed(r: &ObjectReport) {
    assert!(r.trim.is_some(), "padding removed: {:?}", r.signals);
    assert_eq!(r.children.len(), 1, "{:?}", r.children);
    assert_eq!(r.children[0].name, "<trimmed>");
}

/// The audit's probe: a block-listed signer with padding inside the certificate table was
/// Suspicious (PE-BLOAT only) instead of Malicious. Pure path: top level (bytes and file) and
/// as an archive member; the unpadded image is the control.
#[test]
fn block_listed_signer_with_certificate_table_padding_is_malicious() {
    let spec = SignerSpec::default();
    let (signed, padded) = cert_padded(&spec);
    let list = signer_list(&[("SL-B", "revoked-malicious", &spec.thumbprint_hex())]);
    let e = padding_engine(list.clone(), None);

    let control = scan(&e, "signed.exe", &signed);
    assert_eq!(control.verdict, Verdict::Malicious, "{:?}", control.signals);
    assert!(control.trim.is_none());

    for r in [
        scan(&e, "padded.exe", &padded),
        scan_as_file(&e, "padded.exe", &padded),
    ] {
        assert_trimmed(&r);
        assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
        assert!(ids(&r).contains(&SIG_SIGNER_BLOCKLIST), "{:?}", r.signals);
        assert!(r.reasons.contains(&SIG_SIGNER_BLOCKLIST.to_owned()));
        assert_unknown(&r);
    }

    let zip = tk::zip(&[("inner/padded.exe", &padded)]);
    let r = scan(&e, "bundle.zip", &zip);
    assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.children);
    let member = &r.children[0];
    assert_trimmed(member);
    assert!(ids(member).contains(&SIG_SIGNER_BLOCKLIST));

    // The same padded image without a list entry is not Malicious (the trim adds PE-BLOAT).
    let r = scan(
        &padding_engine(SignerList::new(), None),
        "padded.exe",
        &padded,
    );
    assert_ne!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
}

/// The same with a `pua` signer: Suspicious through SIG-SIGNER-PUA on the padded object, and
/// the D-66 flag keeps a clean-hash hit from making it Known.
#[test]
fn pua_signer_with_certificate_table_padding_is_flagged() {
    let spec = SignerSpec::default();
    let (_, padded) = cert_padded(&spec);
    let mut clean = HashDb::new();
    clean.insert(sha256(&padded), "padded copy listed as clean");
    let e = padding_engine(
        signer_list(&[("SL-P", "pua", &spec.thumbprint_hex())]),
        None,
    )
    .with_clean_hashdb(clean.clone());
    for r in [
        scan(&e, "adware.exe", &padded),
        scan_as_file(&e, "adware.exe", &padded),
    ] {
        assert_trimmed(&r);
        assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.signals);
        assert!(ids(&r).contains(&SIG_SIGNER_PUA), "{:?}", r.signals);
        assert_unknown(&r);
    }
    // Control: without the entry the clean-hash hit makes the padded copy Known.
    let e = padding_engine(SignerList::new(), None).with_clean_hashdb(clean);
    let r = scan(&e, "adware.exe", &padded);
    assert_eq!(r.reputation_basis, Some(ReputationBasis::CleanHash));
}

/// OS seam: the signature carries no certificate (the pure path has no thumbprint), the OS
/// names the listed signer — the padded file is checked through its handle as well, in memory
/// and on the large-file path.
#[test]
fn os_verified_listed_signer_of_a_padded_file_is_found() {
    let spec = SignerSpec {
        include_certificate: false,
        ..SignerSpec::default()
    };
    let (_, padded) = cert_padded(&spec);
    for (category, expected, id) in [
        (
            "revoked-malicious",
            Verdict::Malicious,
            SIG_SIGNER_BLOCKLIST,
        ),
        ("pua", Verdict::Suspicious, SIG_SIGNER_PUA),
    ] {
        let list = signer_list(&[("SL-X", category, &spec.thumbprint_hex())]);
        let provider = Arc::new(Fixed(Ok(Some(os_signed(&spec.thumbprint_hex(), None)))));
        let pure = scan(&padding_engine(list.clone(), None), "padded.exe", &padded);
        assert!(!ids(&pure).contains(&id), "no thumbprint on the pure path");
        for max in [None, Some(128 * 1024)] {
            let e = padding_engine(list.clone(), max).with_trust_provider(provider.clone());
            let r = scan_as_file(&e, "padded.exe", &padded);
            assert_trimmed(&r);
            assert_eq!(r.verdict, expected, "{category} {max:?}: {:?}", r.signals);
            assert!(ids(&r).contains(&id), "{:?}", r.signals);
            assert!(
                !ids(&r)
                    .iter()
                    .any(|i| *i == SIG_VALID || *i == SIG_VALID_MICROSOFT)
            );
            assert_unknown(&r);
        }
    }
    // Control: an OS-verified signer that is not listed makes the padded file Known.
    let provider = Arc::new(Fixed(Ok(Some(os_signed(&spec.thumbprint_hex(), None)))));
    let e = padding_engine(SignerList::new(), Some(128 * 1024)).with_trust_provider(provider);
    let r = scan_as_file(&e, "padded.exe", &padded);
    assert_trimmed(&r);
    assert_eq!(r.reputation_basis, Some(ReputationBasis::OsSignature));
}

/// Large-file path (file larger than `max_file_size`, read backwards and trimmed without
/// holding it in memory): the pure signature check reads the certificate table by offset.
#[test]
fn padded_file_larger_than_the_size_limit_keeps_its_signer() {
    let spec = SignerSpec::default();
    let (_, padded) = cert_padded(&spec);
    let list = signer_list(&[("SL-B", "revoked-malicious", &spec.thumbprint_hex())]);
    let max = 128 * 1024;
    assert!(padded.len() as u64 > max);
    let r = scan_as_file(&padding_engine(list, Some(max)), "big.exe", &padded);
    assert_trimmed(&r);
    assert_eq!(r.hashed_bytes, None, "the whole file was hashed");
    assert_eq!(r.verdict, Verdict::Malicious, "{:?}", r.signals);
    assert!(ids(&r).contains(&SIG_SIGNER_BLOCKLIST));
    assert!(r.status.is_complete(), "{:?}", r.status);

    // PUA on the same path.
    let list = signer_list(&[("SL-P", "pua", &spec.thumbprint_hex())]);
    let r = scan_as_file(&padding_engine(list, Some(max)), "big.exe", &padded);
    assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.signals);
    assert!(ids(&r).contains(&SIG_SIGNER_PUA));
}

/// Classic overlay padding **after** a signed image (outside the certificate table): the
/// signature no longer binds the padded file (pure: SIG-HASH-MISMATCH, the listed signer only
/// claimed), but the `<trimmed>` content is the originally signed image, where it binds again
/// and the block list decides. Documented outcome (D-88).
#[test]
fn padding_after_the_certificate_table_is_decided_on_the_trimmed_image() {
    let spec = SignerSpec::default();
    let unsigned = testpe::minimal_pe_low_entropy(Bits::Pe64);
    let (signed, _) = testpe::sign_image(Bits::Pe64, &unsigned, std::slice::from_ref(&spec));
    // 0xFF: the table ends in zero alignment bytes a zero run would swallow.
    let mut padded = signed.clone();
    padded.resize(signed.len() + PAD, 0xFF);
    let list = signer_list(&[("SL-B", "revoked-malicious", &spec.thumbprint_hex())]);
    for max in [None, Some(128 * 1024)] {
        let e = padding_engine(list.clone(), max);
        let r = scan_as_file(&e, "overlay.exe", &padded);
        assert_trimmed(&r);
        assert_eq!(r.verdict, Verdict::Malicious, "{max:?}: {:?}", r.signals);
        assert!(ids(&r).contains(&SIG_HASH_MISMATCH), "{:?}", r.signals);
        assert!(ids(&r).contains(&SIG_SIGNER_BLOCKLIST_CLAIMED));
        assert!(!ids(&r).contains(&SIG_SIGNER_BLOCKLIST));
        let trimmed = &r.children[0];
        assert_eq!(trimmed.sha256, to_hex(&sha256(&signed)));
        assert!(
            ids(trimmed).contains(&SIG_SIGNER_BLOCKLIST),
            "{:?}",
            trimmed.signals
        );
        assert_eq!(trimmed.verdict, Verdict::Malicious);
    }
}
