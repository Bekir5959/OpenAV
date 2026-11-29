// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_sig::inspect_embedded` must never panic or abort on hostile PE images and
//! certificate tables, must only report a digest match for an input that has a signature, and
//! `av_sig::to_signals` must only emit `SIG-` signals and never a Benign one without an OS result.
//!
//! Signer lists (D-64): every `cert_sha256` is 64 lower-case hex characters or absent; with a
//! list built from the input's own thumbprints (every category), the pure path never yields
//! `SIG-SIGNER-TRUSTED`, a Benign signal or a reputation, and it yields a Malicious signal only
//! for a `revoked-malicious` thumbprint carried by a signature whose own digest matches (an
//! ambiguous signer's thumbprints, L-2 / D-92, are listed too but never bound).
//!
//! D-88: `inspect_embedded_reader` over the same bytes gives exactly the same result.
#![no_main]

use av_core::{Direction, SignalSource};
use av_sig::{SIG_SIGNER_BLOCKLIST, SIG_SIGNER_TRUSTED, SignerList};
use libfuzzer_sys::fuzz_target;

const CATEGORIES: [&str; 3] = ["trusted", "pua", "revoked-malicious"];

fuzz_target!(|data: &[u8]| {
    let info = av_sig::inspect_embedded(data);
    // D-88: the reader path (headers, certificate table entries by offset, chunked digest pass)
    // agrees exactly with the memory path for every image within its head size.
    let mut cursor = std::io::Cursor::new(data);
    let streamed = av_sig::inspect_embedded_reader(&mut cursor, data.len() as u64, &mut || Ok(()));
    if data.len() <= av_sig::READER_HEAD_BYTES {
        assert_eq!(streamed, info, "reader and memory paths differ");
    }
    assert_eq!(info.incomplete, None, "the memory path never stops early");
    if info.digest_match.is_some() {
        assert!(info.present, "digest checked without a signature");
        assert!(
            info.digest_alg.is_some(),
            "digest checked without an algorithm"
        );
    }
    if !info.present {
        assert!(info.signers.is_empty() && info.digest_alg.is_none());
    }
    if let Some(error) = &info.parse_error {
        assert!(!error.is_empty() && !error.chars().any(char::is_control));
    }
    for signer in &info.signers {
        for text in [&signer.subject, &signer.issuer, &signer.serial_hex] {
            assert!(
                !text.chars().any(char::is_control),
                "unsanitized signer text"
            );
        }
        for t in signer
            .cert_sha256
            .iter()
            .chain(&signer.ambiguous_cert_sha256)
        {
            assert!(
                t.len() == 64 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "bad thumbprint {t:?}"
            );
        }
        // L-2 (D-92): an ambiguous signer has no single thumbprint, and never just one.
        if !signer.ambiguous_cert_sha256.is_empty() {
            assert!(signer.cert_sha256.is_none());
            assert!(signer.ambiguous_cert_sha256.len() >= 2);
        }
        // The combined result is consistent with the per-signature results.
        if signer.digest_match == Some(false) {
            assert_eq!(info.digest_match, Some(false));
        }
    }
    if info.digest_match == Some(true) {
        assert!(info.signers.iter().any(|s| s.digest_match == Some(true)));
    }
    for s in av_sig::to_signals(&info, None) {
        assert!(s.id.starts_with("SIG-"), "unexpected signal id {}", s.id);
        assert_eq!(s.source, SignalSource::Signature);
        assert_ne!(
            s.direction,
            Direction::Benign,
            "Benign without an OS verdict"
        );
    }

    // A list of the input's own (distinct) thumbprints, one category each, in turn.
    let mut thumbprints: Vec<&str> = Vec::new();
    for t in info.signers.iter().flat_map(|s| {
        s.cert_sha256
            .iter()
            .chain(&s.ambiguous_cert_sha256)
            .map(String::as_str)
    }) {
        if !thumbprints.contains(&t) {
            thumbprints.push(t);
        }
    }
    let mut text = String::from("schema = 1\n");
    for (i, t) in thumbprints.iter().enumerate() {
        text.push_str(&format!(
            "[[signer]]\nid = \"F{i}\"\ncategory = \"{}\"\nsha256 = \"{t}\"\nreason = \"fuzz\"\n",
            CATEGORIES[i % CATEGORIES.len()]
        ));
    }
    let list = SignerList::parse(&text).expect("the fuzz list is valid");
    let revoked_bound = |thumbprint: &str| {
        list.lookup_hex(thumbprint)
            .is_some_and(|e| e.category == av_sig::SignerCategory::RevokedMalicious)
            && info.signers.iter().any(|s| {
                s.cert_sha256.as_deref() == Some(thumbprint) && s.digest_match == Some(true)
            })
    };
    let out = av_sig::signature_signals(&info, None, &list);
    assert_eq!(out.reputation_basis, None, "reputation from the pure path");
    assert_eq!(out.signer.trusted, None);
    for s in &out.signals {
        assert!(s.id.starts_with("SIG-"), "unexpected signal id {}", s.id);
        assert_ne!(s.id, SIG_SIGNER_TRUSTED, "trusted from the pure path");
        assert_ne!(
            s.direction,
            Direction::Benign,
            "Benign without an OS verdict"
        );
        if s.direction == Direction::Malicious || s.source == SignalSource::SignerList {
            assert_eq!(s.id, SIG_SIGNER_BLOCKLIST);
            assert!(
                thumbprints
                    .iter()
                    .any(|t| revoked_bound(t) && s.reason.contains(t)),
                "Malicious without a bound revoked-malicious thumbprint: {}",
                s.reason
            );
        }
    }
    for hit in &out.signer.hits {
        assert!(thumbprints.contains(&hit.sha256.as_str()));
        assert!(!hit.exempt, "no trustworthy time on the pure path");
    }
    // D-66: with an OS-verified primary signer (the first thumbprint, listed as `trusted`), any
    // `pua` / `revoked-malicious` entry on any signature (every later thumbprint) cancels the
    // trust: no reputation, no SIG-SIGNER-TRUSTED, no Benign signal. Without one the OS
    // signature makes the object known.
    if let Some(primary) = thumbprints.first() {
        let os = av_sig::OsTrust::Signed {
            signer: None,
            catalog: false,
            microsoft_root: true,
            thumbprint_sha256: Some((*primary).to_owned()),
            timestamp_unix: None,
        };
        let out = av_sig::signature_signals(&info, Some(&os), &list);
        let flagged = thumbprints.len() > 1;
        assert_eq!(out.signer.flagged, flagged);
        if flagged {
            assert_eq!(out.reputation_basis, None, "flagged signer but known");
            assert_eq!(out.signer.trusted, None);
            for s in &out.signals {
                assert_ne!(s.id, SIG_SIGNER_TRUSTED, "trusted despite a flagged signer");
                assert_ne!(
                    s.direction,
                    Direction::Benign,
                    "benign despite a flagged signer"
                );
            }
        } else {
            assert_eq!(
                out.reputation_basis,
                Some(av_core::ReputationBasis::TrustedSigner)
            );
        }
    }
    // Without a list the signer layer adds nothing.
    assert!(
        av_sig::signer_signals(&info, None, &SignerList::new())
            .signals
            .is_empty()
    );
});
