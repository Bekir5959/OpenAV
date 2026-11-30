// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: update manifest, signature verification, update state and keyset parsers
//! (Phase 9 WP B, D-163..D-165).
//!
//! 1. Arbitrary bytes as a manifest file: never a panic; anything that parses re-encodes to the
//!    same bytes (canonical format) and is never accepted by the verifier (no valid signature
//!    from the trusted key can appear in random input).
//! 2. Arbitrary bytes as a MAC'd state file and as keyset TOML: never a panic.
//! 3. A manifest built from the input and signed with the trusted key: it parses, verifies at
//!    its issue time, and any changed byte makes verification fail.
#![no_main]

use av_tlog::LogKey;
use av_update::keyset::Keyset;
use av_update::manifest::{Artefact, ArtefactKind, Manifest, SignedManifest};
use av_update::release::sign_manifest;
use av_update::state::UpdateState;
use av_update::verify::{MAX_VALIDITY_SECS, Policy, verify_manifest};
use ed25519_dalek::SigningKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sk = SigningKey::from_bytes(&[0x24; 32]);
    let trusted = Keyset::new(0, 1, &[sk.verifying_key().to_bytes()]).unwrap();
    let policy = Policy {
        channel: "stable".into(),
        now: 1_000_000,
    };

    if let Ok(p) = SignedManifest::parse(data) {
        assert_eq!(p.encode().unwrap(), data, "manifest format must be canonical");
        assert!(verify_manifest(data, &trusted, None, &policy).is_err());
    }
    let key = LogKey::from_bytes([0x11; 32]);
    let _ = UpdateState::parse(data, &key);
    let _ = Keyset::from_toml(&String::from_utf8_lossy(data), true);

    // Structured: a manifest derived from the input.
    if data.len() < 4 {
        return;
    }
    let lifetime = i64::from(u16::from_le_bytes([data[0], data[1]])) * 60 + 1;
    let mut artefacts = Vec::new();
    for (i, chunk) in data[4..].chunks(9).take(8).enumerate() {
        let kind = if i == 0 {
            ArtefactKind::Yara
        } else {
            ArtefactKind::ALL[usize::from(chunk[0]) % 6]
        };
        let mut name: String = chunk
            .iter()
            .map(|b| char::from(b'a' + b % 26))
            .collect();
        name.push_str(&format!("{i}.yar"));
        let mut sha256 = [0u8; 32];
        sha256[..chunk.len()].copy_from_slice(chunk);
        artefacts.push(Artefact {
            kind,
            name,
            length: u64::from(chunk[0]),
            sha256,
        });
    }
    let m = Manifest {
        channel: "stable".into(),
        counter: u64::from(data[2]) + 1,
        issued_at: policy.now,
        expires_at: policy.now + lifetime,
        next_keyset: None,
        artefacts,
    };
    let Ok(file) = sign_manifest(&m, &[&sk]) else {
        return;
    };
    assert_eq!(SignedManifest::parse(&file).unwrap().manifest, m);
    let verdict = verify_manifest(&file, &trusted, None, &policy);
    if lifetime <= MAX_VALIDITY_SECS {
        verdict.expect("a correctly signed manifest inside its window must verify");
    } else {
        assert!(verdict.is_err());
    }
    let pos = usize::from(data[3]) * 97 % file.len();
    let mut tampered = file.clone();
    tampered[pos] ^= 1 | data[3];
    assert!(
        verify_manifest(&tampered, &trusted, None, &policy).is_err(),
        "a changed byte at {pos} was accepted"
    );
});
