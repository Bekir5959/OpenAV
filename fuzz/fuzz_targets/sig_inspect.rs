// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_sig::inspect_embedded` must never panic or abort on hostile PE images and
//! certificate tables, must only report a digest match for an input that has a signature, and
//! `av_sig::to_signals` must only emit `SIG-` signals and never a Benign one without an OS result.
#![no_main]

use av_core::{Direction, SignalSource};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let info = av_sig::inspect_embedded(data);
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
});
