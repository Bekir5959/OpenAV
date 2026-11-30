// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the boot baseline format of `av-boot` (Phase 8 WP F, D-155) must never panic
//! on arbitrary bytes.
//!
//! `decode_unverified` parses the body without the tag (the path the authenticated loader takes
//! after a successful tag check); `load` must reject everything not produced with its key.
//! Invariants: whatever decodes re-encodes and loads back identically with a key; whatever
//! authenticates also decodes to the same baseline.
#![no_main]

use av_boot::baseline::{Baseline, decode_unverified};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    let key = Zeroizing::new([0x5A_u8; 32]);
    if let Ok(b) = Baseline::load(data, &key) {
        // Only an encoding made with this key authenticates; it also decodes without the tag.
        assert_eq!(decode_unverified(data).expect("authentic input decodes"), b);
    }
    if let Ok(b) = decode_unverified(data) {
        let enc = b.encode(&key).expect("a decoded baseline re-encodes");
        let back = Baseline::load(&enc, &key).expect("own encoding authenticates");
        assert_eq!(back, b);
    }
});
