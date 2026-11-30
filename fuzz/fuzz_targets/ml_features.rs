// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the EMBER2024 v3 feature extractor (`av_ml::features`, Phase 7 WP A, D-123).
//! Arbitrary bytes -> raw features (the pefile-semantics PE reader, the signify-semantics
//! Authenticode reader, strings, histograms) -> vector; the same bytes are also tried as a
//! raw-feature JSON record (the training input path).
//! Invariants: no panic; extraction succeeds for every non-empty input within the default
//! budget; the vector always has `DIM` entries, all finite for extracted features; extracted
//! raw features survive a JSON round trip unchanged (same vector bits).
#![no_main]

use av_core::{Budget, ScanLimits};
use av_ml::features::{DIM, FeatureError, RawFeatures, extract, vectorize};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let budget = Budget::new(ScanLimits::default());
    match extract(data, &budget) {
        Ok(raw) => {
            let v = vectorize(&raw);
            assert_eq!(v.len(), DIM);
            assert!(v.iter().all(|x| x.is_finite()), "non-finite feature value");
            let json = serde_json::to_string(&raw).expect("raw features serialise");
            let back: RawFeatures = serde_json::from_str(&json).expect("raw features parse back");
            let w = vectorize(&back);
            assert!(
                v.iter().zip(&w).all(|(a, b)| a.to_bits() == b.to_bits()),
                "JSON round trip changed the vector"
            );
        }
        Err(FeatureError::Empty) => assert!(data.is_empty()),
        Err(e) => panic!("extraction failed: {e}"),
    }
    if let Ok(raw) = serde_json::from_slice::<RawFeatures>(data) {
        assert_eq!(vectorize(&raw).len(), DIM);
    }
});
