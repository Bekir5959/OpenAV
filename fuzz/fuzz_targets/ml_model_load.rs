// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the model file loader and the tree evaluator (`av_ml::model`, `av_ml::eval`,
//! Phase 7 WP C, D-124).
//! Arbitrary bytes -> `Model::load`; if they load, a few feature vectors (all zero, all NaN,
//! all `f32::MAX`, all −∞, and one derived from the input) are evaluated.
//! Invariants: no panic; a loaded model re-encodes to the identical bytes (the format is
//! canonical); every evaluation succeeds with a finite margin and a probability in [0, 1].
#![no_main]

use av_ml::features::DIM;
use av_ml::model::Model;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(model) = Model::load(data) else {
        return;
    };
    let (bytes, _) = model.to_parts().encode().expect("a loaded model re-encodes");
    assert_eq!(bytes, data, "re-encoding changed the file");
    let derived: Vec<f32> = (0..DIM)
        .map(|i| {
            let b = data.get(i % data.len().max(1)).copied().unwrap_or(0);
            f32::from(b) - 128.0
        })
        .collect();
    for v in [
        vec![0.0f32; DIM],
        vec![f32::NAN; DIM],
        vec![f32::MAX; DIM],
        vec![f32::NEG_INFINITY; DIM],
        derived,
    ] {
        let p = model.predict(&v).expect("evaluation of a loaded model");
        assert!(p.margin.is_finite(), "non-finite margin");
        assert!(
            (0.0..=1.0).contains(&p.probability),
            "probability out of range"
        );
    }
});
