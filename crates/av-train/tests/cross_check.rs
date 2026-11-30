// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Cross-check (D-128): a model trained by `perpetual` and exported into the `av_ml::model`
//! format gives bit-identical margins in `av_ml::eval` and in the trainer's own prediction, for
//! the main model (all features, with missing values) and the monotone model (column subset,
//! increasing constraints). Synthetic data, so it runs in every `cargo test`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]

use std::collections::BTreeMap;

use av_ml::features::DIM;
use av_ml::model::Model;
use av_train::dataset::TrainMatrix;
use av_train::monotone::monotone_features;
use av_train::train::{FitConfig, export_model, fit};
use perpetual::{Matrix, PerpetualBooster};

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }
}

/// Rows of 2,568 features. perpetual samples about 2 % of the columns per tree when there are
/// few rows per column, so the signal is spread over every third column (noisy copies of a latent
/// score, scaled to look like counts, sizes or fractions); a few named columns carry extra signal
/// (some inside the monotone set, some outside), one column has NaN in 10 % of the rows.
fn synthetic(n: usize, seed: u64) -> (Vec<Vec<f32>>, Vec<f64>) {
    let mut rng = Rng(seed);
    let mut rows = Vec::with_capacity(n);
    let mut y = Vec::with_capacity(n);
    for _ in 0..n {
        let z = rng.unit();
        let mut v = vec![0.0f32; DIM];
        for c in (0..DIM).step_by(3) {
            let scale = [1.0f32, 1000.0, 0.01][c % 9 / 3];
            v[c] = (z + (rng.unit() - 0.5) * 0.8) * scale;
        }
        let size = rng.unit() * 1.0e6; // general.size (monotone set)
        let import = if rng.unit() < 0.4 { 1.0 } else { 0.0 }; // an imports column (monotone set)
        let entropy = rng.unit() * 8.0; // general.entropy (not in the monotone set)
        v[0] = size;
        v[994 + 300] = import;
        v[1] = entropy;
        v[2480 + 5] = if rng.unit() < 0.1 {
            f32::NAN
        } else {
            rng.unit()
        };
        let score = 4.0 * f64::from(z) + f64::from(size) / 1.0e6 + f64::from(import)
            - f64::from(entropy) / 8.0
            - 2.5
            + (f64::from(rng.unit()) - 0.5) * 0.5;
        y.push(if score > 0.0 { 1.0 } else { 0.0 });
        rows.push(v);
    }
    (rows, y)
}

fn matrix(rows: &[Vec<f32>], y: &[f64], cols: &[usize]) -> TrainMatrix {
    let n = rows.len();
    let mut data = vec![0.0f64; n * cols.len()];
    for (r, v) in rows.iter().enumerate() {
        for (j, &c) in cols.iter().enumerate() {
            data[j * n + r] = f64::from(v[c]);
        }
    }
    TrainMatrix {
        data,
        rows: n,
        cols: cols.len(),
        y: y.to_vec(),
    }
}

fn meta(name: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("name".to_owned(), name.to_owned()),
        (
            "training_data".to_owned(),
            "synthetic cross-check data".to_owned(),
        ),
        ("training_run".to_owned(), "cross_check test".to_owned()),
    ])
}

fn config(monotone: bool) -> FitConfig {
    FitConfig {
        budget: 1.0,
        seed: 7,
        threads: 2,
        memory_limit_gb: 1.0,
        iteration_limit: Some(60),
        timeout_s: None,
        monotone,
        log_iterations: 0,
    }
}

/// Asserts bit-identical margins on every row; returns them.
fn assert_identical(
    booster: &PerpetualBooster,
    model: &Model,
    rows: &[Vec<f32>],
    cols: &[usize],
) -> Vec<f64> {
    let m = matrix(rows, &vec![0.0; rows.len()], cols);
    let theirs = booster.predict(&Matrix::new(&m.data, m.rows, m.cols), false);
    let proba = booster.predict_proba(&Matrix::new(&m.data, m.rows, m.cols), false, false);
    let mut out = Vec::new();
    for (r, v) in rows.iter().enumerate() {
        let p = model.predict(v).unwrap();
        assert_eq!(
            p.margin.to_bits(),
            theirs[r].to_bits(),
            "row {r}: av_ml::eval {} vs perpetual {}",
            p.margin,
            theirs[r]
        );
        assert_eq!(
            p.probability.to_bits(),
            proba[r].to_bits(),
            "row {r} probability"
        );
        out.push(p.margin);
    }
    out
}

#[test]
fn main_model_margins_are_bit_identical() {
    let (train, y) = synthetic(5000, 1);
    let (test, _) = synthetic(500, 2);
    let all: Vec<usize> = (0..DIM).collect();
    let booster = fit(&matrix(&train, &y, &all), &config(false)).unwrap();
    assert!(
        booster.get_prediction_trees().len() > 5,
        "trained {} trees",
        booster.get_prediction_trees().len()
    );
    let (bytes, model) = export_model(&booster, None, meta("main")).unwrap();
    assert_eq!(Model::load(&bytes).unwrap(), model);
    assert_eq!(model.base_score().to_bits(), booster.base_score.to_bits());
    assert_eq!(model.tree_count(), booster.get_prediction_trees().len());
    assert_identical(&booster, &model, &train, &all);
    let margins = assert_identical(&booster, &model, &test, &all);
    // The model learned the signal (sanity, not a quality bar).
    let (_, ty) = synthetic(500, 2);
    let correct = margins
        .iter()
        .zip(&ty)
        .filter(|(m, l)| (**m > 0.0) == (**l > 0.5))
        .count();
    assert!(correct > 400, "{correct} of 500");
}

#[test]
fn monotone_model_margins_are_bit_identical_and_monotone() {
    let (train, y) = synthetic(5000, 3);
    let (test, _) = synthetic(300, 4);
    let cols = monotone_features();
    let booster = fit(&matrix(&train, &y, &cols), &config(true)).unwrap();
    assert!(
        booster.get_prediction_trees().len() > 5,
        "trained {} trees",
        booster.get_prediction_trees().len()
    );
    let (_, model) = export_model(&booster, Some(&cols), meta("monotone")).unwrap();
    assert_identical(&booster, &model, &train, &cols);
    assert_identical(&booster, &model, &test, &cols);
    // Raising a monotone feature never lowers the margin; features outside the set are ignored.
    for v in test.iter().take(100) {
        let base = model.margin(v).unwrap();
        for (c, delta) in [
            (0usize, 2.0e5f32),
            (519, 100.0),
            (994 + 300, 1.0),
            (994 + 3, 0.5),
        ] {
            let mut w = v.clone();
            w[c] += delta;
            assert!(model.margin(&w).unwrap() >= base, "feature {c}");
        }
        let mut w = v.clone();
        w[1] = 0.0;
        w[7 + 201] = 1.0e3;
        assert_eq!(model.margin(&w).unwrap().to_bits(), base.to_bits());
    }
}

#[test]
fn export_rejects_a_bad_column_map() {
    let (train, y) = synthetic(300, 5);
    let cols = monotone_features();
    let booster = fit(&matrix(&train, &y, &cols), &config(true)).unwrap();
    // Trained on a subset but exported as if on all features: splits would land on the wrong
    // features; the exporter cannot know, but an index beyond DIM is caught.
    assert!(export_model(&booster, Some(&[DIM]), meta("bad")).is_err());
}
