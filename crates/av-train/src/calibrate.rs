// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The `calibrate` command (Phase 7 WP D, D-131): the margin thresholds of the engine's `Ml`
//! signals, chosen on the EMBER2024 test split for target false-positive rates.
//!
//! Both exported model files are evaluated with `av_ml::eval` alone (no trainer, no
//! cross-check) on every de-duplicated Win32/Win64 test sample, exactly as `train` evaluates them.
//! Thresholds are chosen with [`crate::metrics::at_fpr`] (the smallest margin that flags at most
//! `floor(target · benign)` benign samples, so ties never exceed the target):
//!
//! * `ML-MALWARE-HIGH`: main margin `>=` the main threshold at `high_main_fpr` **and** monotone
//!   margin `>=` the monotone threshold at `high_monotone_fpr` (the padding-proof second
//!   opinion must agree, D-127);
//! * `ML-MALWARE-MEDIUM`: main margin `>=` the main threshold at `medium_main_fpr`, when HIGH
//!   does not apply.
//!
//! The report gives each band's false positives, FPR and TPR on the test split (overall and per
//! file type), the detection rate on the challenge set, the trade-off of other monotone
//! agreement targets and margin quantiles of both classes. The thresholds are printed with full
//! `f64` precision (`{:?}`) for `av_scan::ml`, where they are pinned by tests. Choosing on the
//! test split means the test FPRs of the bands hold by construction; the out-of-sample check is
//! the System32 calibration run (D-45).

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

use av_ml::model::Model;
use serde::Serialize;

use crate::metrics::{OperatingPoint, at_fpr};
use crate::pipeline::TARGET_FPRS;
use crate::pool::FILE_TYPES;
use crate::train::{Evaluated, Evaluation, Scored, evaluate_archive};

/// Parameters of the `calibrate` command.
#[derive(Debug, Clone)]
pub struct CalibrateConfig {
    /// The main model file.
    pub main: PathBuf,
    /// The monotone model file.
    pub monotone: PathBuf,
    /// Test archives (thresholds are chosen on them).
    pub test: Vec<PathBuf>,
    /// Challenge archive (detection rates only).
    pub challenge: Option<PathBuf>,
    /// Target FPR of the main model for `ML-MALWARE-HIGH`.
    pub high_main_fpr: f64,
    /// Target FPR of the monotone model for `ML-MALWARE-HIGH`.
    pub high_monotone_fpr: f64,
    /// Target FPR of the main model for `ML-MALWARE-MEDIUM`.
    pub medium_main_fpr: f64,
    /// Worker threads.
    pub threads: usize,
    /// Where the JSON report goes.
    pub report: PathBuf,
}

/// The chosen thresholds (margins, `>=` flags).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Thresholds {
    /// Main model, `ML-MALWARE-HIGH`.
    pub high_main: f64,
    /// Monotone model, `ML-MALWARE-HIGH`.
    pub high_monotone: f64,
    /// Main model, `ML-MALWARE-MEDIUM`.
    pub medium_main: f64,
}

/// Counts of one band on one labelled set.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BandCounts {
    /// Benign samples in the band.
    pub false_positives: u64,
    /// Benign samples.
    pub benign: u64,
    /// `false_positives / benign`.
    pub fpr: f64,
    /// Malicious samples in the band.
    pub true_positives: u64,
    /// Malicious samples.
    pub malicious: u64,
    /// `true_positives / malicious`.
    pub tpr: f64,
}

/// One monotone agreement target and what `ML-MALWARE-HIGH` would give with it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Agreement {
    /// Target FPR of the monotone model (`None`: no agreement required).
    pub monotone_fpr: Option<f64>,
    /// Its threshold.
    pub monotone_threshold: f64,
    /// HIGH on the test split with this agreement.
    pub test: BandCounts,
    /// HIGH detection rate on the challenge set.
    pub challenge: Option<f64>,
}

/// Margin quantiles of one class.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Quantiles {
    /// Samples.
    pub count: u64,
    /// (quantile, margin), nearest rank.
    pub quantiles: Vec<(f64, f64)>,
    /// Largest margin.
    pub max: f64,
}

/// The `calibrate` report.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CalibrationReport {
    /// File name and SHA-256 of the main and the monotone model.
    pub models: Vec<(String, String)>,
    /// Test archives, lines, duplicates.
    pub test_archives: Vec<String>,
    /// Lines read from the test archives.
    pub test_lines: u64,
    /// The targets.
    pub targets: BTreeMap<String, f64>,
    /// The chosen thresholds.
    pub thresholds: Thresholds,
    /// Operating points of each model alone on the test split (`main`, `monotone`).
    pub points: BTreeMap<String, Vec<OperatingPoint>>,
    /// HIGH on the test split, overall and per file type.
    pub high: BTreeMap<String, BandCounts>,
    /// MEDIUM (main at the medium threshold, not HIGH) on the test split.
    pub medium: BTreeMap<String, BandCounts>,
    /// HIGH or MEDIUM on the test split.
    pub any: BTreeMap<String, BandCounts>,
    /// Detection rates on the challenge set: `high`, `medium`, `any`.
    pub challenge: BTreeMap<String, f64>,
    /// Challenge samples scored.
    pub challenge_samples: u64,
    /// HIGH with other monotone agreement targets (main threshold fixed).
    pub agreement: Vec<Agreement>,
    /// Margin quantiles per model and class (`main/benign`, …).
    pub quantiles: BTreeMap<String, Quantiles>,
    /// Wall time of the whole run.
    pub seconds: f64,
}

/// The band of one sample under `t`: 2 = HIGH, 1 = MEDIUM, 0 = none.
#[must_use]
pub fn band(main: f64, monotone: f64, t: &Thresholds) -> u8 {
    if main >= t.high_main && monotone >= t.high_monotone {
        2
    } else if main >= t.medium_main {
        1
    } else {
        0
    }
}

fn ratio(n: u64, d: u64) -> f64 {
    if d == 0 { 0.0 } else { n as f64 / d as f64 }
}

fn counts(rows: &[&Scored], flagged: &dyn Fn(&Scored) -> bool) -> BandCounts {
    let (mut fp, mut b, mut tp, mut m) = (0u64, 0u64, 0u64, 0u64);
    for r in rows {
        let f = flagged(r);
        if r.label == 1 {
            m = m.saturating_add(1);
            tp = tp.saturating_add(u64::from(f));
        } else {
            b = b.saturating_add(1);
            fp = fp.saturating_add(u64::from(f));
        }
    }
    BandCounts {
        false_positives: fp,
        benign: b,
        fpr: ratio(fp, b),
        true_positives: tp,
        malicious: m,
        tpr: ratio(tp, m),
    }
}

fn by_type(rows: &[Scored], flagged: &dyn Fn(&Scored) -> bool) -> BTreeMap<String, BandCounts> {
    let mut out = BTreeMap::new();
    out.insert(
        "all".to_owned(),
        counts(&rows.iter().collect::<Vec<_>>(), flagged),
    );
    for (ti, ty) in FILE_TYPES.iter().enumerate() {
        let subset: Vec<&Scored> = rows
            .iter()
            .filter(|r| usize::from(r.file_type) == ti)
            .collect();
        out.insert((*ty).to_owned(), counts(&subset, flagged));
    }
    out
}

fn margin(r: &Scored, model: usize) -> f64 {
    r.margins.get(model).copied().unwrap_or(f64::NAN)
}

/// Nearest-rank quantiles of `values` (sorted in place).
#[must_use]
pub fn quantiles(values: &mut [f64], qs: &[f64]) -> Quantiles {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    let at = |q: f64| {
        // q is in [0, 1], so the rank is in 0..=n (no truncation, no sign).
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let rank = (q * n as f64).ceil() as usize;
        values
            .get(rank.clamp(1, n.max(1)).saturating_sub(1))
            .copied()
            .unwrap_or(f64::NAN)
    };
    Quantiles {
        count: n as u64,
        quantiles: qs.iter().map(|&q| (q, at(q))).collect(),
        max: values.last().copied().unwrap_or(f64::NAN),
    }
}

fn threshold(rows: &[Scored], model: usize, target: f64) -> io::Result<OperatingPoint> {
    let scores: Vec<f64> = rows.iter().map(|r| margin(r, model)).collect();
    let labels: Vec<u8> = rows.iter().map(|r| r.label).collect();
    at_fpr(&scores, &labels, target)
        .ok_or_else(|| io::Error::other("the test split lacks benign or malicious samples"))
}

fn evaluate(paths: &[PathBuf], models: &[Evaluated<'_>], threads: usize) -> io::Result<Evaluation> {
    let mut all = Evaluation::default();
    for p in paths {
        let ev = evaluate_archive(p, models, threads)?;
        all.lines = all.lines.saturating_add(ev.lines);
        all.duplicates = all.duplicates.saturating_add(ev.duplicates);
        all.rows.extend(ev.rows);
    }
    Ok(all)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load(path: &PathBuf) -> io::Result<Model> {
    let bytes = std::fs::read(path)?;
    Model::load(&bytes).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
}

/// Runs the `calibrate` command and writes the JSON report.
///
/// # Errors
/// Unreadable or invalid model files, I/O and archive errors, a test split without both classes.
pub fn run_calibrate(cfg: &CalibrateConfig) -> io::Result<CalibrationReport> {
    let start = Instant::now();
    let main = load(&cfg.main)?;
    let monotone = load(&cfg.monotone)?;
    let models = [
        Evaluated {
            booster: None,
            columns: None,
            model: &main,
        },
        Evaluated {
            booster: None,
            columns: None,
            model: &monotone,
        },
    ];
    let test = evaluate(&cfg.test, &models, cfg.threads)?;
    let rows = &test.rows;
    let t = Thresholds {
        high_main: threshold(rows, 0, cfg.high_main_fpr)?.threshold,
        high_monotone: threshold(rows, 1, cfg.high_monotone_fpr)?.threshold,
        medium_main: threshold(rows, 0, cfg.medium_main_fpr)?.threshold,
    };
    let challenge = match &cfg.challenge {
        Some(p) => Some(evaluate(std::slice::from_ref(p), &models, cfg.threads)?),
        None => None,
    };
    let challenge_rate = |flagged: &dyn Fn(&Scored) -> bool| {
        challenge.as_ref().map(|c| {
            ratio(
                c.rows.iter().filter(|r| flagged(r)).count() as u64,
                c.rows.len() as u64,
            )
        })
    };
    let high = |r: &Scored| band(margin(r, 0), margin(r, 1), &t) == 2;
    let medium = |r: &Scored| band(margin(r, 0), margin(r, 1), &t) == 1;
    let any = |r: &Scored| band(margin(r, 0), margin(r, 1), &t) > 0;
    let mut challenge_rates = BTreeMap::new();
    for (name, f) in [
        ("high", &high as &dyn Fn(&Scored) -> bool),
        ("medium", &medium),
        ("any", &any),
    ] {
        if let Some(rate) = challenge_rate(f) {
            challenge_rates.insert(name.to_owned(), rate);
        }
    }
    let mut agreement = Vec::new();
    for target in [None, Some(0.1), Some(0.05), Some(0.01), Some(0.001)] {
        let mono = match target {
            Some(f) => threshold(rows, 1, f)?.threshold,
            None => f64::NEG_INFINITY,
        };
        let flagged = |r: &Scored| margin(r, 0) >= t.high_main && margin(r, 1) >= mono;
        agreement.push(Agreement {
            monotone_fpr: target,
            monotone_threshold: mono,
            test: counts(&rows.iter().collect::<Vec<_>>(), &flagged),
            challenge: challenge_rate(&flagged),
        });
    }
    let mut points = BTreeMap::new();
    let mut quantile_map = BTreeMap::new();
    let qs = [0.5, 0.9, 0.99, 0.999, 0.9999];
    for (mi, name) in ["main", "monotone"].iter().enumerate() {
        let mut list = Vec::new();
        for &f in &TARGET_FPRS {
            list.push(threshold(rows, mi, f)?);
        }
        points.insert((*name).to_owned(), list);
        for (label, class) in [(0u8, "benign"), (1, "malicious")] {
            let mut v: Vec<f64> = rows
                .iter()
                .filter(|r| r.label == label)
                .map(|r| margin(r, mi))
                .collect();
            quantile_map.insert(format!("{name}/{class}"), quantiles(&mut v, &qs));
        }
    }
    let name_of = |p: &PathBuf| {
        p.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let report = CalibrationReport {
        models: vec![
            (name_of(&cfg.main), hex(&main.sha256())),
            (name_of(&cfg.monotone), hex(&monotone.sha256())),
        ],
        test_archives: cfg.test.iter().map(name_of).collect(),
        test_lines: test.lines,
        targets: BTreeMap::from([
            ("high_main_fpr".to_owned(), cfg.high_main_fpr),
            ("high_monotone_fpr".to_owned(), cfg.high_monotone_fpr),
            ("medium_main_fpr".to_owned(), cfg.medium_main_fpr),
        ]),
        thresholds: t,
        points,
        high: by_type(rows, &high),
        medium: by_type(rows, &medium),
        any: by_type(rows, &any),
        challenge: challenge_rates,
        challenge_samples: challenge.as_ref().map_or(0, |c| c.rows.len() as u64),
        agreement,
        quantiles: quantile_map,
        seconds: start.elapsed().as_secs_f64(),
    };
    let json = serde_json::to_vec_pretty(&report).map_err(|e| io::Error::other(e.to_string()))?;
    std::fs::write(&cfg.report, json)?;
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn row(label: u8, main: f64, mono: f64) -> Scored {
        Scored {
            label,
            file_type: 0,
            week: 0,
            margins: vec![main, mono],
        }
    }

    #[test]
    fn bands_need_both_models_for_high() {
        let t = Thresholds {
            high_main: 4.0,
            high_monotone: 1.5,
            medium_main: 2.5,
        };
        assert_eq!(band(4.0, 1.5, &t), 2);
        assert_eq!(band(9.0, 1.4, &t), 1, "monotone disagrees: MEDIUM only");
        assert_eq!(band(2.5, 9.0, &t), 1);
        assert_eq!(band(2.4, 9.0, &t), 0);
        assert_eq!(band(f64::NAN, 9.0, &t), 0);
    }

    #[test]
    fn counts_split_classes_and_types() {
        let rows = vec![
            row(0, 5.0, 2.0),
            row(0, 1.0, 0.0),
            row(1, 5.0, 2.0),
            row(1, 3.0, 0.0),
        ];
        let t = Thresholds {
            high_main: 4.0,
            high_monotone: 1.5,
            medium_main: 2.5,
        };
        let high = by_type(&rows, &|r| band(r.margins[0], r.margins[1], &t) == 2);
        let all = high["all"];
        assert_eq!((all.false_positives, all.benign), (1, 2));
        assert_eq!((all.true_positives, all.malicious), (1, 2));
        assert_eq!(all.fpr, 0.5);
        assert_eq!(high[FILE_TYPES[0]], all);
        assert_eq!(high[FILE_TYPES[1]].benign, 0);
    }

    #[test]
    fn nearest_rank_quantiles() {
        let mut v = vec![4.0, 1.0, 3.0, 2.0];
        let q = quantiles(&mut v, &[0.5, 0.75, 1.0]);
        assert_eq!(q.count, 4);
        assert_eq!(q.quantiles, vec![(0.5, 2.0), (0.75, 3.0), (1.0, 4.0)]);
        assert_eq!(q.max, 4.0);
        assert!(quantiles(&mut [], &[0.5]).max.is_nan());
    }
}
