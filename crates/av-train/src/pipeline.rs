// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The `train` command: stage-2 selection, both models, export, cross-check, evaluation and the
//! JSON report (D-125..D-128).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use av_ml::features::DIM;
use av_ml::model::Model;
use perpetual::PerpetualBooster;
use perpetual::booster::config::BoosterIO;
use serde::Serialize;

use crate::dataset::{load_matrix, load_vectors, select};
use crate::metrics::{OperatingPoint, at_fpr, detection_rate, roc_auc};
use crate::monotone::monotone_features;
use crate::pool::{FILE_TYPES, PoolSummary, read_summary};
use crate::train::{
    CrossCheck, Evaluated, Evaluation, FitConfig, Scored, evaluate_archive, export_model, fit,
};

/// The trainer version recorded in models and reports (the exact pin in `Cargo.toml`).
pub const PERPETUAL_VERSION: &str = "2.5.0";
/// FPR targets of the report.
pub const TARGET_FPRS: [f64; 3] = [0.01, 0.001, 0.0001];

/// Parameters of the `train` command.
#[derive(Debug, Clone)]
pub struct TrainConfig {
    /// Stage-1 pools.
    pub pools: Vec<PathBuf>,
    /// Rows of the stratified training sample.
    pub rows: u64,
    /// Rows of the validation sample (disjoint from training, from the same pools).
    pub validation_rows: u64,
    /// Trainer parameters (the `monotone` flag is set per model).
    pub fit: FitConfig,
    /// Directory for the model files.
    pub out_dir: PathBuf,
    /// Directory for trainer JSON dumps and the report (git-ignored `data/`).
    pub work_dir: PathBuf,
    /// Model file name prefix (`<prefix>-main.oavm`, `<prefix>-monotone.oavm`).
    pub prefix: String,
    /// Test archives (thresholds are chosen on their union).
    pub test: Vec<PathBuf>,
    /// Challenge archive (malicious only).
    pub challenge: Option<PathBuf>,
}

/// One trained model in the report.
#[derive(Debug, Clone, Serialize)]
pub struct ModelReport {
    /// `main` or `monotone`.
    pub name: String,
    /// Model file path.
    pub file: String,
    /// SHA-256 of the model file.
    pub sha256: String,
    /// Model file size.
    pub bytes: usize,
    /// Trees.
    pub trees: usize,
    /// Nodes.
    pub nodes: usize,
    /// Deepest tree.
    pub max_depth: usize,
    /// Features the model may use.
    pub features: usize,
    /// Base score.
    pub base_score: f64,
    /// Training wall time in seconds.
    pub train_seconds: f64,
}

/// Metrics of one model on one data set.
#[derive(Debug, Clone, Serialize)]
pub struct ModelMetrics {
    /// Model name.
    pub name: String,
    /// ROC AUC over all rows.
    pub auc: Option<f64>,
    /// ROC AUC per file type.
    pub auc_by_type: BTreeMap<String, Option<f64>>,
    /// Operating points at [`TARGET_FPRS`].
    pub points: Vec<OperatingPoint>,
}

/// Evaluation of one data set.
#[derive(Debug, Clone, Serialize)]
pub struct DataReport {
    /// Archives.
    pub archives: Vec<String>,
    /// Lines read.
    pub lines: u64,
    /// Repeated samples skipped (EMBER2024 lists most samples twice).
    pub duplicates: u64,
    /// Rows scored, per file type and label (`"<type>/<label>"`).
    pub rows: BTreeMap<String, u64>,
    /// Trainer vs `av_ml::eval`.
    pub cross_check: CrossCheck,
    /// Seconds for streaming, vectorizing and scoring.
    pub seconds: f64,
}

/// Challenge results: detection rate at each test threshold.
#[derive(Debug, Clone, Serialize)]
pub struct ChallengeReport {
    /// The data set.
    pub data: DataReport,
    /// Per model: (target FPR, test threshold, detection rate).
    pub detection: BTreeMap<String, Vec<(f64, f64, f64)>>,
}

/// The whole report.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Trainer version.
    pub perpetual: String,
    /// Stage-1 summaries.
    pub pools: Vec<PoolSummary>,
    /// Requested rows.
    pub rows_requested: u64,
    /// Selected rows per file type and label.
    pub rows_selected: BTreeMap<String, u64>,
    /// Stratum shortfall (training, validation).
    pub shortfall: (u64, u64),
    /// Validation rows used.
    pub validation_rows: u64,
    /// Validation metrics per model (parameter choice; the test set is not used for it).
    pub validation_metrics: Vec<ModelMetrics>,
    /// Trainer parameters.
    pub budget: f32,
    /// Trainer seed.
    pub seed: u64,
    /// Threads.
    pub threads: usize,
    /// Memory limit (GB).
    pub memory_limit_gb: f32,
    /// Iteration limit.
    pub iteration_limit: Option<usize>,
    /// Timeout (s).
    pub timeout_s: Option<f32>,
    /// Models.
    pub models: Vec<ModelReport>,
    /// Test evaluation.
    pub test: Option<DataReport>,
    /// Test metrics per model.
    pub test_metrics: Vec<ModelMetrics>,
    /// Challenge evaluation.
    pub challenge: Option<ChallengeReport>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn type_label_counts(rows: impl Iterator<Item = (u8, u8)>) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for (ty, label) in rows {
        let k = format!(
            "{}/{label}",
            FILE_TYPES.get(usize::from(ty)).copied().unwrap_or("?")
        );
        let e = m.entry(k).or_insert(0u64);
        *e = e.saturating_add(1);
    }
    m
}

fn evaluate_all(
    paths: &[PathBuf],
    models: &[Evaluated<'_>],
    threads: usize,
) -> io::Result<(Evaluation, DataReport)> {
    let start = Instant::now();
    let mut all = Evaluation::default();
    for p in paths {
        let ev = evaluate_archive(p, models, threads)?;
        all.lines = all.lines.saturating_add(ev.lines);
        all.skipped = all.skipped.saturating_add(ev.skipped);
        all.duplicates = all.duplicates.saturating_add(ev.duplicates);
        all.check.compared = all.check.compared.saturating_add(ev.check.compared);
        all.check.mismatches = all.check.mismatches.saturating_add(ev.check.mismatches);
        if ev.check.max_abs_diff.is_nan() || ev.check.max_abs_diff > all.check.max_abs_diff {
            all.check.max_abs_diff = ev.check.max_abs_diff;
        }
        all.rows.extend(ev.rows);
    }
    let report = DataReport {
        archives: paths
            .iter()
            .map(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect(),
        lines: all.lines,
        duplicates: all.duplicates,
        rows: type_label_counts(all.rows.iter().map(|r| (r.file_type, r.label))),
        cross_check: all.check.clone(),
        seconds: start.elapsed().as_secs_f64(),
    };
    Ok((all, report))
}

fn metrics(ev: &Evaluation, names: &[String]) -> Vec<ModelMetrics> {
    let labels: Vec<u8> = ev.rows.iter().map(|r| r.label).collect();
    names
        .iter()
        .enumerate()
        .map(|(mi, name)| {
            let scores: Vec<f64> = ev
                .rows
                .iter()
                .map(|r| r.margins.get(mi).copied().unwrap_or(f64::NAN))
                .collect();
            let mut auc_by_type = BTreeMap::new();
            for (ti, ty) in FILE_TYPES.iter().enumerate() {
                let (s, l): (Vec<f64>, Vec<u8>) = ev
                    .rows
                    .iter()
                    .zip(&scores)
                    .filter(|(r, _)| usize::from(r.file_type) == ti)
                    .map(|(r, s)| (*s, r.label))
                    .unzip();
                auc_by_type.insert((*ty).to_owned(), roc_auc(&s, &l));
            }
            ModelMetrics {
                name: name.clone(),
                auc: roc_auc(&scores, &labels),
                auc_by_type,
                points: TARGET_FPRS
                    .iter()
                    .filter_map(|&f| at_fpr(&scores, &labels, f))
                    .collect(),
            }
        })
        .collect()
}

fn write_model(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, bytes)
}

/// Runs the `train` command and writes `<work_dir>/<prefix>-report.json`.
///
/// # Errors
/// I/O, training, export and evaluation errors; a cross-check mismatch.
pub fn run_train(cfg: &TrainConfig) -> io::Result<Report> {
    let pools = cfg
        .pools
        .iter()
        .map(|p| read_summary(p))
        .collect::<io::Result<Vec<_>>>()?;
    let sel = select(&cfg.pools, cfg.rows, cfg.validation_rows)?;
    eprintln!(
        "[train] selected {} training and {} validation rows (shortfall {:?})",
        sel.rows.len(),
        sel.validation.len(),
        sel.shortfall
    );
    let mut type_label = BTreeMap::new();
    {
        let mut readers = Vec::new();
        for p in &cfg.pools {
            readers.push(crate::pool::PoolReader::open(p)?.metas()?);
        }
        for s in &sel.rows {
            if let Some(m) = readers
                .get(s.pool)
                .and_then(|v| v.get(usize::try_from(s.row).unwrap_or(usize::MAX)))
            {
                let k = format!(
                    "{}/{}",
                    FILE_TYPES
                        .get(usize::from(m.file_type))
                        .copied()
                        .unwrap_or("?"),
                    m.label
                );
                let e = type_label.entry(k).or_insert(0u64);
                *e = e.saturating_add(1);
            }
        }
    }
    let sources: Vec<String> = pools
        .iter()
        .map(|p| format!("{} ({} lines, {} pooled)", p.input, p.lines, p.kept))
        .collect();
    let training_data = format!(
        "EMBER2024 (Hugging Face joyce8/EMBER2024, Apache-2.0) {}; stratified sample (file type x week x label, proportional) of {} rows from stage-1 pools (seed {}, rate {} ppm)",
        sources.join(", "),
        sel.rows.len(),
        pools.first().map_or(0, |p| p.seed),
        pools.first().map_or(0, |p| p.rate_ppm),
    );

    let mono_cols = monotone_features();
    let all_cols: Vec<usize> = (0..DIM).collect();
    let mut boosters: Vec<(String, PerpetualBooster, Option<Vec<usize>>)> = Vec::new();
    let mut model_reports = Vec::new();
    let mut models: Vec<Model> = Vec::new();
    for (name, monotone) in [("main", false), ("monotone", true)] {
        let cols: &[usize] = if monotone { &mono_cols } else { &all_cols };
        let m = load_matrix(&sel, cols)?;
        eprintln!("[train] {name}: matrix {} x {} loaded", m.rows, m.cols);
        let fc = FitConfig {
            monotone,
            ..cfg.fit.clone()
        };
        let start = Instant::now();
        let booster = fit(&m, &fc)?;
        let secs = start.elapsed().as_secs_f64();
        drop(m);
        eprintln!(
            "[train] {name}: {} trees in {secs:.0} s",
            booster.get_prediction_trees().len()
        );
        let columns = monotone.then(|| mono_cols.clone());
        let feature_set = if monotone {
            format!(
                "monotone-v1: {} features (general.size, string counts, section counts, overlay size, imports), all constrained increasing",
                mono_cols.len()
            )
        } else {
            format!("all {DIM} features, unconstrained")
        };
        let metadata = BTreeMap::from([
            ("name".to_owned(), name.to_owned()),
            ("feature_set".to_owned(), feature_set),
            ("training_data".to_owned(), training_data.clone()),
            (
                "training_run".to_owned(),
                format!(
                    "perpetual {PERPETUAL_VERSION} LogLoss, budget {}, seed {}, max_bin 256, missing NaN, binary splits; {} trees",
                    fc.budget,
                    fc.seed,
                    booster.get_prediction_trees().len()
                ),
            ),
        ]);
        let (bytes, model) = export_model(&booster, columns.as_deref(), metadata)?;
        let file = cfg.out_dir.join(format!("{}-{name}.oavm", cfg.prefix));
        write_model(&file, &bytes)?;
        booster
            .save_booster(
                cfg.work_dir
                    .join(format!("{}-{name}.perpetual.json", cfg.prefix)),
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        model_reports.push(ModelReport {
            name: name.to_owned(),
            file: file.display().to_string(),
            sha256: hex(&model.sha256()),
            bytes: bytes.len(),
            trees: model.tree_count(),
            nodes: model.node_count(),
            max_depth: model.max_depth(),
            features: cols.len(),
            base_score: model.base_score(),
            train_seconds: secs,
        });
        boosters.push((name.to_owned(), booster, columns));
        models.push(model);
    }

    let evaluated: Vec<Evaluated<'_>> = boosters
        .iter()
        .zip(&models)
        .map(|((_, b, c), m)| Evaluated {
            booster: Some(b),
            columns: c.as_deref(),
            model: m,
        })
        .collect();
    let names: Vec<String> = boosters.iter().map(|(n, _, _)| n.clone()).collect();
    let mut report = Report {
        perpetual: PERPETUAL_VERSION.to_owned(),
        pools,
        rows_requested: cfg.rows,
        rows_selected: type_label,
        shortfall: sel.shortfall,
        validation_rows: sel.validation.len() as u64,
        validation_metrics: Vec::new(),
        budget: cfg.fit.budget,
        seed: cfg.fit.seed,
        threads: cfg.fit.threads,
        memory_limit_gb: cfg.fit.memory_limit_gb,
        iteration_limit: cfg.fit.iteration_limit,
        timeout_s: cfg.fit.timeout_s,
        models: model_reports,
        test: None,
        test_metrics: Vec::new(),
        challenge: None,
    };
    if !sel.validation.is_empty() {
        let vectors = load_vectors(&sel, &sel.validation)?;
        let mut ev = Evaluation::default();
        for (v, s) in vectors.iter().zip(&sel.validation) {
            let margins = models
                .iter()
                .map(|m| m.margin(v))
                .collect::<Result<Vec<f64>, _>>()
                .map_err(|e| io::Error::other(e.to_string()))?;
            ev.rows.push(Scored {
                label: s.label,
                file_type: s.file_type,
                week: s.week,
                margins,
            });
        }
        report.validation_metrics = metrics(&ev, &names);
        eprintln!(
            "[train] validation: {}",
            report
                .validation_metrics
                .iter()
                .map(|m| format!(
                    "{} AUC {:.5} TPR@1e-3 {:.4}",
                    m.name,
                    m.auc.unwrap_or(f64::NAN),
                    m.points.get(1).map_or(f64::NAN, |p| p.tpr)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !cfg.test.is_empty() {
        let (ev, data) = evaluate_all(&cfg.test, &evaluated, cfg.fit.threads)?;
        eprintln!(
            "[train] test cross-check: {} margins compared, {} differ (max |diff| {})",
            data.cross_check.compared, data.cross_check.mismatches, data.cross_check.max_abs_diff
        );
        report.test_metrics = metrics(&ev, &names);
        report.test = Some(data);
    }
    if let Some(ch) = &cfg.challenge {
        let (ev, data) = evaluate_all(std::slice::from_ref(ch), &evaluated, cfg.fit.threads)?;
        eprintln!(
            "[train] challenge cross-check: {} margins compared, {} differ",
            data.cross_check.compared, data.cross_check.mismatches
        );
        let mut detection = BTreeMap::new();
        for (mi, name) in names.iter().enumerate() {
            let scores: Vec<f64> = ev
                .rows
                .iter()
                .map(|r| r.margins.get(mi).copied().unwrap_or(f64::NAN))
                .collect();
            let points = report
                .test_metrics
                .get(mi)
                .map(|m| {
                    m.points
                        .iter()
                        .map(|p| {
                            (
                                p.target_fpr,
                                p.threshold,
                                detection_rate(&scores, p.threshold),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            detection.insert(name.clone(), points);
        }
        report.challenge = Some(ChallengeReport { data, detection });
    }
    let json = serde_json::to_vec_pretty(&report).map_err(|e| io::Error::other(e.to_string()))?;
    std::fs::write(
        cfg.work_dir.join(format!("{}-report.json", cfg.prefix)),
        json,
    )?;
    let mismatches = report
        .test
        .as_ref()
        .map_or(0, |d| d.cross_check.mismatches)
        .saturating_add(
            report
                .challenge
                .as_ref()
                .map_or(0, |c| c.data.cross_check.mismatches),
        );
    if mismatches > 0 {
        return Err(io::Error::other(format!(
            "cross-check failed: {mismatches} margins differ between perpetual and av_ml::eval"
        )));
    }
    Ok(report)
}
