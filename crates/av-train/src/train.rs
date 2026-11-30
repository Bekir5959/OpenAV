// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Training, export, cross-check and evaluation (D-125..D-128).
//!
//! * [`fit`] trains one `perpetual` booster (log loss) on a [`TrainMatrix`].
//! * [`export_model`] converts it into the `av_ml::model` format (validated by the loader).
//! * [`evaluate_archive`] streams an EMBER2024 archive, vectorizes every Win32/Win64 line with
//!   `av_ml::features::vectorize`, evaluates every model with **both** `perpetual`'s own
//!   prediction and `av_ml::eval`, and counts margins that differ in any bit.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use av_ml::features::{DIM, vectorize};
use av_ml::model::Model;
use perpetual::constraints::{Constraint, ConstraintMap};
use perpetual::objective::Objective;
use perpetual::{Matrix, PerpetualBooster};
use serde::Serialize;

use crate::dataset::TrainMatrix;
use crate::export::export;
use crate::jsonl::{Line, LineReader, parse_meta, parse_record};
use crate::pool::FILE_TYPES;
use crate::sample::sample_ident;

/// Trainer parameters.
#[derive(Debug, Clone)]
pub struct FitConfig {
    /// perpetual's `budget`.
    pub budget: f32,
    /// perpetual's seed.
    pub seed: u64,
    /// Worker threads.
    pub threads: usize,
    /// perpetual's memory limit in GB (histogram arena sizing).
    pub memory_limit_gb: f32,
    /// Hard limit on boosting rounds.
    pub iteration_limit: Option<usize>,
    /// Training time limit in seconds.
    pub timeout_s: Option<f32>,
    /// Constrain every column to be monotonically increasing.
    pub monotone: bool,
    /// Log every N iterations (0 = off).
    pub log_iterations: usize,
}

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Trains a log-loss booster on `m`.
///
/// # Errors
/// perpetual's configuration or training errors.
pub fn fit(m: &TrainMatrix, cfg: &FitConfig) -> io::Result<PerpetualBooster> {
    let constraints: Option<ConstraintMap> = cfg
        .monotone
        .then(|| (0..m.cols).map(|j| (j, Constraint::Positive)).collect());
    let mut booster = PerpetualBooster::default()
        .set_objective(Objective::LogLoss)
        .set_budget(cfg.budget)
        .set_num_threads(Some(cfg.threads.max(1)))
        .set_seed(cfg.seed)
        .set_memory_limit(Some(cfg.memory_limit_gb))
        .set_monotone_constraints(constraints)
        .set_iteration_limit(cfg.iteration_limit)
        .set_timeout(cfg.timeout_s)
        .set_log_iterations(cfg.log_iterations);
    let matrix = Matrix::new(&m.data, m.rows, m.cols);
    booster.fit(&matrix, &m.y, None, None).map_err(io_err)?;
    Ok(booster)
}

/// Exports `booster` (trained on `columns`, or on all features) and loads the result.
///
/// # Errors
/// Export or model-format errors.
pub fn export_model(
    booster: &PerpetualBooster,
    columns: Option<&[usize]>,
    metadata: BTreeMap<String, String>,
) -> io::Result<(Vec<u8>, Model)> {
    export(booster, columns, metadata)
        .map_err(io_err)?
        .encode()
        .map_err(io_err)
}

/// A model evaluated by `av_ml::eval` and, when the trainer's booster is given, by the trainer
/// too (the cross-check, D-128).
pub struct Evaluated<'a> {
    /// The trainer's booster (`None`: an exported model alone, as `calibrate` evaluates it; no
    /// cross-check).
    pub booster: Option<&'a PerpetualBooster>,
    /// Global feature index of each trainer column (`None` = all features).
    pub columns: Option<&'a [usize]>,
    /// The exported model.
    pub model: &'a Model,
}

impl std::fmt::Debug for Evaluated<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Evaluated")
            .field(
                "trees",
                &self.booster.map(|b| b.get_prediction_trees().len()),
            )
            .field("columns", &self.columns.map(<[usize]>::len))
            .field("model", &self.model)
            .finish()
    }
}

/// One evaluated line.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Scored {
    /// Label (0/1).
    pub label: u8,
    /// Index into [`FILE_TYPES`].
    pub file_type: u8,
    /// Week id.
    pub week: u16,
    /// `av_ml::eval` margin per model.
    pub margins: Vec<f64>,
}

/// Cross-check counters of one evaluation.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CrossCheck {
    /// Margins compared (rows × models).
    pub compared: u64,
    /// Margins whose bits differ.
    pub mismatches: u64,
    /// Largest absolute difference.
    pub max_abs_diff: f64,
}

/// Result of [`evaluate_archive`].
#[derive(Debug, Default)]
pub struct Evaluation {
    /// Scored lines (Win32/Win64 with a 0/1 label).
    pub rows: Vec<Scored>,
    /// Lines read.
    pub lines: u64,
    /// Sample identity of each row (parallel to `rows`; empty when not tracked).
    pub idents: Vec<[u8; 32]>,
    /// Lines skipped (other types, unlabeled, malformed, too long).
    pub skipped: u64,
    /// Repeated samples (same `sha256` as an earlier line; not scored again).
    pub duplicates: u64,
    /// Cross-check counters.
    pub check: CrossCheck,
}

const CHUNK: usize = 2048;

fn score_chunk(
    vectors: &[Vec<f32>],
    metas: &[(u8, u8, u16, [u8; 32])],
    models: &[Evaluated<'_>],
    out: &mut Evaluation,
) -> io::Result<()> {
    let n = vectors.len();
    let mut ours: Vec<Vec<f64>> = vec![Vec::with_capacity(models.len()); n];
    for m in models {
        let theirs = m.booster.map(|b| {
            let cols: Vec<usize> = m
                .columns
                .map_or_else(|| (0..DIM).collect(), <[usize]>::to_vec);
            let mut data = vec![0.0f64; n.saturating_mul(cols.len())];
            for (r, v) in vectors.iter().enumerate() {
                for (j, &c) in cols.iter().enumerate() {
                    if let Some(cell) = data.get_mut(j.saturating_mul(n).saturating_add(r)) {
                        *cell = f64::from(v.get(c).copied().unwrap_or(0.0));
                    }
                }
            }
            b.predict(&Matrix::new(&data, n, cols.len()), false)
        });
        for (r, v) in vectors.iter().enumerate() {
            let mine = m.model.margin(v).map_err(io_err)?;
            if let Some(theirs) = &theirs {
                let t = theirs.get(r).copied().unwrap_or(f64::NAN);
                out.check.compared = out.check.compared.saturating_add(1);
                if mine.to_bits() != t.to_bits() {
                    out.check.mismatches = out.check.mismatches.saturating_add(1);
                    let d = (mine - t).abs();
                    if d.is_nan() || d > out.check.max_abs_diff {
                        out.check.max_abs_diff = d;
                    }
                }
            }
            if let Some(o) = ours.get_mut(r) {
                o.push(mine);
            }
        }
    }
    for ((label, file_type, week, ident), margins) in metas.iter().copied().zip(ours) {
        out.idents.push(ident);
        out.rows.push(Scored {
            label,
            file_type,
            week,
            margins,
        });
    }
    Ok(())
}

/// Evaluates every Win32/Win64 line of a stream (each sample once: EMBER2024 lists most samples
/// twice, see `sample::process_lines`).
///
/// # Errors
/// I/O errors and evaluation invariant failures.
pub fn evaluate_lines<R: io::BufRead>(
    reader: R,
    models: &[Evaluated<'_>],
    out: &mut Evaluation,
) -> io::Result<()> {
    let mut lines = LineReader::new(reader);
    let mut vectors: Vec<Vec<f32>> = Vec::with_capacity(CHUNK);
    let mut metas: Vec<(u8, u8, u16, [u8; 32])> = Vec::with_capacity(CHUNK);
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    while let Some(line) = lines.next_line()? {
        out.lines = out.lines.saturating_add(1);
        let Line::Data(line) = line else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let Ok(meta) = parse_meta(line) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let ty = meta
            .file_type
            .as_deref()
            .and_then(|t| FILE_TYPES.iter().position(|x| *x == t))
            .and_then(|t| u8::try_from(t).ok());
        let (Some(ty), Some(label)) = (ty, meta.binary_label()) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let ident = sample_ident(meta.sha256.as_deref().map_or(line, str::as_bytes));
        if !seen.insert(ident) {
            out.duplicates = out.duplicates.saturating_add(1);
            continue;
        }
        let Ok(raw) = parse_record(line) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        vectors.push(vectorize(&raw));
        metas.push((label, ty, meta.week().unwrap_or(u16::MAX), ident));
        if vectors.len() == CHUNK {
            score_chunk(&vectors, &metas, models, out)?;
            vectors.clear();
            metas.clear();
        }
    }
    if !vectors.is_empty() {
        score_chunk(&vectors, &metas, models, out)?;
    }
    Ok(())
}

/// Evaluates every Win32/Win64 line of an EMBER2024 archive, members in parallel and merged in
/// member order.
///
/// # Errors
/// I/O, archive and evaluation errors.
pub fn evaluate_archive(
    path: &Path,
    models: &[Evaluated<'_>],
    threads: usize,
) -> io::Result<Evaluation> {
    let archive = zip::ZipArchive::new(BufReader::new(File::open(path)?)).map_err(io_err)?;
    let mut names = Vec::new();
    for name in archive.file_names() {
        let name = name.map_err(io_err)?;
        if name.ends_with(".jsonl") {
            names.push(name.into_owned());
        }
    }
    drop(archive);
    names.sort();
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::sync_channel::<(usize, io::Result<Evaluation>)>(threads.max(1));
    let mut total = Evaluation::default();
    std::thread::scope(|s| -> io::Result<()> {
        for _ in 0..threads.max(1) {
            let tx = tx.clone();
            let (next, names) = (&next, &names);
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(name) = names.get(i) else {
                        break;
                    };
                    let r = (|| {
                        let mut a = zip::ZipArchive::new(BufReader::new(File::open(path)?))
                            .map_err(io_err)?;
                        let member = a.by_name(name).map_err(io_err)?;
                        let mut ev = Evaluation::default();
                        evaluate_lines(BufReader::with_capacity(1 << 20, member), models, &mut ev)?;
                        Ok(ev)
                    })();
                    if tx.send((i, r)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pending: BTreeMap<usize, Evaluation> = BTreeMap::new();
        let mut want = 0usize;
        let mut failure = None;
        let mut global: HashSet<[u8; 32]> = HashSet::new();
        for (i, r) in rx {
            match r {
                Ok(ev) => {
                    pending.insert(i, ev);
                }
                Err(e) => {
                    failure.get_or_insert(e);
                    next.store(names.len(), Ordering::Relaxed);
                }
            }
            while let Some(ev) = pending.remove(&want) {
                total.lines = total.lines.saturating_add(ev.lines);
                total.skipped = total.skipped.saturating_add(ev.skipped);
                total.check.compared = total.check.compared.saturating_add(ev.check.compared);
                total.check.mismatches = total.check.mismatches.saturating_add(ev.check.mismatches);
                if ev.check.max_abs_diff.is_nan()
                    || ev.check.max_abs_diff > total.check.max_abs_diff
                {
                    total.check.max_abs_diff = ev.check.max_abs_diff;
                }
                total.duplicates = total.duplicates.saturating_add(ev.duplicates);
                for (row, ident) in ev.rows.into_iter().zip(ev.idents) {
                    if global.insert(ident) {
                        total.rows.push(row);
                        total.idents.push(ident);
                    } else {
                        total.duplicates = total.duplicates.saturating_add(1);
                    }
                }
                want = want.saturating_add(1);
                eprintln!(
                    "[evaluate] {} member {want}/{}: {} rows scored",
                    path.display(),
                    names.len(),
                    total.rows.len()
                );
            }
        }
        failure.map_or(Ok(()), Err)
    })?;
    Ok(total)
}
