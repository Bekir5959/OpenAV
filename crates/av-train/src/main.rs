// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ML training pipeline (development tool): streams EMBER2024 JSONL, vectorizes, trains GBDT models, exports them into the av-ml model format and reports metrics. Not shipped with the agent.
//!
//! Platform-independent. Three commands: `sample` streams one archive into a pool (stage 1,
//! D-126); `train` draws the stratified sample from the pools, trains the main and the monotone
//! model, exports both, cross-checks them against the trainer and evaluates them (stage 2);
//! `calibrate` chooses the margin thresholds of the engine's `Ml` signals on the test split
//! (Phase 7 WP D, D-131).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use av_train::calibrate::{CalibrateConfig, run_calibrate};
use av_train::pipeline::{TrainConfig, run_train};
use av_train::sample::{SampleConfig, run as run_sample};
use av_train::train::FitConfig;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "av-train",
    about = "OpenAV static-ML training pipeline (development tool)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Stage 1: stream one EMBER2024 archive, count strata, keep a seeded Bernoulli sample.
    Sample {
        /// EMBER2024 zip archive (e.g. data/Win32_train.zip).
        #[arg(long)]
        input: PathBuf,
        /// Pool file to write (its summary goes to <pool>.json).
        #[arg(long)]
        output: PathBuf,
        /// Kept fraction in parts per million.
        #[arg(long, default_value_t = 100_000)]
        rate_ppm: u32,
        /// Seed of the sampling keys.
        #[arg(long, default_value_t = 2024)]
        seed: u64,
        /// Worker threads.
        #[arg(long, default_value_t = 4)]
        threads: usize,
    },
    /// Stage 2: stratified sample, train the main and the monotone model, export, evaluate.
    Train {
        /// Stage-1 pools (repeat).
        #[arg(long = "pool", required = true)]
        pools: Vec<PathBuf>,
        /// Rows of the stratified training sample.
        #[arg(long)]
        rows: u64,
        /// Rows of the validation sample (disjoint, same pools; for choosing parameters).
        #[arg(long, default_value_t = 50_000)]
        validation_rows: u64,
        /// perpetual budget.
        #[arg(long, default_value_t = 1.0)]
        budget: f32,
        /// perpetual seed.
        #[arg(long, default_value_t = 2024)]
        seed: u64,
        /// Worker threads.
        #[arg(long, default_value_t = 4)]
        threads: usize,
        /// perpetual memory limit in GB (histogram arena; the training matrix comes on top).
        #[arg(long, default_value_t = 4.0)]
        memory_limit_gb: f32,
        /// Hard limit on boosting rounds.
        #[arg(long)]
        iteration_limit: Option<usize>,
        /// Training time limit per model in seconds.
        #[arg(long)]
        timeout_s: Option<f32>,
        /// Test archives (repeat).
        #[arg(long = "test")]
        test: Vec<PathBuf>,
        /// Challenge archive.
        #[arg(long)]
        challenge: Option<PathBuf>,
        /// Directory for the model files.
        #[arg(long, default_value = "models")]
        out_dir: PathBuf,
        /// Directory for trainer dumps and the report.
        #[arg(long, default_value = "data")]
        work_dir: PathBuf,
        /// Model file name prefix.
        #[arg(long, default_value = "openav-static")]
        prefix: String,
        /// Log trainer progress every N iterations (0 = off).
        #[arg(long, default_value_t = 10)]
        log_iterations: usize,
    },
    /// Choose the margin thresholds of the engine's `Ml` signals on the test split (D-131).
    Calibrate {
        /// Main model file.
        #[arg(long, default_value = "models/openav-static-v1-main.oavm")]
        main: PathBuf,
        /// Monotone model file.
        #[arg(long, default_value = "models/openav-static-v1-monotone.oavm")]
        monotone: PathBuf,
        /// Test archives (repeat).
        #[arg(long = "test", required = true)]
        test: Vec<PathBuf>,
        /// Challenge archive.
        #[arg(long)]
        challenge: Option<PathBuf>,
        /// Target FPR of the main model for ML-MALWARE-HIGH.
        #[arg(long, default_value_t = 0.0001)]
        high_main_fpr: f64,
        /// Target FPR of the monotone model for ML-MALWARE-HIGH (agreement).
        #[arg(long, default_value_t = 0.01)]
        high_monotone_fpr: f64,
        /// Target FPR of the main model for ML-MALWARE-MEDIUM.
        #[arg(long, default_value_t = 0.001)]
        medium_main_fpr: f64,
        /// Worker threads.
        #[arg(long, default_value_t = 4)]
        threads: usize,
        /// JSON report to write.
        #[arg(long, default_value = "data/openav-static-v1-calibration.json")]
        report: PathBuf,
    },
}

/// Prints the trainer's `log` messages with the elapsed time.
struct StderrLogger {
    start: Instant,
}

impl log::Log for StderrLogger {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        m.level() <= log::Level::Info
    }

    fn log(&self, r: &log::Record<'_>) {
        if self.enabled(r.metadata()) {
            eprintln!(
                "[{:>7.1}s] {}: {}",
                self.start.elapsed().as_secs_f64(),
                r.target(),
                r.args()
            );
        }
    }

    fn flush(&self) {}
}

fn main() -> ExitCode {
    let logger = Box::leak(Box::new(StderrLogger {
        start: Instant::now(),
    }));
    if log::set_logger(logger).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Sample {
            input,
            output,
            rate_ppm,
            seed,
            threads,
        } => run_sample(&SampleConfig {
            input,
            output,
            rate_ppm,
            seed,
            threads,
        })
        .map(|s| {
            println!(
                "{}: {} lines, {} samples, {} kept, {} duplicates, {} unlabeled, {} other types, {} without week, {} too long, {} malformed",
                s.input,
                s.lines,
                s.population.values().sum::<u64>(),
                s.kept,
                s.duplicates,
                s.unlabeled,
                s.other_type,
                s.no_week,
                s.too_long,
                s.malformed
            );
        }),
        Command::Train {
            pools,
            rows,
            validation_rows,
            budget,
            seed,
            threads,
            memory_limit_gb,
            iteration_limit,
            timeout_s,
            test,
            challenge,
            out_dir,
            work_dir,
            prefix,
            log_iterations,
        } => run_train(&TrainConfig {
            pools,
            rows,
            validation_rows,
            fit: FitConfig {
                budget,
                seed,
                threads,
                memory_limit_gb,
                iteration_limit,
                timeout_s,
                monotone: false,
                log_iterations,
            },
            out_dir,
            work_dir,
            prefix,
            test,
            challenge,
        })
        .and_then(|r| {
            serde_json::to_string_pretty(&r.test_metrics)
                .map(|s| println!("{s}"))
                .map_err(|e| std::io::Error::other(e.to_string()))
        }),
        Command::Calibrate {
            main,
            monotone,
            test,
            challenge,
            high_main_fpr,
            high_monotone_fpr,
            medium_main_fpr,
            threads,
            report,
        } => run_calibrate(&CalibrateConfig {
            main,
            monotone,
            test,
            challenge,
            high_main_fpr,
            high_monotone_fpr,
            medium_main_fpr,
            threads,
            report,
        })
        .and_then(|r| {
            println!(
                "thresholds (margins, >= flags): high_main {:?}, high_monotone {:?}, \
                 medium_main {:?}",
                r.thresholds.high_main, r.thresholds.high_monotone, r.thresholds.medium_main
            );
            serde_json::to_string_pretty(&r)
                .map(|s| println!("{s}"))
                .map_err(|e| std::io::Error::other(e.to_string()))
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("av-train: {e}");
            ExitCode::FAILURE
        }
    }
}
