// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Latency of the static ML stage (Phase 7 WP D, D-133), for `docs/ML_REPORT.md`.
//!
//! ```text
//! cargo run -p av-scan --release --example ml_latency -- [--repeat N] <FILE|DIR>...
//! ```
//!
//! Loads the committed models once (timed), then, for every native PE file given (directories:
//! their files, not recursive; other files are skipped), times feature extraction
//! (`av_ml::features::extract`), vectorization and the evaluation of both models, each the
//! median of `--repeat` runs (default 5), and prints one line per file plus the median, p95 and
//! maximum (nearest rank) over the files. Files are only read, never executed. Run it in a
//! release build without `target-cpu` flags (the x86-64-v1 baseline of the release binaries).

use std::error::Error;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use av_core::{Budget, ScanLimits};
use av_ml::features;
use av_scan::filetype::{self, FileType};
use av_scan::ml::MlModels;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v.get(v.len() / 2).copied().unwrap_or_default()
}

fn rank(sorted: &[f64], q: f64) -> f64 {
    let n = sorted.len();
    // q is in [0, 1], so the rank is in 0..=n (no truncation, no sign).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let r = (q * n as f64).ceil() as usize;
    sorted
        .get(r.clamp(1, n.max(1)).saturating_sub(1))
        .copied()
        .unwrap_or(f64::NAN)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut repeat = 5usize;
    let mut inputs = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--repeat" {
            repeat = args.next().ok_or("--repeat needs a value")?.parse()?;
        } else {
            inputs.push(PathBuf::from(a));
        }
    }
    let mut files = Vec::new();
    for p in inputs {
        if p.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&p)?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            entries.sort();
            files.extend(entries);
        } else {
            files.push(p);
        }
    }
    let start = Instant::now();
    let models = MlModels::bundled()?;
    let load = start.elapsed();
    println!(
        "models loaded in {:.1} ms (main {} trees / {} nodes / {} bytes, monotone {} trees / {} \
         nodes / {} bytes)",
        ms(load),
        models.main().tree_count(),
        models.main().node_count(),
        models.main().file_len(),
        models.monotone().tree_count(),
        models.monotone().node_count(),
        models.monotone().file_len()
    );
    println!(
        "{:>10} {:>10} {:>10} {:>10} {:>10}  file",
        "bytes", "extract", "vectorize", "eval", "total"
    );
    let mut totals = Vec::new();
    let mut sizes = Vec::new();
    let mut extract_share = Vec::new();
    for f in &files {
        let data = std::fs::read(f)?;
        if filetype::detect(&data) != FileType::Pe {
            continue;
        }
        let (mut ex, mut vz, mut ev) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..repeat.max(1) {
            let budget = Budget::new(ScanLimits::default());
            let t0 = Instant::now();
            let raw = features::extract(&data, &budget)?;
            let t1 = Instant::now();
            let v = features::vectorize(&raw);
            let t2 = Instant::now();
            let main = models.main().margin(&v)?;
            let mono = models.monotone().margin(&v)?;
            let t3 = Instant::now();
            std::hint::black_box((main, mono));
            ex.push(t1.duration_since(t0));
            vz.push(t2.duration_since(t1));
            ev.push(t3.duration_since(t2));
        }
        let (ex, vz, ev) = (median(ex), median(vz), median(ev));
        let total = ex.saturating_add(vz).saturating_add(ev);
        println!(
            "{:>10} {:>9.3}ms {:>9.3}ms {:>9.3}ms {:>9.3}ms  {}",
            data.len(),
            ms(ex),
            ms(vz),
            ms(ev),
            ms(total),
            f.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        );
        totals.push(ms(total));
        sizes.push(data.len() as f64);
        extract_share.push(ms(ex) / ms(total).max(f64::MIN_POSITIVE));
    }
    totals.sort_by(f64::total_cmp);
    sizes.sort_by(f64::total_cmp);
    extract_share.sort_by(f64::total_cmp);
    println!(
        "{} PE files; total per file: median {:.3} ms, p95 {:.3} ms, max {:.3} ms; sizes: median \
         {:.0} B, max {:.0} B; extraction share of the total: median {:.1} %",
        totals.len(),
        rank(&totals, 0.5),
        rank(&totals, 0.95),
        totals.last().copied().unwrap_or(f64::NAN),
        rank(&sizes, 0.5),
        sizes.last().copied().unwrap_or(f64::NAN),
        rank(&extract_share, 0.5) * 100.0
    );
    Ok(())
}
