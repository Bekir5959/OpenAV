// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Backup-cache overhead benchmark (Phase 8 WP B, D-142): how long the baseline copy and a
//! capture on first sight take, measured on this machine with generated files in a temporary
//! directory (nothing outside it is touched).
//!
//! ```text
//! cargo run -p av-ransom --release --example backup_bench -- [FILES] [SIZE_KIB]
//! ```
//!
//! Prints the baseline throughput (files/s, MiB/s) and the median and 95th-percentile latency of
//! one capture, i.e. the window in which a fast writer can win the race against a capture on
//! first sight (the reason the baseline exists).
// A developer tool with small, fixed inputs, not product code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::indexing_slicing
)]

use std::time::Instant;

use av_ransom::backup::{BackupCache, BackupConfig};
use av_ransom::detect::FileIdentity;

fn main() {
    let mut args = std::env::args().skip(1);
    let files: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(500);
    let size_kib: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(256);
    let t = tempfile::tempdir().expect("tempdir");
    let base = std::fs::canonicalize(t.path()).expect("canonical");
    let state = base.join("state");
    std::fs::create_dir(&state).expect("state dir");
    av_fs::make_new_dir_private(&state).expect("private state dir");
    let work = base.join("work");
    std::fs::create_dir(&work).expect("work dir");
    let mut paths = Vec::with_capacity(files);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..files {
        let mut data = vec![0u8; size_kib * 1024];
        for b in &mut data {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed.to_le_bytes()[0];
        }
        let p = work.join(format!("doc-{i:05}.bin"));
        std::fs::write(&p, &data).expect("write");
        paths.push(p);
    }
    let cfg = BackupConfig {
        max_total_bytes: u64::MAX,
        ..BackupConfig::default()
    };
    let (mut cache, _) = BackupCache::open(&state, cfg).expect("open cache");
    let mut lat = Vec::with_capacity(files);
    let start = Instant::now();
    for p in &paths {
        let t0 = Instant::now();
        cache
            .capture(p, FileIdentity::path(&p.to_string_lossy()), None, || 0)
            .expect("capture");
        lat.push(t0.elapsed());
    }
    let total = start.elapsed();
    lat.sort();
    let mib = (files * size_kib) as f64 / 1024.0;
    println!(
        "backup_bench: {files} files x {size_kib} KiB: {:.1} files/s, {:.1} MiB/s; capture latency median {:?}, p95 {:?}",
        files as f64 / total.as_secs_f64(),
        mib / total.as_secs_f64(),
        lat[lat.len() / 2],
        lat[lat.len() * 95 / 100]
    );
}
