// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the training pipeline's EMBER2024 JSON Lines reader (`av_train::jsonl`,
//! `av_train::sample::sample_stream`, Phase 7 WP B, D-126).
//! Arbitrary bytes as a JSONL stream: the bounded line reader (with a small limit and a tiny read
//! buffer, so lines span many refills and the over-long path is reached), the metadata and
//! raw-feature parsers and stage 1's counting, de-duplication, sampling (every line kept) and row
//! encoding.
//! Invariants: no panic; every line is accounted for exactly once (stratum, drop or duplicate);
//! every kept row is encoded with the fixed record length; every vectorized record has `DIM`
//! values.
#![no_main]

use std::io::BufReader;

use av_ml::features::{DIM, vectorize};
use av_train::jsonl::{Line, LineReader, parse_meta, parse_record};
use av_train::pool::ROW_LEN;
use av_train::sample::sample_stream;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut lines = LineReader::with_limit(BufReader::with_capacity(7, data), 4096);
    let mut n = 0u64;
    while let Some(line) = lines.next_line().expect("reading from memory") {
        n += 1;
        if let Line::Data(l) = line {
            assert!(l.len() <= 4096);
            let _ = parse_meta(l);
            if let Ok(raw) = parse_record(l) {
                assert_eq!(vectorize(&raw).len(), DIM);
            }
        }
    }
    let (sum, rows) = sample_stream(data, 1, u64::MAX).expect("reading from memory");
    let dropped =
        sum.unlabeled + sum.other_type + sum.no_week + sum.too_long + sum.malformed + sum.duplicates;
    let population: u64 = sum.population.values().sum();
    assert_eq!(sum.lines, population + dropped, "every line counted once");
    assert!(sum.kept <= population);
    assert_eq!(rows.len() as u64, sum.kept * ROW_LEN as u64);
    // The line counts of both readers agree whenever no line exceeds either limit.
    if data.split(|&b| b == b'\n').all(|l| l.len() <= 4096) {
        assert_eq!(n, sum.lines);
    }
});
