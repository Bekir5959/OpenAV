// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Stage 1 (D-126): one streaming pass over an EMBER2024 training archive.
//!
//! Every line is read from the zip as a stream (never extracted). Lines are counted per stratum
//! (file type × week × label) over the whole archive; a line is *kept* when its deterministic
//! sampling key (SHA-256 of the seed and the sample's SHA-256) falls below the rate, i.e. a
//! seeded Bernoulli sample. Repeated samples (same `sha256`) count once, archive-wide, first
//! occurrence in member order. Kept lines are deserialised into `RawFeatures`, vectorized with
//! `av_ml::features::vectorize` and appended to the pool. Archive members are processed in
//! parallel and written in member order, so the pool is identical for every thread count.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use av_ml::features::vectorize;
use sha2::{Digest, Sha256};

use crate::jsonl::{Line, LineReader, parse_meta, parse_record};
use crate::pool::{
    FILE_TYPES, PoolSummary, PoolWriter, ROW_LEN, RowMeta, Stratum, encode_row, stratum_key,
};

/// Most archive members processed (EMBER2024 has one per week).
pub const MAX_MEMBERS: usize = 4096;

/// Stage-1 parameters.
#[derive(Debug, Clone)]
pub struct SampleConfig {
    /// Input archive.
    pub input: PathBuf,
    /// Output pool.
    pub output: PathBuf,
    /// Kept fraction in parts per million (1..=1,000,000).
    pub rate_ppm: u32,
    /// Seed of the sampling keys.
    pub seed: u64,
    /// Worker threads.
    pub threads: usize,
}

/// The sampling key of a sample: the first 8 bytes (little-endian) of
/// SHA-256(`seed` little-endian ‖ `id`).
pub fn sampling_key(seed: u64, id: &[u8]) -> u64 {
    let mut h = Sha256::new();
    h.update(seed.to_le_bytes());
    h.update(id);
    let d = h.finalize();
    let mut k = [0u8; 8];
    for (dst, src) in k.iter_mut().zip(d.iter()) {
        *dst = *src;
    }
    u64::from_le_bytes(k)
}

/// Keys below this value are kept (`rate_ppm` / 10^6 of the key space).
pub fn key_threshold(rate_ppm: u32) -> u64 {
    let t = (u128::from(rate_ppm) << 64) / 1_000_000;
    u64::try_from(t).unwrap_or(u64::MAX)
}

/// The identity of a sample for de-duplication: SHA-256 of its `sha256` field (or of the whole
/// line when the field is missing).
pub fn sample_ident(id: &[u8]) -> [u8; 32] {
    Sha256::digest(id).into()
}

/// What one stream contributes before archive-wide de-duplication.
#[derive(Debug, Default)]
pub struct StreamOutput {
    /// Counters: lines, drops and stream-local duplicates (population and kept are set by
    /// [`absorb`]).
    pub sum: PoolSummary,
    /// First occurrence of every sample in the stream, in stream order.
    pub samples: Vec<([u8; 32], Stratum)>,
    /// Encoded rows of the sampled samples.
    pub rows: Vec<u8>,
    /// Identity of each encoded row.
    pub row_idents: Vec<[u8; 32]>,
}

/// Adds the drop counters of `b` to `a` (population and kept are counted by [`absorb`]).
fn add_counters(a: &mut PoolSummary, b: &PoolSummary) {
    a.lines = a.lines.saturating_add(b.lines);
    a.duplicates = a.duplicates.saturating_add(b.duplicates);
    a.unlabeled = a.unlabeled.saturating_add(b.unlabeled);
    a.other_type = a.other_type.saturating_add(b.other_type);
    a.no_week = a.no_week.saturating_add(b.no_week);
    a.too_long = a.too_long.saturating_add(b.too_long);
    a.malformed = a.malformed.saturating_add(b.malformed);
}

/// Processes the lines of one stream: drops, stream-local duplicates and the sampled rows.
///
/// EMBER2024 lists most samples twice (the copies differ only in the capa-derived fields
/// `caps`, `mbc` and `ttps`, which the vectorizer does not read); only the first occurrence of a
/// sample counts.
///
/// # Errors
/// I/O errors of the stream (malformed lines are counted, not errors).
pub fn process_lines<R: BufRead>(
    reader: R,
    seed: u64,
    threshold: u64,
    out: &mut StreamOutput,
) -> io::Result<()> {
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let sum = &mut out.sum;
    let mut lines = LineReader::new(reader);
    while let Some(line) = lines.next_line()? {
        sum.lines = sum.lines.saturating_add(1);
        let line = match line {
            Line::Data(d) => d,
            Line::TooLong => {
                sum.too_long = sum.too_long.saturating_add(1);
                continue;
            }
        };
        let Ok(meta) = parse_meta(line) else {
            sum.malformed = sum.malformed.saturating_add(1);
            continue;
        };
        let Some(file_type) = meta
            .file_type
            .as_deref()
            .and_then(|t| FILE_TYPES.iter().position(|x| *x == t))
            .and_then(|t| u8::try_from(t).ok())
        else {
            sum.other_type = sum.other_type.saturating_add(1);
            continue;
        };
        let Some(label) = meta.binary_label() else {
            sum.unlabeled = sum.unlabeled.saturating_add(1);
            continue;
        };
        let Some(week) = meta.week() else {
            sum.no_week = sum.no_week.saturating_add(1);
            continue;
        };
        let id = meta.sha256.as_deref().map_or(line, str::as_bytes);
        let ident = sample_ident(id);
        if !seen.insert(ident) {
            sum.duplicates = sum.duplicates.saturating_add(1);
            continue;
        }
        let key = sampling_key(seed, id);
        if key < threshold {
            let Ok(raw) = parse_record(line) else {
                sum.malformed = sum.malformed.saturating_add(1);
                continue;
            };
            let row = RowMeta {
                label,
                file_type,
                week,
                key,
            };
            encode_row(&mut out.rows, row, &vectorize(&raw));
            out.row_idents.push(ident);
        }
        out.samples.push((ident, (file_type, week, label)));
    }
    Ok(())
}

/// Merges one stream's output into the archive totals in stream order: a sample already seen
/// in an earlier stream is a duplicate; the rows of new samples are passed to `write`.
///
/// # Errors
/// Errors of `write`.
pub fn absorb(
    total: &mut PoolSummary,
    global: &mut HashSet<[u8; 32]>,
    out: StreamOutput,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    add_counters(total, &out.sum);
    let mut fresh: HashSet<[u8; 32]> = HashSet::new();
    for (ident, stratum) in out.samples {
        if global.insert(ident) {
            fresh.insert(ident);
            let e = total.population.entry(stratum_key(stratum)).or_insert(0);
            *e = e.saturating_add(1);
        } else {
            total.duplicates = total.duplicates.saturating_add(1);
        }
    }
    for (row, ident) in out.rows.chunks_exact(ROW_LEN).zip(&out.row_idents) {
        if fresh.contains(ident) {
            write(row)?;
            total.kept = total.kept.saturating_add(1);
        }
    }
    Ok(())
}

/// [`process_lines`] and [`absorb`] for a single stream: the summary and the encoded rows.
///
/// # Errors
/// I/O errors of the stream.
pub fn sample_stream<R: BufRead>(
    reader: R,
    seed: u64,
    threshold: u64,
) -> io::Result<(PoolSummary, Vec<u8>)> {
    let mut out = StreamOutput::default();
    process_lines(reader, seed, threshold, &mut out)?;
    let mut total = PoolSummary::default();
    let mut rows = Vec::new();
    absorb(&mut total, &mut HashSet::new(), out, |r| {
        rows.extend_from_slice(r);
        Ok(())
    })?;
    Ok((total, rows))
}

fn member_names(path: &Path) -> io::Result<Vec<String>> {
    let archive = zip::ZipArchive::new(BufReader::new(File::open(path)?))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if archive.len() > MAX_MEMBERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "archive has too many members",
        ));
    }
    let mut out = Vec::new();
    for name in archive.file_names() {
        let name = name.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if name.ends_with(".jsonl") {
            out.push(name.into_owned());
        }
    }
    out.sort();
    Ok(out)
}

type MemberResult = io::Result<StreamOutput>;

fn process_member(path: &Path, name: &str, seed: u64, threshold: u64) -> MemberResult {
    let mut archive = zip::ZipArchive::new(BufReader::new(File::open(path)?))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let member = archive
        .by_name(name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut out = StreamOutput::default();
    process_lines(
        BufReader::with_capacity(1 << 20, member),
        seed,
        threshold,
        &mut out,
    )?;
    Ok(out)
}

/// Runs stage 1 and writes the pool and its summary (`<pool>.json`).
///
/// # Errors
/// I/O and archive errors, an invalid rate.
pub fn run(cfg: &SampleConfig) -> io::Result<PoolSummary> {
    if cfg.rate_ppm == 0 || cfg.rate_ppm > 1_000_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rate must be in (0, 1]",
        ));
    }
    let threshold = key_threshold(cfg.rate_ppm);
    let names = member_names(&cfg.input)?;
    let mut total = PoolSummary {
        input: cfg
            .input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        input_len: std::fs::metadata(&cfg.input)?.len(),
        seed: cfg.seed,
        rate_ppm: cfg.rate_ppm,
        ..PoolSummary::default()
    };
    let mut writer = PoolWriter::create(&cfg.output)?;
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::sync_channel::<(usize, MemberResult)>(cfg.threads.max(1));
    std::thread::scope(|s| -> io::Result<()> {
        for _ in 0..cfg.threads.max(1) {
            let tx = tx.clone();
            let (next, names) = (&next, &names);
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(name) = names.get(i) else {
                        break;
                    };
                    let r = process_member(&cfg.input, name, cfg.seed, threshold);
                    if tx.send((i, r)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let mut pending: BTreeMap<usize, StreamOutput> = BTreeMap::new();
        let mut global: HashSet<[u8; 32]> = HashSet::new();
        let mut want = 0usize;
        let mut failure = None;
        for (i, r) in rx {
            match r {
                Ok(v) => {
                    pending.insert(i, v);
                }
                Err(e) => {
                    failure.get_or_insert(e);
                    // Stop the workers: no further members are handed out.
                    next.store(names.len(), Ordering::Relaxed);
                }
            }
            while let Some(out) = pending.remove(&want) {
                let lines = out.sum.lines;
                absorb(&mut total, &mut global, out, |r| writer.write_encoded(r))?;
                eprintln!(
                    "[sample] {} member {}/{}: {lines} lines (total: {} lines, {} samples, {} kept, {} duplicates)",
                    total.input,
                    want.saturating_add(1),
                    names.len(),
                    total.lines,
                    global.len(),
                    total.kept,
                    total.duplicates
                );
                want = want.saturating_add(1);
            }
        }
        failure.map_or(Ok(()), Err)
    })?;
    writer.finish()?;
    let json = serde_json::to_vec_pretty(&total)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    std::fs::write(crate::pool::summary_path(&cfg.output), json)?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_and_keys() {
        assert_eq!(key_threshold(1_000_000), u64::MAX);
        assert_eq!(key_threshold(500_000), 1u64 << 63);
        assert_eq!(key_threshold(0), 0);
        assert_eq!(sampling_key(1, b"ab"), sampling_key(1, b"ab"));
        assert_ne!(sampling_key(1, b"ab"), sampling_key(2, b"ab"));
        // Roughly the requested fraction is kept.
        let t = key_threshold(200_000);
        let kept = (0..20_000u32)
            .filter(|i| sampling_key(7, &i.to_le_bytes()) < t)
            .count();
        assert!((3_600..4_400).contains(&kept), "{kept}");
    }

    fn line(label: i64, ty: &str, week: i64, sha: &str) -> String {
        let budget = av_core::Budget::new(av_core::ScanLimits::default());
        let raw = av_ml::features::extract(sha.as_bytes(), &budget).unwrap();
        let mut v = serde_json::to_value(&raw).unwrap();
        v["label"] = serde_json::json!(label);
        v["file_type"] = serde_json::json!(ty);
        v["week_id"] = serde_json::json!(week);
        v["sha256"] = serde_json::json!(sha);
        serde_json::to_string(&v).unwrap()
    }

    #[test]
    fn counts_keeps_and_deduplicates() {
        let input = [
            line(0, "Win32", 1, "a"),
            line(1, "Win64", 2, "b"),
            line(-1, "Win32", 1, "c"),
            line(1, "ELF", 1, "d"),
            "{not json".to_owned(),
            line(1, "Win32", 1, "e"),
            line(0, "Win32", 1, "a"),
            line(1, "Win64", 2, "b"),
        ]
        .join("\n");
        let (sum, rows) = sample_stream(input.as_bytes(), 3, u64::MAX).unwrap();
        assert_eq!(sum.lines, 8);
        assert_eq!(sum.kept, 3);
        assert_eq!(sum.duplicates, 2);
        assert_eq!(sum.unlabeled, 1);
        assert_eq!(sum.other_type, 1);
        assert_eq!(sum.malformed, 1);
        assert_eq!(rows.len(), 3 * ROW_LEN);
        assert_eq!(sum.population.get("Win32/1/0"), Some(&1));
        assert_eq!(sum.population.get("Win32/1/1"), Some(&1));
        assert_eq!(sum.population.get("Win64/2/1"), Some(&1));
        // Rate 0: everything counted, nothing kept.
        let (sum0, rows0) = sample_stream(input.as_bytes(), 3, 0).unwrap();
        assert_eq!(sum0.kept, 0);
        assert!(rows0.is_empty());
        assert_eq!(sum0.population, sum.population);
        // Across streams: a sample of an earlier stream is a duplicate and its row is dropped.
        let mut total = PoolSummary::default();
        let mut global = HashSet::new();
        let mut written = 0usize;
        for part in [line(0, "Win32", 1, "a"), input.clone()] {
            let mut out = StreamOutput::default();
            process_lines(part.as_bytes(), 3, u64::MAX, &mut out).unwrap();
            absorb(&mut total, &mut global, out, |r| {
                written += r.len();
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(total.lines, 9);
        assert_eq!(total.kept, 3);
        assert_eq!(total.duplicates, 3);
        assert_eq!(written, 3 * ROW_LEN);
        assert_eq!(total.population, sum.population);
    }
}
