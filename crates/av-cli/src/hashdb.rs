// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli hashdb`: build, verify, describe and benchmark `AVHASHDB` v2 databases (D-72), and
//! generate deterministic synthetic digest lists for the 10 M acceptance.
//!
//! The benchmark is the WP D acceptance measurement (design §2.7, decision §6.4): run in a
//! fresh process on a release build, it performs 1,000,000 lookups (99 % misses, 1 % hits)
//! through the engine's lookup path and fails when the median exceeds 2 µs, the peak resident
//! memory reaches 64 MB (decimal), or any lookup answers wrongly.

use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use av_scan::hashdb::build::{BuildOptions, BuildStats, Collector, build_file, synthetic_digest};
use av_scan::hashdb::v2::{FILTER_BINARY_FUSE16, HashDbV2, MAGIC};
use av_scan::hashdb::{DbKind, HashDb, Lookup, sha256, to_hex};
use serde::Serialize;

/// Median lookup time the benchmark accepts (nanoseconds).
pub const BENCH_MAX_MEDIAN_NS: u64 = 2_000;
/// Peak resident memory the benchmark accepts (exclusive; 64 MB decimal, stricter than MiB).
pub const BENCH_MAX_RSS_BYTES: u64 = 64_000_000;
/// Lookups per benchmark run.
pub const BENCH_LOOKUPS: u64 = 1_000_000;
/// One lookup in this many is a hit (1 %).
const BENCH_HIT_EVERY: u64 = 100;
/// Lookups per timed batch (the median is taken over per-batch averages).
const BENCH_BATCH: usize = 16;

/// Build time for a new database: `SOURCE_DATE_EPOCH` when set (reproducible builds), else now.
#[must_use]
pub fn build_time() -> u64 {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
}

/// `hashdb build`: streams every input (text format), sorts, de-duplicates and writes the v2
/// database to `out` (temporary file, sync, full validation, rename).
///
/// # Errors
/// An unreadable or malformed input (the whole build is rejected), or a build failure.
pub fn build(
    inputs: &[std::path::PathBuf],
    out: &Path,
    kind: DbKind,
    db_version: u64,
) -> Result<BuildStats, String> {
    let mut collector = Collector::new();
    for input in inputs {
        let shown = input.display().to_string();
        let file = File::open(input).map_err(|e| format!("cannot read {shown}: {e}"))?;
        collector
            .read_text(BufReader::with_capacity(1 << 20, file), &shown)
            .map_err(|e| e.to_string())?;
    }
    let opts = BuildOptions {
        kind,
        db_version,
        created_unix: build_time(),
    };
    build_file(collector, opts, out).map_err(|e| format!("{}: {e}", out.display()))
}

/// `hashdb synth`: writes `count` deterministic synthetic digests of set `seed` as a text
/// list (one 64-hex line each). Test data only, never real file hashes.
///
/// # Errors
/// I/O errors.
pub fn synth(count: u64, seed: u64, out: &Path) -> Result<(), String> {
    let ctx = |e: std::io::Error| format!("cannot write {}: {e}", out.display());
    let file = File::create(out).map_err(ctx)?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    for i in 0..count {
        let mut line = to_hex(&synthetic_digest(seed, i));
        line.push('\n');
        w.write_all(line.as_bytes()).map_err(ctx)?;
    }
    w.flush().map_err(ctx)?;
    w.get_ref().sync_all().map_err(ctx)
}

/// What `hashdb info` / `hashdb verify` report.
#[derive(Debug, Clone, Serialize)]
pub struct DbInfo {
    /// `v2` or `text`.
    pub format: &'static str,
    /// Kind (v2 only).
    pub kind: Option<DbKind>,
    /// Entries.
    pub records: u64,
    /// Database version (v2 only).
    pub db_version: Option<u64>,
    /// Build time, Unix seconds (v2 only).
    pub created_unix: Option<u64>,
    /// Filter fingerprints (v2 with filter only).
    pub fingerprints: Option<u32>,
    /// Distinct labels (v2 only).
    pub labels: Option<usize>,
    /// Body SHA-256 (v2 only).
    pub body_sha256: Option<String>,
    /// File size in bytes.
    pub bytes: u64,
    /// Time to open and fully validate, milliseconds.
    pub validate_ms: u128,
}

impl DbInfo {
    /// Human-readable lines.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![
            format!("format: {}", self.format),
            format!("records: {}", self.records),
            format!("bytes: {}", self.bytes),
        ];
        if let Some(k) = self.kind {
            out.push(format!("kind: {k}"));
        }
        if let Some(v) = self.db_version {
            out.push(format!("db_version: {v}"));
        }
        if let Some(t) = self.created_unix {
            out.push(format!("created_unix: {t}"));
        }
        match self.fingerprints {
            Some(f) => out.push(format!(
                "filter: BinaryFuse16, {f} fingerprints ({} bytes on the heap)",
                u64::from(f).saturating_mul(2)
            )),
            None if self.format == "v2" => out.push("filter: none".to_string()),
            None => {}
        }
        if let Some(l) = self.labels {
            out.push(format!("labels: {l}"));
        }
        if let Some(h) = &self.body_sha256 {
            out.push(format!("body_sha256: {h}"));
        }
        out.push(format!("validated in {} ms", self.validate_ms));
        out
    }
}

/// `hashdb info` / `hashdb verify`: opens `path` (either format) with full validation and
/// describes it. Any validation failure is an error.
///
/// # Errors
/// The open or validation failure.
pub fn inspect(path: &Path) -> Result<DbInfo, String> {
    let shown = path.display();
    let started = Instant::now();
    let file =
        av_fs::open_file_deny_write(path).map_err(|e| format!("cannot open {shown}: {e}"))?;
    let bytes = file
        .file()
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?
        .len();
    let mut magic = [0u8; 8];
    let is_v2 =
        bytes >= 8 && av_fs::read_exact_at(file.file(), &mut magic, 0).is_ok() && &magic == MAGIC;
    if is_v2 {
        let db = HashDbV2::open(file).map_err(|e| format!("{shown}: hash database v2: {e}"))?;
        let h = db.header();
        return Ok(DbInfo {
            format: "v2",
            kind: Some(h.kind),
            records: h.record_count,
            db_version: Some(h.db_version),
            created_unix: Some(h.created_unix),
            fingerprints: (h.filter.kind == FILTER_BINARY_FUSE16)
                .then_some(h.filter.fingerprint_count),
            labels: Some(db.label_count()),
            body_sha256: Some(to_hex(&h.body_sha256)),
            bytes,
            validate_ms: started.elapsed().as_millis(),
        });
    }
    drop(file);
    let db = HashDb::open(path, DbKind::Malicious).map_err(|e| e.to_string())?;
    Ok(DbInfo {
        format: "text",
        kind: None,
        records: db.len() as u64,
        db_version: None,
        created_unix: None,
        fingerprints: None,
        labels: None,
        body_sha256: None,
        bytes,
        validate_ms: started.elapsed().as_millis(),
    })
}

/// Result of `hashdb bench`.
#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    /// Records in the database.
    pub records: u64,
    /// Time to open and validate, milliseconds.
    pub load_ms: u128,
    /// Lookups performed.
    pub lookups: u64,
    /// Lookups of listed digests.
    pub expected_hits: u64,
    /// Listed digests that were not found.
    pub missed_hits: u64,
    /// Unlisted digests reported as listed.
    pub false_matches: u64,
    /// Lookups that failed with a read error.
    pub errors: u64,
    /// Median time per lookup (batches of 16), nanoseconds.
    pub median_ns: u64,
    /// 99th percentile per lookup (batches of 16), nanoseconds.
    pub p99_ns: u64,
    /// Resident memory after the run (Linux `VmRSS`, Windows working set), bytes.
    pub rss_bytes: Option<u64>,
    /// Peak resident memory of the process (Linux `VmHWM`, Windows peak working set), bytes.
    pub peak_rss_bytes: Option<u64>,
}

impl BenchReport {
    /// Every target missed, as messages (empty: pass). A platform without a memory
    /// measurement fails, so the acceptance can never pass unmeasured.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.median_ns > BENCH_MAX_MEDIAN_NS {
            out.push(format!(
                "median {} ns > {BENCH_MAX_MEDIAN_NS} ns",
                self.median_ns
            ));
        }
        match self.peak_rss_bytes {
            Some(rss) if rss >= BENCH_MAX_RSS_BYTES => {
                out.push(format!("peak RSS {rss} bytes ≥ {BENCH_MAX_RSS_BYTES}"));
            }
            Some(_) => {}
            None => out.push("peak RSS could not be measured on this platform".to_string()),
        }
        if self.false_matches > 0 {
            out.push(format!("{} false matches", self.false_matches));
        }
        if self.missed_hits > 0 {
            out.push(format!("{} listed digests not found", self.missed_hits));
        }
        if self.errors > 0 {
            out.push(format!("{} lookups failed", self.errors));
        }
        out
    }

    /// Human-readable lines.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mb = |b: Option<u64>| {
            b.map_or_else(
                || "n/a".to_string(),
                |b| format!("{:.1} MB", b as f64 / 1_000_000.0),
            )
        };
        vec![
            format!("records: {}", self.records),
            format!("load + validation: {} ms", self.load_ms),
            format!(
                "lookups: {} ({} listed, {} unlisted)",
                self.lookups,
                self.expected_hits,
                self.lookups.saturating_sub(self.expected_hits)
            ),
            format!(
                "median: {} ns per lookup | p99: {} ns (batches of {BENCH_BATCH})",
                self.median_ns, self.p99_ns
            ),
            format!(
                "RSS: {} | peak RSS: {}",
                mb(self.rss_bytes),
                mb(self.peak_rss_bytes)
            ),
            format!(
                "false matches: {} | missed hits: {} | errors: {}",
                self.false_matches, self.missed_hits, self.errors
            ),
        ]
    }
}

/// SplitMix64 (deterministic choice of the listed digests to look up).
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// An unlisted digest for lookup `index` (a domain no synthetic set uses).
fn miss_digest(seed: u64, index: u64) -> [u8; 32] {
    let mut input = Vec::with_capacity(36);
    input.extend_from_slice(b"av-hashdb-bench-miss");
    input.extend_from_slice(&seed.to_le_bytes());
    input.extend_from_slice(&index.to_le_bytes());
    sha256(&input)
}

/// `hashdb bench`: opens the v2 database at `path` the way the scanner does (malicious slot)
/// and times `lookups` lookups, one in a hundred of a listed digest. Only lookups are timed;
/// digests are prepared outside the timed region.
///
/// # Errors
/// The database cannot be opened, is not a non-empty v2 database, or a listed record cannot be
/// read.
pub fn bench(path: &Path, lookups: u64, seed: u64) -> Result<BenchReport, String> {
    let started = Instant::now();
    let db = HashDb::open(path, DbKind::Malicious).map_err(|e| e.to_string())?;
    let load_ms = started.elapsed().as_millis();
    let file = db
        .v2()
        .ok_or_else(|| "hashdb bench needs an AVHASHDB v2 database".to_string())?;
    let records = file.header().record_count;
    if records == 0 {
        return Err("hashdb bench needs a non-empty database".to_string());
    }
    // The listed digests to look up, read before timing (320 KB for 1 M lookups).
    let expected_hits = lookups.div_ceil(BENCH_HIT_EVERY);
    let mut state = seed;
    let mut listed = Vec::with_capacity(usize::try_from(expected_hits).unwrap_or(0));
    for _ in 0..expected_hits {
        let index = splitmix64(&mut state).checked_rem(records).unwrap_or(0);
        listed.push(
            file.record(index)
                .map_err(|e| format!("cannot read record {index}: {e}"))?,
        );
    }
    let batches = usize::try_from(lookups.div_ceil(BENCH_BATCH as u64)).unwrap_or(0);
    let mut per_lookup = Vec::with_capacity(batches);
    let (mut missed_hits, mut false_matches, mut errors) = (0u64, 0u64, 0u64);
    let mut digests = [[0u8; 32]; BENCH_BATCH];
    let mut results: [Option<Lookup>; BENCH_BATCH] = std::array::from_fn(|_| None);
    let mut done: u64 = 0;
    while done < lookups {
        let n = usize::try_from(lookups.saturating_sub(done).min(BENCH_BATCH as u64)).unwrap_or(0);
        for (j, slot) in digests.iter_mut().take(n).enumerate() {
            let k = done.saturating_add(j as u64);
            *slot = if k.is_multiple_of(BENCH_HIT_EVERY) {
                listed
                    .get(usize::try_from(k / BENCH_HIT_EVERY).unwrap_or(usize::MAX))
                    .copied()
                    .unwrap_or_default()
            } else {
                miss_digest(seed, k)
            };
        }
        let t = Instant::now();
        for (d, r) in digests.iter().zip(results.iter_mut()).take(n) {
            *r = Some(db.lookup(d));
        }
        let elapsed = u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX);
        per_lookup.push(elapsed.checked_div(n as u64).unwrap_or(elapsed));
        for (j, r) in results.iter_mut().take(n).enumerate() {
            let listed_lookup = done
                .saturating_add(j as u64)
                .is_multiple_of(BENCH_HIT_EVERY);
            match (r.take(), listed_lookup) {
                (Some(Lookup::Hit(_)), false) => false_matches = false_matches.saturating_add(1),
                (Some(Lookup::Miss), true) => missed_hits = missed_hits.saturating_add(1),
                (Some(Lookup::Error(_)) | None, _) => errors = errors.saturating_add(1),
                _ => {}
            }
        }
        done = done.saturating_add(n as u64);
    }
    per_lookup.sort_unstable();
    let pick = |q_num: usize, q_den: usize| {
        per_lookup
            .get(
                per_lookup
                    .len()
                    .saturating_mul(q_num)
                    .checked_div(q_den)
                    .unwrap_or(0),
            )
            .or_else(|| per_lookup.last())
            .copied()
            .unwrap_or(0)
    };
    let (rss_bytes, peak_rss_bytes) = memory_usage();
    Ok(BenchReport {
        records,
        load_ms,
        lookups,
        expected_hits,
        missed_hits,
        false_matches,
        errors,
        median_ns: pick(1, 2),
        p99_ns: pick(99, 100),
        rss_bytes,
        peak_rss_bytes,
    })
}

/// Current and peak resident memory of this process, in bytes.
#[cfg(target_os = "linux")]
#[must_use]
pub fn memory_usage() -> (Option<u64>, Option<u64>) {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let field = |name: &str| {
        status.lines().find_map(|l| {
            let rest = l.strip_prefix(name)?.trim();
            let kb = rest.strip_suffix("kB")?.trim().parse::<u64>().ok()?;
            Some(kb.saturating_mul(1024))
        })
    };
    (field("VmRSS:"), field("VmHWM:"))
}

/// Current and peak working set of this process, in bytes.
#[cfg(windows)]
#[must_use]
pub fn memory_usage() -> (Option<u64>, Option<u64>) {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let Ok(cb) = u32::try_from(std::mem::size_of::<PROCESS_MEMORY_COUNTERS>()) else {
        return (None, None);
    };
    counters.cb = cb;
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing and is always
    // valid for the calling process; `counters` is a writable PROCESS_MEMORY_COUNTERS whose
    // exact size is passed as `cb`, so the call writes only inside it.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, cb) };
    if ok == 0 {
        return (None, None);
    }
    (
        Some(counters.WorkingSetSize as u64),
        Some(counters.PeakWorkingSetSize as u64),
    )
}

/// No memory measurement on other platforms (the benchmark then fails).
#[cfg(not(any(target_os = "linux", windows)))]
#[must_use]
pub fn memory_usage() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn synth_build_verify_info_bench_round_trip() {
        let t = temp_dir();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let list = dir.join("synth.txt");
        synth(20_000, 5, &list).unwrap();
        let text = std::fs::read_to_string(&list).unwrap();
        assert_eq!(text.lines().count(), 20_000);
        assert_eq!(
            text.lines().next().unwrap(),
            to_hex(&synthetic_digest(5, 0))
        );
        // A second list overlapping the first: duplicates are merged.
        let extra = dir.join("extra.txt");
        std::fs::write(
            &extra,
            format!("{} Test.Label\n", to_hex(&synthetic_digest(5, 3))),
        )
        .unwrap();
        let out = dir.join("db.avhashdb");
        let stats = build(&[list.clone(), extra], &out, DbKind::Malicious, 3).unwrap();
        assert_eq!(
            (stats.records, stats.duplicates, stats.labels),
            (20_000, 1, 1)
        );
        let info = inspect(&out).unwrap();
        assert_eq!(info.format, "v2");
        assert_eq!(info.kind, Some(DbKind::Malicious));
        assert_eq!(info.records, 20_000);
        assert_eq!(info.db_version, Some(3));
        assert_eq!(info.labels, Some(1));
        assert!(
            info.lines()
                .iter()
                .any(|l| l.starts_with("filter: BinaryFuse16"))
        );
        let report = bench(&out, 50_000, 1).unwrap();
        assert_eq!(report.lookups, 50_000);
        assert_eq!(report.expected_hits, 500);
        assert_eq!(
            (report.false_matches, report.missed_hits, report.errors),
            (0, 0, 0)
        );
        assert!(report.median_ns > 0);
        if cfg!(any(target_os = "linux", windows)) {
            assert!(report.peak_rss_bytes.is_some());
        }
        // Text lists are described too; bench refuses them.
        let info = inspect(&list).unwrap();
        assert_eq!((info.format, info.records), ("text", 20_000));
        assert!(bench(&list, 10, 1).unwrap_err().contains("v2"));
    }

    #[test]
    fn bad_input_and_corrupt_database_fail() {
        let t = temp_dir();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let bad = dir.join("bad.txt");
        std::fs::write(&bad, "zz\n").unwrap();
        let out = dir.join("x.avhashdb");
        let err = build(&[bad], &out, DbKind::Clean, 1).unwrap_err();
        assert!(err.contains("line 1"), "{err}");
        assert!(!out.exists());
        let good = dir.join("good.txt");
        synth(100, 1, &good).unwrap();
        build(&[good], &out, DbKind::Clean, 1).unwrap();
        let mut bytes = std::fs::read(&out).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        std::fs::write(&out, &bytes).unwrap();
        assert!(inspect(&out).unwrap_err().contains("hash database v2"));
    }

    #[test]
    fn bench_targets_are_enforced() {
        let pass = BenchReport {
            records: 1,
            load_ms: 0,
            lookups: 1,
            expected_hits: 1,
            missed_hits: 0,
            false_matches: 0,
            errors: 0,
            median_ns: BENCH_MAX_MEDIAN_NS,
            p99_ns: 0,
            rss_bytes: Some(1),
            peak_rss_bytes: Some(BENCH_MAX_RSS_BYTES - 1),
        };
        assert!(pass.failures().is_empty());
        let fail = |f: &dyn Fn(&mut BenchReport)| {
            let mut r = pass.clone();
            f(&mut r);
            assert_eq!(r.failures().len(), 1, "{:?}", r.failures());
        };
        fail(&|r| r.median_ns = BENCH_MAX_MEDIAN_NS + 1);
        fail(&|r| r.peak_rss_bytes = Some(BENCH_MAX_RSS_BYTES));
        fail(&|r| r.peak_rss_bytes = None);
        fail(&|r| r.false_matches = 1);
        fail(&|r| r.missed_hits = 1);
        fail(&|r| r.errors = 1);
    }
}
