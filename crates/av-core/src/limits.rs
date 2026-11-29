// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Scan limits (zip bombs, deeply nested archives, pathological files).
//!
//! Limits are enforced on **bytes actually produced** ([`BudgetReader`]); sizes declared in
//! archive headers are only used for early rejection and as hints.
//! The budget is **shared** across the whole recursion of one top-level file (a 42.zip-style
//! bomb defeats per-archive budgets but cannot defeat the total budget).

use std::io::{self, Read};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::signal::{Signal, SignalSource};
use crate::status::ScanStatus;

/// Configurable limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanLimits {
    /// Largest top-level file to scan (bytes).
    pub max_file_size: u64,
    /// Total bytes unpacked for one top-level file.
    pub max_total_unpacked: u64,
    /// Largest unpacked size of a single archive entry.
    pub max_entry_size: u64,
    /// Container nesting depth (top-level file = 0).
    pub max_depth: u32,
    /// Total number of archive entries for one top-level file.
    pub max_entries: u64,
    /// Maximum unpacked/compressed ratio (per entry, only above `ratio_floor`).
    pub max_ratio: u64,
    /// Unpacked size at which the ratio check starts.
    pub ratio_floor: u64,
    /// Time limit for one top-level file.
    pub max_duration: Duration,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_size: 256 * 1024 * 1024,
            max_total_unpacked: 512 * 1024 * 1024,
            max_entry_size: 128 * 1024 * 1024,
            max_depth: 8,
            max_entries: 10_000,
            max_ratio: 200,
            ratio_floor: 1024 * 1024,
            max_duration: Duration::from_secs(60),
        }
    }
}

/// The limit that was hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitHit {
    /// Top-level file size.
    FileSize,
    /// Total unpacked bytes.
    TotalBytes,
    /// Single entry size.
    EntrySize,
    /// Number of entries.
    Entries,
    /// Depth.
    Depth,
    /// Compression ratio.
    Ratio,
    /// Deadline.
    Deadline,
}

impl LimitHit {
    /// Is this limit an attacker-controlled evasion indicator (bomb, lying sizes) rather than an
    /// operational one (large file, slow disk)?
    #[must_use]
    pub const fn is_evasive(self) -> bool {
        matches!(
            self,
            Self::TotalBytes | Self::Entries | Self::Depth | Self::Ratio
        )
    }
}

impl std::fmt::Display for LimitHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::FileSize => "file size limit",
            Self::TotalBytes => "total unpacked bytes limit",
            Self::EntrySize => "single entry size limit",
            Self::Entries => "entry count limit",
            Self::Depth => "nesting depth limit",
            Self::Ratio => "compression ratio limit",
            Self::Deadline => "time limit",
        };
        f.write_str(s)
    }
}

impl std::error::Error for LimitHit {}

/// Counters shared across the scan of one top-level file.
#[derive(Debug)]
pub struct Budget {
    limits: ScanLimits,
    unpacked: u64,
    entries: u64,
    /// `None` = no deadline (`max_duration` too large to represent).
    deadline: Option<Instant>,
}

impl Budget {
    /// Creates a budget; the clock starts now. A `max_duration` too large to represent (e.g.
    /// `Duration::MAX`) means "no deadline".
    #[must_use]
    pub fn new(limits: ScanLimits) -> Self {
        let deadline = Instant::now().checked_add(limits.max_duration);
        Self {
            limits,
            unpacked: 0,
            entries: 0,
            deadline,
        }
    }

    /// The limits.
    #[must_use]
    pub fn limits(&self) -> &ScanLimits {
        &self.limits
    }

    /// Total bytes unpacked so far.
    #[must_use]
    pub fn unpacked(&self) -> u64 {
        self.unpacked
    }

    /// Archive entries counted so far.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Remaining total byte allowance.
    #[must_use]
    pub fn remaining_bytes(&self) -> u64 {
        self.limits.max_total_unpacked.saturating_sub(self.unpacked)
    }

    /// Time left until the deadline (`None` = no deadline; zero once it has passed).
    #[must_use]
    pub fn remaining_time(&self) -> Option<Duration> {
        self.deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
    }

    /// Checks the deadline.
    ///
    /// # Errors
    /// [`LimitHit::Deadline`] if the deadline has passed.
    pub fn check_deadline(&self) -> Result<(), LimitHit> {
        match self.deadline {
            Some(d) if Instant::now() > d => Err(LimitHit::Deadline),
            _ => Ok(()),
        }
    }

    /// Checks the depth (top-level file = 0).
    ///
    /// # Errors
    /// [`LimitHit::Depth`] if `depth > max_depth`.
    pub fn check_depth(&self, depth: u32) -> Result<(), LimitHit> {
        if depth > self.limits.max_depth {
            Err(LimitHit::Depth)
        } else {
            Ok(())
        }
    }

    /// Counts one more archive entry.
    ///
    /// # Errors
    /// If the entry count or the deadline is exceeded.
    pub fn charge_entry(&mut self) -> Result<(), LimitHit> {
        self.check_deadline()?;
        self.entries = self.entries.saturating_add(1);
        if self.entries > self.limits.max_entries {
            Err(LimitHit::Entries)
        } else {
            Ok(())
        }
    }

    /// Charges actually unpacked bytes to the total budget. The bytes are always counted, even
    /// when an error is returned, so `unpacked()` reflects reality.
    ///
    /// # Errors
    /// If the total byte limit or the deadline is exceeded.
    pub fn charge_bytes(&mut self, n: u64) -> Result<(), LimitHit> {
        self.unpacked = self.unpacked.saturating_add(n);
        self.check_deadline()?;
        if self.unpacked > self.limits.max_total_unpacked {
            Err(LimitHit::TotalBytes)
        } else {
            Ok(())
        }
    }
}

impl Budget {
    /// Charges `entries` archive entries and `bytes` unpacked bytes at once — what an identical
    /// earlier walk consumed, replayed for a copy whose walk is skipped (D-62) — **only if both
    /// fit** within the limits; otherwise charges nothing and returns `false` (the caller then
    /// walks the copy for real, so the limit is hit exactly where it would have been). The
    /// deadline is not checked: a replay takes no time.
    #[must_use]
    pub fn try_charge(&mut self, entries: u64, bytes: u64) -> bool {
        let (Some(e), Some(b)) = (
            self.entries.checked_add(entries),
            self.unpacked.checked_add(bytes),
        ) else {
            return false;
        };
        if e > self.limits.max_entries || b > self.limits.max_total_unpacked {
            return false;
        }
        self.entries = e;
        self.unpacked = b;
        true
    }
}

/// A reader that ties an archive entry's decompressed stream to the budget.
///
/// It never returns or charges more than the entry/total limits; at a limit it may consume one
/// probe byte from the inner stream to tell a limit hit from a clean EOF. When the ratio or the
/// deadline check fails, the bytes of that `read` call are still returned (they were charged);
/// the **next** call returns an `io::Error` (kind `Other`, wrapping the [`LimitHit`]).
/// [`BudgetReader::hit`] tells which limit was hit.
#[derive(Debug)]
pub struct BudgetReader<'b, R> {
    inner: R,
    budget: &'b mut Budget,
    entry_read: u64,
    compressed: Option<u64>,
    hit: Option<LimitHit>,
}

impl<'b, R: Read> BudgetReader<'b, R> {
    /// `compressed`: the entry's compressed size (`None` if unknown; the ratio check is skipped).
    pub fn new(inner: R, budget: &'b mut Budget, compressed: Option<u64>) -> Self {
        Self {
            inner,
            budget,
            entry_read: 0,
            compressed,
            hit: None,
        }
    }

    /// The limit that was hit, if any.
    #[must_use]
    pub fn hit(&self) -> Option<LimitHit> {
        self.hit
    }

    /// Bytes read from this entry.
    #[must_use]
    pub fn entry_read(&self) -> u64 {
        self.entry_read
    }

    fn fail(&mut self, hit: LimitHit) -> io::Error {
        self.hit = Some(hit);
        io::Error::other(hit)
    }

    fn allowance(&self) -> (u64, LimitHit) {
        let entry_left = self
            .budget
            .limits
            .max_entry_size
            .saturating_sub(self.entry_read);
        let total_left = self.budget.remaining_bytes();
        if entry_left <= total_left {
            (entry_left, LimitHit::EntrySize)
        } else {
            (total_left, LimitHit::TotalBytes)
        }
    }
}

impl<R: Read> Read for BudgetReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(h) = self.hit {
            return Err(io::Error::other(h));
        }
        if let Err(h) = self.budget.check_deadline() {
            return Err(self.fail(h));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let (allow, which) = self.allowance();
        if allow == 0 {
            // Allowance exhausted: is there more data? If so it is a limit hit, otherwise a clean EOF.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(self.fail(which)),
            };
        }
        let cap = usize::try_from(allow).unwrap_or(usize::MAX).min(buf.len());
        let Some(dst) = buf.get_mut(..cap) else {
            return Ok(0);
        };
        // Clamp: a misbehaving inner reader must not over-report what it wrote.
        let n = self.inner.read(dst)?.min(cap);
        let n64 = n as u64;
        self.entry_read = self.entry_read.saturating_add(n64);
        if let Err(h) = self.budget.charge_bytes(n64) {
            // Bytes are within the allowance (cap); keep them and fail on the next call.
            self.hit = Some(h);
            return Ok(n);
        }
        if let Some(c) = self.compressed {
            let limits = &self.budget.limits;
            if self.entry_read > limits.ratio_floor
                && self.entry_read.checked_div(c.max(1)).unwrap_or(u64::MAX) > limits.max_ratio
            {
                self.hit = Some(LimitHit::Ratio);
            }
        }
        Ok(n)
    }
}

/// Reads a stream into memory within the budget. On a limit hit, returns the bytes read so far
/// plus the limit (partial content can still be scanned). Other I/O errors also return the
/// partial content.
pub fn read_bounded<R: Read>(
    reader: R,
    budget: &mut Budget,
    compressed: Option<u64>,
) -> BoundedRead {
    let mut r = BudgetReader::new(reader, budget, compressed);
    let mut data = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    let mut error = None;
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                if r.hit().is_none() {
                    error = Some(e.to_string());
                }
                break;
            }
        }
    }
    BoundedRead {
        data,
        hit: r.hit(),
        error,
    }
}

/// Result of [`read_bounded`]. Never ignore `hit`/`error`: use [`BoundedRead::status`] and
/// [`limit_signal`].
#[derive(Debug)]
#[must_use]
pub struct BoundedRead {
    /// Bytes that could be read (partial on limit/error).
    pub data: Vec<u8>,
    /// The limit that was hit.
    pub hit: Option<LimitHit>,
    /// Non-limit I/O error (e.g. corrupt compressed stream, entry larger than declared).
    pub error: Option<String>,
}

impl BoundedRead {
    /// Scan status implied by this read: `Complete` unless a limit was hit or an I/O error
    /// occurred (then `Partial`, because the bytes read so far are still scanned).
    pub fn status(&self) -> ScanStatus {
        match (&self.hit, &self.error) {
            (None, None) => ScanStatus::Complete,
            (Some(h), _) => ScanStatus::partial(h.to_string()),
            (None, Some(e)) => ScanStatus::partial(format!("read error: {e}")),
        }
    }
}

/// Signal ID prefix for limit signals.
pub const LIMIT_ID_PREFIX: &str = "LIMIT-";

/// Converts a limit hit into a signal **only if** it is an evasion indicator (bomb, nesting,
/// entry flood); operational limits (file size, entry size, deadline) are reported through
/// [`ScanStatus`] only (D-21). Returns `None` for operational limits.
#[must_use]
pub fn limit_signal(hit: LimitHit) -> Option<Signal> {
    if !hit.is_evasive() {
        return None;
    }
    let id = match hit {
        LimitHit::TotalBytes => "LIMIT-TOTAL-BYTES",
        LimitHit::Entries => "LIMIT-ENTRIES",
        LimitHit::Depth => "LIMIT-DEPTH",
        LimitHit::Ratio => "LIMIT-RATIO",
        LimitHit::FileSize | LimitHit::EntrySize | LimitHit::Deadline => return None,
    };
    Some(
        Signal::suspicious(
            SignalSource::Limits,
            70,
            25,
            id,
            format!("archive bomb indicator: {hit} exceeded"),
        )
        .with_attack(["T1027"]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, repeat};

    fn small() -> ScanLimits {
        ScanLimits {
            max_file_size: 1000,
            max_total_unpacked: 3 * 1024 * 1024,
            max_entry_size: 2 * 1024 * 1024,
            max_depth: 2,
            max_entries: 3,
            max_ratio: 10,
            ratio_floor: 1024 * 1024,
            max_duration: Duration::from_secs(60),
        }
    }

    #[test]
    fn entries_limit() {
        let mut b = Budget::new(small());
        for _ in 0..3 {
            b.charge_entry().unwrap();
        }
        assert_eq!(b.charge_entry().unwrap_err(), LimitHit::Entries);
    }

    /// D-62: a replayed charge is all or nothing.
    #[test]
    fn try_charge_is_all_or_nothing() {
        let mut b = Budget::new(small());
        assert!(b.try_charge(2, 1024));
        assert_eq!((b.entries(), b.unpacked()), (2, 1024));
        assert!(!b.try_charge(2, 0), "3 entries allowed, 4 would be charged");
        assert!(!b.try_charge(0, 3 * 1024 * 1024), "bytes over the total");
        assert!(!b.try_charge(u64::MAX, 0));
        assert_eq!((b.entries(), b.unpacked()), (2, 1024), "nothing charged");
        assert!(
            b.try_charge(1, 3 * 1024 * 1024 - 1024),
            "exactly at both limits"
        );
        assert_eq!(b.charge_entry().unwrap_err(), LimitHit::Entries);
    }

    #[test]
    fn depth_limit() {
        let b = Budget::new(small());
        assert!(b.check_depth(2).is_ok());
        assert_eq!(b.check_depth(3).unwrap_err(), LimitHit::Depth);
    }

    #[test]
    fn exact_entry_size_is_ok_one_more_is_hit() {
        let max = usize::try_from(small().max_entry_size).unwrap();
        let mut b = Budget::new(small());
        let r = read_bounded(Cursor::new(vec![0u8; max]), &mut b, None);
        assert_eq!(r.hit, None);
        assert_eq!(r.data.len(), max);

        let mut b = Budget::new(small());
        let r = read_bounded(Cursor::new(vec![0u8; max + 1]), &mut b, None);
        assert_eq!(r.hit, Some(LimitHit::EntrySize));
        assert_eq!(r.data.len(), max, "must not read past the limit");
    }

    #[test]
    fn infinite_stream_is_bounded() {
        let mut b = Budget::new(small());
        let r = read_bounded(repeat(0x41), &mut b, None);
        assert_eq!(r.hit, Some(LimitHit::EntrySize));
        assert!(r.data.len() as u64 <= small().max_entry_size);
    }

    #[test]
    fn total_budget_shared_across_entries() {
        let mut b = Budget::new(small());
        let one_and_half = 1024 * 1024 * 3 / 2;
        let r1 = read_bounded(Cursor::new(vec![0u8; one_and_half]), &mut b, None);
        assert_eq!(r1.hit, None);
        let r2 = read_bounded(Cursor::new(vec![0u8; one_and_half]), &mut b, None);
        assert_eq!(r2.hit, None);
        let r3 = read_bounded(Cursor::new(vec![0u8; 10]), &mut b, None);
        assert_eq!(r3.hit, Some(LimitHit::TotalBytes));
        assert!(b.unpacked() <= small().max_total_unpacked);
    }

    #[test]
    fn ratio_enforced_only_above_floor() {
        let mut b = Budget::new(small());
        // Below 1 MiB the ratio is not checked.
        let r = read_bounded(Cursor::new(vec![0u8; 1024 * 1024]), &mut b, Some(1));
        assert_eq!(r.hit, None);
        let mut b = Budget::new(small());
        let r = read_bounded(
            Cursor::new(vec![0u8; 1024 * 1024 + 70_000]),
            &mut b,
            Some(1000),
        );
        assert_eq!(r.hit, Some(LimitHit::Ratio));
    }

    #[test]
    fn deadline() {
        let mut l = small();
        l.max_duration = Duration::ZERO;
        let mut b = Budget::new(l);
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(b.check_deadline().unwrap_err(), LimitHit::Deadline);
        let r = read_bounded(Cursor::new(vec![1u8; 10]), &mut b, None);
        assert_eq!(r.hit, Some(LimitHit::Deadline));
    }

    #[test]
    fn huge_duration_means_no_deadline() {
        let mut l = small();
        l.max_duration = Duration::MAX;
        let b = Budget::new(l);
        assert!(b.check_deadline().is_ok());
        assert_eq!(b.remaining_time(), None);
        let b = Budget::new(small());
        assert!(
            b.remaining_time()
                .is_some_and(|r| r <= Duration::from_secs(60))
        );
    }

    #[test]
    fn ratio_hit_keeps_tripping_chunk() {
        let mut l = small();
        l.ratio_floor = 100;
        let mut b = Budget::new(l);
        let r = read_bounded(Cursor::new(vec![0u8; 300]), &mut b, Some(1));
        assert_eq!(r.hit, Some(LimitHit::Ratio));
        assert_eq!(r.data.len(), 300, "bytes already read must be kept");
        assert_eq!(b.unpacked(), 300);
    }

    #[test]
    fn over_reporting_reader_is_clamped() {
        struct Liar;
        impl Read for Liar {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                Ok(buf.len() + 1000)
            }
        }
        let mut b = Budget::new(small());
        let r = read_bounded(Liar, &mut b, None);
        assert!(b.unpacked() <= small().max_total_unpacked);
        assert!(r.data.len() as u64 <= small().max_entry_size);
    }

    #[test]
    fn always_interrupted_reader_terminates_at_deadline() {
        struct Stubborn;
        impl Read for Stubborn {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(1));
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
        }
        let mut l = small();
        l.max_duration = Duration::from_millis(30);
        let mut b = Budget::new(l);
        let r = read_bounded(Stubborn, &mut b, None);
        assert_eq!(r.hit, Some(LimitHit::Deadline));
    }

    #[test]
    fn io_error_returns_partial_status() {
        struct Broken(u8);
        impl Read for Broken {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt"));
                }
                self.0 -= 1;
                buf[0] = 1;
                Ok(1)
            }
        }
        let mut b = Budget::new(small());
        let r = read_bounded(Broken(3), &mut b, None);
        assert_eq!(r.data.len(), 3);
        assert!(r.error.is_some());
        assert!(matches!(r.status(), ScanStatus::Partial { .. }));
    }

    #[test]
    fn limit_signals_only_for_evasive_hits() {
        for hit in [
            LimitHit::TotalBytes,
            LimitHit::Entries,
            LimitHit::Depth,
            LimitHit::Ratio,
        ] {
            let s = limit_signal(hit).unwrap();
            assert!(s.id.starts_with(LIMIT_ID_PREFIX));
            assert_eq!(s.source, SignalSource::Limits);
        }
        for hit in [LimitHit::FileSize, LimitHit::EntrySize, LimitHit::Deadline] {
            assert!(limit_signal(hit).is_none());
        }
    }

    #[test]
    fn evasive_classification() {
        let table = [
            (LimitHit::FileSize, false),
            (LimitHit::TotalBytes, true),
            (LimitHit::EntrySize, false),
            (LimitHit::Entries, true),
            (LimitHit::Depth, true),
            (LimitHit::Ratio, true),
            (LimitHit::Deadline, false),
        ];
        for (hit, evasive) in table {
            assert_eq!(hit.is_evasive(), evasive, "{hit:?}");
        }
    }
}
