// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The platform-neutral scan loop over a [`MemorySource`].

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use av_core::{Budget, Policy, ScanLimits, ScanStatus, Signal, SignalSource, decide};

use crate::Matcher;
use crate::pe::{self, CodeCheck, CodeDiff, HEADER_BYTES};
use crate::plan::chunks;
use crate::region::{
    ID_CODE_MODIFIED, ID_IMAGE_MISMATCH, ID_RELOC_DENSITY, Region, region_signals,
};
use crate::report::{ImageCheck, ProcessOutcome, ProcessReport, RegionReport};

/// Read granularity for retries after a short or failed read (the smallest page size).
pub const PAGE_SIZE: u64 = 4096;

/// Relocated bytes above this share (1/n) of the compared code are flagged ([`ID_RELOC_DENSITY`]).
const RELOC_DENSITY_DIVISOR: u64 = 4;

/// Budgets for scanning one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemScanLimits {
    /// Bytes read per chunk.
    pub chunk_size: u64,
    /// Overlap between consecutive chunks, and between the end of a region and the start of the
    /// next one when the two are adjacent: rule strings up to this length (clamped to half a
    /// chunk) that cross a chunk or region border are still found.
    pub overlap: u64,
    /// Committed regions considered.
    pub max_regions: u64,
    /// Bytes scanned per region (larger regions: prefix only, reported as partial).
    pub max_region_bytes: u64,
    /// Bytes scanned per process.
    pub max_process_bytes: u64,
    /// Wall-clock time per process (the image check, including reading the image file, counts).
    pub max_duration: Duration,
    /// Matcher timeout per chunk.
    pub matcher_timeout: Duration,
    /// Regions listed in the report (the rest is counted).
    pub max_reported_regions: usize,
    /// Largest image file read for the image-vs-disk check.
    pub max_image_file: u64,
    /// Code bytes compared by the image-vs-disk check (all executable sections together; a
    /// capped comparison is reported as incomplete).
    pub max_code_compare: u32,
    /// Image mappings whose backing file is queried when locating the main image.
    pub max_image_probes: usize,
}

impl Default for MemScanLimits {
    fn default() -> Self {
        Self {
            chunk_size: 1024 * 1024,
            overlap: 4096,
            max_regions: 50_000,
            max_region_bytes: 64 * 1024 * 1024,
            max_process_bytes: 1024 * 1024 * 1024,
            max_duration: Duration::from_secs(60),
            matcher_timeout: Duration::from_secs(5),
            max_reported_regions: 1_000,
            max_image_file: 256 * 1024 * 1024,
            max_code_compare: 32 * 1024 * 1024,
            max_image_probes: 4_096,
        }
    }
}

impl MemScanLimits {
    /// The overlap actually used (the chunk planner clamps it to half a chunk).
    #[must_use]
    pub fn effective_overlap(&self) -> u64 {
        self.overlap.min(self.chunk_size.max(2) / 2)
    }
}

/// Result of one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// The whole buffer was filled.
    Full,
    /// Only the first `n` bytes were read (Windows `ERROR_PARTIAL_COPY`, Linux `EIO`).
    Partial(usize),
    /// Nothing was read.
    Failed(String),
}

/// Regions of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionList {
    /// Committed regions, ascending.
    pub regions: Vec<Region>,
    /// The region cap was hit; the rest was not enumerated.
    pub truncated: bool,
    /// Lines/entries that could not be decoded (counted, never silently dropped).
    pub malformed: usize,
    /// The enumeration ended before the end of the address space for another reason (query
    /// error, no progress, query cap); the rest was not enumerated.
    pub incomplete: Option<String>,
}

/// Where the main image is mapped, found without trusting the image's own in-memory headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageLocation {
    /// `ImageBaseAddress` from the process environment block. The target can overwrite it, so
    /// it is trusted only when [`Self::file_bases`] confirms it or that lookup is unavailable.
    pub peb_base: Option<u64>,
    /// Allocation bases of image mappings whose backing file, as recorded by the kernel, is the
    /// process's image file. `None` if that lookup is unavailable.
    pub file_bases: Option<Vec<u64>>,
    /// Why parts of the lookup failed.
    pub errors: Vec<String>,
}

/// Why a process could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// A protected (PPL) process: its memory is not readable from user mode.
    Protected(String),
    /// Access was denied (other user, higher integrity, policy).
    AccessDenied(String),
    /// The process no longer exists.
    Exited(String),
    /// The backend cannot scan this process or platform.
    Unsupported(String),
    /// Any other failure.
    Failed(String),
}

impl OpenError {
    /// The report for a process that could not be opened.
    #[must_use]
    pub fn into_report(self, pid: u32) -> ProcessReport {
        let outcome = match self {
            Self::Protected(r) | Self::AccessDenied(r) | Self::Exited(r) | Self::Unsupported(r) => {
                ProcessOutcome::Skipped { reason: r }
            }
            Self::Failed(r) => ProcessOutcome::Failed { reason: r },
        };
        ProcessReport::not_scanned(pid, outcome)
    }
}

/// Read-only access to one process's memory. Implementations never write to the target.
pub trait MemorySource {
    /// Enumerates committed regions in ascending order, at most `max_regions`.
    ///
    /// # Errors
    /// The enumeration failed completely.
    fn regions(&mut self, max_regions: usize) -> Result<RegionList, String>;

    /// Reads `buf.len()` bytes at `address`.
    fn read(&mut self, address: u64, buf: &mut [u8]) -> ReadOutcome;

    /// Whether the page at `page` (page-aligned) is a guard page according to the kernel: it is
    /// part of a readable-looking region but holds no data and faults in the target as well
    /// (Linux `MADV_GUARD_INSTALL` guard regions, which glibc uses for thread-stack guards).
    /// Asked only for pages whose read failed. Implementations return `true` only on an
    /// authoritative answer from the kernel; anything else (no support, lookup error) is `false`,
    /// so the page stays an unreadable gap and the region stays partial.
    fn is_guard_page(&mut self, page: u64) -> bool {
        let _ = page;
        false
    }

    /// Path of the main PE image file. `Ok(None)`: the backend has no image-vs-disk check.
    ///
    /// # Errors
    /// The backend supports the check but the path could not be obtained.
    fn image_path(&mut self) -> Result<Option<PathBuf>, String> {
        Ok(None)
    }

    /// Locates the main image independently of its in-memory headers, querying at most
    /// `max_probes` image mappings.
    fn image_location(&mut self, regions: &[Region], max_probes: usize) -> ImageLocation {
        let _ = (regions, max_probes);
        ImageLocation::default()
    }
}

/// Signal path element for a region: `mem:0x<start>-0x<end>`.
#[must_use]
pub fn region_path(region: &Region) -> String {
    format!("mem:{:#x}-{:#x}", region.base, region.end())
}

/// The tail of the previous region, kept to find rule strings that cross into the next region.
#[derive(Debug, Default)]
struct Carry {
    /// Last bytes of the previous region (at most the effective overlap).
    bytes: Vec<u8>,
    /// End address of the previous region, if it was read completely to its end.
    end: Option<u64>,
    /// Signals found in the previous region's last chunk (not re-attributed from the seam).
    ids: Vec<(SignalSource, String)>,
    /// Where the previous region's signals start in the process-wide signal list.
    prev_signals: usize,
    /// Index of the previous region's report in `ProcessReport::regions`, if it was reported.
    prev_report: Option<usize>,
}

impl Carry {
    fn reset(&mut self) {
        wipe(&mut self.bytes);
        self.end = None;
        self.ids.clear();
        self.prev_signals = 0;
        self.prev_report = None;
    }
}

/// Overwrites the whole allocation of `buf` with zeros and empties it (best effort: never keep
/// another process's memory around in this process).
fn wipe(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    buf.clear();
    buf.resize(cap, 0);
    std::hint::black_box(&*buf);
    buf.clear();
}

/// Makes `buf` exactly `n` zero bytes long. Growing wipes the old allocation first, so a
/// reallocation never leaves a stale copy behind.
fn prepare(buf: &mut Vec<u8>, n: usize) -> &mut [u8] {
    if n > buf.capacity() {
        wipe(buf);
        *buf = Vec::with_capacity(n);
    }
    buf.clear();
    buf.resize(n, 0);
    buf
}

/// Adds `run = [start, end)` to `runs`, merging it with an adjacent previous run.
fn push_run(runs: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if end <= start {
        return;
    }
    match runs.last_mut() {
        Some(last) if last.1 == start => last.1 = end,
        _ => runs.push((start, end)),
    }
}

/// What [`read_chunk`] got.
#[derive(Debug, Default)]
pub(crate) struct ChunkRead {
    /// Readable byte runs `(start, end)` within the buffer.
    pub(crate) runs: Vec<(usize, usize)>,
    /// Byte runs on kernel-confirmed guard pages: no data exists there, so they are not a gap.
    pub(crate) guard: Vec<(usize, usize)>,
    /// Why some bytes were unreadable, if any were (guard pages excluded).
    pub(crate) problem: Option<String>,
}

/// Reads `buf` at `address`. After a short or failed read the rest is retried page by page,
/// skipping only the unreadable pages, so one bad page does not hide the rest of the chunk.
/// Unreadable pages that the source confirms as guard pages are counted separately and do not
/// make the chunk partial.
pub(crate) fn read_chunk(source: &mut dyn MemorySource, address: u64, buf: &mut [u8]) -> ChunkRead {
    let n = buf.len();
    let mut out = ChunkRead::default();
    let mut error = match source.read(address, buf) {
        ReadOutcome::Full => {
            push_run(&mut out.runs, 0, n);
            return out;
        }
        ReadOutcome::Partial(got) => {
            push_run(&mut out.runs, 0, got.min(n));
            format!("partial read ({} of {n} bytes)", got.min(n))
        }
        ReadOutcome::Failed(e) => e,
    };
    let mut pos = out.runs.last().map_or(0, |r| r.1);
    let mut first_unreadable = None;
    let mut unreadable = 0usize;
    let page = usize::try_from(PAGE_SIZE).unwrap_or(4096);
    while pos < n {
        // Skip the rest of the page that could not be read.
        let abs = address.saturating_add(pos as u64);
        let to_boundary =
            usize::try_from(PAGE_SIZE.saturating_sub(abs % PAGE_SIZE)).unwrap_or(page);
        let skip_to = pos.saturating_add(to_boundary).min(n);
        if source.is_guard_page(abs.saturating_sub(abs % PAGE_SIZE)) {
            push_run(&mut out.guard, pos, skip_to);
        } else {
            first_unreadable.get_or_insert(abs);
            unreadable = unreadable.saturating_add(skip_to.saturating_sub(pos));
        }
        pos = skip_to;
        // Then read page by page until the next failure.
        while pos < n {
            let end = pos.saturating_add(page).min(n);
            let Some(slot) = buf.get_mut(pos..end) else {
                break;
            };
            match source.read(address.saturating_add(pos as u64), slot) {
                ReadOutcome::Full => {
                    push_run(&mut out.runs, pos, end);
                    pos = end;
                }
                ReadOutcome::Partial(got) => {
                    let got = got.min(end.saturating_sub(pos));
                    push_run(&mut out.runs, pos, pos.saturating_add(got));
                    pos = pos.saturating_add(got);
                    error = format!("partial read at {:#x}", address.saturating_add(pos as u64));
                    break;
                }
                ReadOutcome::Failed(e) => {
                    error = e;
                    break;
                }
            }
        }
    }
    if let Some(first) = first_unreadable {
        out.problem = Some(format!(
            "read failed at {first:#x}: {unreadable} of {n} bytes unreadable ({error})"
        ));
    }
    out
}

/// Runs the matcher on `data` within the process deadline.
fn run_matcher(
    matcher: &mut dyn Matcher,
    data: &[u8],
    budget: &Budget,
    limits: &MemScanLimits,
) -> (Vec<Signal>, ScanStatus) {
    let timeout = budget
        .remaining_time()
        .map_or(limits.matcher_timeout, |t| t.min(limits.matcher_timeout));
    matcher.scan(data, timeout)
}

/// Scans one opened process.
#[allow(clippy::too_many_lines)]
pub fn scan_process(
    pid: u32,
    source: &mut dyn MemorySource,
    matcher: &mut dyn Matcher,
    limits: &MemScanLimits,
    policy: &Policy,
) -> ProcessReport {
    let started = Instant::now();
    let deadline = started.checked_add(limits.max_duration);
    let mut report = ProcessReport::not_scanned(pid, ProcessOutcome::Scanned);
    report.status = ScanStatus::Complete;
    let max_regions = usize::try_from(limits.max_regions).unwrap_or(usize::MAX);
    let list = match source.regions(max_regions) {
        Ok(l) => l,
        Err(e) => {
            let mut r = ProcessReport::not_scanned(
                pid,
                ProcessOutcome::Failed {
                    reason: format!("region enumeration failed: {e}"),
                },
            );
            r.duration_ms = elapsed_ms(started);
            return r;
        }
    };
    let image_path = source.image_path();
    report.image = match &image_path {
        Ok(Some(p)) => Some(p.display().to_string()),
        _ => None,
    };
    if list.truncated {
        report.status = report.status.with_partial(format!(
            "more than {max_regions} regions; the rest was not enumerated"
        ));
    }
    if list.malformed > 0 {
        report.status = report.status.with_partial(format!(
            "{} region entries could not be decoded",
            list.malformed
        ));
    }
    if let Some(reason) = &list.incomplete {
        report.status = report.status.with_partial(format!(
            "region enumeration ended early ({reason}); the rest was not enumerated"
        ));
    }

    let mut budget = Budget::new(ScanLimits {
        max_total_unpacked: limits.max_process_bytes,
        max_entries: limits.max_regions,
        max_duration: limits.max_duration,
        ..ScanLimits::default()
    });
    let overlap = usize::try_from(limits.effective_overlap()).unwrap_or(usize::MAX);
    let mut all_signals: Vec<Signal> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut seam: Vec<u8> = Vec::new();
    let mut carry = Carry::default();
    let mut matcher_incomplete: u64 = 0;
    let mut stop: Option<String> = None;

    for region in &list.regions {
        report.regions_total = report.regions_total.saturating_add(1);
        let mut rr = RegionReport::new(region);
        let path = region_path(region);
        rr.signals = region_signals(region)
            .into_iter()
            .map(|s| at(s, &path))
            .collect();
        if let Some(reason) = region.unscannable_reason() {
            carry.reset();
            report.regions_unscannable = report.regions_unscannable.saturating_add(1);
            rr.status = ScanStatus::unscanned(reason);
            finish_region(&mut report, &mut all_signals, rr, limits, false);
            continue;
        }
        if stop.is_none()
            && let Err(hit) = budget.charge_entry()
        {
            stop = Some(format!("process budget exhausted ({hit})"));
        }
        if stop.is_some() {
            carry.reset();
            report.regions_over_budget = report.regions_over_budget.saturating_add(1);
            rr.status = ScanStatus::unscanned("process budget exhausted");
            finish_region(&mut report, &mut all_signals, rr, limits, false);
            continue;
        }
        let continues = carry.end == Some(region.base) && !carry.bytes.is_empty();
        let to_scan = region.size.min(limits.max_region_bytes);
        let mut partial = false;
        if to_scan < region.size {
            partial = true;
            rr.status = rr.status.with_partial(format!(
                "region larger than {} bytes; only the start was scanned",
                limits.max_region_bytes
            ));
        }
        let mut counted_until = 0u64;
        let mut scanned_until = 0u64;
        let mut guard_until = 0u64;
        let mut reached_end = false;
        let mut last_ids: Vec<(SignalSource, String)> = Vec::new();
        let mut plan = chunks(to_scan, limits.chunk_size, limits.overlap).peekable();
        while let Some((offset, len)) = plan.next() {
            let last = plan.peek().is_none();
            if let Err(hit) = budget.check_deadline() {
                stop = Some(format!("process budget exhausted ({hit})"));
            } else if let Err(hit) =
                budget.charge_bytes(offset.saturating_add(len).saturating_sub(counted_until))
            {
                stop = Some(format!("process budget exhausted ({hit})"));
            }
            if let Some(reason) = &stop {
                partial = true;
                rr.status = rr.status.with_partial(reason.clone());
                break;
            }
            let Ok(n) = usize::try_from(len) else {
                partial = true;
                rr.status = rr.status.with_partial("chunk does not fit in memory");
                break;
            };
            let address = region.base.saturating_add(offset);
            let ChunkRead {
                runs,
                guard,
                problem,
            } = read_chunk(source, address, prepare(&mut buf, n));
            if let Some(problem) = problem {
                partial = true;
                rr.status = rr.status.with_partial(problem);
            }
            counted_until = offset.saturating_add(len);
            for &(s, e) in &guard {
                let (g0, g1) = (
                    offset.saturating_add(s as u64),
                    offset.saturating_add(e as u64),
                );
                // Chunks overlap: count every guard byte once.
                rr.guard_bytes = rr
                    .guard_bytes
                    .saturating_add(g1.saturating_sub(g0.max(guard_until)));
                guard_until = guard_until.max(g1);
            }
            let mut chunk_ids = Vec::new();
            for &(s, e) in &runs {
                let Some(data) = buf.get(s..e) else {
                    continue;
                };
                let run_start = offset.saturating_add(s as u64);
                let run_end = offset.saturating_add(e as u64);
                // Count every byte once although chunks overlap (the overlap actually used).
                rr.bytes_scanned = rr
                    .bytes_scanned
                    .saturating_add(run_end.saturating_sub(run_start.max(scanned_until)));
                scanned_until = scanned_until.max(run_end);
                let (signals, status) = run_matcher(matcher, data, &budget, limits);
                if !status.is_complete() {
                    matcher_incomplete = matcher_incomplete.saturating_add(1);
                    rr.status = rr.status.merge(status);
                }
                for s in signals {
                    chunk_ids.push((s.source, s.id.clone()));
                    add_match(&mut rr.signals, s, &path, run_start);
                }
            }
            // Rule strings that start in the previous, adjacent region and end in this one.
            if offset == 0
                && continues
                && let Some(&(0, e)) = runs.first()
                && let Some(head) = buf.get(..e.min(overlap))
            {
                seam.clear();
                seam.extend_from_slice(&carry.bytes);
                seam.extend_from_slice(head);
                let seam_path = format!(
                    "mem:{:#x}-{:#x}",
                    region.base.saturating_sub(carry.bytes.len() as u64),
                    region.base.saturating_add(head.len() as u64)
                );
                let (signals, status) = run_matcher(matcher, &seam, &budget, limits);
                if !status.is_complete() {
                    matcher_incomplete = matcher_incomplete.saturating_add(1);
                    rr.status = rr.status.merge(status);
                }
                let carry_len = carry.bytes.len() as u64;
                for mut s in signals {
                    let known = carry
                        .ids
                        .iter()
                        .any(|(src, id)| *src == s.source && *id == s.id);
                    let in_region = rr.signals.iter().any(|have| {
                        have.source == s.source
                            && have.id == s.id
                            && have.path.iter().map(String::as_str).eq([path.as_str()])
                    });
                    if known {
                        // The previous region's last chunk found this signal and reported every
                        // match lying wholly inside the carried tail; the seam's other entries
                        // (crossing into this region, or inside it) and its own truncation count
                        // must not vanish with the signal (audit finding L-2).
                        s.evidence
                            .retain(|e| e.offset.saturating_add(e.length) > carry_len);
                        if in_region {
                            seam_to_region(&mut s, carry_len);
                            add_match(&mut rr.signals, s, &path, 0);
                        } else {
                            let lost =
                                (s.evidence.len() as u64).saturating_add(s.evidence_truncated);
                            count_on_previous(&mut report, &mut all_signals, &carry, &s, lost);
                        }
                    } else if in_region {
                        // Already found in this region: express the seam's evidence
                        // relative to the region before merging it.
                        seam_to_region(&mut s, carry_len);
                        add_match(&mut rr.signals, s, &path, 0);
                    } else {
                        add_match(&mut rr.signals, s, &seam_path, 0);
                    }
                }
            }
            if last {
                last_ids = chunk_ids;
                reached_end = to_scan == region.size
                    && runs.last().is_some_and(|&(_, e)| e == n)
                    && stop.is_none();
                if reached_end {
                    let tail = runs
                        .last()
                        .and_then(|&(s, e)| buf.get(s.max(e.saturating_sub(overlap))..e))
                        .unwrap_or_default();
                    wipe(&mut carry.bytes);
                    carry.bytes.extend_from_slice(tail);
                }
            }
        }
        if reached_end {
            carry.end = Some(region.end());
            carry.ids = last_ids;
        } else {
            carry.reset();
        }
        report.regions_scanned = report.regions_scanned.saturating_add(1);
        report.bytes_scanned = report.bytes_scanned.saturating_add(rr.bytes_scanned);
        report.guard_bytes = report.guard_bytes.saturating_add(rr.guard_bytes);
        if partial {
            report.regions_partial = report.regions_partial.saturating_add(1);
        }
        let (signals_at, report_at) = (all_signals.len(), report.regions.len());
        finish_region(&mut report, &mut all_signals, rr, limits, true);
        if reached_end {
            carry.prev_signals = signals_at;
            carry.prev_report = (report.regions.len() > report_at).then_some(report_at);
        }
    }
    wipe(&mut buf);
    wipe(&mut seam);
    carry.reset();

    if let Some(reason) = stop {
        report.status = report.status.with_partial(reason);
    }
    if report.regions_partial > 0 {
        report.status = report.status.with_partial(format!(
            "{} region(s) only partially scanned (see the region reports)",
            report.regions_partial
        ));
    }
    if matcher_incomplete > 0 {
        report.status = report.status.with_partial(format!(
            "matcher incomplete on {matcher_incomplete} chunk(s)"
        ));
    }

    report.image_check = match image_path {
        Ok(Some(p)) => image_check(source, &list.regions, &p, limits, deadline),
        Ok(None) => ImageCheck::NotApplicable {
            reason: "backend has no PE image check".to_owned(),
        },
        Err(e) => ImageCheck::Failed {
            reason: format!("image path unavailable: {e}"),
        },
    };
    match &report.image_check {
        ImageCheck::Failed { reason } => {
            report.status = report
                .status
                .with_partial(format!("main image check failed: {reason}"));
        }
        ImageCheck::Incomplete { reason, .. } => {
            report.status = report
                .status
                .with_partial(format!("main image check incomplete: {reason}"));
        }
        _ => {}
    }
    all_signals.extend(image_signals(&report.image_check));
    let d = decide(&all_signals, policy);
    report.verdict = d.verdict;
    report.score = d.score;
    report.reasons = d.reasons;
    report.duration_ms = elapsed_ms(started);
    report
}

/// Adds a matcher signal found `delta` bytes into the address range named by `path`. Its
/// evidence offsets (relative to the scanned chunk) are moved onto that range. A signal with the
/// same source and id that is already present stays the only one (signals are de-duplicated
/// per region) and takes over the evidence when it names the same range; evidence it cannot
/// take (another range) is counted as truncated — never dropped silently (D-60).
fn add_match(signals: &mut Vec<Signal>, mut signal: Signal, path: &str, delta: u64) {
    signal.rebase_evidence(delta);
    if let Some(have) = signals
        .iter_mut()
        .find(|have| have.source == signal.source && have.id == signal.id)
    {
        if have.path.iter().map(String::as_str).eq([path]) {
            have.merge_evidence(&signal);
        } else {
            have.evidence_truncated = have
                .evidence_truncated
                .saturating_add(signal.evidence.len() as u64)
                .saturating_add(signal.evidence_truncated);
        }
    } else {
        signals.push(at(signal, path));
    }
}

/// Moves the evidence of a seam match (relative to the seam, which starts `carry` bytes before
/// the region) onto the region. An entry that starts in the previous region has no
/// region-relative offset and is counted as truncated.
fn seam_to_region(signal: &mut Signal, carry: u64) {
    let before = signal.evidence.len();
    signal.evidence.retain(|e| e.offset >= carry);
    let dropped = before.saturating_sub(signal.evidence.len()) as u64;
    signal.evidence_truncated = signal.evidence_truncated.saturating_add(dropped);
    for e in &mut signal.evidence {
        e.offset = e.offset.saturating_sub(carry);
    }
}

/// Counts `lost` evidence entries of a seam match that is dropped because the previous region
/// already reported the same signal (audit finding L-2): they are added to that signal's
/// `evidence_truncated`, both in the process-wide list and in the region's report, so the
/// count is never silently lost.
fn count_on_previous(
    report: &mut ProcessReport,
    all: &mut [Signal],
    carry: &Carry,
    seam: &Signal,
    lost: u64,
) {
    if lost == 0 {
        return;
    }
    let same = |s: &&mut Signal| s.source == seam.source && s.id == seam.id;
    if let Some(s) = all
        .get_mut(carry.prev_signals..)
        .and_then(|prev| prev.iter_mut().find(same))
    {
        s.evidence_truncated = s.evidence_truncated.saturating_add(lost);
    }
    if let Some(s) = carry
        .prev_report
        .and_then(|i| report.regions.get_mut(i))
        .and_then(|rr| rr.signals.iter_mut().find(same))
    {
        s.evidence_truncated = s.evidence_truncated.saturating_add(lost);
    }
}

/// Attaches the region location to a signal.
fn at(mut signal: Signal, path: &str) -> Signal {
    signal.path = vec![path.to_owned()];
    signal
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn finish_region(
    report: &mut ProcessReport,
    all: &mut Vec<Signal>,
    rr: RegionReport,
    limits: &MemScanLimits,
    counts_status: bool,
) {
    all.extend(rr.signals.iter().cloned());
    let interesting = !rr.signals.is_empty() || (counts_status && !rr.status.is_complete());
    if !interesting {
        return;
    }
    if report.regions.len() < limits.max_reported_regions {
        report.regions.push(rr);
    } else {
        report.regions_not_reported = report.regions_not_reported.saturating_add(1);
    }
}

/// Heuristic signals from the image check (source `Memory`, capped below `Suspicious`).
fn image_signals(check: &ImageCheck) -> Vec<Signal> {
    let mut out = Vec::new();
    let (compared, relocated) = match check {
        ImageCheck::Unmodified {
            compared,
            relocated,
            ..
        }
        | ImageCheck::Modified {
            compared,
            relocated,
            ..
        }
        | ImageCheck::Incomplete {
            compared,
            relocated,
            ..
        } => (*compared, *relocated),
        _ => (0, 0),
    };
    if compared > 0 && relocated > compared / RELOC_DENSITY_DIVISOR {
        out.push(
            Signal::suspicious(
                SignalSource::Memory,
                40,
                15,
                ID_RELOC_DENSITY,
                format!(
                    "main image file relocates {relocated} of {compared} compared code bytes \
                     (abnormal density: crafted to make code look relocated)"
                ),
            )
            .with_attack(vec!["T1027".to_owned()]),
        );
    }
    match check {
        ImageCheck::Modified {
            differing,
            first_difference_rva,
            ..
        } => out.push(
            Signal::suspicious(
                SignalSource::Memory,
                60,
                25,
                ID_CODE_MODIFIED,
                format!(
                    "main image code differs from the file on disk ({differing} bytes, first at \
                     RVA {first_difference_rva:#x}): hook, patch or module stomping"
                ),
            )
            .with_attack(vec!["T1055".to_owned(), "T1027.002".to_owned()]),
        ),
        ImageCheck::HeaderMismatch { reason } => out.push(
            Signal::suspicious(
                SignalSource::Memory,
                60,
                25,
                ID_IMAGE_MISMATCH,
                format!("main image in memory does not match its file: {reason}"),
            )
            .with_attack(vec!["T1055.012".to_owned()]),
        ),
        _ => {}
    }
    out
}

/// Reads the image file through a handle opened without following links (av-fs), at most `max`
/// bytes, stopping at the process deadline.
fn read_image_file(path: &Path, max: u64, deadline: Option<Instant>) -> Result<Vec<u8>, String> {
    let safe = av_fs::open_file_no_follow(&av_fs::verbatim_exact(path), false)
        .map_err(|e| format!("cannot open image file without following links: {e}"))?;
    let mut file: &std::fs::File = safe.file();
    let mut data = Vec::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("process time budget exhausted while reading the image file".to_owned());
        }
        let n = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n.min(chunk.len()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read image file: {e}")),
        };
        if (data.len() as u64).saturating_add(n as u64) > max {
            return Err(format!("image file larger than {max} bytes"));
        }
        data.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    Ok(data)
}

/// Picks the main image base from an [`ImageLocation`], or the check result when it cannot.
fn locate_main_image(loc: &ImageLocation) -> Result<u64, ImageCheck> {
    match (loc.peb_base, loc.file_bases.as_deref()) {
        (Some(peb), Some(files)) if files.contains(&peb) => Ok(peb),
        (Some(peb), Some([])) => Err(ImageCheck::HeaderMismatch {
            reason: format!(
                "no image mapping of the image file exists; the PEB image base {peb:#x} points \
                 elsewhere (hollowed or unmapped main image)"
            ),
        }),
        (Some(peb), Some(files)) => Err(ImageCheck::HeaderMismatch {
            reason: format!(
                "the PEB image base {peb:#x} is not the mapping of the image file ({:#x})",
                files.first().copied().unwrap_or(0)
            ),
        }),
        (Some(peb), None) => Ok(peb),
        (None, Some([only])) => Ok(*only),
        (None, Some([])) => Err(ImageCheck::HeaderMismatch {
            reason: "no image mapping of the image file exists (hollowed or unmapped main image)"
                .to_owned(),
        }),
        (None, _) => Err(ImageCheck::Failed {
            reason: format!(
                "main image base unknown ({})",
                if loc.errors.is_empty() {
                    "backend gave no location".to_owned()
                } else {
                    loc.errors.join("; ")
                }
            ),
        }),
    }
}

fn from_diff(d: CodeDiff) -> (u64, u64, u64) {
    (d.compared, d.masked, d.relocated)
}

fn image_check(
    source: &mut dyn MemorySource,
    regions: &[Region],
    path: &Path,
    limits: &MemScanLimits,
    deadline: Option<Instant>,
) -> ImageCheck {
    let disk = match read_image_file(path, limits.max_image_file, deadline) {
        Ok(d) => d,
        Err(reason) => return ImageCheck::Failed { reason },
    };
    if let Err(e) = pe::parse_headers(&disk) {
        return ImageCheck::Failed {
            reason: format!("image file: {e}"),
        };
    }
    // The base comes from the PEB and the kernel's record of mapped files, never from the
    // in-memory headers: a hollowed image can wipe or forge those.
    let location = source.image_location(regions, limits.max_image_probes);
    let base = match locate_main_image(&location) {
        Ok(b) => b,
        Err(check) => return check,
    };
    let mut hdr = [0u8; HEADER_BYTES];
    let mismatch = match source.read(base, &mut hdr) {
        ReadOutcome::Full => match pe::parse_headers(&hdr) {
            Ok(h) if h.is_dll => Some(format!(
                "the image at the main image base {base:#x} is marked as a DLL"
            )),
            Ok(_) => None,
            Err(e) => Some(format!(
                "no parseable image at the main image base {base:#x}: {e}"
            )),
        },
        ReadOutcome::Partial(_) | ReadOutcome::Failed(_) => Some(format!(
            "headers at the main image base {base:#x} are unreadable"
        )),
    };
    let result = if let Some(reason) = mismatch {
        ImageCheck::HeaderMismatch { reason }
    } else {
        let mut read = |rva: u32, out: &mut [u8]| -> Result<(), String> {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err("process time budget exhausted".to_owned());
            }
            match source.read(base.saturating_add(u64::from(rva)), out) {
                ReadOutcome::Full => Ok(()),
                ReadOutcome::Partial(n) => {
                    Err(format!("partial read ({n} of {} bytes)", out.len()))
                }
                ReadOutcome::Failed(e) => Err(e),
            }
        };
        match pe::check_image(
            &hdr,
            &disk,
            base,
            u64::from(limits.max_code_compare),
            &mut read,
        ) {
            CodeCheck::Unmodified(d) => {
                let (compared, masked, relocated) = from_diff(d);
                ImageCheck::Unmodified {
                    compared,
                    masked,
                    relocated,
                }
            }
            CodeCheck::Modified(d) => {
                let (compared, masked, relocated) = from_diff(d);
                ImageCheck::Modified {
                    compared,
                    masked,
                    relocated,
                    differing: d.differing,
                    first_difference_rva: d.first_difference_rva.unwrap_or(0),
                }
            }
            CodeCheck::Incomplete(d, reason) => {
                let (compared, masked, relocated) = from_diff(d);
                ImageCheck::Incomplete {
                    compared,
                    masked,
                    relocated,
                    reason,
                }
            }
            CodeCheck::HeaderMismatch(reason) => ImageCheck::HeaderMismatch { reason },
            CodeCheck::Failed(reason) => ImageCheck::Failed { reason },
        }
    };
    hdr.fill(0);
    std::hint::black_box(&hdr);
    result
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use crate::region::{ID_PRIVATE_EXEC, Protection, RegionKind};
    use av_core::{Evidence, Verdict};

    const NEEDLE: &[u8] = b"TEST-NEEDLE-0123456789";

    /// In-memory fake process: regions over one flat buffer.
    struct Fake {
        regions: Vec<Region>,
        memory: Vec<u8>,
        /// Reads at or above this address fail (to simulate a partial copy).
        fail_from: u64,
        /// Unreadable address ranges `[start, end)` (to simulate a no-access page).
        holes: Vec<(u64, u64)>,
        /// Pages (within `holes`) that the fake kernel reports as guard pages.
        guards: Vec<u64>,
        image: Result<Option<PathBuf>, String>,
        location: ImageLocation,
        incomplete: Option<String>,
    }

    impl MemorySource for Fake {
        fn regions(&mut self, max: usize) -> Result<RegionList, String> {
            let truncated = self.regions.len() > max;
            Ok(RegionList {
                regions: self.regions.iter().take(max).cloned().collect(),
                truncated,
                malformed: 0,
                incomplete: self.incomplete.clone(),
            })
        }
        fn read(&mut self, address: u64, buf: &mut [u8]) -> ReadOutcome {
            let start = address as usize;
            let mut limit = self.fail_from;
            for &(h0, h1) in &self.holes {
                if address >= h0 && address < h1 {
                    limit = address;
                } else if h0 > address {
                    limit = limit.min(h0);
                }
            }
            let avail = (limit as usize).saturating_sub(start).min(buf.len());
            if avail == 0 {
                return ReadOutcome::Failed("simulated".to_owned());
            }
            buf[..avail].copy_from_slice(&self.memory[start..start + avail]);
            if avail == buf.len() {
                ReadOutcome::Full
            } else {
                ReadOutcome::Partial(avail)
            }
        }
        fn is_guard_page(&mut self, page: u64) -> bool {
            self.guards.contains(&page)
        }
        fn image_path(&mut self) -> Result<Option<PathBuf>, String> {
            self.image.clone()
        }
        fn image_location(&mut self, _: &[Region], _: usize) -> ImageLocation {
            self.location.clone()
        }
    }

    fn region(base: u64, size: u64, prot: &str, kind: RegionKind) -> Region {
        let b = prot.as_bytes();
        Region {
            base,
            size,
            allocation_base: base,
            protection: Protection {
                read: b[0] == b'r',
                write: b[1] == b'w',
                execute: b[2] == b'x',
                guard: prot.ends_with("+guard"),
            },
            kind,
            special: false,
            label: None,
        }
    }

    fn matcher() -> impl FnMut(&[u8], Duration) -> (Vec<Signal>, ScanStatus) {
        |data: &[u8], _t: Duration| {
            let hit = data.windows(NEEDLE.len()).any(|w| w == NEEDLE);
            let s = if hit {
                vec![Signal::malicious(
                    SignalSource::Yara,
                    100,
                    100,
                    "NEEDLE",
                    "needle",
                )]
            } else {
                Vec::new()
            };
            (s, ScanStatus::Complete)
        }
    }

    fn small_limits() -> MemScanLimits {
        MemScanLimits {
            chunk_size: 64,
            overlap: 32,
            ..MemScanLimits::default()
        }
    }

    fn fake(memory: Vec<u8>, regions: Vec<Region>) -> Fake {
        Fake {
            fail_from: memory.len() as u64,
            holes: Vec::new(),
            guards: Vec::new(),
            regions,
            memory,
            image: Ok(None),
            location: ImageLocation::default(),
            incomplete: None,
        }
    }

    #[test]
    fn finds_a_needle_across_a_chunk_border_with_its_region() {
        let mut mem = vec![0u8; 0x400];
        // Straddles the border of the first 64-byte chunk inside region 2 (base 0x200).
        mem[0x200 + 50..0x200 + 50 + NEEDLE.len()].copy_from_slice(NEEDLE);
        let mut src = fake(
            mem,
            vec![
                region(0, 0x200, "rw-", RegionKind::Private),
                region(0x200, 0x100, "r-x", RegionKind::Private),
                region(0x300, 0x100, "---", RegionKind::Private),
            ],
        );
        let r = scan_process(
            7,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(r.status.is_complete(), "{:?}", r.status);
        assert_eq!(
            (r.regions_total, r.regions_scanned, r.regions_unscannable),
            (3, 2, 1)
        );
        assert_eq!(r.bytes_scanned, 0x300);
        assert_eq!(r.regions.len(), 1);
        let hit = &r.regions[0];
        assert_eq!(
            (hit.base, hit.size, hit.protection.as_str()),
            (0x200, 0x100, "r-x")
        );
        let ids: Vec<_> = hit.signals.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, [ID_PRIVATE_EXEC, "NEEDLE"]);
        assert_eq!(hit.signals[1].path, ["mem:0x200-0x300"]);
        // The serialised report never contains memory contents.
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("TEST-NEEDLE"));
    }

    #[test]
    fn clean_process_and_heuristics_alone_stay_below_suspicious() {
        let mut src = fake(
            vec![0u8; 0x200],
            vec![
                region(0, 0x100, "rwx", RegionKind::Private),
                region(0x100, 0x100, "r-x", RegionKind::Mapped),
            ],
        );
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(r.verdict, Verdict::Clean);
        assert_eq!(r.score, 35);
        assert!(!r.incomplete());
    }

    #[test]
    fn partial_reads_are_reported_never_silent() {
        let mut mem = vec![0u8; 0x200];
        mem[0x10..0x10 + NEEDLE.len()].copy_from_slice(NEEDLE);
        let mut src = fake(mem, vec![region(0, 0x200, "rw-", RegionKind::Private)]);
        src.fail_from = 0x80;
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        // The readable part was still scanned.
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(r.incomplete());
        assert_eq!(r.regions_partial, 1);
        let reasons = r.regions[0].status.reasons().join("; ");
        assert!(reasons.contains("read failed at 0x80"), "{reasons}");
    }

    #[test]
    fn budgets_are_enforced_and_reported() {
        let regions: Vec<_> = (0..10)
            .map(|i| region(i * 0x100, 0x100, "rw-", RegionKind::Private))
            .collect();
        let mem = vec![0u8; 0xA00];
        // Region cap.
        let limits = MemScanLimits {
            max_regions: 4,
            ..small_limits()
        };
        let r = scan_process(
            1,
            &mut fake(mem.clone(), regions.clone()),
            &mut matcher(),
            &limits,
            &Policy::default(),
        );
        assert_eq!(r.regions_total, 4);
        assert!(r.incomplete());
        // Byte cap per process.
        let limits = MemScanLimits {
            max_process_bytes: 0x250,
            ..small_limits()
        };
        let r = scan_process(
            1,
            &mut fake(mem.clone(), regions.clone()),
            &mut matcher(),
            &limits,
            &Policy::default(),
        );
        assert!(r.regions_over_budget > 0);
        assert!(r.bytes_scanned <= 0x250);
        assert!(r.status.reasons().iter().any(|s| s.contains("budget")));
        // Region size cap.
        let limits = MemScanLimits {
            max_region_bytes: 0x80,
            ..small_limits()
        };
        let r = scan_process(
            1,
            &mut fake(mem, regions),
            &mut matcher(),
            &limits,
            &Policy::default(),
        );
        assert_eq!(r.bytes_scanned, 10 * 0x80);
        assert_eq!(r.regions_partial, 10);
    }

    #[test]
    fn matcher_errors_make_the_scan_incomplete() {
        let mut src = fake(
            vec![0u8; 0x100],
            vec![region(0, 0x100, "rw-", RegionKind::Private)],
        );
        let mut timeout =
            |_: &[u8], _: Duration| (Vec::new(), ScanStatus::partial("YARA scan timed out"));
        let r = scan_process(
            1,
            &mut src,
            &mut timeout,
            &small_limits(),
            &Policy::default(),
        );
        assert!(r.incomplete());
        assert!(
            r.status
                .reasons()
                .iter()
                .any(|s| s.contains("matcher incomplete"))
        );
    }

    #[test]
    fn early_end_of_region_enumeration_is_incomplete() {
        let mut src = fake(
            vec![0u8; 0x100],
            vec![region(0, 0x100, "rw-", RegionKind::Private)],
        );
        src.incomplete = Some("VirtualQueryEx failed at 0x5000 (error 5)".to_owned());
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert!(r.incomplete());
        let reasons = r.status.reasons().join("; ");
        assert!(
            reasons.contains("region enumeration ended early (VirtualQueryEx failed at 0x5000"),
            "{reasons}"
        );
    }

    /// D-60: matcher evidence (offsets relative to the scanned chunk) is moved onto the region,
    /// merged across chunks without duplicates (chunks overlap) and never carries memory bytes.
    #[test]
    fn matcher_evidence_is_relative_to_the_region_and_merged() {
        let mut mem = vec![0u8; 0x400];
        let at = [0x200 + 10, 0x200 + 50, 0x200 + 0xC0];
        for a in at {
            mem[a..a + NEEDLE.len()].copy_from_slice(NEEDLE);
        }
        let mut src = fake(
            mem,
            vec![
                region(0, 0x200, "rw-", RegionKind::Private),
                region(0x200, 0x100, "rw-", RegionKind::Private),
            ],
        );
        let mut with_evidence = |data: &[u8], _t: Duration| {
            let hits: Vec<Evidence> = data
                .windows(NEEDLE.len())
                .enumerate()
                .filter(|(_, w)| *w == NEEDLE)
                .map(|(i, _)| Evidence::pattern(i as u64, NEEDLE.len() as u64, "$n"))
                .collect();
            let s = (!hits.is_empty()).then(|| {
                Signal::malicious(SignalSource::Yara, 100, 100, "NEEDLE", "needle")
                    .with_evidence(hits)
            });
            (s.into_iter().collect(), ScanStatus::Complete)
        };
        let r = scan_process(
            1,
            &mut src,
            &mut with_evidence,
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(r.regions.len(), 1);
        let sigs: Vec<&Signal> = r.regions[0]
            .signals
            .iter()
            .filter(|s| s.id == "NEEDLE")
            .collect();
        assert_eq!(sigs.len(), 1, "still one signal per region");
        let mut offsets: Vec<u64> = sigs[0].evidence.iter().map(|e| e.offset).collect();
        offsets.sort_unstable();
        assert_eq!(offsets, [10, 50, 0xC0], "region-relative, each once");
        assert_eq!(sigs[0].path, ["mem:0x200-0x300"]);
        assert_eq!(sigs[0].evidence_truncated, 0);
    }

    /// L-2: a seam match whose signal the previous region already reported is not re-reported,
    /// but the entries the previous region could not see (a match crossing into the next
    /// region) are counted on that region's signal instead of vanishing.
    #[test]
    fn known_seam_match_counts_the_crossing_entry() {
        let mut mem = vec![0u8; 0x200];
        // Wholly inside the previous region's carried tail (its last 32 bytes) ...
        mem[0xE0..0xE0 + NEEDLE.len()].copy_from_slice(NEEDLE);
        // ... and one crossing the boundary at 0x100.
        mem[0xF8..0xF8 + NEEDLE.len()].copy_from_slice(NEEDLE);
        let mut src = fake(
            mem,
            vec![
                region(0, 0x100, "rw-", RegionKind::Private),
                region(0x100, 0x100, "r-x", RegionKind::Private),
            ],
        );
        let mut with_evidence = |data: &[u8], _t: Duration| {
            let hits: Vec<Evidence> = data
                .windows(NEEDLE.len())
                .enumerate()
                .filter(|(_, w)| *w == NEEDLE)
                .map(|(i, _)| Evidence::pattern(i as u64, NEEDLE.len() as u64, "$n"))
                .collect();
            let s = (!hits.is_empty()).then(|| {
                Signal::malicious(SignalSource::Yara, 100, 100, "NEEDLE", "needle")
                    .with_evidence(hits)
            });
            (s.into_iter().collect(), ScanStatus::Complete)
        };
        let r = scan_process(
            1,
            &mut src,
            &mut with_evidence,
            &small_limits(),
            &Policy::default(),
        );
        let hits: Vec<(u64, &Signal)> = r
            .regions
            .iter()
            .flat_map(|rr| rr.signals.iter().map(move |s| (rr.base, s)))
            .filter(|(_, s)| s.id == "NEEDLE")
            .collect();
        assert_eq!(hits.len(), 1, "reported once, by the first region");
        let (base, s) = hits[0];
        assert_eq!(base, 0);
        assert_eq!(s.path, ["mem:0x0-0x100"]);
        let offsets: Vec<u64> = s.evidence.iter().map(|e| e.offset).collect();
        assert_eq!(offsets, [0xE0]);
        assert_eq!(
            s.evidence_truncated, 1,
            "the crossing match at 0xF8 has no place in either region and is counted"
        );
        assert_eq!(r.verdict, Verdict::Malicious);
    }

    #[test]
    fn finds_a_needle_split_across_adjacent_regions() {
        let mut mem = vec![0u8; 0x200];
        // RW region ends at 0x100, RX region starts there: the string straddles the boundary.
        mem[0x100 - 10..0x100 + 12].copy_from_slice(NEEDLE);
        let regions = vec![
            region(0, 0x100, "rw-", RegionKind::Private),
            region(0x100, 0x100, "r-x", RegionKind::Private),
        ];
        let mut src = fake(mem.clone(), regions);
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(r.status.is_complete(), "{:?}", r.status);
        assert_eq!(r.bytes_scanned, 0x200);
        let hit: Vec<_> = r
            .regions
            .iter()
            .flat_map(|rr| rr.signals.iter().map(move |s| (rr.base, s)))
            .filter(|(_, s)| s.id == "NEEDLE")
            .collect();
        assert_eq!(hit.len(), 1);
        // Attributed to the second region, located at the seam (last/first 32 overlap bytes).
        assert_eq!(hit[0].0, 0x100);
        assert_eq!(hit[0].1.path, ["mem:0xe0-0x120"]);

        // Not adjacent (a gap between the regions): the halves are never joined.
        let mut gap = vec![0u8; 0x200];
        gap[0x100 - 10..0x100].copy_from_slice(&NEEDLE[..10]);
        gap[0x110..0x110 + 12].copy_from_slice(&NEEDLE[10..]);
        let mut src = fake(
            gap.clone(),
            vec![
                region(0, 0x100, "rw-", RegionKind::Private),
                region(0x110, 0xF0, "r-x", RegionKind::Private),
            ],
        );
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(r.verdict, Verdict::Clean);
        // Adjacent but separated by an unscannable region: not joined either.
        let mut src = fake(
            gap,
            vec![
                region(0, 0x100, "rw-", RegionKind::Private),
                region(0x100, 0x10, "---", RegionKind::Private),
                region(0x110, 0xF0, "r-x", RegionKind::Private),
            ],
        );
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(r.verdict, Verdict::Clean);

        // A string entirely inside the first region's tail stays attributed to that region only.
        let mut tail = vec![0u8; 0x200];
        tail[0xE0..0xE0 + NEEDLE.len()].copy_from_slice(NEEDLE);
        let mut src = fake(
            tail,
            vec![
                region(0, 0x100, "rw-", RegionKind::Private),
                region(0x100, 0x100, "rw-", RegionKind::Private),
            ],
        );
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        let bases: Vec<u64> = r
            .regions
            .iter()
            .filter(|rr| rr.signals.iter().any(|s| s.id == "NEEDLE"))
            .map(|rr| rr.base)
            .collect();
        assert_eq!(bases, [0]);
    }

    #[test]
    fn an_unreadable_page_does_not_hide_the_rest_of_the_chunk() {
        let mut mem = vec![0u8; 0x3000];
        mem[0x2100..0x2100 + NEEDLE.len()].copy_from_slice(NEEDLE);
        let mut src = fake(mem, vec![region(0, 0x3000, "rw-", RegionKind::Private)]);
        src.holes = vec![(0x1000, 0x2000)];
        let limits = MemScanLimits {
            chunk_size: 0x4000,
            overlap: 32,
            ..MemScanLimits::default()
        };
        let r = scan_process(1, &mut src, &mut matcher(), &limits, &Policy::default());
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(r.incomplete());
        assert_eq!((r.regions_partial, r.bytes_scanned), (1, 0x2000));
        let reasons = r.regions[0].status.reasons().join("; ");
        assert!(
            reasons.contains("read failed at 0x1000: 4096 of 12288 bytes unreadable"),
            "{reasons}"
        );
    }

    #[test]
    fn guard_pages_are_counted_not_gaps_but_other_holes_stay_partial() {
        let mut mem = vec![0u8; 0x4000];
        mem[0x2100..0x2100 + NEEDLE.len()].copy_from_slice(NEEDLE);
        let limits = MemScanLimits {
            chunk_size: 0x1800,
            overlap: 0x800,
            ..MemScanLimits::default()
        };
        // Page 0x1000 is a kernel-confirmed guard page: complete, counted once despite overlap.
        let mut src = fake(
            mem.clone(),
            vec![region(0, 0x4000, "rw-", RegionKind::Private)],
        );
        src.holes = vec![(0x1000, 0x2000)];
        src.guards = vec![0x1000];
        let r = scan_process(1, &mut src, &mut matcher(), &limits, &Policy::default());
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(!r.incomplete(), "{:?}", r.status);
        assert_eq!(r.regions_partial, 0);
        assert_eq!((r.guard_bytes, r.bytes_scanned), (0x1000, 0x3000));
        let reported = r.regions.iter().find(|rr| rr.base == 0).unwrap();
        assert_eq!(reported.guard_bytes, 0x1000);
        let json = serde_json::to_string(reported).unwrap();
        assert!(json.contains(r#""guard_bytes":4096"#), "{json}");

        // A second hole the source does not confirm still makes the region partial.
        let mut src = fake(mem, vec![region(0, 0x4000, "rw-", RegionKind::Private)]);
        src.holes = vec![(0x1000, 0x2000), (0x3000, 0x4000)];
        src.guards = vec![0x1000];
        let r = scan_process(1, &mut src, &mut matcher(), &limits, &Policy::default());
        assert!(r.incomplete());
        assert_eq!((r.regions_partial, r.guard_bytes), (1, 0x1000));
        let reasons = r.regions[0].status.reasons().join("; ");
        assert!(
            reasons.contains("read failed at 0x3000: 4096 of"),
            "{reasons}"
        );
        assert!(
            !reasons.contains("0x1000"),
            "guard page reported as a gap: {reasons}"
        );
    }

    #[test]
    fn bytes_scanned_uses_the_overlap_actually_used() {
        let mut src = fake(
            vec![0u8; 0x100],
            vec![region(0, 0x100, "rw-", RegionKind::Private)],
        );
        // An overlap above half a chunk is clamped by the planner; every byte counts once.
        let limits = MemScanLimits {
            chunk_size: 64,
            overlap: 100,
            ..MemScanLimits::default()
        };
        let r = scan_process(1, &mut src, &mut matcher(), &limits, &Policy::default());
        assert_eq!(r.bytes_scanned, 0x100);
        assert!(r.status.is_complete());
    }

    /// A process whose main image (`code` at RVA 0x1000, one DIR64 relocation at each RVA in
    /// `relocs`) is mapped at 0x10000 and correctly relocated; returns the file path, the memory
    /// and the regions.
    fn mapped_image(code: &[u8], relocs: &[u32], tag: &str) -> (PathBuf, Vec<u8>, Vec<Region>) {
        let disk = pe::build_test_image(code, relocs, 42);
        let dir = std::env::temp_dir().join(format!("av-memscan-img-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("main.exe");
        std::fs::write(&path, &disk).unwrap();
        let mut mem = vec![0u8; 0x13000];
        mem[0x10000..0x10200].copy_from_slice(&disk[..0x200]);
        mem[0x11000..0x11000 + code.len()].copy_from_slice(code);
        let delta = 0x10000u64.wrapping_sub(pe::TEST_IMAGE_BASE);
        for &rva in relocs {
            let at = 0x10000 + rva as usize;
            let v = u64::from_le_bytes(mem[at..at + 8].try_into().unwrap()).wrapping_add(delta);
            mem[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        let regions = vec![
            region(0x10000, 0x1000, "r--", RegionKind::Image),
            Region {
                allocation_base: 0x10000,
                ..region(0x11000, 0x1000, "r-x", RegionKind::Image)
            },
        ];
        (path, mem, regions)
    }

    fn located(mem: Vec<u8>, regions: Vec<Region>, path: &Path) -> Fake {
        let mut src = fake(mem, regions);
        src.image = Ok(Some(path.to_path_buf()));
        src.location = ImageLocation {
            peb_base: Some(0x10000),
            file_bases: Some(vec![0x10000]),
            errors: Vec::new(),
        };
        src
    }

    fn scan_fake(src: &mut Fake) -> ProcessReport {
        scan_process(1, src, &mut matcher(), &small_limits(), &Policy::default())
    }

    #[test]
    fn image_check_flags_a_patched_main_image() {
        let code: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let (path, mem, regions) = mapped_image(&code, &[0x1008], "patch");
        let r = scan_fake(&mut located(mem.clone(), regions.clone(), &path));
        assert_eq!(
            r.image_check,
            ImageCheck::Unmodified {
                compared: 256,
                masked: 0,
                relocated: 8
            }
        );
        assert!(r.reasons.is_empty());
        assert!(r.status.is_complete(), "{:?}", r.status);
        // A patched pointer in the relocated slot.
        let mut slot = mem.clone();
        slot[0x11008..0x11010].copy_from_slice(&7u64.to_le_bytes());
        let r = scan_fake(&mut located(slot, regions.clone(), &path));
        assert!(
            matches!(
                r.image_check,
                ImageCheck::Modified {
                    first_difference_rva: 0x1008,
                    ..
                }
            ),
            "{:?}",
            r.image_check
        );
        // Inline patch in the code section.
        let mut patched = mem;
        patched[0x11020] ^= 0xFF;
        let r = scan_fake(&mut located(patched, regions, &path));
        assert!(matches!(
            r.image_check,
            ImageCheck::Modified {
                first_difference_rva: 0x1020,
                differing: 1,
                ..
            }
        ));
        assert_eq!(r.reasons, [ID_CODE_MODIFIED]);
        assert_eq!(
            r.verdict,
            Verdict::Clean,
            "a heuristic alone never convicts"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn hollowed_or_tampered_main_images_are_flagged_never_silent() {
        let code: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let (path, mem, regions) = mapped_image(&code, &[0x1008], "hollow");
        let mismatch = |r: &ProcessReport| {
            assert!(
                matches!(r.image_check, ImageCheck::HeaderMismatch { .. }),
                "{:?}",
                r.image_check
            );
            assert_eq!(r.reasons, [ID_IMAGE_MISMATCH]);
        };
        // Wiped MZ/PE headers at the PEB image base.
        let mut wiped = mem.clone();
        wiped[0x10000..0x10200].fill(0);
        mismatch(&scan_fake(&mut located(wiped, regions.clone(), &path)));
        // Headers rewritten to claim a DLL (main-image discovery used to skip DLLs).
        let mut dll = mem.clone();
        dll[0x10000 + 0x84 + 19] |= 0x20;
        mismatch(&scan_fake(&mut located(dll, regions.clone(), &path)));
        // Header page made inaccessible.
        let mut src = located(mem.clone(), regions.clone(), &path);
        src.holes = vec![(0x10000, 0x11000)];
        mismatch(&scan_fake(&mut src));
        // The PEB points at memory that is not a mapping of the image file.
        let mut src = located(mem.clone(), regions.clone(), &path);
        src.location.file_bases = Some(Vec::new());
        mismatch(&scan_fake(&mut src));
        let mut src = located(mem.clone(), regions.clone(), &path);
        src.location.file_bases = Some(vec![0x40000]);
        mismatch(&scan_fake(&mut src));
        // A failed check makes the scan incomplete (never a clean, complete result).
        let mut src = located(mem.clone(), regions.clone(), &path);
        src.location = ImageLocation {
            errors: vec!["PEB unreadable".to_owned()],
            ..ImageLocation::default()
        };
        let r = scan_fake(&mut src);
        assert!(matches!(r.image_check, ImageCheck::Failed { .. }));
        assert!(r.incomplete());
        assert!(
            r.status
                .reasons()
                .iter()
                .any(|s| s.contains("main image check failed") && s.contains("PEB unreadable"))
        );
        // The image path query failed: Failed with the error, not "not applicable".
        let mut src = located(mem, regions, &path);
        src.image = Err("QueryFullProcessImageNameW failed (error 31)".to_owned());
        let r = scan_fake(&mut src);
        assert_eq!(
            r.image_check,
            ImageCheck::Failed {
                reason: "image path unavailable: QueryFullProcessImageNameW failed (error 31)"
                    .to_owned()
            }
        );
        assert!(r.incomplete());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn capped_code_comparison_is_incomplete_and_dense_relocations_are_flagged() {
        let code: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        // Relocations over every byte of the code section.
        let relocs: Vec<u32> = (0..32).map(|i| 0x1000 + 8 * i).collect();
        let (path, mem, regions) = mapped_image(&code, &relocs, "dense");
        let r = scan_fake(&mut located(mem.clone(), regions.clone(), &path));
        assert_eq!(
            r.image_check,
            ImageCheck::Unmodified {
                compared: 256,
                masked: 0,
                relocated: 256
            }
        );
        assert_eq!(r.reasons, [ID_RELOC_DENSITY]);
        // A patch under the relocations is still found.
        let mut patched = mem.clone();
        patched[0x11040] ^= 1;
        let r = scan_fake(&mut located(patched, regions.clone(), &path));
        assert!(matches!(
            r.image_check,
            ImageCheck::Modified {
                first_difference_rva: 0x1040,
                ..
            }
        ));
        // Capped comparison.
        let limits = MemScanLimits {
            max_code_compare: 100,
            ..small_limits()
        };
        let mut src = located(mem, regions, &path);
        let r = scan_process(1, &mut src, &mut matcher(), &limits, &Policy::default());
        assert!(
            matches!(&r.image_check, ImageCheck::Incomplete { compared: 100, .. }),
            "{:?}",
            r.image_check
        );
        assert!(r.incomplete());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
