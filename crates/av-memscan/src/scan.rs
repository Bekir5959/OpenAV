//! The platform-neutral scan loop over a [`MemorySource`].

use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use av_core::{Budget, Policy, ScanLimits, ScanStatus, Signal, SignalSource, decide};

use crate::Matcher;
use crate::pe::{self, CodeCheck, HEADER_BYTES};
use crate::plan::chunks;
use crate::region::{ID_CODE_MODIFIED, ID_IMAGE_MISMATCH, Region, RegionKind, region_signals};
use crate::report::{ImageCheck, ProcessOutcome, ProcessReport, RegionReport};

/// Budgets for scanning one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemScanLimits {
    /// Bytes read per chunk.
    pub chunk_size: u64,
    /// Overlap between consecutive chunks: rule strings up to this length that cross a chunk
    /// border are still found.
    pub overlap: u64,
    /// Committed regions considered.
    pub max_regions: u64,
    /// Bytes scanned per region (larger regions: prefix only, reported as partial).
    pub max_region_bytes: u64,
    /// Bytes scanned per process.
    pub max_process_bytes: u64,
    /// Wall-clock time per process.
    pub max_duration: Duration,
    /// Matcher timeout per chunk.
    pub matcher_timeout: Duration,
    /// Regions listed in the report (the rest is counted).
    pub max_reported_regions: usize,
    /// Largest image file read for the image-vs-disk check.
    pub max_image_file: u64,
    /// Code bytes compared by the image-vs-disk check.
    pub max_code_compare: u32,
    /// Image regions probed when looking for the main image.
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

    /// Path of the main PE image file, if the backend supports the image-vs-disk check.
    fn image_path(&mut self) -> Option<PathBuf> {
        None
    }
}

/// Signal path element for a region: `mem:0x<start>-0x<end>`.
#[must_use]
pub fn region_path(region: &Region) -> String {
    format!("mem:{:#x}-{:#x}", region.base, region.end())
}

/// Scans one opened process.
pub fn scan_process(
    pid: u32,
    source: &mut dyn MemorySource,
    matcher: &mut dyn Matcher,
    limits: &MemScanLimits,
    policy: &Policy,
) -> ProcessReport {
    let started = Instant::now();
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
    report.image = image_path.as_ref().map(|p| p.display().to_string());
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

    let mut budget = Budget::new(ScanLimits {
        max_total_unpacked: limits.max_process_bytes,
        max_entries: limits.max_regions,
        max_duration: limits.max_duration,
        ..ScanLimits::default()
    });
    let mut all_signals: Vec<Signal> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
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
            report.regions_over_budget = report.regions_over_budget.saturating_add(1);
            rr.status = ScanStatus::unscanned("process budget exhausted");
            finish_region(&mut report, &mut all_signals, rr, limits, false);
            continue;
        }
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
        for (offset, len) in chunks(to_scan, limits.chunk_size, limits.overlap) {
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
            buf.clear();
            buf.resize(n, 0);
            let address = region.base.saturating_add(offset);
            let got = match source.read(address, &mut buf) {
                ReadOutcome::Full => n,
                ReadOutcome::Partial(got) => {
                    partial = true;
                    rr.status = rr
                        .status
                        .with_partial(format!("partial read at {address:#x}: {got} of {n} bytes"));
                    got.min(n)
                }
                ReadOutcome::Failed(e) => {
                    partial = true;
                    rr.status = rr
                        .status
                        .with_partial(format!("read failed at {address:#x}: {e}"));
                    0
                }
            };
            counted_until = offset.saturating_add(len);
            let Some(data) = buf.get(..got).filter(|d| !d.is_empty()) else {
                continue;
            };
            rr.bytes_scanned = rr.bytes_scanned.saturating_add(if offset == 0 {
                got as u64
            } else {
                (got as u64).saturating_sub(limits.overlap)
            });
            let timeout = budget
                .remaining_time()
                .map_or(limits.matcher_timeout, |t| t.min(limits.matcher_timeout));
            let (signals, status) = matcher.scan(data, timeout);
            if !status.is_complete() {
                matcher_incomplete = matcher_incomplete.saturating_add(1);
                rr.status = rr.status.merge(status);
            }
            for s in signals {
                if !rr
                    .signals
                    .iter()
                    .any(|have| have.source == s.source && have.id == s.id)
                {
                    rr.signals.push(at(s, &path));
                }
            }
        }
        report.regions_scanned = report.regions_scanned.saturating_add(1);
        report.bytes_scanned = report.bytes_scanned.saturating_add(rr.bytes_scanned);
        if partial {
            report.regions_partial = report.regions_partial.saturating_add(1);
        }
        finish_region(&mut report, &mut all_signals, rr, limits, true);
    }
    // Best effort: do not keep another process's memory around in this process.
    buf.fill(0);
    std::hint::black_box(&buf);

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
        Some(p) => image_check(source, &list.regions, &p, limits),
        None => ImageCheck::NotApplicable {
            reason: "backend has no PE image check".to_owned(),
        },
    };
    if let Some(s) = image_signal(&report.image_check) {
        all_signals.push(s);
    }
    let d = decide(&all_signals, policy);
    report.verdict = d.verdict;
    report.score = d.score;
    report.reasons = d.reasons;
    report.duration_ms = elapsed_ms(started);
    report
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

fn image_signal(check: &ImageCheck) -> Option<Signal> {
    match check {
        ImageCheck::Modified {
            differing,
            first_difference_rva,
            ..
        } => Some(
            Signal::suspicious(
                SignalSource::Memory,
                60,
                25,
                ID_CODE_MODIFIED,
                format!(
                    "main image code section differs from the file on disk ({differing} bytes, \
                     first at RVA {first_difference_rva:#x}): hook, patch or module stomping"
                ),
            )
            .with_attack(vec!["T1055".to_owned(), "T1027.002".to_owned()]),
        ),
        ImageCheck::HeaderMismatch { reason } => Some(
            Signal::suspicious(
                SignalSource::Memory,
                60,
                25,
                ID_IMAGE_MISMATCH,
                format!("main image in memory does not match its file: {reason}"),
            )
            .with_attack(vec!["T1055.012".to_owned()]),
        ),
        _ => None,
    }
}

/// Reads at most `max` bytes of a file; `None` if it is larger or unreadable.
fn read_file_bounded(path: &std::path::Path, max: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open image file: {e}"))?;
    let mut data = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read image file: {e}"))?;
    if data.len() as u64 > max {
        return Err(format!("image file larger than {max} bytes"));
    }
    Ok(data)
}

fn image_check(
    source: &mut dyn MemorySource,
    regions: &[Region],
    path: &std::path::Path,
    limits: &MemScanLimits,
) -> ImageCheck {
    let disk = match read_file_bounded(path, limits.max_image_file) {
        Ok(d) => d,
        Err(reason) => return ImageCheck::Failed { reason },
    };
    let disk_h = match pe::parse_headers(&disk) {
        Ok(h) => h,
        Err(e) => {
            return ImageCheck::Failed {
                reason: format!("image file: {e}"),
            };
        }
    };
    // Find the main image: an executable (non-DLL) image mapping, preferring one whose headers
    // describe the file on disk.
    let mut first_exe: Option<(u64, Vec<u8>)> = None;
    let mut matching: Option<(u64, Vec<u8>)> = None;
    let candidates = regions.iter().filter(|r| {
        r.kind == RegionKind::Image && r.base == r.allocation_base && r.protection.read
    });
    for r in candidates.take(limits.max_image_probes) {
        let mut hdr = vec![0u8; HEADER_BYTES];
        if source.read(r.base, &mut hdr) != ReadOutcome::Full {
            continue;
        }
        let Ok(h) = pe::parse_headers(&hdr) else {
            continue;
        };
        if h.is_dll {
            continue;
        }
        if h.time_date_stamp == disk_h.time_date_stamp && h.size_of_image == disk_h.size_of_image {
            matching = Some((r.base, hdr));
            break;
        }
        if first_exe.is_none() {
            first_exe = Some((r.base, hdr));
        }
    }
    let Some((base, hdr)) = matching.or(first_exe) else {
        return ImageCheck::Failed {
            reason: "main image not found among the image mappings".to_owned(),
        };
    };
    let mut read_code = |rva: u32, len: u32| -> Option<Vec<u8>> {
        let mut v = vec![0u8; usize::try_from(len).ok()?];
        (source.read(base.saturating_add(u64::from(rva)), &mut v) == ReadOutcome::Full).then_some(v)
    };
    match pe::check_image(&hdr, &disk, limits.max_code_compare, &mut read_code) {
        CodeCheck::Unmodified(d) => ImageCheck::Unmodified {
            compared: d.compared,
            masked: d.masked,
        },
        CodeCheck::Modified(d) => ImageCheck::Modified {
            compared: d.compared,
            masked: d.masked,
            differing: d.differing,
            first_difference_rva: disk_h
                .code_section()
                .map_or(0, |c| u64::from(c.virtual_address))
                .saturating_add(d.first_difference.unwrap_or(0)),
        },
        CodeCheck::HeaderMismatch(reason) => ImageCheck::HeaderMismatch { reason },
        CodeCheck::Failed(reason) => ImageCheck::Failed { reason },
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use crate::region::{ID_PRIVATE_EXEC, Protection};
    use av_core::Verdict;

    const NEEDLE: &[u8] = b"TEST-NEEDLE-0123456789";

    /// In-memory fake process: regions over one flat buffer.
    struct Fake {
        regions: Vec<Region>,
        memory: Vec<u8>,
        /// Reads at or above this address fail (to simulate a partial copy).
        fail_from: u64,
        image: Option<PathBuf>,
    }

    impl MemorySource for Fake {
        fn regions(&mut self, max: usize) -> Result<RegionList, String> {
            let truncated = self.regions.len() > max;
            Ok(RegionList {
                regions: self.regions.iter().take(max).cloned().collect(),
                truncated,
                malformed: 0,
            })
        }
        fn read(&mut self, address: u64, buf: &mut [u8]) -> ReadOutcome {
            let start = address as usize;
            let avail = (self.fail_from as usize)
                .saturating_sub(start)
                .min(buf.len());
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
        fn image_path(&mut self) -> Option<PathBuf> {
            self.image.clone()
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
            regions,
            memory,
            image: None,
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
    fn image_check_flags_a_patched_main_image() {
        let code: Vec<u8> = (0..256u32).map(|i| (i % 251) as u8).collect();
        let disk = pe::build_test_image(&code, &[0x1008], 42);
        let dir = std::env::temp_dir().join(format!("av-memscan-img-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("main.exe");
        std::fs::write(&path, &disk).unwrap();
        // Map the image at 0x10000: headers + code at RVA 0x1000.
        let mut mem = vec![0u8; 0x13000];
        mem[0x10000..0x10200].copy_from_slice(&disk[..0x200]);
        mem[0x11000..0x11100].copy_from_slice(&code);
        mem[0x11008..0x11010].copy_from_slice(&7u64.to_le_bytes()); // relocated pointer
        let regions = vec![
            region(0x10000, 0x1000, "r--", RegionKind::Image),
            Region {
                allocation_base: 0x10000,
                ..region(0x11000, 0x1000, "r-x", RegionKind::Image)
            },
        ];
        let mut src = fake(mem.clone(), regions.clone());
        src.image = Some(path.clone());
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
        assert_eq!(
            r.image_check,
            ImageCheck::Unmodified {
                compared: 256,
                masked: 8
            }
        );
        assert!(r.reasons.is_empty());
        // Inline patch in the code section.
        mem[0x11020] ^= 0xFF;
        let mut src = fake(mem, regions);
        src.image = Some(path);
        let r = scan_process(
            1,
            &mut src,
            &mut matcher(),
            &small_limits(),
            &Policy::default(),
        );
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
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
