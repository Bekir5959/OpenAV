// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Archive/container extraction: zip, 7z, tar, gzip in-process; rar through the separate
//! `av-rar-worker` program (UnRAR is not linked into this crate; D-63, D-80).
//!
//! CONTRACT (Phase 1, frozen): the signatures of `EntryMeta`, `Flow`, `ArchiveOutcome` and
//! `walk` do not change ([`walk_with`] adds the RAR worker location, D-80). Signal ID prefix:
//! `ARCHIVE-`.
//!
//! Rules (docs/DECISIONS.md D-03, D-19, D-21):
//! - Extracted content is **never written to disk and never executed**.
//! - `walk` itself reads every entry through the budget (`av_core::read_bounded`, or — for RAR —
//!   the worker's bytes charged to the same budget again) and hands the bounded bytes to `sink`.
//!   Budget enforcement therefore lives in exactly one place; `sink` never sees an unbounded
//!   stream.
//! - `walk` calls `budget.charge_entry()` for every entry and uses declared sizes only for early
//!   rejection / ratio hints.
//! - `sink` is called only for **file** entries whose content could be read (fully or partially).
//!   Directories are skipped. Encrypted entries are not passed to `sink`; they produce one
//!   `ARCHIVE-ENCRYPTED` signal (Suspicious) and a `Partial` status.
//! - Never panics and never returns `Err`: problems are reported via `signals` and `status`.
//!   Evasive limit hits add `av_core::limit_signal` signals; operational problems only `status`.
//!
//! Walk semantics (all formats):
//! - Only **one level** is walked. A `.tar.gz` yields one gzip entry (the tar); recursing into
//!   it is the engine's job (the shared [`Budget`] makes that safe).
//! - After a `TotalBytes`, `Entries` or `Deadline` hit the walk stops (`Partial`). After an
//!   `EntrySize` or `Ratio` hit the truncated entry is still handed to `sink` and the walk
//!   continues with the next entry where the format allows it (not inside a solid 7z block or a
//!   solid RAR archive: the rest of that block/archive is reported as not scanned).
//! - The ratio is checked against the entry's compressed size; when that is unknown (solid 7z,
//!   tar, sparse entries) or larger than the container, the **container length** is used
//!   instead, which can only under-estimate the real ratio (audit finding M-2). An entry that
//!   hits `EntrySize` while its declared size already implies a ratio above `max_ratio` also
//!   emits `LIMIT-RATIO`.
//! - Every signal ID is emitted at most once per walk; status reasons are capped.
//! - `Flow::Stop` from `sink` stops the walk; the status becomes `Partial` only if entries
//!   remained.
//! - A container that cannot be opened at all is `Unscanned`; with corrupt headers it also gets
//!   `ARCHIVE-MALFORMED`, with encrypted headers `ARCHIVE-ENCRYPTED`. If the deadline has
//!   already passed when `walk` is called, nothing is parsed (`Unscanned`, no signal).
//! - An entry whose unpacked length differs from its declared size, or whose stream is corrupt,
//!   is still handed to `sink` with whatever could be read (`BoundedRead::error` set) and emits
//!   `ARCHIVE-MALFORMED`. For zip, a stream that contradicts its header is decoded a second
//!   time without trusting the declared size, so content cannot hide behind a lying header.
//! - Entry names are used for reporting only. Names with `..`, absolute paths, drive letters,
//!   `:` (alternate data streams) or DOS device names emit `ARCHIVE-PATH-TRAVERSAL`.
//!
//! Signals emitted here (all `Suspicious`, source `Archive`):
//!
//! | ID | Confidence | Score | ATT&CK | Meaning |
//! |---|---|---|---|---|
//! | `ARCHIVE-ENCRYPTED` | 60 | 40 | T1027.013 | password-protected entries or headers |
//! | `ARCHIVE-PATH-TRAVERSAL` | 60 | 20 | T1203 | entry name escapes the extraction directory |
//! | `ARCHIVE-MALFORMED` | 40 | 10 | T1027 | corrupt headers/streams, lying sizes |
//! | `ARCHIVE-OVERLAP` | 70 | 20 | T1027 | zip entries share compressed data (bomb layout) |
//!
//! plus `LIMIT-TOTAL-BYTES`, `LIMIT-ENTRIES` and `LIMIT-RATIO` from [`av_core::limit_signal`].
//! `ARCHIVE-UNSUPPORTED-METHOD` is a status reason only (operational, no signal).
//!
//! - RAR: no worker available → `Unscanned` ("RAR worker unavailable: …"); a worker that dies
//!   or breaks the protocol → `Partial` plus `ARCHIVE-MALFORMED` (see `rar.rs`).
//!
//! Parser of untrusted input: covered by the `archive_walk` fuzz target; the RAR worker's output
//! by `rar_proto_decode`, the worker itself by `rar_worker_walk` (`crates/av-rar-worker/fuzz`).

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;

use av_core::{
    BoundedRead, Budget, LimitHit, ScanStatus, Signal, SignalSource, limit_signal, read_bounded,
};

use crate::filetype::FileType;

mod gzip;
mod rar;

pub use rar::{
    EXIT_GRACE as RAR_WORKER_EXIT_GRACE, GRACE as RAR_WORKER_GRACE, RAR_WORKER_NAME, RarWorker,
    RarWorkerLauncher, SPOOL_DIR_PREFIX as RAR_SPOOL_DIR_PREFIX, WorkerConnection, WorkerControl,
};
// Process helpers shared with the emulation client (`crate::emu`, D-103).
pub(crate) use rar::{
    ChildControl, KillOnDrop, SharedControl, Watchdog, clean, kill, wait_for_exit,
};
mod sevenz;
mod tar;
mod zip;

#[cfg(test)]
mod tests;

/// Signal ID: password-protected entries or encrypted headers.
pub const ID_ENCRYPTED: &str = "ARCHIVE-ENCRYPTED";
/// Signal ID: an entry name that would escape the extraction directory or abuse Windows paths.
pub const ID_PATH_TRAVERSAL: &str = "ARCHIVE-PATH-TRAVERSAL";
/// Signal ID: corrupt headers or streams, or sizes that contradict the data.
pub const ID_MALFORMED: &str = "ARCHIVE-MALFORMED";
/// Signal ID: zip entries whose compressed data overlaps.
pub const ID_OVERLAP: &str = "ARCHIVE-OVERLAP";
/// Status-reason prefix (no signal): compression method or feature we cannot decode.
pub const ID_UNSUPPORTED_METHOD: &str = "ARCHIVE-UNSUPPORTED-METHOD";

/// Dictionary/model memory accepted from a single decoder (7z coders, RAR dictionary — sent to
/// the RAR worker as its limit), in KiB. Larger requests are refused before any allocation
/// (D-19: 64 MiB).
const MAX_DECODER_MEMORY_KB: u32 = 64 * 1024;

/// Upper bound on the number of status reasons kept for one walk.
const MAX_REASONS: usize = 16;

/// Longest entry name (in characters) copied into a reason text.
const MAX_NAME_IN_REASON: usize = 96;

/// Metadata of an archive entry known before decompression.
#[derive(Debug, Clone)]
pub struct EntryMeta<'a> {
    /// Raw name bytes (encoding depends on the archive).
    pub name_raw: &'a [u8],
    /// Lossy UTF-8 name for reporting.
    pub name: String,
    /// Unpacked size declared in the header (untrusted).
    pub declared_size: Option<u64>,
    /// Compressed size (if known; may be absent for solid 7z blocks).
    pub compressed_size: Option<u64>,
    /// Encrypted?
    pub encrypted: bool,
    /// Directory?
    pub is_dir: bool,
}

/// Return value of `sink`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Move on to the next entry.
    Continue,
    /// Stop walking this archive (e.g. a decisive detection). `walk` reports the remaining
    /// entries as not scanned (`Partial`) only if any were left.
    Stop,
}

/// Result of `walk`. No `Default`: a status must always be set explicitly.
#[derive(Debug, Clone)]
pub struct ArchiveOutcome {
    /// Archive-level signals (encrypted entries, corrupt headers, path tricks…).
    pub signals: Vec<Signal>,
    /// How much of the archive could be walked.
    pub status: ScanStatus,
}

/// Walks a container and calls `sink` with the bounded content of every readable file entry.
///
/// - `kind`: result of `filetype::detect` (must be `is_container()`; otherwise `Unscanned`).
/// - `data`: all bytes of the container.
/// - `src_path`: the container's path if it is a file on disk. Not used: RAR containers are
///   always sent to the worker as bytes and spooled there (D-35, D-80); kept for the frozen
///   signature.
/// - `budget`: the shared budget of the top-level file.
///
/// RAR containers go to the worker next to the running executable
/// ([`RarWorker::beside_current_exe`]); [`walk_with`] takes the location explicitly.
///
/// See the module documentation for the exact semantics. Never panics on any input; a panic
/// raised by `sink` itself is propagated unchanged.
pub fn walk(
    kind: FileType,
    data: &[u8],
    src_path: Option<&Path>,
    budget: &mut Budget,
    sink: &mut dyn FnMut(&EntryMeta<'_>, BoundedRead, &mut Budget) -> Flow,
) -> ArchiveOutcome {
    walk_with(
        kind,
        data,
        src_path,
        budget,
        &RarWorker::beside_current_exe(),
        sink,
    )
}

/// [`walk`] with an explicit RAR worker (`EngineConfig::rar_worker`).
pub fn walk_with(
    kind: FileType,
    data: &[u8],
    src_path: Option<&Path>,
    budget: &mut Budget,
    rar_worker: &RarWorker,
    sink: &mut dyn FnMut(&EntryMeta<'_>, BoundedRead, &mut Budget) -> Flow,
) -> ArchiveOutcome {
    // RAR containers are sent to the worker as bytes; no path is ever handed out (D-35).
    let _ = src_path;
    let mut walker = Walker {
        budget,
        sink,
        container_len: u64::try_from(data.len()).unwrap_or(u64::MAX),
        signals: Vec::new(),
        reasons: Vec::new(),
        unscanned: false,
        in_sink: false,
    };
    // Defense in depth: the third-party parsers are not supposed to panic, but a panic on
    // hostile input must not take the scanner down. `walker` only holds plain data, so observing
    // it after an unwind is fine.
    if let Err(hit) = walker.budget.check_deadline() {
        // Out of time before we even start: operational, nothing is parsed.
        walker.unscanned(format!("{hit} exceeded"));
        return walker.finish();
    }
    let result = catch_unwind(AssertUnwindSafe(|| match kind {
        FileType::Zip | FileType::Ooxml | FileType::Jar | FileType::Apk | FileType::Msix => {
            zip::walk(&mut walker, data);
        }
        FileType::SevenZip => sevenz::walk(&mut walker, data),
        FileType::Tar => tar::walk(&mut walker, data),
        FileType::Gzip => gzip::walk(&mut walker, data),
        FileType::Rar4 | FileType::Rar5 => rar::walk(&mut walker, data, rar_worker),
        _ => walker.unscanned(format!("{kind:?} is not a supported container")),
    }));
    if let Err(payload) = result {
        if walker.in_sink {
            // Not ours to swallow: the caller's sink panicked.
            resume_unwind(payload);
        }
        walker.malformed("the archive parser failed unexpectedly".to_owned());
    }
    walker.finish()
}

/// What a format walker should do after an entry was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// Entry fully read; go on.
    Continue,
    /// The entry was cut short (entry-size/ratio limit or a corrupt stream). Formats that can
    /// seek to the next entry continue; solid formats must abandon the current block.
    SkipRest,
    /// A walk-wide limit was hit (total bytes, entry count, deadline): stop walking.
    Halt,
    /// `sink` returned [`Flow::Stop`]. The caller reports `Partial` if entries remained.
    SinkStop,
}

/// Shared state of one `walk` call: budget, sink, collected signals and status reasons.
struct Walker<'w> {
    budget: &'w mut Budget,
    sink: &'w mut dyn FnMut(&EntryMeta<'_>, BoundedRead, &mut Budget) -> Flow,
    container_len: u64,
    signals: Vec<Signal>,
    reasons: Vec<String>,
    unscanned: bool,
    in_sink: bool,
}

impl Walker<'_> {
    fn finish(self) -> ArchiveOutcome {
        let mut reasons = self.reasons;
        let status = if self.unscanned {
            if reasons.is_empty() {
                reasons.push("container could not be opened".to_owned());
            }
            ScanStatus::Unscanned { reasons }
        } else if reasons.is_empty() {
            ScanStatus::Complete
        } else {
            ScanStatus::Partial { reasons }
        };
        ArchiveOutcome {
            signals: self.signals,
            status,
        }
    }

    /// Adds `signal` unless one with the same ID was already emitted by this walk.
    fn signal_once(&mut self, signal: Signal) {
        if !self.signals.iter().any(|s| s.id == signal.id) {
            self.signals.push(signal);
        }
    }

    /// Records that part of the container was not scanned. Duplicates are dropped and the list
    /// is capped so that a hostile archive cannot flood the report.
    fn partial(&mut self, reason: String) {
        if self.reasons.contains(&reason) {
            return;
        }
        match self.reasons.len().cmp(&MAX_REASONS) {
            std::cmp::Ordering::Less => self.reasons.push(reason),
            std::cmp::Ordering::Equal => self.reasons.push("further reasons omitted".to_owned()),
            std::cmp::Ordering::Greater => {}
        }
    }

    /// Nothing of the container could be scanned.
    fn unscanned(&mut self, reason: String) {
        self.unscanned = true;
        self.partial(reason);
    }

    /// Records a limit hit: status reason always, signal only for evasive limits (D-21).
    fn limit(&mut self, hit: LimitHit) {
        if let Some(signal) = limit_signal(hit) {
            self.signal_once(signal);
        }
        self.partial(format!("{hit} exceeded"));
    }

    /// Password-protected content: one signal, `Partial`.
    fn encrypted(&mut self, what: &str) {
        self.signal_once(
            Signal::suspicious(
                SignalSource::Archive,
                60,
                // D-44: exactly the Suspicious threshold — a password-protected archive is
                // Suspicious on its own (its content cannot be checked).
                40,
                ID_ENCRYPTED,
                "archive is password-protected; its content could not be scanned",
            )
            .with_attack(["T1027.013"]),
        );
        self.partial(format!("encrypted: {what}"));
    }

    /// Corrupt headers/streams or sizes that contradict the data.
    fn malformed(&mut self, detail: String) {
        self.signal_once(
            Signal::suspicious(
                SignalSource::Archive,
                40,
                10,
                ID_MALFORMED,
                format!("archive is malformed: {detail}"),
            )
            .with_attack(["T1027"]),
        );
        self.partial(format!("malformed: {detail}"));
    }

    /// Operational: a method or feature we cannot decode. Status only.
    fn unsupported(&mut self, detail: &str) {
        self.partial(format!("{ID_UNSUPPORTED_METHOD}: {detail}"));
    }

    /// Zip entries sharing compressed data.
    fn overlap(&mut self) {
        self.signal_once(
            Signal::suspicious(
                SignalSource::Archive,
                70,
                20,
                ID_OVERLAP,
                "zip entries share the same compressed data (overlapping-file bomb layout)",
            )
            .with_attack(["T1027"]),
        );
    }

    /// Counts one entry. Returns `false` when the walk must stop (entry count or deadline).
    fn begin_entry(&mut self) -> bool {
        match self.budget.charge_entry() {
            Ok(()) => true,
            Err(hit) => {
                self.limit(hit);
                false
            }
        }
    }

    /// Flags entry names that only make sense as an attack on the extracting program.
    fn check_name(&mut self, name: &str) {
        if let Some(trick) = name_trick(name) {
            self.signal_once(
                Signal::suspicious(
                    SignalSource::Archive,
                    60,
                    20,
                    ID_PATH_TRAVERSAL,
                    format!("archive entry name uses {trick}: '{}'", short(name)),
                )
                .with_attack(["T1203"]),
            );
        }
    }

    /// The compressed size the ratio check should use: the entry's own compressed size when it
    /// is known and plausible, otherwise the container length (never an over-estimate of the
    /// ratio). `None` only for an empty container.
    fn ratio_base(&self, compressed: Option<u64>) -> Option<u64> {
        if self.container_len == 0 {
            return None;
        }
        Some(
            compressed
                .unwrap_or(self.container_len)
                .min(self.container_len),
        )
    }

    /// Reads one entry through the shared budget.
    fn read_entry<R: std::io::Read>(&mut self, reader: R, compressed: Option<u64>) -> BoundedRead {
        let base = self.ratio_base(compressed);
        read_bounded(reader, self.budget, base)
    }

    /// Records the outcome of reading one entry and hands the content to `sink`.
    fn deliver(&mut self, meta: &EntryMeta<'_>, mut read: BoundedRead) -> Next {
        if read.hit.is_none()
            && read.error.is_none()
            && let Some(declared) = meta.declared_size
            && u64::try_from(read.data.len()).is_ok_and(|len| len != declared)
        {
            // Truncated container or a header that lies about the size ("lying size", D-21).
            read.error = Some(format!(
                "unpacked {} bytes but the header declares {declared}",
                read.data.len()
            ));
        }
        let hit = read.hit;
        let had_error = read.error.is_some();
        if let Some(hit) = hit {
            self.limit(hit);
            if hit == LimitHit::EntrySize && self.looks_like_bomb(meta, &read) {
                self.limit(LimitHit::Ratio);
            }
        }
        if let Some(error) = &read.error {
            self.malformed(format!("entry '{}': {error}", short(&meta.name)));
        }
        // Nothing could be read from this entry: there is no content to scan.
        let nothing_read = read.data.is_empty() && (hit.is_some() || had_error);
        let flow = if nothing_read {
            Flow::Continue
        } else {
            self.in_sink = true;
            let flow = (self.sink)(meta, read, self.budget);
            self.in_sink = false;
            flow
        };
        match (flow, hit) {
            (Flow::Stop, _) => Next::SinkStop,
            (Flow::Continue, Some(LimitHit::EntrySize | LimitHit::Ratio)) => Next::SkipRest,
            (Flow::Continue, Some(_)) => Next::Halt,
            (Flow::Continue, None) if had_error => Next::SkipRest,
            (Flow::Continue, None) => Next::Continue,
        }
    }

    /// An entry stopped at the entry-size limit: is it a bomb rather than just a large file?
    /// Uses the bytes actually read against the container length when the compressed size is
    /// unknown (M-2), and the declared size as a hint otherwise.
    fn looks_like_bomb(&self, meta: &EntryMeta<'_>, read: &BoundedRead) -> bool {
        let max_ratio = self.budget.limits().max_ratio;
        let over = |unpacked: u64, packed: u64| {
            unpacked.checked_div(packed.max(1)).unwrap_or(u64::MAX) > max_ratio
        };
        let Some(base) = self.ratio_base(meta.compressed_size) else {
            return false;
        };
        let read_len = u64::try_from(read.data.len()).unwrap_or(u64::MAX);
        over(read_len, base) || meta.declared_size.is_some_and(|d| over(d, base))
    }

    /// `sink` asked to stop; `remaining` tells whether unvisited entries were left.
    fn stopped_by_sink(&mut self, remaining: bool) {
        if remaining {
            self.partial("stopped by the caller before the last entry".to_owned());
        }
    }
}

/// Shortens an attacker-controlled name for use in a reason text.
fn short(name: &str) -> String {
    let mut out: String = name.chars().take(MAX_NAME_IN_REASON).collect();
    if name.chars().nth(MAX_NAME_IN_REASON).is_some() {
        out.push('…');
    }
    out
}

/// DOS device names: opening `NUL.txt` or `COM1` on Windows addresses the device, not a file.
const DEVICE_NAMES: [&str; 24] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "CONIN$",
    "CONOUT$",
];

/// Returns a description of the path trick used by an entry name, if any (D-03).
fn name_trick(name: &str) -> Option<&'static str> {
    if name.starts_with(['/', '\\']) {
        return Some("an absolute path");
    }
    let mut chars = name.chars();
    if let (Some(drive), Some(':')) = (chars.next(), chars.next())
        && drive.is_ascii_alphabetic()
    {
        return Some("a drive letter");
    }
    for component in name.split(['/', '\\']) {
        if component == ".." {
            return Some("a parent-directory component");
        }
        if component.contains(':') {
            return Some("an alternate data stream (':')");
        }
        // Windows ignores everything after the first dot and trailing spaces/dots.
        let stem = component.split('.').next().unwrap_or(component);
        let stem = stem.trim_end_matches(' ');
        if DEVICE_NAMES.iter().any(|d| d.eq_ignore_ascii_case(stem)) {
            return Some("a DOS device name");
        }
    }
    None
}
