// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The writer: open (verify, seal a damaged log), append, rotate, anchor, check.

use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::key::LogKey;
use crate::record::{
    Entry, GENESIS, MAX_LINE_LEN, MAX_LOG_LEN, Record, Severity, Tamper, TamperKind, chain_hash,
    hex, unhex32, verify_from,
};

/// File name of the current log segment inside the log directory.
pub const LOG_FILE: &str = "events.jsonl";
/// File name of the anchor inside the log directory.
pub const ANCHOR_FILE: &str = "events.anchor";
const ANCHOR_TMP: &str = "events.anchor.tmp";
const ANCHOR_LABEL: &str = "openav tlog anchor v1";
const MAX_ANCHOR_LEN: u64 = 1024;
/// Kind of the first record of a fresh installation's log.
const KIND_CREATED: &str = "log.created";
/// Kind of the first record of a segment started after a damaged log was sealed.
pub(crate) const KIND_TAMPERED: &str = "log.tampered";
/// Kind of the first record of a segment started by size rotation.
const KIND_ROTATED: &str = "log.rotated";

/// The head of the log, written atomically after every append under its own MAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// `seq` of the first record of the current segment.
    pub start_seq: u64,
    /// `prev` of the first record of the current segment.
    pub start_prev: String,
    /// `seq` of the last record.
    pub seq: u64,
    /// Chain hash of the last line.
    pub head: String,
    /// HMAC-SHA256 (hex) over the canonical anchor with an empty `mac`.
    pub mac: String,
}

impl Anchor {
    fn sealed(start_seq: u64, start_prev: &str, seq: u64, head: &str, key: &LogKey) -> Self {
        let mut a = Self {
            start_seq,
            start_prev: start_prev.to_string(),
            seq,
            head: head.to_string(),
            mac: String::new(),
        };
        a.mac = hex(&key.mac(ANCHOR_LABEL, &a.mac_input()));
        a
    }

    fn mac_input(&self) -> Vec<u8> {
        let mut u = self.clone();
        u.mac.clear();
        serde_json::to_vec(&u).unwrap_or_default()
    }

    /// Parses and authenticates an anchor file.
    ///
    /// # Errors
    /// A description of what is wrong.
    pub fn parse(bytes: &[u8], key: &LogKey) -> Result<Self, String> {
        let a: Self = serde_json::from_slice(bytes).map_err(|e| format!("malformed: {e}"))?;
        let tag = unhex32(&a.mac).ok_or("malformed MAC")?;
        if unhex32(&a.head).is_none() || unhex32(&a.start_prev).is_none() {
            return Err("malformed hash".into());
        }
        if !key.verify(ANCHOR_LABEL, &a.mac_input(), &tag) {
            return Err("MAC does not verify".into());
        }
        Ok(a)
    }
}

/// Where records that could not be written are reported (never-silent rule).
pub trait Fallback: Send + Sync + fmt::Debug {
    /// `entry` could not be written to the log because of `error`.
    fn lost(&self, entry: &Entry, error: &str);
    /// A problem of the log itself that is not a lost record (anchor write failed, …).
    fn problem(&self, what: &str);
}

/// Prints to stderr (the default fallback).
#[derive(Debug, Clone, Copy, Default)]
pub struct StderrFallback;

impl Fallback for StderrFallback {
    fn lost(&self, entry: &Entry, error: &str) {
        eprintln!(
            "openav log: record lost ({error}): {:?} {} {}",
            entry.severity,
            entry.kind,
            entry.detail.escape_debug()
        );
    }

    fn problem(&self, what: &str) {
        eprintln!("openav log: {}", what.escape_debug());
    }
}

/// Writer options.
#[derive(Debug, Clone)]
pub struct LogOptions {
    /// Rotate the segment before it grows beyond this many bytes (at most [`MAX_LOG_LEN`]).
    pub max_segment_len: u64,
    /// Rotated segments kept (older ones are removed; the rotation record of the next segment
    /// still names their last chain value). At least 1.
    pub keep_segments: usize,
    /// The installation already had a log (its key existed): a missing log is then tampering,
    /// not a fresh start.
    pub expect_existing: bool,
    /// `source` of the records the writer adds itself (`log.created`, `log.tampered`, …).
    pub source: String,
}

impl Default for LogOptions {
    fn default() -> Self {
        Self {
            max_segment_len: MAX_LOG_LEN,
            keep_segments: 8,
            expect_existing: false,
            source: "log".to_string(),
        }
    }
}

/// Errors of the writer.
#[derive(Debug)]
pub enum LogError {
    /// An I/O error (`what` names the operation).
    Io {
        /// The operation.
        what: &'static str,
        /// The error.
        error: io::Error,
    },
    /// The log directory is reached through a link or is not a directory.
    Directory(String),
    /// Serialization failed (not expected).
    Encode(String),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { what, error } => write!(f, "{what}: {error}"),
            Self::Directory(e) => write!(f, "log directory: {e}"),
            Self::Encode(e) => write!(f, "cannot encode record: {e}"),
        }
    }
}

impl std::error::Error for LogError {}

fn io_err(what: &'static str) -> impl FnOnce(io::Error) -> LogError {
    move |error| LogError::Io { what, error }
}

/// What [`Log::open`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReport {
    /// A new log was started (fresh installation).
    pub created: bool,
    /// The existing log failed verification: what was wrong and the name it was sealed as.
    /// The new segment starts with a `log.tampered` alarm record.
    pub damaged: Option<(Tamper, String)>,
    /// Records in the current segment after opening.
    pub records: u64,
}

/// The tamper-evident log writer. One writer per log directory (the service).
#[derive(Debug)]
pub struct Log {
    dir: PathBuf,
    key: LogKey,
    opts: LogOptions,
    fallback: Arc<dyn Fallback>,
    file: Option<av_fs::SafeFile>,
    len: u64,
    start_seq: u64,
    start_prev: String,
    seq: u64,
    head: String,
    /// Records lost since the last written record.
    lost: u64,
    /// Records lost since the writer was opened.
    lost_total: u64,
    /// The anchor could not be written after the last append.
    anchor_stale: bool,
    /// A failed write may have left a fragment: the segment must be sealed before the next
    /// append.
    dirty: bool,
}

fn now_ts() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    crate::rfc3339_utc(secs)
}

/// Reads a whole file below `limit` bytes; `Ok(None)` when it does not exist.
fn read_limited(dir: &Path, name: &str, limit: u64) -> Result<Option<Vec<u8>>, Tamper> {
    let whole = |kind| Tamper { line: 0, kind };
    let file = match av_fs::open_file_no_follow(&dir.join(name), false) {
        Ok(f) => f,
        Err(av_fs::OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(whole(TamperKind::Malformed(format!("{name}: {e}"))));
        }
    };
    let mut buf = Vec::new();
    file.file()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| whole(TamperKind::Malformed(format!("{name}: {e}"))))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > limit {
        return Err(whole(TamperKind::TooLarge));
    }
    Ok(Some(buf))
}

/// Verifies the current segment of the log in `dir` against its anchor, offline (`av-cli tlog
/// verify`): the same check the writer runs when it opens the log. `Ok(None)` when neither the
/// segment nor the anchor exists.
///
/// # Errors
/// The tampering found.
pub fn verify_log_dir(
    dir: &Path,
    key: &LogKey,
) -> Result<Option<(crate::Verified, Option<Anchor>)>, Tamper> {
    verify_dir(dir, key, MAX_LOG_LEN)
}

/// Verifies the segment in `dir` against its anchor. Returns `None` when neither exists.
fn verify_dir(
    dir: &Path,
    key: &LogKey,
    max_len: u64,
) -> Result<Option<(crate::Verified, Option<Anchor>)>, Tamper> {
    let whole = |kind| Tamper { line: 0, kind };
    let log = read_limited(dir, LOG_FILE, max_len.saturating_add(MAX_LINE_LEN as u64))?;
    let anchor = read_limited(dir, ANCHOR_FILE, MAX_ANCHOR_LEN)?;
    let (log, anchor) = match (log, anchor) {
        (None, None) => return Ok(None),
        (None, Some(_)) => return Err(whole(TamperKind::Missing)),
        (Some(log), anchor) => (log, anchor),
    };
    let v = verify_from(&log, key, true)?;
    let Some(anchor) = anchor else {
        // Crash window of a fresh log: the first record was written, the anchor not yet.
        let fresh = v.count == 1
            && v.records.first().is_some_and(|r| r.kind == KIND_CREATED)
            && v.first_prev == GENESIS;
        if fresh || v.count == 0 {
            return Ok(Some((v, None)));
        }
        return Err(whole(TamperKind::Anchor("missing".into())));
    };
    let anchor = Anchor::parse(&anchor, key).map_err(|e| whole(TamperKind::Anchor(e)))?;
    if v.count == 0 {
        return Err(whole(TamperKind::Truncated {
            anchor_seq: anchor.seq,
            last_seq: 0,
        }));
    }
    if anchor.start_seq != v.first_seq || anchor.start_prev != v.first_prev {
        return Err(whole(TamperKind::Anchor(format!(
            "segment start differs: anchor {}, log {}",
            anchor.start_seq, v.first_seq
        ))));
    }
    if v.last_seq < anchor.seq {
        return Err(whole(TamperKind::Truncated {
            anchor_seq: anchor.seq,
            last_seq: v.last_seq,
        }));
    }
    // The anchor is rewritten after the record: it may lag by one record (crash window), and
    // then must name the record before the last one.
    let named = if v.last_seq == anchor.seq {
        Some(v.head.clone())
    } else if v.last_seq == anchor.seq.saturating_add(1) && v.count >= 2 {
        // Recompute the chain hash of the second-to-last line: it is the last record's `prev`.
        v.records.last().map(|r| r.prev.clone())
    } else {
        None
    };
    if named.as_deref() != Some(anchor.head.as_str()) {
        return Err(whole(TamperKind::Anchor(format!(
            "head differs: anchor names record {}, log ends at {}",
            anchor.seq, v.last_seq
        ))));
    }
    Ok(Some((v, Some(anchor))))
}

impl Log {
    /// Opens (or creates) the log in `dir`, which must exist and must not be reached through a
    /// link. A log that fails verification is sealed (renamed, never deleted) and a new segment
    /// starts with a `log.tampered` alarm that continues the sequence numbers.
    ///
    /// # Errors
    /// The directory is unusable, or the new segment cannot be written.
    pub fn open(
        dir: &Path,
        key: LogKey,
        opts: LogOptions,
        fallback: Arc<dyn Fallback>,
    ) -> Result<(Self, OpenReport), LogError> {
        av_fs::open_dir_no_follow(dir).map_err(|e| LogError::Directory(e.to_string()))?;
        let mut log = Self {
            dir: dir.to_path_buf(),
            key,
            opts,
            fallback,
            file: None,
            len: 0,
            start_seq: 1,
            start_prev: GENESIS.to_string(),
            seq: 0,
            head: GENESIS.to_string(),
            lost: 0,
            lost_total: 0,
            anchor_stale: false,
            dirty: false,
        };
        log.opts.max_segment_len = log.opts.max_segment_len.clamp(4096, MAX_LOG_LEN);
        log.opts.keep_segments = log.opts.keep_segments.max(1);
        let found = verify_dir(dir, &log.key, log.opts.max_segment_len);
        let report = match found {
            Ok(Some((v, _anchor))) => {
                log.start_seq = if v.count == 0 { 1 } else { v.first_seq };
                log.start_prev = v.first_prev.clone();
                log.seq = v.last_seq;
                log.head = v.head.clone();
                log.len = log.current_len()?;
                log.open_file(false)?;
                if v.count == 0 {
                    log.write_created()?;
                }
                OpenReport {
                    created: v.count == 0,
                    damaged: None,
                    records: log.seq.saturating_sub(log.start_seq).saturating_add(1),
                }
            }
            Ok(None) if !log.opts.expect_existing => {
                log.open_file(true)?;
                log.write_created()?;
                OpenReport {
                    created: true,
                    damaged: None,
                    records: 1,
                }
            }
            Ok(None) => {
                let tamper = Tamper {
                    line: 0,
                    kind: TamperKind::Missing,
                };
                log.start_new_segment_after(&tamper, None)?;
                OpenReport {
                    created: false,
                    damaged: Some((tamper, String::new())),
                    records: 1,
                }
            }
            Err(tamper) => {
                // Continue after the highest sequence number we can still read (log or anchor).
                log.seq = highest_seq(dir, &log.key);
                let sealed = log.seal()?;
                log.start_new_segment_after(&tamper, Some(&sealed))?;
                OpenReport {
                    created: false,
                    damaged: Some((tamper, sealed)),
                    records: 1,
                }
            }
        };
        Ok((log, report))
    }

    fn current_len(&self) -> Result<u64, LogError> {
        match std::fs::symlink_metadata(self.dir.join(LOG_FILE)) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(io_err("stat log")(e)),
        }
    }

    fn open_file(&mut self, create: bool) -> Result<(), LogError> {
        let dir =
            av_fs::open_dir_no_follow(&self.dir).map_err(|e| LogError::Directory(e.to_string()))?;
        let file = dir
            .open_append(OsStr::new(LOG_FILE), create || self.len == 0)
            .map_err(|e| LogError::Io {
                what: "open log",
                error: match e {
                    av_fs::OpenError::Io(e) => e,
                    other => io::Error::other(other.to_string()),
                },
            })?;
        self.file = Some(file);
        Ok(())
    }

    fn write_created(&mut self) -> Result<(), LogError> {
        let e = Entry::new(
            Severity::Info,
            KIND_CREATED,
            &self.opts.source,
            "new event log",
        );
        self.start_seq = self.seq.saturating_add(1);
        self.start_prev.clone_from(&self.head);
        self.append(e).map(|_| ())
    }

    /// Renames the current segment (and its anchor) to `events.<n>.damaged.*`; returns the
    /// new log name.
    fn seal(&mut self) -> Result<String, LogError> {
        self.file = None;
        let mut n = 0u32;
        let name = loop {
            let name = format!("events.{}.{n}.damaged.jsonl", self.seq);
            if std::fs::symlink_metadata(self.dir.join(&name)).is_err() {
                break name;
            }
            n = n.saturating_add(1);
            if n > 10_000 {
                return Err(LogError::Io {
                    what: "seal log",
                    error: io::Error::other("no free name for the damaged log"),
                });
            }
        };
        match std::fs::rename(self.dir.join(LOG_FILE), self.dir.join(&name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err("seal log")(e)),
        }
        let anchor_name = name.replace(".jsonl", ".anchor");
        match std::fs::rename(self.dir.join(ANCHOR_FILE), self.dir.join(anchor_name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err("seal anchor")(e)),
        }
        Ok(name)
    }

    fn start_new_segment_after(
        &mut self,
        tamper: &Tamper,
        sealed: Option<&str>,
    ) -> Result<(), LogError> {
        self.len = 0;
        self.head = GENESIS.to_string();
        self.start_seq = self.seq.saturating_add(1);
        self.start_prev = GENESIS.to_string();
        self.open_file(true)?;
        let mut e = Entry::new(
            Severity::Alarm,
            KIND_TAMPERED,
            &self.opts.source,
            &format!("the event log failed verification: {tamper}"),
        )
        .field("finding", tamper)
        .field("continues_after_seq", self.seq);
        if let Some(name) = sealed {
            e = e.field("sealed_as", name);
        }
        self.dirty = false;
        self.append(e).map(|_| ())
    }

    /// Seals the current segment and starts a new one with a `log.tampered` alarm (used by the
    /// owner when [`Log::check`] finds tampering while running).
    ///
    /// # Errors
    /// The segment cannot be renamed or the new one cannot be written.
    pub fn reseal(&mut self, tamper: &Tamper) -> Result<String, LogError> {
        let sealed = self.seal()?;
        self.start_new_segment_after(tamper, Some(&sealed))?;
        Ok(sealed)
    }

    /// Appends one record and returns its sequence number. Every failure is counted as a lost
    /// record and reported to the [`Fallback`]; the count is written into the next record.
    ///
    /// # Errors
    /// The record could not be written.
    pub fn append(&mut self, entry: Entry) -> Result<u64, LogError> {
        match self.try_append(&entry) {
            Ok(seq) => Ok(seq),
            Err(e) => {
                self.lost = self.lost.saturating_add(1);
                self.lost_total = self.lost_total.saturating_add(1);
                self.fallback.lost(&entry, &e.to_string());
                Err(e)
            }
        }
    }

    fn try_append(&mut self, entry: &Entry) -> Result<u64, LogError> {
        if self.dirty {
            let tamper = Tamper {
                line: 0,
                kind: TamperKind::Malformed("a previous write failed part-way".into()),
            };
            self.reseal(&tamper)?;
        }
        let seq = self.seq.saturating_add(1);
        let (record, line) = Record::seal(entry, seq, now_ts(), &self.head, self.lost, &self.key)
            .map_err(|e| LogError::Encode(e.to_string()))?;
        let mut bytes = line.into_bytes();
        bytes.push(b'\n');
        let add = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.len > 0 && self.len.saturating_add(add) > self.opts.max_segment_len {
            self.rotate()?;
            // The rotation record took a sequence number and moved the head.
            return self.try_append(entry);
        }
        let Some(file) = self.file.as_ref() else {
            return Err(LogError::Io {
                what: "append",
                error: io::Error::other("log file not open"),
            });
        };
        let mut f = file.file();
        if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_data()) {
            // Remove a possible fragment; if that fails too, seal before the next append.
            let fragment = file.file().metadata().map_or(true, |m| m.len() != self.len);
            if fragment && file.file().set_len(self.len).is_err() {
                self.dirty = true;
            }
            return Err(io_err("append")(e));
        }
        self.len = self.len.saturating_add(add);
        self.seq = record.seq;
        self.head = chain_hash(
            bytes
                .get(..bytes.len().saturating_sub(1))
                .unwrap_or_default(),
        );
        if self.seq == self.start_seq {
            self.start_prev.clone_from(&record.prev);
        }
        self.lost = 0;
        self.write_anchor();
        Ok(seq)
    }

    fn rotate(&mut self) -> Result<(), LogError> {
        self.file = None;
        let name = format!("events.{}-{}.jsonl", self.start_seq, self.seq);
        std::fs::rename(self.dir.join(LOG_FILE), self.dir.join(&name))
            .map_err(io_err("rotate log"))?;
        self.prune_rotated();
        self.len = 0;
        self.start_seq = self.seq.saturating_add(1);
        self.start_prev.clone_from(&self.head);
        self.open_file(true)?;
        let e = Entry::new(
            Severity::Info,
            KIND_ROTATED,
            &self.opts.source,
            "log segment rotated",
        )
        .field("previous_segment", &name);
        self.try_append(&e).map(|_| ())
    }

    /// Removes the oldest rotated segments beyond `keep_segments` (bounded disk use; damaged
    /// segments are never removed).
    fn prune_rotated(&self) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut rotated: Vec<(u64, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let range = name.strip_prefix("events.")?.strip_suffix(".jsonl")?;
                let (a, _b) = range.split_once('-')?;
                Some((a.parse().ok()?, e.path()))
            })
            .collect();
        rotated.sort_by_key(|(start, _)| *start);
        let excess = rotated.len().saturating_sub(self.opts.keep_segments);
        for (_, path) in rotated.into_iter().take(excess) {
            if let Err(e) = std::fs::remove_file(&path) {
                self.fallback.problem(&format!(
                    "cannot remove rotated segment {}: {e}",
                    path.display()
                ));
            }
        }
    }

    fn write_anchor(&mut self) {
        let a = Anchor::sealed(
            self.start_seq,
            &self.start_prev,
            self.seq,
            &self.head,
            &self.key,
        );
        let result = (|| -> io::Result<()> {
            let bytes = serde_json::to_vec(&a).map_err(io::Error::other)?;
            let tmp = self.dir.join(ANCHOR_TMP);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_data()?;
            drop(f);
            std::fs::rename(&tmp, self.dir.join(ANCHOR_FILE))
        })();
        match result {
            Ok(()) => self.anchor_stale = false,
            Err(e) => {
                self.anchor_stale = true;
                self.fallback
                    .problem(&format!("cannot write the log anchor: {e}"));
            }
        }
    }

    /// Re-reads the segment and its anchor and compares them with what this writer wrote:
    /// verification, the segment start, the head (`seq` + chain hash) and the anchor.
    ///
    /// # Errors
    /// The tampering found.
    pub fn check(&self) -> Result<(), Tamper> {
        let whole = |kind| Tamper { line: 0, kind };
        let Some((v, anchor)) = verify_dir(&self.dir, &self.key, self.opts.max_segment_len)? else {
            return Err(whole(TamperKind::Missing));
        };
        if v.last_seq != self.seq || v.head != self.head {
            return Err(whole(TamperKind::HeadMismatch(format!(
                "log ends at record {}, the writer wrote up to {}",
                v.last_seq, self.seq
            ))));
        }
        if v.first_seq != self.start_seq || v.first_prev != self.start_prev {
            return Err(whole(TamperKind::HeadMismatch(
                "segment start differs from the writer's".into(),
            )));
        }
        match anchor {
            Some(a) if a.seq == self.seq && a.head == self.head => Ok(()),
            _ if self.anchor_stale => Ok(()),
            None if v.count == 1 => Ok(()),
            _ => Err(whole(TamperKind::Anchor(
                "anchor differs from the writer's head".into(),
            ))),
        }
    }

    /// Sequence number and chain hash of the last record written.
    #[must_use]
    pub fn head(&self) -> (u64, &str) {
        (self.seq, &self.head)
    }

    /// Records lost since this writer was opened.
    #[must_use]
    pub fn lost_total(&self) -> u64 {
        self.lost_total
    }

    /// Whether the anchor could not be written after the last append.
    #[must_use]
    pub fn anchor_stale(&self) -> bool {
        self.anchor_stale
    }

    /// The log directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads and verifies the current segment (records included).
    ///
    /// # Errors
    /// The tampering found.
    pub fn read_current(&self) -> Result<Vec<Record>, Tamper> {
        Ok(verify_dir(&self.dir, &self.key, self.opts.max_segment_len)?
            .map(|(v, _)| v.records)
            .unwrap_or_default())
    }
}

/// The highest sequence number readable from a damaged log or its anchor (best effort, so a
/// new segment never reuses a number an attacker removed).
fn highest_seq(dir: &Path, key: &LogKey) -> u64 {
    let mut best = 0u64;
    if let Ok(Some(bytes)) = read_limited(dir, ANCHOR_FILE, MAX_ANCHOR_LEN)
        && let Ok(a) = Anchor::parse(&bytes, key)
    {
        best = best.max(a.seq);
    }
    if let Ok(Some(bytes)) = read_limited(dir, LOG_FILE, MAX_LOG_LEN) {
        for line in bytes.split(|&b| b == b'\n') {
            if let Ok(r) = serde_json::from_slice::<Record>(line) {
                best = best.max(r.seq);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::sync::Mutex;

    #[cfg(unix)]
    #[derive(Debug, Default)]
    struct Collect(Mutex<Vec<String>>);

    #[cfg(unix)]
    impl Fallback for Collect {
        fn lost(&self, entry: &Entry, error: &str) {
            self.0
                .lock()
                .unwrap()
                .push(format!("lost {} {error}", entry.kind));
        }
        fn problem(&self, what: &str) {
            self.0.lock().unwrap().push(format!("problem {what}"));
        }
    }

    fn key() -> LogKey {
        LogKey::from_bytes([3; 32])
    }

    fn open(dir: &Path, expect: bool) -> (Log, OpenReport) {
        Log::open(
            dir,
            key(),
            LogOptions {
                expect_existing: expect,
                ..LogOptions::default()
            },
            Arc::new(StderrFallback),
        )
        .unwrap()
    }

    fn info(kind: &str) -> Entry {
        Entry::new(Severity::Info, kind, "test", "x")
    }

    #[test]
    fn create_append_reopen_continue() {
        let d = tempfile::tempdir().unwrap();
        let (mut log, rep) = open(d.path(), false);
        assert!(rep.created);
        assert_eq!(log.append(info("a.b")).unwrap(), 2);
        assert_eq!(log.append(info("a.c")).unwrap(), 3);
        log.check().unwrap();
        drop(log);
        let (mut log, rep) = open(d.path(), true);
        assert_eq!(
            rep,
            OpenReport {
                created: false,
                damaged: None,
                records: 3
            }
        );
        assert_eq!(log.append(info("a.d")).unwrap(), 4);
        let records = log.read_current().unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].kind, "log.created");
        assert_eq!(records[3].kind, "a.d");
    }

    #[test]
    fn offline_verification_of_a_log_directory() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(verify_log_dir(d.path(), &key()).unwrap(), None);
        let (mut log, _) = open(d.path(), false);
        log.append(info("a.b")).unwrap();
        log.append(info("a.c")).unwrap();
        let (v, anchor) = verify_log_dir(d.path(), &key()).unwrap().unwrap();
        assert_eq!((v.count, v.last_seq), (3, 3));
        assert_eq!(anchor.map(|a| a.seq), Some(3));
        assert!(verify_log_dir(d.path(), &LogKey::from_bytes([4; 32])).is_err());
        // The tail removed (the anchor still names record 3).
        let text = std::fs::read_to_string(d.path().join(LOG_FILE)).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.pop();
        std::fs::write(d.path().join(LOG_FILE), format!("{}\n", lines.join("\n"))).unwrap();
        assert!(verify_log_dir(d.path(), &key()).is_err());
    }

    fn reopen_damaged(d: &Path) -> (Log, OpenReport) {
        let (log, rep) = open(d, true);
        let (tamper, sealed) = rep.damaged.clone().expect("damage must be reported");
        let records = log.read_current().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, KIND_TAMPERED);
        assert_eq!(records[0].severity, Severity::Alarm);
        assert!(records[0].detail.contains(&tamper.to_string()));
        if !sealed.is_empty() {
            assert!(d.join(&sealed).exists(), "damaged log is kept: {sealed}");
        }
        (log, rep)
    }

    #[test]
    fn tail_truncation_is_detected_at_open() {
        let d = tempfile::tempdir().unwrap();
        let (mut log, _) = open(d.path(), false);
        for _ in 0..4 {
            log.append(info("x.y")).unwrap();
        }
        drop(log);
        let path = d.path().join(LOG_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let cut: Vec<&str> = text.split_inclusive('\n').collect();
        std::fs::write(&path, cut[..3].concat()).unwrap();
        let (log, rep) = reopen_damaged(d.path());
        assert!(matches!(
            rep.damaged.unwrap().0.kind,
            TamperKind::Truncated {
                anchor_seq: 5,
                last_seq: 3
            }
        ));
        // Sequence numbers continue after the highest one seen (5), never reused.
        assert_eq!(log.head().0, 6);
    }

    #[test]
    fn edited_record_deleted_log_deleted_anchor_and_forged_anchor() {
        // Edited record.
        let d = tempfile::tempdir().unwrap();
        let (mut log, _) = open(d.path(), false);
        log.append(info("x.y")).unwrap();
        drop(log);
        let path = d.path().join(LOG_FILE);
        let t = std::fs::read_to_string(&path)
            .unwrap()
            .replace("x.y", "x.z");
        std::fs::write(&path, t).unwrap();
        let (_, rep) = reopen_damaged(d.path());
        assert_eq!(rep.damaged.unwrap().0.kind, TamperKind::BadMac);

        // Log and anchor deleted on an installation that had a log.
        let d = tempfile::tempdir().unwrap();
        drop(open(d.path(), false));
        std::fs::remove_file(d.path().join(LOG_FILE)).unwrap();
        std::fs::remove_file(d.path().join(ANCHOR_FILE)).unwrap();
        let (_, rep) = reopen_damaged(d.path());
        assert_eq!(rep.damaged.unwrap().0.kind, TamperKind::Missing);

        // Anchor deleted, log kept (more than the fresh record).
        let d = tempfile::tempdir().unwrap();
        let (mut log, _) = open(d.path(), false);
        log.append(info("x.y")).unwrap();
        drop(log);
        std::fs::remove_file(d.path().join(ANCHOR_FILE)).unwrap();
        let (_, rep) = reopen_damaged(d.path());
        assert!(matches!(rep.damaged.unwrap().0.kind, TamperKind::Anchor(_)));

        // Anchor replaced by one under another key.
        let d = tempfile::tempdir().unwrap();
        let (mut log, _) = open(d.path(), false);
        log.append(info("x.y")).unwrap();
        drop(log);
        let other = Anchor::sealed(1, GENESIS, 2, GENESIS, &LogKey::from_bytes([9; 32]));
        std::fs::write(
            d.path().join(ANCHOR_FILE),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        let (_, rep) = reopen_damaged(d.path());
        assert!(matches!(rep.damaged.unwrap().0.kind, TamperKind::Anchor(_)));
    }

    #[test]
    fn replacing_log_and_anchor_with_an_older_pair_is_caught_while_running() {
        let d = tempfile::tempdir().unwrap();
        let (mut log, _) = open(d.path(), false);
        log.append(info("x.y")).unwrap();
        let old_log = std::fs::read(d.path().join(LOG_FILE)).unwrap();
        let old_anchor = std::fs::read(d.path().join(ANCHOR_FILE)).unwrap();
        log.append(info("x.z")).unwrap();
        log.check().unwrap();
        std::fs::write(d.path().join(LOG_FILE), &old_log).unwrap();
        std::fs::write(d.path().join(ANCHOR_FILE), &old_anchor).unwrap();
        let t = log.check().unwrap_err();
        assert!(matches!(t.kind, TamperKind::HeadMismatch(_)), "{t}");
        let sealed = log.reseal(&t).unwrap();
        assert!(d.path().join(sealed).exists());
        log.check().unwrap();
        let records = log.read_current().unwrap();
        assert_eq!(records[0].kind, KIND_TAMPERED);
        assert_eq!(records[0].seq, 4);
    }

    #[test]
    fn rotation_keeps_the_chain_and_prunes_old_segments() {
        let d = tempfile::tempdir().unwrap();
        let (mut log, _) = Log::open(
            d.path(),
            key(),
            LogOptions {
                max_segment_len: 4096,
                keep_segments: 2,
                ..LogOptions::default()
            },
            Arc::new(StderrFallback),
        )
        .unwrap();
        let big = "y".repeat(1500);
        for _ in 0..12 {
            log.append(Entry::new(Severity::Info, "big.one", "t", &big))
                .unwrap();
            log.check().unwrap();
        }
        let rotated: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().into_string().unwrap())
            .filter(|n| n.contains('-'))
            .collect();
        assert_eq!(rotated.len(), 2, "{rotated:?}");
        let current = log.read_current().unwrap();
        assert_eq!(current[0].kind, KIND_ROTATED);
        // The rotation record links to the previous segment's head.
        assert_ne!(current[0].prev, GENESIS);
        drop(log);
        let (_, rep) = Log::open(
            d.path(),
            key(),
            LogOptions {
                max_segment_len: 4096,
                expect_existing: true,
                ..LogOptions::default()
            },
            Arc::new(StderrFallback),
        )
        .unwrap();
        assert!(rep.damaged.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn write_failures_are_counted_reported_and_carried_into_the_next_record() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let collect = Arc::new(Collect::default());
        let (mut log, _) = Log::open(
            d.path(),
            key(),
            LogOptions::default(),
            Arc::clone(&collect) as Arc<dyn Fallback>,
        )
        .unwrap();
        // Make writes fail: replace the open handle with a read-only one.
        let ro = av_fs::open_file_no_follow(&d.path().join(LOG_FILE), false).unwrap();
        log.file = Some(ro);
        assert!(log.append(info("lost.one")).is_err());
        assert!(log.append(info("lost.two")).is_err());
        assert_eq!(log.lost_total(), 2);
        let got = collect.0.lock().unwrap().clone();
        assert!(got[0].starts_with("lost lost.one"), "{got:?}");
        assert!(got[1].starts_with("lost lost.two"), "{got:?}");
        log.open_file(false).unwrap();
        let seq = log.append(info("ok.one")).unwrap();
        let last = log.read_current().unwrap().pop().unwrap();
        assert_eq!((last.seq, last.lost), (seq, 2));
        // Anchor write failure is reported, not silent.
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let writable = std::fs::File::create(d.path().join("probe")).is_ok();
        if !writable {
            log.append(info("ok.two")).unwrap();
            assert!(log.anchor_stale());
            assert!(
                collect
                    .0
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|m| m.starts_with("problem")),
                "anchor failure must be reported"
            );
        }
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
