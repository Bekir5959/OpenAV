// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The remediation journal (Phase 8 WP B/D, P-VK-10, D-143): an append-only JSON Lines file in
//! the guard's state directory.
//!
//! It records every backup version, every file activity **with the acting process, its
//! ancestors and its creator as known at write time** (the process tree evicts exited
//! processes, so a later rollback must never depend on looking them up again), evictions and
//! rollback actions. A rollback after a crash or in a later run (`av-cli guard rollback`) is
//! planned from this file alone.
//!
//! The file lives in a private directory but is still treated as hostile input when read:
//! lines longer than [`MAX_LINE`] are refused, every line is parsed on its own (a damaged line
//! is counted, never fatal), unknown fields are errors. Fuzz target `ransom_journal`.
//!
//! **Size (D-228).** Every file event in scope appends a record, so a busy folder — or an
//! attacker touching millions of files — makes the journal grow without bound. A journal that
//! cannot be read is worst exactly when a rollback is needed, so reading never refuses a
//! large file:
//!
//! * the file is read as a stream, line by line;
//! * a backup record whose eviction follows is dropped together with it;
//! * of a journal larger than [`MAX_JOURNAL_BYTES`] only the activity records in the newest
//!   [`MAX_JOURNAL_BYTES`] are kept ([`Parsed::dropped_activities`] counts the rest: files
//!   changed only in them cannot be rolled back, and the caller says so); backup, eviction and
//!   rollback records are kept from the whole file;
//! * [`Journal::compact`] then rewrites such a journal with what was kept, the activity
//!   records cut to half the limit (the guard does it when it opens its state), in place and
//!   under the journal's lock, through a commit file that a later read completes after a
//!   crash.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::time::Duration;

use av_behavior::ProcessKey;
use av_fs::{LockMode, SafeDir};
use serde::{Deserialize, Serialize};

use crate::detect::{FileIdentity, FileOp};
use crate::sample::ContentState;

/// Longest accepted journal line in bytes.
pub const MAX_LINE: usize = 64 * 1024;
/// Activity records are kept from the newest part of this size; a larger journal is compacted
/// when the guard opens its state.
pub const MAX_JOURNAL_BYTES: u64 = 512 * 1024 * 1024;
/// Most ancestors recorded per activity.
pub const MAX_ANCESTORS: usize = 16;
/// File name of the journal inside the state directory.
pub const JOURNAL_FILE: &str = "journal.jsonl";
/// The compacted journal while it is written (never read; a stale one is removed).
const COMPACT_FILE: &str = "journal.jsonl.compact";
/// The compacted journal once it is complete: its content replaces the journal's, also after
/// a crash ([`Journal::read`] finishes the copy). It is emptied and removed under the
/// journal's exclusive lock as soon as the journal holds its content; an **empty** commit file
/// is one that was already applied and never replaces anything.
const COMMIT_FILE: &str = "journal.jsonl.commit";
/// Bad lines remembered (more are possible; the count stops here).
const MAX_BAD_LINES: usize = 10_000;

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// A process as recorded in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proc {
    /// Process id.
    pub pid: u32,
    /// Creation time.
    pub start: u64,
}

impl From<ProcessKey> for Proc {
    fn from(k: ProcessKey) -> Self {
        Self {
            pid: k.pid,
            start: k.start_time,
        }
    }
}

impl From<Proc> for ProcessKey {
    fn from(p: Proc) -> Self {
        Self {
            pid: p.pid,
            start_time: p.start,
        }
    }
}

/// One journal line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    /// A backup version was stored.
    Backup {
        /// Store item id.
        id: String,
        /// File identity.
        file: FileIdentity,
        /// Path at capture time.
        path: String,
        /// Size in bytes.
        size: u64,
        /// SHA-256 (hex) of the content.
        sha256: String,
        /// Time (FILETIME ticks) taken **after** the content was read: a write logged later
        /// than this (plus a margin) is not in the copy.
        captured: u64,
        /// Content sample at capture time (the "before" state of content evidence).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<ContentState>,
        /// The copy was taken on first sight, after an event that changed the file (absent =
        /// a baseline copy; D-227).
        #[serde(default, skip_serializing_if = "is_false")]
        late: bool,
    },
    /// A file activity.
    Activity {
        /// Event time.
        time: u64,
        /// Acting process.
        process: Proc,
        /// Its ancestors at write time, nearest first (bounded).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ancestors: Vec<Proc>,
        /// The real creator when it differs from the reported parent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        creator: Option<Proc>,
        /// What happened.
        op: FileOp,
        /// Current path (rename: new path).
        path: String,
        /// Old path of a rename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        /// File identity.
        file: FileIdentity,
        /// The file existed before the process first touched it.
        pre_existing: bool,
        /// What the guard's own sample of the file said when it handled the event (absent for
        /// a delete, or when the file could not be opened under `path` any more). The
        /// rollback's last-writer rule compares these samples: an event alone never proves
        /// that a process changed the content.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<ContentState>,
    },
    /// A backup version was evicted (quota) — never silent.
    Evict {
        /// Store item id.
        id: String,
        /// File identity.
        file: FileIdentity,
        /// Why.
        reason: String,
    },
    /// A rollback step.
    Rollback {
        /// When.
        time: u64,
        /// Convicted subject.
        subject: Proc,
        /// What was done (`restored`, `restored-beside`, `quarantined-created`, `skipped`, …).
        action: String,
        /// Path concerned.
        path: String,
        /// Details (item ids, reasons).
        detail: String,
        /// The file the step concerned (absent in journals written before it was recorded).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file: Option<FileIdentity>,
    },
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference
fn is_false(b: &bool) -> bool {
    !*b
}

/// Why a line was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineError {
    /// Longer than [`MAX_LINE`].
    TooLong,
    /// Not a valid record.
    Invalid(String),
}

impl std::fmt::Display for LineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong => write!(f, "journal line longer than {MAX_LINE} bytes"),
            Self::Invalid(e) => write!(f, "invalid journal line: {e}"),
        }
    }
}

impl std::error::Error for LineError {}

/// Parses one line (without the newline).
///
/// # Errors
/// [`LineError`].
pub fn parse_line(line: &[u8]) -> Result<Record, LineError> {
    if line.len() > MAX_LINE {
        return Err(LineError::TooLong);
    }
    serde_json::from_slice(line).map_err(|e| LineError::Invalid(e.to_string()))
}

/// Result of reading a journal.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    /// Accepted records in file order.
    pub records: Vec<Record>,
    /// Lines that were refused (line number from 1, reason) — reported, never fatal.
    pub bad_lines: Vec<(usize, String)>,
    /// Activity records left out because the journal is larger than its limit (the oldest
    /// ones). Files changed only in them cannot be rolled back.
    pub dropped_activities: u64,
    /// Size of the journal file that was read, in bytes.
    pub bytes: u64,
    /// Why the journal, although larger than its limit, could not be compacted after this
    /// read (set by [`crate::backup::BackupCache::open`]; the read itself is complete).
    pub compact_error: Option<String>,
}

/// Parses a whole journal held in memory.
#[must_use]
pub fn parse(bytes: &[u8]) -> Parsed {
    let mut out = Parsed::default();
    for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match parse_line(line) {
            Ok(r) => out.records.push(r),
            Err(e) => {
                if out.bad_lines.len() < MAX_BAD_LINES {
                    out.bad_lines.push((i.saturating_add(1), e.to_string()));
                }
            }
        }
    }
    out
}

/// Records between two flushes to stable storage (backup and rollback records are flushed at
/// once).
pub const SYNC_EVERY: u32 = 64;

/// Appends records to the journal of a state directory.
#[derive(Debug)]
pub struct Journal {
    dir: SafeDir,
    file: Option<av_fs::SafeFile>,
    unsynced: u32,
    max_bytes: u64,
    /// A compaction failed after its commit point: the commit file, not the journal, holds the
    /// complete content, and a record appended now would be replaced by it at the next read.
    /// Appends are refused until [`Journal::read`] has recovered (D-258).
    recovery_pending: std::cell::Cell<bool>,
    /// Bytes appended through this handle since the size was last looked at
    /// ([`Journal::compact_if_large`]).
    appended: u64,
}

/// Replaces the content of `journal` (open for writing, locked by the caller) by the content
/// of `from`, and makes it durable.
fn replace_content(journal: &av_fs::SafeFile, from: &av_fs::SafeFile) -> io::Result<()> {
    let mut src = from.file();
    src.seek(SeekFrom::Start(0))?;
    let mut dst = journal.file();
    dst.set_len(0)?;
    dst.seek(SeekFrom::Start(0))?;
    io::copy(&mut src, &mut dst)?;
    dst.sync_all()
}

/// Retires a commit file whose content the journal holds. A commit file that still has
/// content is retired under the journal's exclusive lock, held by the caller: once the lock is
/// released others append to the journal, and a commit file that still had its content then
/// would make the next read replace the journal by the compacted content, losing those
/// records. (An already empty one needs no lock: there is nothing left to apply.)
///
/// The file is emptied first and then removed. Emptying alone is enough (an empty commit file
/// is never applied, and a reader that opened the file before it was removed sees it empty
/// under the lock), so a removal that fails afterwards — another handle on Windows — is left
/// to the next read. Only when the file can be neither emptied nor removed is it an error.
fn retire_commit(commit: av_fs::SafeFile) -> io::Result<()> {
    let emptied = {
        let f = commit.file();
        f.set_len(0).and_then(|()| f.sync_all())
    };
    let deleted = commit.delete();
    match (emptied, deleted) {
        (Ok(()), _) | (_, Ok(())) => Ok(()),
        (Err(e), Err(d)) => Err(io::Error::new(
            e.kind(),
            format!(
                "the applied commit file {COMMIT_FILE} could be neither emptied ({e}) nor \
                 removed ({d}); remove it before the journal is read again, or the records \
                 appended since are lost"
            ),
        )),
    }
}

fn not_found(e: &av_fs::OpenError) -> bool {
    matches!(e, av_fs::OpenError::Io(e) if e.kind() == io::ErrorKind::NotFound)
}

impl Journal {
    /// Opens (creating on first append) the journal in `dir`.
    #[must_use]
    pub fn new(dir: SafeDir) -> Self {
        Self {
            dir,
            file: None,
            unsynced: 0,
            max_bytes: MAX_JOURNAL_BYTES,
            recovery_pending: std::cell::Cell::new(false),
            appended: 0,
        }
    }

    /// The same journal with another size limit (tests; the default is
    /// [`MAX_JOURNAL_BYTES`]).
    #[must_use]
    pub fn with_limit(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// The size limit ([`MAX_JOURNAL_BYTES`] unless changed).
    #[must_use]
    pub fn limit(&self) -> u64 {
        self.max_bytes
    }

    /// Appends one record as one line under an exclusive lock. Backup, eviction and rollback
    /// records are flushed to stable storage at once, activity records every
    /// [`SYNC_EVERY`] lines (and by [`Journal::flush`]).
    ///
    /// # Errors
    /// I/O errors, or a record that would exceed [`MAX_LINE`].
    pub fn append(&mut self, r: &Record) -> io::Result<()> {
        if self.recovery_pending.get() {
            return Err(io::Error::other(
                "the journal awaits recovery from an interrupted compaction; nothing is appended",
            ));
        }
        let mut line = serde_json::to_vec(r).map_err(io::Error::other)?;
        if line.len() > MAX_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal record too long",
            ));
        }
        line.push(b'\n');
        if self.file.is_none() {
            self.file = Some(
                self.dir
                    .open_append(&OsString::from(JOURNAL_FILE), true)
                    .map_err(|e| io::Error::other(e.to_string()))?,
            );
        }
        let Some(f) = &self.file else {
            return Err(io::Error::other("journal not open"));
        };
        {
            let _lock = f.lock(LockMode::Exclusive, LOCK_TIMEOUT)?;
            let mut file = f.file();
            file.write_all(&line)?;
        }
        self.appended = self
            .appended
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        self.unsynced = self.unsynced.saturating_add(1);
        if !matches!(r, Record::Activity { .. }) || self.unsynced >= SYNC_EVERY {
            self.flush()?;
        }
        Ok(())
    }

    /// Flushes appended records to stable storage.
    ///
    /// # Errors
    /// I/O errors.
    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = &self.file {
            f.file().sync_data()?;
        }
        self.unsynced = 0;
        Ok(())
    }

    /// Compacts the journal while it is in use (a guard running for weeks, Phase 9.5 WP 0) once
    /// it has grown beyond its limit, as [`Journal::compact`] does at start. The file size is
    /// looked at only after a sixteenth of the limit was appended through this handle since the
    /// last look. Returns whether the journal was rewritten.
    ///
    /// # Errors
    /// As [`Journal::read`] and [`Journal::compact`].
    pub fn compact_if_large(&mut self) -> io::Result<bool> {
        if self.appended < self.max_bytes / 16 {
            return Ok(false);
        }
        self.appended = 0;
        let Some(f) = &self.file else {
            return Ok(false);
        };
        if f.file().metadata()?.len() <= self.max_bytes {
            return Ok(false);
        }
        let mut parsed = self.read()?;
        self.compact(&mut parsed)
    }

    /// Appended records that are not flushed to stable storage yet.
    #[must_use]
    pub fn unsynced(&self) -> u32 {
        self.unsynced
    }

    /// Reads and parses the journal as a stream (missing file = empty); see the module
    /// documentation for what is kept of a large journal. A compaction that a crash
    /// interrupted is completed first.
    ///
    /// # Errors
    /// I/O errors.
    pub fn read(&self) -> io::Result<Parsed> {
        self.recover()?;
        // The commit file (if any) has been applied: appends are safe again.
        self.recovery_pending.set(false);
        let f = match self.dir.open_child(&OsString::from(JOURNAL_FILE), false) {
            Ok(f) => f,
            Err(e) if not_found(&e) => return Ok(Parsed::default()),
            Err(e) => return Err(io::Error::other(e.to_string())),
        };
        let _lock = f.lock(LockMode::Shared, LOCK_TIMEOUT)?;
        let len = f.file().metadata()?.len();
        // Activity records that start before this offset are the oldest ones: left out.
        let keep_from = len.saturating_sub(self.max_bytes);
        let line_cap = u64::try_from(MAX_LINE)
            .unwrap_or(u64::MAX)
            .saturating_add(2);
        let mut reader = BufReader::with_capacity(64 * 1024, f.file());
        let mut out = Parsed {
            bytes: len,
            ..Parsed::default()
        };
        let mut records: Vec<Option<Record>> = Vec::new();
        // Store item id → index of its backup record, to drop it when its eviction follows.
        let mut backups: HashMap<String, usize> = HashMap::new();
        let bad = |out: &mut Parsed, line_no: usize, e: &LineError| {
            if out.bad_lines.len() < MAX_BAD_LINES {
                out.bad_lines.push((line_no, e.to_string()));
            }
        };
        let (mut offset, mut line_no) = (0u64, 0usize);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = (&mut reader).take(line_cap).read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            let n = u64::try_from(n).unwrap_or(u64::MAX);
            let start = offset;
            offset = offset.saturating_add(n);
            line_no = line_no.saturating_add(1);
            if n == line_cap && buf.last() != Some(&b'\n') {
                // Longer than any record: skip the rest of the line without keeping it.
                let rest = reader.skip_until(b'\n')?;
                offset = offset.saturating_add(u64::try_from(rest).unwrap_or(u64::MAX));
                bad(&mut out, line_no, &LineError::TooLong);
                continue;
            }
            let line = buf.strip_suffix(b"\n").unwrap_or(&buf);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match parse_line(line) {
                Err(e) => bad(&mut out, line_no, &e),
                Ok(Record::Activity { .. }) if start < keep_from => {
                    out.dropped_activities = out.dropped_activities.saturating_add(1);
                }
                Ok(Record::Evict { id, file, reason }) => match backups.remove(&id) {
                    // The version came and went: neither record is needed any more.
                    Some(index) => {
                        if let Some(slot) = records.get_mut(index) {
                            *slot = None;
                        }
                    }
                    None => records.push(Some(Record::Evict { id, file, reason })),
                },
                Ok(r) => {
                    if let Record::Backup { id, .. } = &r {
                        backups.insert(id.clone(), records.len());
                    }
                    records.push(Some(r));
                }
            }
        }
        out.records = records.into_iter().flatten().collect();
        Ok(out)
    }

    /// Completes a compaction that was interrupted after its commit point: the commit file
    /// holds the whole compacted journal and replaces the journal's content. The decision is
    /// taken under the journal's exclusive lock, so a compaction that is just finishing in
    /// another process is seen finished.
    ///
    /// An empty commit file was already applied (see [`retire_commit`]) and is only removed.
    /// That needs neither the lock nor a handle on the journal: a commit file never gains
    /// content after it was emptied, and the journal may be open for appending — by this
    /// `Journal` or another process — which on Windows excludes the handle that rewrites it.
    fn recover(&self) -> io::Result<()> {
        let other = |e: av_fs::OpenError| io::Error::other(e.to_string());
        // Opened for writing: the file is emptied before it is removed.
        let commit = match self.dir.open_child(&OsString::from(COMMIT_FILE), true) {
            Ok(c) => c,
            Err(e) if not_found(&e) => return Ok(()),
            Err(e) => return Err(other(e)),
        };
        if commit.file().metadata()?.len() == 0 {
            return retire_commit(commit);
        }
        // The journal is created when it is missing. That handle is closed before the journal
        // is opened for rewriting: an append handle shares the file neither with a handle that
        // may delete it nor with one that excludes writers (a sharing violation on Windows).
        drop(
            self.dir
                .open_append(&OsString::from(JOURNAL_FILE), true)
                .map_err(other)?,
        );
        let journal = self
            .dir
            .open_child(&OsString::from(JOURNAL_FILE), true)
            .map_err(other)?;
        let _lock = journal.lock(LockMode::Exclusive, LOCK_TIMEOUT)?;
        if commit.file().metadata()?.len() > 0 {
            replace_content(&journal, &commit)?;
        }
        retire_commit(commit)
    }

    /// Rewrites a journal that outgrew its limit: it then holds the records `parsed` kept of
    /// it, with the activity records cut to the newest half of the limit (`parsed` is updated
    /// to exactly what was written). Returns whether it was rewritten: `false` for a journal
    /// within its limit, and when another process appended since the read (nothing is touched
    /// then; the next start tries again).
    ///
    /// In place and under the journal's exclusive lock, so that other holders of the journal
    /// keep appending to the same file. Crash safety: the compacted content is first written
    /// and synced under another name, then renamed to the commit name, and only then copied
    /// over the journal; a crash after the rename is completed by the next read.
    ///
    /// # Errors
    /// I/O errors (e.g. the journal is held open by another process on Windows); the journal
    /// is unchanged unless the commit point was passed, in which case the next read completes
    /// the rewrite. An error after the journal was rewritten (the applied commit file could
    /// not be retired) leaves `parsed` describing the rewritten journal.
    pub fn compact(&mut self, parsed: &mut Parsed) -> io::Result<bool> {
        if parsed.bytes <= self.max_bytes {
            return Ok(false);
        }
        // Newest activities first, until half the limit is used.
        let mut budget = self.max_bytes / 2;
        let mut lines: Vec<Option<Vec<u8>>> = Vec::with_capacity(parsed.records.len());
        for r in parsed.records.iter().rev() {
            let line = serde_json::to_vec(r).map_err(io::Error::other)?;
            if matches!(r, Record::Activity { .. }) {
                let cost = u64::try_from(line.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1);
                if cost > budget {
                    budget = 0;
                    lines.push(None);
                    continue;
                }
                budget = budget.saturating_sub(cost);
            }
            lines.push(Some(line));
        }
        lines.reverse();
        let other = |e: av_fs::OpenError| io::Error::other(e.to_string());
        // Our own append handle must not keep the file open while it is rewritten.
        self.flush()?;
        self.file = None;
        match self
            .dir
            .open_child_for_delete(&OsString::from(COMPACT_FILE))
        {
            Ok(stale) => stale.delete().map_err(other)?,
            Err(e) if not_found(&e) => {}
            Err(e) => return Err(other(e)),
        }
        let mut tmp = self.dir.create_new(&OsString::from(COMPACT_FILE))?;
        {
            let mut w = io::BufWriter::new(tmp.file());
            for line in lines.iter().flatten() {
                w.write_all(line)?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
        }
        tmp.file().sync_all()?;
        let journal = match self.dir.open_child(&OsString::from(JOURNAL_FILE), true) {
            Ok(j) => j,
            Err(e) => {
                let _ = tmp.delete();
                return Err(other(e));
            }
        };
        let lock = journal.lock(LockMode::Exclusive, LOCK_TIMEOUT)?;
        if journal.file().metadata()?.len() != parsed.bytes {
            drop(lock);
            tmp.delete().map_err(other)?;
            return Ok(false);
        }
        // The commit point.
        tmp.rename_no_replace(&self.dir, &OsString::from(COMMIT_FILE))?;
        self.dir.sync()?;
        if let Err(e) = replace_content(&journal, &tmp) {
            // The journal may be half rewritten; the commit file is the complete copy and the
            // next read applies it. Until then nothing may be appended, or it would be lost.
            self.recovery_pending.set(true);
            return Err(e);
        }
        parsed.bytes = journal.file().metadata()?.len();
        // Still under the lock: nobody has appended to the compacted journal yet.
        let retired = retire_commit(tmp);
        drop(lock);
        let mut kept = lines.iter();
        let before = parsed.records.len();
        parsed
            .records
            .retain(|_| kept.next().is_some_and(Option::is_some));
        let cut = before.saturating_sub(parsed.records.len());
        parsed.dropped_activities = parsed
            .dropped_activities
            .saturating_add(u64::try_from(cut).unwrap_or(u64::MAX));
        // The journal is rewritten and `parsed` describes it; the error is still the caller's
        // to report.
        retired.map(|()| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn activity() -> Record {
        Record::Activity {
            time: 5,
            process: Proc { pid: 9, start: 77 },
            ancestors: vec![Proc { pid: 1, start: 2 }],
            creator: None,
            op: FileOp::Rename,
            path: r"C:\d\a.docx.locked".to_owned(),
            from: Some(r"C:\d\a.docx".to_owned()),
            file: FileIdentity::Id {
                volume: 3,
                index: 4,
            },
            pre_existing: true,
            state: Some(crate::sample::sample_bytes(b"sampled content")),
        }
    }

    #[test]
    fn records_round_trip_and_damage_is_counted() {
        let t = tempfile::tempdir().unwrap();
        let dir = av_fs::open_dir_no_follow(t.path()).unwrap();
        let mut j = Journal::new(dir);
        assert!(j.read().unwrap().records.is_empty());
        let b = Record::Backup {
            id: "ab".repeat(16),
            file: FileIdentity::Path { hash: 1 },
            path: "/x".to_owned(),
            size: 3,
            sha256: "00".repeat(32),
            captured: 10,
            state: None,
            late: false,
        };
        j.append(&b).unwrap();
        j.append(&activity()).unwrap();
        j.flush().unwrap();
        // Damage: a garbage line and an unknown field.
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(t.path().join(JOURNAL_FILE))
            .unwrap();
        f.write_all(b"{not json\n{\"t\":\"evict\",\"id\":\"x\",\"file\":{\"kind\":\"path\",\"hash\":1},\"reason\":\"q\",\"extra\":1}\n")
            .unwrap();
        let p = j.read().unwrap();
        assert_eq!(p.records, vec![b, activity()], "{:?}", p.bad_lines);
        assert_eq!(p.bad_lines.len(), 2, "{:?}", p.bad_lines);
        assert_eq!(p.bad_lines[0].0, 3);
    }

    #[test]
    fn long_lines_are_refused() {
        let long = vec![b'a'; MAX_LINE + 1];
        assert_eq!(parse_line(&long), Err(LineError::TooLong));
        let parsed = parse(&long);
        assert!(parsed.records.is_empty() && parsed.bad_lines.len() == 1);
        let rec = Record::Rollback {
            time: 1,
            subject: Proc { pid: 1, start: 1 },
            action: "skipped".to_owned(),
            path: "p".repeat(MAX_LINE),
            detail: String::new(),
            file: None,
        };
        let t = tempfile::tempdir().unwrap();
        let mut j = Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap());
        assert!(j.append(&rec).is_err());
    }

    fn activity_at(time: u64, n: u32) -> Record {
        Record::Activity {
            time,
            process: Proc { pid: 9, start: 77 },
            ancestors: Vec::new(),
            creator: None,
            op: FileOp::Modify,
            path: format!("/d/file-{n:06}.txt"),
            from: None,
            file: FileIdentity::Path { hash: u64::from(n) },
            pre_existing: true,
            state: None,
        }
    }

    fn backup(id: &str) -> Record {
        Record::Backup {
            id: id.to_owned(),
            file: FileIdentity::Path { hash: 1 },
            path: "/d/doc.txt".to_owned(),
            size: 3,
            sha256: "00".repeat(32),
            captured: 10,
            state: None,
            late: false,
        }
    }

    /// Phase 9.5 WP 0: a journal in use is compacted once it outgrows its limit, and appending
    /// goes on in the same file.
    #[test]
    fn a_journal_in_use_is_compacted_when_it_outgrows_its_limit() {
        let t = tempfile::tempdir().unwrap();
        let mut j =
            Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap()).with_limit(16 * 1024);
        let keep = backup(&"ab".repeat(16));
        j.append(&keep).unwrap();
        let mut compactions = 0;
        for n in 0..4000u32 {
            j.append(&activity_at(100 + u64::from(n), n)).unwrap();
            if j.compact_if_large().unwrap() {
                compactions += 1;
            }
            let size = std::fs::metadata(t.path().join(JOURNAL_FILE))
                .unwrap()
                .len();
            // Never more than the limit plus what is appended between two looks.
            assert!(size <= 16 * 1024 + 16 * 1024 / 16 + 512, "{size} after {n}");
        }
        assert!(compactions > 0);
        let parsed = j.read().unwrap();
        assert_eq!(
            parsed.records.first(),
            Some(&keep),
            "backup records are kept"
        );
        assert_eq!(
            parsed.records.last(),
            Some(&activity_at(100 + 3999, 3999)),
            "the newest activity is kept"
        );
    }

    /// D-228: a journal far above its limit (an attacker touching very many files) is still
    /// read — the backup and rollback records from all of it, the newest activities, and a
    /// count of the dropped ones — and a version that was evicted leaves no record. Compaction
    /// then shrinks the file to what was kept, nothing else changes, and appending goes on.
    #[test]
    fn an_oversized_journal_is_read_and_compacted_not_refused() {
        let t = tempfile::tempdir().unwrap();
        let open =
            || Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap()).with_limit(16 * 1024);
        let mut j = open();
        let first = backup(&"ab".repeat(16));
        let evicted = backup(&"cd".repeat(16));
        let rollback = Record::Rollback {
            time: 20,
            subject: Proc { pid: 1, start: 1 },
            action: "restored".to_owned(),
            path: "/d/doc.txt".to_owned(),
            detail: String::new(),
            file: Some(FileIdentity::Path { hash: 1 }),
        };
        j.append(&first).unwrap();
        j.append(&evicted).unwrap();
        j.append(&rollback).unwrap();
        j.append(&Record::Evict {
            id: "cd".repeat(16),
            file: FileIdentity::Path { hash: 1 },
            reason: "total size quota".to_owned(),
        })
        .unwrap();
        // Far more activity than the limit holds.
        let total = 2000u32;
        for n in 0..total {
            j.append(&activity_at(100 + u64::from(n), n)).unwrap();
        }
        j.flush().unwrap();
        let size = std::fs::metadata(t.path().join(JOURNAL_FILE))
            .unwrap()
            .len();
        assert!(size > 10 * 16 * 1024, "{size}");

        let parsed = j.read().unwrap();
        assert_eq!(parsed.bytes, size);
        assert!(parsed.bad_lines.is_empty());
        assert_eq!(
            &parsed.records[..2],
            &[first.clone(), rollback.clone()],
            "old backup and rollback records are kept; the evicted version left none"
        );
        let kept = parsed.records.len() - 2;
        assert!(kept > 0 && parsed.dropped_activities > 0, "{kept}");
        assert_eq!(
            u64::try_from(kept).unwrap() + parsed.dropped_activities,
            u64::from(total)
        );
        assert_eq!(
            parsed.records.last(),
            Some(&activity_at(100 + u64::from(total) - 1, total - 1)),
            "the newest activities are the ones kept"
        );

        // Compaction: the activities are cut to half the limit, everything else stays, and
        // the file holds exactly what `parsed` then says.
        let mut compacted = parsed.clone();
        assert!(j.compact(&mut compacted).unwrap());
        let after = std::fs::metadata(t.path().join(JOURNAL_FILE))
            .unwrap()
            .len();
        assert_eq!(after, compacted.bytes);
        assert!(after <= 9 * 1024 && after > 4 * 1024, "{after}");
        assert!(!t.path().join(COMPACT_FILE).exists());
        assert!(!t.path().join(COMMIT_FILE).exists());
        assert_eq!(&compacted.records[..2], &[first, rollback]);
        assert_eq!(compacted.records.last(), parsed.records.last());
        assert_eq!(
            u64::try_from(compacted.records.len() - 2).unwrap() + compacted.dropped_activities,
            u64::from(total),
            "every dropped record is counted"
        );
        let again = j.read().unwrap();
        assert_eq!(again.records, compacted.records);
        assert_eq!(again.dropped_activities, 0);
        // Appending continues in the same file, and the journal is within its limit again.
        j.append(&activity_at(9000, 9000)).unwrap();
        j.flush().unwrap();
        let mut within = open().read().unwrap();
        assert_eq!(within.records.len(), compacted.records.len() + 1);
        assert!(
            !j.compact(&mut within).unwrap(),
            "a journal within its limit is left alone"
        );

        // A journal that changed since the read is not rewritten.
        for n in 0..total {
            j.append(&activity_at(10_000 + u64::from(n), n)).unwrap();
        }
        j.flush().unwrap();
        let mut stale = j.read().unwrap();
        j.append(&activity_at(99_000, 1)).unwrap();
        j.flush().unwrap();
        let size = std::fs::metadata(t.path().join(JOURNAL_FILE))
            .unwrap()
            .len();
        let records = stale.records.clone();
        assert!(
            !j.compact(&mut stale).unwrap(),
            "appended since the read: not rewritten"
        );
        assert_eq!(stale.records, records);
        assert_eq!(
            std::fs::metadata(t.path().join(JOURNAL_FILE))
                .unwrap()
                .len(),
            size
        );
        assert!(!t.path().join(COMPACT_FILE).exists());
    }

    /// A compaction interrupted after its commit point (the commit file exists, the journal
    /// is truncated or half written) is completed by the next read; a stale temporary file
    /// from before the commit point is ignored and removed by the next compaction.
    #[test]
    fn an_interrupted_compaction_is_completed_by_the_next_read() {
        let t = tempfile::tempdir().unwrap();
        let mut j = Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap()).with_limit(1024);
        let kept = vec![backup(&"ab".repeat(16)), activity_at(5, 1)];
        let mut commit = Vec::new();
        for r in &kept {
            commit.extend(serde_json::to_vec(r).unwrap());
            commit.push(b'\n');
        }
        std::fs::write(t.path().join(COMMIT_FILE), &commit).unwrap();
        std::fs::write(t.path().join(JOURNAL_FILE), b"{\"t\":\"activ").unwrap();
        std::fs::write(t.path().join(COMPACT_FILE), b"half written").unwrap();
        let parsed = j.read().unwrap();
        assert_eq!(parsed.records, kept);
        assert!(parsed.bad_lines.is_empty());
        assert!(!t.path().join(COMMIT_FILE).exists());
        assert_eq!(std::fs::read(t.path().join(JOURNAL_FILE)).unwrap(), commit);
        // The stale temporary file does not stop a later compaction.
        for n in 0..50 {
            j.append(&activity_at(10 + u64::from(n), n)).unwrap();
        }
        j.flush().unwrap();
        let mut parsed = j.read().unwrap();
        assert!(parsed.bytes > 1024);
        assert!(j.compact(&mut parsed).unwrap());
        assert!(!t.path().join(COMPACT_FILE).exists());
        assert_eq!(j.read().unwrap().records, parsed.records);
    }

    /// D-236: a commit file that was already applied (emptied under the lock, its removal
    /// failed or was interrupted) never replaces the journal: the records appended since the
    /// compaction are still there after the next read, and the leftover is removed.
    #[test]
    fn an_applied_commit_file_does_not_replace_the_journal() {
        let t = tempfile::tempdir().unwrap();
        let mut j = Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap()).with_limit(1024);
        let appended = vec![backup(&"cd".repeat(16)), activity_at(7, 1)];
        for r in &appended {
            j.append(r).unwrap();
        }
        j.flush().unwrap();
        std::fs::write(t.path().join(COMMIT_FILE), b"").unwrap();
        assert_eq!(j.read().unwrap().records, appended);
        assert!(!t.path().join(COMMIT_FILE).exists());
        // A compaction leaves no commit file behind, and what is appended after it survives
        // every later read (also through a second handle, as another process would have).
        for n in 0..50 {
            j.append(&activity_at(10 + u64::from(n), n)).unwrap();
        }
        j.flush().unwrap();
        let mut parsed = j.read().unwrap();
        assert!(j.compact(&mut parsed).unwrap());
        assert!(!t.path().join(COMMIT_FILE).exists());
        let late = activity_at(99, 99);
        j.append(&late).unwrap();
        j.flush().unwrap();
        let other = Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap()).with_limit(1024);
        let mut expected = parsed.records.clone();
        expected.push(late);
        assert_eq!(other.read().unwrap().records, expected);
        assert_eq!(j.read().unwrap().records, expected);
    }

    /// A reader that opened the commit file while a compaction was finishing (it waits for
    /// the journal's lock) finds the file emptied once it holds the lock, also when the name
    /// is already gone: `retire_commit` empties the file through the handle before removing
    /// it, so every other handle sees no content to apply.
    #[test]
    fn a_retired_commit_file_is_empty_for_handles_opened_before() {
        let t = tempfile::tempdir().unwrap();
        let dir = av_fs::open_dir_no_follow(t.path()).unwrap();
        std::fs::write(t.path().join(COMMIT_FILE), b"old compacted content\n").unwrap();
        let commit = dir.open_child(&OsString::from(COMMIT_FILE), true).unwrap();
        #[cfg(unix)]
        let earlier = std::fs::File::open(t.path().join(COMMIT_FILE)).unwrap();
        retire_commit(commit).unwrap();
        assert!(!t.path().join(COMMIT_FILE).exists());
        #[cfg(unix)]
        assert_eq!(earlier.metadata().unwrap().len(), 0);
    }

    /// The streaming reader refuses an over-long line without keeping it and goes on with
    /// the next one; line numbers stay right.
    #[test]
    fn the_streaming_reader_skips_over_long_lines() {
        let t = tempfile::tempdir().unwrap();
        let j = Journal::new(av_fs::open_dir_no_follow(t.path()).unwrap());
        let mut bytes = serde_json::to_vec(&activity()).unwrap();
        bytes.push(b'\n');
        bytes.extend(vec![b'x'; 3 * MAX_LINE]);
        bytes.extend(b"\r\n\n");
        bytes.extend(serde_json::to_vec(&activity_at(7, 7)).unwrap());
        std::fs::write(t.path().join(JOURNAL_FILE), &bytes).unwrap();
        let p = j.read().unwrap();
        assert_eq!(p.records, vec![activity(), activity_at(7, 7)]);
        assert_eq!(p.bad_lines.len(), 1);
        assert_eq!(p.bad_lines[0].0, 2);
        assert_eq!(p, {
            let mut q = parse(&bytes);
            q.bytes = p.bytes;
            q
        });
    }
}
