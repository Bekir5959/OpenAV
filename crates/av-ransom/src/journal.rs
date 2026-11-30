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
//! lines longer than [`MAX_LINE`] and files larger than [`MAX_JOURNAL_BYTES`] are refused, every
//! line is parsed on its own (a damaged line is counted, never fatal), unknown fields are
//! errors. Fuzz target `ransom_journal`.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::time::Duration;

use av_behavior::ProcessKey;
use av_fs::{LockMode, SafeDir};
use serde::{Deserialize, Serialize};

use crate::detect::{FileIdentity, FileOp};
use crate::sample::ContentState;

/// Longest accepted journal line in bytes.
pub const MAX_LINE: usize = 64 * 1024;
/// Largest journal file that is read.
pub const MAX_JOURNAL_BYTES: u64 = 512 * 1024 * 1024;
/// Most ancestors recorded per activity.
pub const MAX_ANCESTORS: usize = 16;
/// File name of the journal inside the state directory.
pub const JOURNAL_FILE: &str = "journal.jsonl";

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
                if out.bad_lines.len() < 10_000 {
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
}

impl Journal {
    /// Opens (creating on first append) the journal in `dir`.
    #[must_use]
    pub fn new(dir: SafeDir) -> Self {
        Self {
            dir,
            file: None,
            unsynced: 0,
        }
    }

    /// Appends one record as one line under an exclusive lock. Backup, eviction and rollback
    /// records are flushed to stable storage at once, activity records every
    /// [`SYNC_EVERY`] lines (and by [`Journal::flush`]).
    ///
    /// # Errors
    /// I/O errors, or a record that would exceed [`MAX_LINE`].
    pub fn append(&mut self, r: &Record) -> io::Result<()> {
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

    /// Reads and parses the whole journal (missing file = empty).
    ///
    /// # Errors
    /// I/O errors, or a file larger than [`MAX_JOURNAL_BYTES`].
    pub fn read(&self) -> io::Result<Parsed> {
        let f = match self.dir.open_child(&OsString::from(JOURNAL_FILE), false) {
            Ok(f) => f,
            Err(av_fs::OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Parsed::default());
            }
            Err(e) => return Err(io::Error::other(e.to_string())),
        };
        let _lock = f.lock(LockMode::Shared, LOCK_TIMEOUT)?;
        let mut bytes = Vec::new();
        f.file()
            .take(MAX_JOURNAL_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_JOURNAL_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("journal larger than {MAX_JOURNAL_BYTES} bytes"),
            ));
        }
        Ok(parse(&bytes))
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
}
