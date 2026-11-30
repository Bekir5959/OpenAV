// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The analysis log (D-183): an append-only JSON Lines file of everything Phase 11 sends,
//! receives and decides — consent decisions, detonation lookups/submissions/reports/failures, LLM
//! requests (with the exact evidence sent), votes and failures. This is the acceptance record of
//! Phase 11 ("reports and votes are logged").
//!
//! Every record carries `prev`, the SHA-256 (hex) of the previous record's line (64 zeros for the
//! first), the same chain as `av-quarantine`'s audit log: editing, removing or reordering a record
//! breaks every later link. Like that log the chain is unkeyed and has no external anchor (a
//! writer of the file can truncate or rewrite it consistently; anchoring belongs to the Phase 9
//! service). The log is **never extended unless the whole existing file verifies**, appends happen
//! under an exclusive file lock and are flushed to disk before the caller continues, so a crash or
//! a concurrent writer cannot interleave half records unnoticed.
//!
//! The log is untrusted input when read back: [`verify`] is strict, bounded and covered by the
//! `analysis_log_verify` fuzz target. Secrets are never logged; file contents are never logged.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Upper bound for one record line in bytes (without the newline).
pub const MAX_LINE_LEN: usize = 256 * 1024;
/// Upper bound for the whole log.
pub const MAX_LOG_LEN: u64 = 256 * 1024 * 1024;
/// `prev` of the first record.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Record format version.
pub const RECORD_VERSION: u32 = 1;

const MAX_DETAIL: usize = 2048;
const MAX_ENDPOINT: usize = 512;

/// What a record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// Persistent consent for a scope and endpoint.
    ConsentGranted,
    /// Consent withdrawn.
    ConsentRevoked,
    /// Consent for this one run only (`--consent-once`).
    ConsentOnce,
    /// An action was refused because no consent was recorded.
    ConsentMissing,
    /// Hash lookup at the sandbox (only the SHA-256 was sent).
    DetonationLookup,
    /// File submitted to the sandbox.
    DetonationSubmission,
    /// A sandbox report was received and parsed.
    DetonationReport,
    /// The detonation failed, timed out or the report was refused.
    DetonationFailure,
    /// Evidence sent to the LLM (the exact JSON is in `data`).
    LlmRequest,
    /// The LLM's vote (or non-vote) and the signal it produced.
    LlmVote,
    /// The LLM request failed, timed out, was refused or its answer was rejected.
    LlmFailure,
}

/// How the step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Completed.
    Ok,
    /// Refused before anything was sent (consent, configuration, validation).
    Refused,
    /// Failed (transport, server error, malformed answer).
    Failed,
    /// A deadline passed.
    Timeout,
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogRecord {
    /// Record format version ([`RECORD_VERSION`]).
    pub v: u32,
    /// When: UTC, RFC 3339.
    pub ts: String,
    /// What.
    pub kind: RecordKind,
    /// How it ended.
    pub outcome: Outcome,
    /// SHA-256 (hex) of the object concerned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Remote endpoint (`scheme://host[:port]/base`, never credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Consent scope (`cape-lookup`, `cape-upload`, `llm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Sandbox task id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<u64>,
    /// Error text or a short note (bounded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Structured payload: report summary, evidence sent, vote, consent notice hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    /// SHA-256 (hex) of the previous record line, or [`GENESIS`].
    pub prev: String,
}

fn truncate(text: &str, max: usize) -> String {
    text.get(..text.floor_char_boundary(max))
        .unwrap_or_default()
        .to_string()
}

impl LogRecord {
    /// A record stamped with the current time; `prev` is filled in by [`AnalysisLog::append`].
    #[must_use]
    pub fn new(kind: RecordKind, outcome: Outcome) -> Self {
        Self {
            v: RECORD_VERSION,
            ts: crate::time::now_rfc3339(),
            kind,
            outcome,
            sha256: None,
            endpoint: None,
            scope: None,
            task_id: None,
            detail: None,
            data: None,
            prev: GENESIS.to_string(),
        }
    }

    /// Sets the object hash.
    #[must_use]
    pub fn sha256(mut self, hex: &str) -> Self {
        self.sha256 = Some(truncate(hex, 64));
        self
    }

    /// Sets the endpoint.
    #[must_use]
    pub fn endpoint(mut self, endpoint: &str) -> Self {
        self.endpoint = Some(truncate(endpoint, MAX_ENDPOINT));
        self
    }

    /// Sets the consent scope.
    #[must_use]
    pub fn scope(mut self, scope: &str) -> Self {
        self.scope = Some(truncate(scope, 32));
        self
    }

    /// Sets the sandbox task id.
    #[must_use]
    pub const fn task_id(mut self, id: u64) -> Self {
        self.task_id = Some(id);
        self
    }

    /// Sets the detail text (bounded).
    #[must_use]
    pub fn detail(mut self, text: &str) -> Self {
        self.detail = Some(truncate(text, MAX_DETAIL));
        self
    }

    /// Sets the structured payload.
    #[must_use]
    pub fn data(mut self, value: serde_json::Value) -> Self {
        self.data = Some(value);
        self
    }

    /// The record as one JSON line (no newline; serde_json escapes control characters). If the
    /// line would exceed [`MAX_LINE_LEN`] the payload is replaced by a note rather than dropping
    /// the record (never silent).
    ///
    /// # Errors
    /// A serialization error (not expected for this type).
    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let line = serde_json::to_string(self)?;
        if line.len() <= MAX_LINE_LEN {
            return Ok(line);
        }
        let mut short = self.clone();
        short.data = None;
        short.detail = Some(format!(
            "(payload omitted: record of {} bytes exceeds the {MAX_LINE_LEN}-byte line limit)",
            line.len()
        ));
        serde_json::to_string(&short)
    }
}

/// Why the log failed verification or an append failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogError {
    /// File system error (kind text).
    Io(String),
    /// The log is larger than [`MAX_LOG_LEN`].
    TooLarge,
    /// A line (1-based) does not end with a newline.
    Unterminated(usize),
    /// A line (1-based) is longer than [`MAX_LINE_LEN`].
    LineTooLong(usize),
    /// A line (1-based) is not a valid record.
    Malformed(usize, String),
    /// A record's (1-based line) `prev` is not the hash of the line before it.
    ChainBroken(usize),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "analysis log I/O error: {e}"),
            Self::TooLarge => write!(f, "analysis log larger than {MAX_LOG_LEN} bytes"),
            Self::Unterminated(l) => {
                write!(f, "analysis log line {l}: not terminated by a newline")
            }
            Self::LineTooLong(l) => write!(f, "analysis log line {l}: line too long"),
            Self::Malformed(l, e) => write!(f, "analysis log line {l}: malformed record: {e}"),
            Self::ChainBroken(l) => {
                write!(
                    f,
                    "analysis log line {l}: hash chain broken (the log was modified)"
                )
            }
        }
    }
}

impl std::error::Error for LogError {}

/// The chain value of a record line (without its newline).
#[must_use]
pub fn chain_hash(line: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(line).into();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses a whole log and verifies its hash chain.
///
/// # Errors
/// The first problem found, with its line number.
pub fn verify(log: &[u8]) -> Result<Vec<LogRecord>, LogError> {
    if u64::try_from(log.len()).map_or(true, |n| n > MAX_LOG_LEN) {
        return Err(LogError::TooLarge);
    }
    let mut records = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut rest = log;
    let mut line_no = 0usize;
    while !rest.is_empty() {
        line_no = line_no.saturating_add(1);
        let Some(end) = rest.iter().position(|&b| b == b'\n') else {
            return Err(LogError::Unterminated(line_no));
        };
        let (line, tail) = rest.split_at_checked(end).unwrap_or((rest, &[]));
        rest = tail.get(1..).unwrap_or_default();
        if line.len() > MAX_LINE_LEN {
            return Err(LogError::LineTooLong(line_no));
        }
        let record: LogRecord = serde_json::from_slice(line)
            .map_err(|e| LogError::Malformed(line_no, e.to_string()))?;
        if record.prev != prev {
            return Err(LogError::ChainBroken(line_no));
        }
        prev = chain_hash(line);
        records.push(record);
    }
    Ok(records)
}

fn io(e: &std::io::Error) -> LogError {
    LogError::Io(e.kind().to_string())
}

fn read_all(file: &mut File) -> Result<Vec<u8>, LogError> {
    let len = file.metadata().map_err(|e| io(&e))?.len();
    if len > MAX_LOG_LEN {
        return Err(LogError::TooLarge);
    }
    let mut buf = Vec::new();
    file.take(MAX_LOG_LEN.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| io(&e))?;
    Ok(buf)
}

/// An open, verified analysis log.
#[derive(Debug)]
pub struct AnalysisLog {
    path: PathBuf,
    records: Vec<LogRecord>,
    /// Length of the file when it was last verified.
    len: u64,
    /// Chain value for the next record.
    prev: String,
}

impl AnalysisLog {
    /// Opens (and fully verifies) the log at `path`; a missing file is an empty log, created on
    /// the first append.
    ///
    /// # Errors
    /// I/O errors or the first verification failure.
    pub fn open(path: &Path) -> Result<Self, LogError> {
        let mut log = Self {
            path: path.to_path_buf(),
            records: Vec::new(),
            len: 0,
            prev: GENESIS.to_string(),
        };
        match File::open(path) {
            Ok(mut f) => log.reload(&mut f)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(&e)),
        }
        Ok(log)
    }

    fn reload(&mut self, file: &mut File) -> Result<(), LogError> {
        let buf = read_all(file)?;
        let records = verify(&buf)?;
        let last_line =
            buf.strip_suffix(b"\n")
                .map(|body| match body.iter().rposition(|&b| b == b'\n') {
                    Some(i) => body.get(i.saturating_add(1)..).unwrap_or_default(),
                    None => body,
                });
        self.prev = match last_line {
            Some(line) if !records.is_empty() => chain_hash(line),
            _ => GENESIS.to_string(),
        };
        self.len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        self.records = records;
        Ok(())
    }

    /// The path of the log.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The verified records (as of the last open or append).
    #[must_use]
    pub fn records(&self) -> &[LogRecord] {
        &self.records
    }

    /// Appends `record` (its `prev` is set here) under an exclusive lock and flushes it to disk.
    /// If another writer extended the file since it was verified, the whole file is verified
    /// again first; a log that does not verify is never extended.
    ///
    /// # Errors
    /// I/O errors, verification failures, or a record that cannot be serialized.
    pub fn append(&mut self, mut record: LogRecord) -> Result<(), LogError> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&self.path)
            .map_err(|e| io(&e))?;
        file.lock().map_err(|e| io(&e))?;
        let result = self.append_locked(&mut file, &mut record);
        let unlock = file.unlock().map_err(|e| io(&e));
        result.and(unlock)
    }

    fn append_locked(&mut self, file: &mut File, record: &mut LogRecord) -> Result<(), LogError> {
        let len = file.metadata().map_err(|e| io(&e))?.len();
        if len != self.len {
            self.reload(file)?;
        }
        record.prev.clone_from(&self.prev);
        let line = record.to_line().map_err(|e| {
            LogError::Malformed(self.records.len().saturating_add(1), e.to_string())
        })?;
        let mut bytes = line.clone().into_bytes();
        bytes.push(b'\n');
        let new_len = self
            .len
            .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .filter(|n| *n <= MAX_LOG_LEN)
            .ok_or(LogError::TooLarge)?;
        file.write_all(&bytes).map_err(|e| io(&e))?;
        file.sync_data().map_err(|e| io(&e))?;
        self.prev = chain_hash(line.as_bytes());
        self.len = new_len;
        let stored: LogRecord = serde_json::from_str(&line).map_err(|e| {
            LogError::Malformed(self.records.len().saturating_add(1), e.to_string())
        })?;
        self.records.push(stored);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(i: u64) -> LogRecord {
        LogRecord::new(RecordKind::DetonationReport, Outcome::Ok)
            .sha256(&"ab".repeat(32))
            .endpoint("http://127.0.0.1:8000")
            .task_id(i)
            .detail("line\nbreak and \u{202e} bidi")
            .data(serde_json::json!({ "malscore": 7.5 }))
    }

    #[test]
    fn append_verify_reopen_and_chain() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("analysis.jsonl");
        let mut log = AnalysisLog::open(&p).unwrap();
        assert!(log.records().is_empty());
        for i in 0..3 {
            log.append(rec(i)).unwrap();
        }
        let bytes = std::fs::read(&p).unwrap();
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 3);
        let records = verify(&bytes).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].prev, GENESIS);
        assert_eq!(records[2].task_id, Some(2));
        let mut again = AnalysisLog::open(&p).unwrap();
        assert_eq!(again.records().len(), 3);
        again.append(rec(3)).unwrap();
        assert_eq!(verify(&std::fs::read(&p).unwrap()).unwrap().len(), 4);
    }

    #[test]
    fn concurrent_writer_is_picked_up() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("analysis.jsonl");
        let mut a = AnalysisLog::open(&p).unwrap();
        let mut b = AnalysisLog::open(&p).unwrap();
        a.append(rec(1)).unwrap();
        b.append(rec(2)).unwrap();
        a.append(rec(3)).unwrap();
        let all = verify(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(
            all.iter().map(|r| r.task_id).collect::<Vec<_>>(),
            [Some(1), Some(2), Some(3)]
        );
        assert_eq!(a.records().len(), 3);
    }

    #[test]
    fn tampering_is_detected_and_blocks_appends() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("analysis.jsonl");
        let mut log = AnalysisLog::open(&p).unwrap();
        for i in 0..3 {
            log.append(rec(i)).unwrap();
        }
        let good = std::fs::read(&p).unwrap();
        let text = String::from_utf8(good.clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        let edited = text.replacen("7.5", "0.5", 1);
        assert_eq!(verify(edited.as_bytes()), Err(LogError::ChainBroken(2)));
        let removed = format!("{}\n{}\n", lines[0], lines[2]);
        assert_eq!(verify(removed.as_bytes()), Err(LogError::ChainBroken(2)));
        let swapped = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
        assert_eq!(verify(swapped.as_bytes()), Err(LogError::ChainBroken(1)));
        let unterminated = &good[..good.len() - 1];
        assert_eq!(verify(unterminated), Err(LogError::Unterminated(3)));
        assert!(matches!(
            verify(b"{\"v\":1}\n"),
            Err(LogError::Malformed(1, _))
        ));
        let extra = text.replacen("\"v\":1", "\"v\":1,\"x\":1", 1);
        assert!(matches!(
            verify(extra.as_bytes()),
            Err(LogError::Malformed(1, _))
        ));

        // A writer that sees a damaged file refuses to extend it.
        std::fs::write(&p, edited).unwrap();
        assert_eq!(AnalysisLog::open(&p).unwrap_err(), LogError::ChainBroken(2));
        let mut stale = AnalysisLog {
            path: p.clone(),
            records: Vec::new(),
            len: 0,
            prev: GENESIS.into(),
        };
        assert_eq!(stale.append(rec(9)).unwrap_err(), LogError::ChainBroken(2));
    }

    #[test]
    fn oversized_payload_is_replaced_not_dropped() {
        let big = LogRecord::new(RecordKind::LlmRequest, Outcome::Ok)
            .data(serde_json::json!({ "x": "a".repeat(MAX_LINE_LEN) }));
        let line = big.to_line().unwrap();
        assert!(line.len() <= MAX_LINE_LEN);
        assert!(line.contains("payload omitted"));
    }
}
