// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Append-only audit log of quarantine actions (`<root>/audit.jsonl`).
//!
//! One JSON object per line (JSON Lines). Every record carries `prev`, the SHA-256 (hex) of the
//! previous record's line (without its newline; 64 zeros for the first record), so the records
//! form a hash chain: editing, removing or reordering a record breaks every later link.
//!
//! What the chain does **not** give: it is unkeyed and has no external anchor, so someone who
//! can write the store directory can truncate the tail or rewrite the whole log consistently.
//! Anchoring the head (signed checkpoints, Windows event log, service-owned ACLs) belongs to the
//! service (Phase 9). File contents are never logged; paths are (they are attacker-influenced
//! text — escape control/bidi characters before showing them, D-34).
//!
//! The log is untrusted input when read back: [`verify`] is strict, bounds-checked and covered
//! by the `quarantine_parse` fuzz target.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::format::{hex_encode, sha256};

/// File name of the audit log inside the store root.
pub const AUDIT_FILE: &str = "audit.jsonl";
/// Upper bound for one record line in bytes (without the newline).
pub const MAX_LINE_LEN: usize = 32 * 1024;
/// Upper bound for the whole log when it is read back for verification.
pub const MAX_LOG_LEN: u64 = 64 * 1024 * 1024;
/// `prev` of the first record.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Longest path text kept in a record (bytes of UTF-8, before JSON escaping).
const MAX_PATH_TEXT: usize = 4096;
/// Longest detail text kept in a record.
const MAX_DETAIL_TEXT: usize = 1024;

/// Which operation a record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// [`crate::Store::quarantine`].
    Quarantine,
    /// [`crate::Store::restore`].
    Restore,
    /// [`crate::Store::purge`].
    Purge,
    /// [`crate::Store::copy_in`]: an encrypted copy was stored and the original left in place
    /// (the ransomware backup cache, D-142).
    Copy,
}

/// How the operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Completed.
    Ok,
    /// The item was stored but the original file could not be deleted.
    OriginalNotDeleted,
    /// Refused or failed; `detail` says why.
    Failed,
}

/// One line of the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// When it happened: UTC, RFC 3339.
    pub ts: String,
    /// The operation.
    pub action: AuditAction,
    /// Item id, when one is known.
    pub id: Option<String>,
    /// Original path of the file (lossy text, possibly truncated), when known.
    pub original_path: Option<String>,
    /// SHA-256 of the file content (hex), when known.
    pub sha256: Option<String>,
    /// How it ended.
    pub outcome: AuditOutcome,
    /// Error text or extra information (possibly truncated). Never file content.
    pub detail: Option<String>,
    /// SHA-256 (hex) of the previous record line, or [`GENESIS`].
    pub prev: String,
}

/// Why the log failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditErrorKind {
    /// The log does not end with a newline (an interrupted or tampered write).
    Unterminated,
    /// A line is longer than [`MAX_LINE_LEN`].
    LineTooLong,
    /// A line is not a valid record.
    Malformed(String),
    /// A record's `prev` is not the hash of the line before it.
    ChainBroken,
}

/// A verification failure and the 1-based line it was found on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong with it.
    pub kind: AuditErrorKind,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audit log line {}: ", self.line)?;
        match &self.kind {
            AuditErrorKind::Unterminated => f.write_str("not terminated by a newline"),
            AuditErrorKind::LineTooLong => f.write_str("line too long"),
            AuditErrorKind::Malformed(e) => write!(f, "malformed record: {e}"),
            AuditErrorKind::ChainBroken => f.write_str("hash chain broken (the log was modified)"),
        }
    }
}

impl std::error::Error for AuditError {}

/// The chain value for a record line (the line's bytes without the trailing newline).
#[must_use]
pub fn chain_hash(line: &[u8]) -> String {
    hex_encode(&sha256(line))
}

/// Cuts `text` to at most `max` bytes on a character boundary.
fn truncate(text: &str, max: usize) -> String {
    text.get(..text.floor_char_boundary(max))
        .unwrap_or_default()
        .to_string()
}

impl AuditRecord {
    /// Builds a record with bounded text fields; `prev` is filled in when it is appended.
    #[must_use]
    pub fn new(
        ts: String,
        action: AuditAction,
        outcome: AuditOutcome,
        id: Option<&str>,
        original_path: Option<&str>,
        sha256_hex: Option<&str>,
        detail: Option<&str>,
    ) -> Self {
        Self {
            ts,
            action,
            id: id.map(|s| truncate(s, 64)),
            original_path: original_path.map(|s| truncate(s, MAX_PATH_TEXT)),
            sha256: sha256_hex.map(|s| truncate(s, 64)),
            outcome,
            detail: detail.map(|s| truncate(s, MAX_DETAIL_TEXT)),
            prev: GENESIS.to_string(),
        }
    }

    /// The record as one JSON line (no newline). serde_json escapes control characters, so the
    /// result never contains a raw line break. If the line would exceed [`MAX_LINE_LEN`] the
    /// free-text fields are dropped rather than the record.
    ///
    /// # Errors
    /// A serialization error (not expected for this type).
    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        let line = serde_json::to_string(self)?;
        if line.len() <= MAX_LINE_LEN {
            return Ok(line);
        }
        let mut short = self.clone();
        short.original_path = None;
        short.detail = Some("(text fields omitted: record too long)".to_string());
        serde_json::to_string(&short)
    }
}

/// Parses a whole audit log and verifies its hash chain.
///
/// # Errors
/// The first problem found, with its line number.
pub fn verify(log: &[u8]) -> Result<Vec<AuditRecord>, AuditError> {
    let mut records = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut rest = log;
    let mut line_no = 0usize;
    while !rest.is_empty() {
        line_no = line_no.saturating_add(1);
        let fail = |kind| AuditError {
            line: line_no,
            kind,
        };
        let Some(end) = rest.iter().position(|&b| b == b'\n') else {
            return Err(fail(AuditErrorKind::Unterminated));
        };
        let (line, tail) = rest.split_at_checked(end).unwrap_or((rest, &[]));
        rest = tail.get(1..).unwrap_or_default();
        if line.len() > MAX_LINE_LEN {
            return Err(fail(AuditErrorKind::LineTooLong));
        }
        let record: AuditRecord = serde_json::from_slice(line)
            .map_err(|e| fail(AuditErrorKind::Malformed(e.to_string())))?;
        if record.prev != prev {
            return Err(fail(AuditErrorKind::ChainBroken));
        }
        prev = chain_hash(line);
        records.push(record);
    }
    Ok(records)
}

/// What to do with the end of an existing log before appending.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Tail {
    /// `prev` for the next record.
    pub(crate) prev: String,
    /// The log does not end with a newline; one must be written first. The fragment is then a
    /// (malformed) line of its own and stays visible to [`verify`].
    pub(crate) needs_newline: bool,
}

/// Derives the chain value from the last bytes of the log. `tail` must be the end of the file;
/// `complete` says whether it is the whole file. Returns `None` if the last line does not fit
/// in the window (the log is damaged; refuse to extend it blindly).
pub(crate) fn tail_state(tail: &[u8], complete: bool) -> Option<Tail> {
    if tail.is_empty() {
        return complete.then(|| Tail {
            prev: GENESIS.to_string(),
            needs_newline: false,
        });
    }
    let (body, needs_newline) = match tail.split_last() {
        Some((b'\n', body)) => (body, false),
        _ => (tail, true),
    };
    let last = match body.iter().rposition(|&b| b == b'\n') {
        Some(i) => body.get(i.saturating_add(1)..)?,
        None if complete => body,
        None => return None,
    };
    Some(Tail {
        prev: chain_hash(last),
        needs_newline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(n: i64) -> AuditRecord {
        AuditRecord::new(
            crate::format::rfc3339_utc(n),
            AuditAction::Quarantine,
            AuditOutcome::Ok,
            Some("00112233445566778899aabbccddeeff"),
            Some("/tmp/x\ny"),
            Some(&"ab".repeat(32)),
            None,
        )
    }

    fn build(n: i64) -> Vec<u8> {
        let mut log = Vec::new();
        for i in 0..n {
            let mut r = rec(i);
            r.prev = tail_state(&log, true).unwrap().prev;
            log.extend_from_slice(r.to_line().unwrap().as_bytes());
            log.push(b'\n');
        }
        log
    }

    #[test]
    fn chain_verifies_and_first_record_uses_genesis() {
        assert!(verify(b"").unwrap().is_empty());
        let log = build(4);
        let records = verify(&log).unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].prev, GENESIS);
        assert_ne!(records[1].prev, GENESIS);
        assert_eq!(log.iter().filter(|&&b| b == b'\n').count(), 4);
    }

    #[test]
    fn edits_removals_and_reordering_break_the_chain() {
        let log = build(4);
        let lines: Vec<&[u8]> = log.split_inclusive(|&b| b == b'\n').collect();

        // Edit a field in the second record.
        let edited =
            String::from_utf8(log.clone())
                .unwrap()
                .replacen("T00:00:01Z", "T00:00:09Z", 1);
        assert_eq!(
            verify(edited.as_bytes()).unwrap_err(),
            AuditError {
                line: 3,
                kind: AuditErrorKind::ChainBroken
            }
        );
        // Remove the second record.
        let removed = [lines[0], lines[2], lines[3]].concat();
        assert_eq!(verify(&removed).unwrap_err().line, 2);
        // Swap two records.
        let swapped = [lines[0], lines[2], lines[1], lines[3]].concat();
        assert_eq!(
            verify(&swapped).unwrap_err().kind,
            AuditErrorKind::ChainBroken
        );
        // Remove the first record.
        assert_eq!(verify(&lines[1..].concat()).unwrap_err().line, 1);
    }

    #[test]
    fn malformed_logs_are_rejected() {
        let log = build(1);
        let cut = &log[..log.len() - 1];
        assert_eq!(verify(cut).unwrap_err().kind, AuditErrorKind::Unterminated);
        assert!(matches!(
            verify(b"not json\n").unwrap_err().kind,
            AuditErrorKind::Malformed(_)
        ));
        assert!(matches!(
            verify(b"\n").unwrap_err().kind,
            AuditErrorKind::Malformed(_)
        ));
        let long = [vec![b' '; MAX_LINE_LEN + 1], b"\n".to_vec()].concat();
        assert_eq!(verify(&long).unwrap_err().kind, AuditErrorKind::LineTooLong);
    }

    #[test]
    fn text_fields_are_bounded_and_never_break_lines() {
        let huge = "\u{202e}\n".repeat(100_000);
        let r = AuditRecord::new(
            String::new(),
            AuditAction::Restore,
            AuditOutcome::Failed,
            Some(&huge),
            Some(&huge),
            Some(&huge),
            Some(&huge),
        );
        let line = r.to_line().unwrap();
        assert!(line.len() <= MAX_LINE_LEN);
        assert!(!line.contains('\n'));
        // Worst-case escaping (every byte becomes \u00XX) still yields a bounded line.
        let ctl = "\u{1}".repeat(100_000);
        let r = AuditRecord::new(
            String::new(),
            AuditAction::Purge,
            AuditOutcome::Failed,
            None,
            Some(&ctl),
            None,
            Some(&ctl),
        );
        assert!(r.to_line().unwrap().len() <= MAX_LINE_LEN);
    }

    #[test]
    fn tail_state_handles_partial_windows_and_fragments() {
        let log = build(3);
        let full = tail_state(&log, true).unwrap();
        assert!(!full.needs_newline);
        // A window that starts in the middle of the second line gives the same answer.
        let window = &log[log.len() - 400..];
        assert_eq!(tail_state(window, false).unwrap(), full);
        // A window without any line break cannot be trusted.
        assert!(tail_state(&log[log.len() - 10..], false).is_none());
        assert!(tail_state(b"", false).is_none());
        // An unterminated fragment becomes the previous "line".
        let t = tail_state(b"{}\ngarbage", true).unwrap();
        assert!(t.needs_newline);
        assert_eq!(t.prev, chain_hash(b"garbage"));
    }
}
