// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Records, their canonical form, and the strict verifier.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::key::LogKey;

/// Upper bound for one record line in bytes (without the newline).
pub const MAX_LINE_LEN: usize = 16 * 1024;
/// Upper bound for one log segment; a writer rotates before it is reached, a reader refuses
/// larger files.
pub const MAX_LOG_LEN: u64 = 64 * 1024 * 1024;
/// `prev` of the first record of a fresh log.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Longest `detail` text kept (bytes of UTF-8 before JSON escaping).
pub const MAX_DETAIL_TEXT: usize = 2048;
/// Most `fields` entries per record.
pub const MAX_FIELDS: usize = 16;
/// Longest field value kept.
pub const MAX_FIELD_VALUE: usize = 1024;

const MAX_KIND: usize = 64;
const MAX_SOURCE: usize = 32;
const MAX_FIELD_KEY: usize = 32;
const MAX_TS: usize = 40;
/// Domain-separation label of the record MAC.
pub(crate) const RECORD_LABEL: &str = "openav tlog record v1";

/// How serious a record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Normal operation (start, stop, update applied).
    Info,
    /// Something needs attention (a detection, a failed update, a stale definition set).
    Warning,
    /// Tampering or a protection failure (`tamper.*`, `service.restarted`, `log.tampered`).
    Alarm,
}

/// What a caller wants logged; the writer adds `seq`, `ts`, `prev`, `lost` and `mac`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Severity.
    pub severity: Severity,
    /// Dotted identifier, `[a-z0-9._-]`, at most 64 bytes (e.g. `tamper.definitions`).
    pub kind: String,
    /// Component that produced it (`service`, `monitor`, `watchdog`, …), same alphabet, ≤ 32.
    pub source: String,
    /// Human-readable text (bounded; attacker-influenced text such as paths is allowed but
    /// escaped by JSON; display layers must escape control/bidi characters).
    pub detail: String,
    /// Structured details (bounded number and size).
    pub fields: BTreeMap<String, String>,
}

fn sanitize_id(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(max)
        .collect();
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn truncate(text: &str, max: usize) -> String {
    text.get(..text.floor_char_boundary(max))
        .unwrap_or_default()
        .to_string()
}

impl Entry {
    /// A new entry; `kind` and `source` are mapped onto the identifier alphabet and `detail` is
    /// cut to [`MAX_DETAIL_TEXT`] bytes.
    #[must_use]
    pub fn new(severity: Severity, kind: &str, source: &str, detail: &str) -> Self {
        Self {
            severity,
            kind: sanitize_id(kind, MAX_KIND),
            source: sanitize_id(source, MAX_SOURCE),
            detail: truncate(detail, MAX_DETAIL_TEXT),
            fields: BTreeMap::new(),
        }
    }

    /// Adds a field (key mapped onto the identifier alphabet, value cut to
    /// [`MAX_FIELD_VALUE`]). When [`MAX_FIELDS`] is reached the last slot becomes
    /// `fields_truncated = "true"` and further fields are dropped (visibly).
    #[must_use]
    pub fn field(mut self, key: &str, value: impl fmt::Display) -> Self {
        let key = sanitize_id(key, MAX_FIELD_KEY);
        if self.fields.len() >= MAX_FIELDS.saturating_sub(1) && !self.fields.contains_key(&key) {
            self.fields
                .insert("fields_truncated".to_string(), "true".to_string());
            return self;
        }
        self.fields
            .insert(key, truncate(&value.to_string(), MAX_FIELD_VALUE));
        self
    }
}

/// One verified line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Sequence number (≥ 1, +1 per record across segments).
    pub seq: u64,
    /// When it was written: UTC, RFC 3339.
    pub ts: String,
    /// Severity.
    pub severity: Severity,
    /// Dotted identifier.
    pub kind: String,
    /// Producing component.
    pub source: String,
    /// Text.
    pub detail: String,
    /// Structured details.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    /// Records that could not be written since the previous record (never-silent rule).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub lost: u64,
    /// SHA-256 (hex) of the previous line, or [`GENESIS`].
    pub prev: String,
    /// HMAC-SHA256 (hex) over the canonical record with an empty `mac`.
    pub mac: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn is_id(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn unhex32(text: &str) -> Option<[u8; 32]> {
    if !is_hex64(text) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = text.get(i.checked_mul(2)?..i.checked_mul(2)?.checked_add(2)?)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// The chain value of a line (its bytes without the trailing newline).
#[must_use]
pub fn chain_hash(line: &[u8]) -> String {
    hex(&Sha256::digest(line))
}

impl Record {
    /// Checks every field against its bounds and alphabet.
    fn validate(&self) -> Result<(), String> {
        if self.seq == 0 {
            return Err("seq must be at least 1".into());
        }
        if self.ts.is_empty() || self.ts.len() > MAX_TS || !self.ts.is_ascii() {
            return Err("bad ts".into());
        }
        if !is_id(&self.kind, MAX_KIND) {
            return Err("bad kind".into());
        }
        if !is_id(&self.source, MAX_SOURCE) {
            return Err("bad source".into());
        }
        if self.detail.len() > MAX_DETAIL_TEXT {
            return Err("detail too long".into());
        }
        if self.fields.len() > MAX_FIELDS {
            return Err("too many fields".into());
        }
        for (k, v) in &self.fields {
            if !is_id(k, MAX_FIELD_KEY) || v.len() > MAX_FIELD_VALUE {
                return Err("bad field".into());
            }
        }
        if !is_hex64(&self.prev) || !is_hex64(&self.mac) {
            return Err("bad prev/mac".into());
        }
        Ok(())
    }

    /// Bytes the MAC covers: the canonical JSON of the record with an empty `mac`.
    fn mac_input(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut unsigned = self.clone();
        unsigned.mac.clear();
        serde_json::to_vec(&unsigned)
    }

    /// Builds the record for `entry` and returns it with its canonical line (no newline). The
    /// writer uses it; it is public for tools and the fuzz target, which build logs without a
    /// directory.
    ///
    /// # Errors
    /// Serialization failed (not expected).
    pub fn seal(
        entry: &Entry,
        seq: u64,
        ts: String,
        prev: &str,
        lost: u64,
        key: &LogKey,
    ) -> Result<(Self, String), serde_json::Error> {
        let mut record = Self {
            seq,
            ts,
            severity: entry.severity,
            kind: entry.kind.clone(),
            source: entry.source.clone(),
            detail: entry.detail.clone(),
            fields: entry.fields.clone(),
            lost,
            prev: prev.to_string(),
            mac: String::new(),
        };
        // The MAC adds 64 hex characters to the line measured here.
        if serde_json::to_string(&record)?.len() > MAX_LINE_LEN.saturating_sub(64) {
            // Worst-case escaping of the bounded text fields: keep the record, drop the text.
            record.detail = "(text fields omitted: record too long)".to_string();
            record.fields.clear();
        }
        record.mac = hex(&key.mac(RECORD_LABEL, &record.mac_input()?));
        let line = serde_json::to_string(&record)?;
        Ok((record, line))
    }
}

/// Why a log (or its anchor) failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TamperKind {
    /// The log does not end with a newline (an interrupted or tampered write).
    Unterminated,
    /// A line is longer than [`MAX_LINE_LEN`].
    LineTooLong,
    /// The file is larger than the segment limit.
    TooLarge,
    /// A line is not a valid record.
    Malformed(String),
    /// A record is valid JSON but not in the writer's canonical form.
    NotCanonical,
    /// A record's MAC does not verify (forged or edited, or another installation's key).
    BadMac,
    /// A record's `prev` is not the hash of the line before it.
    ChainBroken,
    /// A record's `seq` is not the previous one plus one.
    SequenceGap {
        /// The expected number.
        expected: u64,
        /// The number found.
        found: u64,
    },
    /// The anchor is missing, malformed or its MAC does not verify.
    Anchor(String),
    /// The log ends before the record the anchor names (tail removed).
    Truncated {
        /// Head sequence number in the anchor.
        anchor_seq: u64,
        /// Last sequence number in the log.
        last_seq: u64,
    },
    /// The log or anchor does not match what the running writer wrote (replaced while running).
    HeadMismatch(String),
    /// The log file is missing although the installation already had one.
    Missing,
}

/// A verification failure and the 1-based line it was found on (0: the file as a whole).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tamper {
    /// 1-based line number, 0 for findings about the whole file or the anchor.
    pub line: usize,
    /// What is wrong.
    pub kind: TamperKind,
}

impl fmt::Display for Tamper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "log line {}: ", self.line)?;
        }
        match &self.kind {
            TamperKind::Unterminated => f.write_str("not terminated by a newline"),
            TamperKind::LineTooLong => f.write_str("line too long"),
            TamperKind::TooLarge => f.write_str("log file larger than the segment limit"),
            TamperKind::Malformed(e) => write!(f, "malformed record: {e}"),
            TamperKind::NotCanonical => f.write_str("record not in canonical form"),
            TamperKind::BadMac => f.write_str("record MAC does not verify"),
            TamperKind::ChainBroken => f.write_str("hash chain broken"),
            TamperKind::SequenceGap { expected, found } => {
                write!(f, "sequence gap: expected {expected}, found {found}")
            }
            TamperKind::Anchor(e) => write!(f, "anchor: {e}"),
            TamperKind::Truncated {
                anchor_seq,
                last_seq,
            } => write!(
                f,
                "log truncated: anchor names record {anchor_seq}, log ends at {last_seq}"
            ),
            TamperKind::HeadMismatch(e) => write!(f, "log replaced while running: {e}"),
            TamperKind::Missing => f.write_str("log file missing"),
        }
    }
}

impl std::error::Error for Tamper {}

/// The result of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The records (empty when the caller asked not to keep them).
    pub records: Vec<Record>,
    /// Number of records.
    pub count: u64,
    /// `seq` of the first record (0 for an empty log).
    pub first_seq: u64,
    /// `prev` of the first record ([`GENESIS`] for an empty log).
    pub first_prev: String,
    /// `seq` of the last record (0 for an empty log).
    pub last_seq: u64,
    /// Chain hash of the last line ([`GENESIS`] for an empty log).
    pub head: String,
}

/// Parses a whole log segment and verifies form, MACs, chain and sequence numbers; the first
/// record may start anywhere (its `seq` and `prev` are returned for the caller to compare with
/// the anchor).
///
/// # Errors
/// The first problem found, with its line number.
pub fn verify(log: &[u8], key: &LogKey) -> Result<Verified, Tamper> {
    verify_from(log, key, true)
}

/// As [`verify`]; `keep` = false does not collect the records (periodic checks).
///
/// # Errors
/// The first problem found, with its line number.
pub fn verify_from(log: &[u8], key: &LogKey, keep: bool) -> Result<Verified, Tamper> {
    if u64::try_from(log.len()).unwrap_or(u64::MAX)
        > MAX_LOG_LEN.saturating_add(MAX_LINE_LEN as u64)
    {
        return Err(Tamper {
            line: 0,
            kind: TamperKind::TooLarge,
        });
    }
    let mut out = Verified {
        records: Vec::new(),
        count: 0,
        first_seq: 0,
        first_prev: GENESIS.to_string(),
        last_seq: 0,
        head: GENESIS.to_string(),
    };
    let mut rest = log;
    let mut line_no = 0usize;
    while !rest.is_empty() {
        line_no = line_no.saturating_add(1);
        let fail = |kind| Tamper {
            line: line_no,
            kind,
        };
        let Some(end) = rest.iter().position(|&b| b == b'\n') else {
            return Err(fail(TamperKind::Unterminated));
        };
        let (line, tail) = rest.split_at_checked(end).unwrap_or((rest, &[]));
        rest = tail.get(1..).unwrap_or_default();
        if line.len() > MAX_LINE_LEN {
            return Err(fail(TamperKind::LineTooLong));
        }
        let record: Record =
            serde_json::from_slice(line).map_err(|e| fail(TamperKind::Malformed(e.to_string())))?;
        record
            .validate()
            .map_err(|e| fail(TamperKind::Malformed(e)))?;
        let canonical =
            serde_json::to_vec(&record).map_err(|e| fail(TamperKind::Malformed(e.to_string())))?;
        if canonical != line {
            return Err(fail(TamperKind::NotCanonical));
        }
        let input = record
            .mac_input()
            .map_err(|e| fail(TamperKind::Malformed(e.to_string())))?;
        let tag = unhex32(&record.mac).ok_or_else(|| fail(TamperKind::BadMac))?;
        if !key.verify(RECORD_LABEL, &input, &tag) {
            return Err(fail(TamperKind::BadMac));
        }
        if out.count == 0 {
            out.first_seq = record.seq;
            out.first_prev.clone_from(&record.prev);
        } else {
            let expected = out.last_seq.saturating_add(1);
            if record.seq != expected {
                return Err(fail(TamperKind::SequenceGap {
                    expected,
                    found: record.seq,
                }));
            }
            if record.prev != out.head {
                return Err(fail(TamperKind::ChainBroken));
            }
        }
        out.last_seq = record.seq;
        out.head = chain_hash(line);
        out.count = out.count.saturating_add(1);
        if keep {
            out.records.push(record);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn key() -> LogKey {
        LogKey::from_bytes([7; 32])
    }

    fn build(n: u64, key: &LogKey) -> Vec<u8> {
        let mut log = Vec::new();
        let mut prev = GENESIS.to_string();
        for seq in 1..=n {
            let e = Entry::new(Severity::Info, "test.record", "test", &format!("n={seq}"))
                .field("path", "/tmp/x\ny\u{202e}");
            let (_, line) = Record::seal(
                &e,
                seq,
                crate::rfc3339_utc(i64::try_from(seq).unwrap()),
                &prev,
                0,
                key,
            )
            .unwrap();
            prev = chain_hash(line.as_bytes());
            log.extend_from_slice(line.as_bytes());
            log.push(b'\n');
        }
        log
    }

    fn lines(log: &[u8]) -> Vec<Vec<u8>> {
        log.split_inclusive(|&b| b == b'\n')
            .map(<[u8]>::to_vec)
            .collect()
    }

    #[test]
    fn round_trip_and_summary() {
        let k = key();
        let v = verify(b"", &k).unwrap();
        assert_eq!((v.count, v.first_seq, v.last_seq), (0, 0, 0));
        let log = build(5, &k);
        let v = verify(&log, &k).unwrap();
        assert_eq!(v.count, 5);
        assert_eq!(v.first_seq, 1);
        assert_eq!(v.first_prev, GENESIS);
        assert_eq!(v.last_seq, 5);
        assert_eq!(v.records[4].detail, "n=5");
        assert_eq!(v.records[0].fields["path"], "/tmp/x\ny\u{202e}");
        assert!(verify_from(&log, &k, false).unwrap().records.is_empty());
        // A later window of the log verifies on its own (rotation), starting at its first seq.
        let tail = lines(&log)[2..].concat();
        let v = verify(&tail, &k).unwrap();
        assert_eq!((v.first_seq, v.last_seq), (3, 5));
        assert_ne!(v.first_prev, GENESIS);
    }

    #[test]
    fn every_kind_of_edit_is_detected() {
        let k = key();
        let log = build(4, &k);
        let l = lines(&log);
        // Edited field (MAC fails before the chain).
        let edited = String::from_utf8(log.clone())
            .unwrap()
            .replacen("n=2", "n=9", 1);
        assert_eq!(
            verify(edited.as_bytes(), &k).unwrap_err(),
            Tamper {
                line: 2,
                kind: TamperKind::BadMac
            }
        );
        // Removed record: sequence gap.
        let removed = [l[0].clone(), l[2].clone(), l[3].clone()].concat();
        assert_eq!(
            verify(&removed, &k).unwrap_err().kind,
            TamperKind::SequenceGap {
                expected: 2,
                found: 3
            }
        );
        // Reordered.
        let swapped = [l[0].clone(), l[2].clone(), l[1].clone(), l[3].clone()].concat();
        assert!(matches!(
            verify(&swapped, &k).unwrap_err().kind,
            TamperKind::SequenceGap { .. }
        ));
        // Duplicated record.
        let dup = [l[0].clone(), l[1].clone(), l[1].clone()].concat();
        assert!(matches!(
            verify(&dup, &k).unwrap_err().kind,
            TamperKind::SequenceGap { .. }
        ));
        // Another key.
        assert_eq!(
            verify(&log, &LogKey::from_bytes([8; 32])).unwrap_err().kind,
            TamperKind::BadMac
        );
        // Non-canonical but equivalent JSON (extra space).
        let spaced = String::from_utf8(l[0].clone())
            .unwrap()
            .replacen(",", ", ", 1);
        assert_eq!(
            verify(spaced.as_bytes(), &k).unwrap_err().kind,
            TamperKind::NotCanonical
        );
        // A rewritten record with a recomputed MAC but the old chain value: chain broken.
        let mut e = Entry::new(Severity::Info, "test.record", "test", "forged");
        e = e.field("path", "x");
        let v = verify(&log, &k).unwrap();
        let (_, forged) = Record::seal(&e, 3, v.records[2].ts.clone(), GENESIS, 0, &k).unwrap();
        let rewritten = [
            l[0].clone(),
            l[1].clone(),
            format!("{forged}\n").into_bytes(),
            l[3].clone(),
        ]
        .concat();
        assert_eq!(
            verify(&rewritten, &k).unwrap_err(),
            Tamper {
                line: 3,
                kind: TamperKind::ChainBroken
            }
        );
    }

    #[test]
    fn malformed_logs_are_rejected() {
        let k = key();
        let log = build(1, &k);
        assert_eq!(
            verify(&log[..log.len() - 1], &k).unwrap_err().kind,
            TamperKind::Unterminated
        );
        assert!(matches!(
            verify(b"not json\n", &k).unwrap_err().kind,
            TamperKind::Malformed(_)
        ));
        assert!(matches!(
            verify(b"\n", &k).unwrap_err().kind,
            TamperKind::Malformed(_)
        ));
        let long = [vec![b' '; MAX_LINE_LEN + 1], b"\n".to_vec()].concat();
        assert_eq!(verify(&long, &k).unwrap_err().kind, TamperKind::LineTooLong);
        let unknown = String::from_utf8(log.clone())
            .unwrap()
            .replacen("{", "{\"x\":1,", 1);
        assert!(matches!(
            verify(unknown.as_bytes(), &k).unwrap_err().kind,
            TamperKind::Malformed(_)
        ));
        let upper_kind = String::from_utf8(log)
            .unwrap()
            .replacen("test.record", "Test.record", 1);
        assert!(matches!(
            verify(upper_kind.as_bytes(), &k).unwrap_err().kind,
            TamperKind::Malformed(_)
        ));
    }

    #[test]
    fn entries_are_bounded_and_lines_never_break() {
        let huge = "\u{1}\n\u{202e}".repeat(50_000);
        let mut e = Entry::new(Severity::Alarm, "Tamper.Binary!", "Mon itor", &huge);
        assert_eq!(e.kind, "tamper.binary_");
        assert_eq!(e.source, "mon_itor");
        for i in 0..40 {
            e = e.field(&format!("k{i}"), &huge);
        }
        assert_eq!(e.fields.len(), MAX_FIELDS);
        assert_eq!(e.fields["fields_truncated"], "true");
        let (r, line) = Record::seal(&e, 1, "ts".into(), GENESIS, 3, &key()).unwrap();
        assert!(line.len() <= MAX_LINE_LEN);
        assert!(!line.contains('\n'));
        assert_eq!(r.lost, 3);
        let mut log = line.into_bytes();
        log.push(b'\n');
        assert_eq!(verify(&log, &key()).unwrap().records[0], r);
        assert_eq!(Entry::new(Severity::Info, "", "", "").kind, "_");
    }

    #[test]
    fn hex_helpers() {
        let h = chain_hash(b"abc");
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex(&unhex32(&h).unwrap()), h);
        assert!(unhex32("zz").is_none());
        assert!(unhex32(&h.to_uppercase()).is_none());
    }
}
