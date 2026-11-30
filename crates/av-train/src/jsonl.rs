// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded reader for EMBER2024 JSON Lines (external data, treated as hostile).
//!
//! * [`LineReader`] yields lines of at most [`MAX_LINE_LEN`] bytes without ever buffering more;
//!   longer lines are skipped up to their newline and reported as [`Line::TooLong`].
//! * [`parse_meta`] reads only the fields used for labels and stratification;
//!   [`parse_record`] additionally deserialises the raw features (unknown keys ignored) for
//!   [`av_ml::features::vectorize`] — there is no second vectorizer (H-17).
//!
//! Fuzzed by `fuzz/fuzz_targets/train_jsonl.rs`.

use std::io::{self, BufRead};

use av_ml::features::RawFeatures;
use serde::Deserialize;

/// Longest accepted line (16 MiB; the longest EMBER2024 challenge line is about 0.9 MB).
pub const MAX_LINE_LEN: usize = 16 << 20;

/// One step of the reader.
#[derive(Debug, PartialEq, Eq)]
pub enum Line<'a> {
    /// A complete line without its terminating `\n` (and without a trailing `\r`).
    Data(&'a [u8]),
    /// A line longer than the limit was skipped.
    TooLong,
}

/// Reads `\n`-terminated lines with a hard length limit.
#[derive(Debug)]
pub struct LineReader<R> {
    inner: R,
    buf: Vec<u8>,
    max: usize,
}

impl<R: BufRead> LineReader<R> {
    /// A reader with the [`MAX_LINE_LEN`] limit.
    pub fn new(inner: R) -> Self {
        Self::with_limit(inner, MAX_LINE_LEN)
    }

    /// A reader with a custom limit.
    pub fn with_limit(inner: R, max: usize) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            max,
        }
    }

    /// The next line, `None` at the end of the input. A final line without `\n` is returned too.
    ///
    /// # Errors
    /// I/O errors of the underlying reader.
    pub fn next_line(&mut self) -> io::Result<Option<Line<'_>>> {
        self.buf.clear();
        let mut too_long = false;
        let mut any = false;
        loop {
            let chunk = match self.inner.fill_buf() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                break;
            }
            any = true;
            let (part, consumed, done) = match chunk.iter().position(|&b| b == b'\n') {
                Some(i) => (
                    chunk.get(..i).unwrap_or_default(),
                    i.saturating_add(1),
                    true,
                ),
                None => (chunk, chunk.len(), false),
            };
            if !too_long {
                if self.buf.len().saturating_add(part.len()) > self.max {
                    too_long = true;
                    self.buf.clear();
                } else {
                    self.buf.extend_from_slice(part);
                }
            }
            self.inner.consume(consumed);
            if done {
                break;
            }
        }
        if !any {
            return Ok(None);
        }
        if too_long {
            return Ok(Some(Line::TooLong));
        }
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        Ok(Some(Line::Data(&self.buf)))
    }
}

/// The fields of an EMBER2024 line used for labels, stratification and sampling.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Meta {
    /// 0 benign, 1 malicious; other values (or none) are unlabeled.
    #[serde(default)]
    pub label: Option<i64>,
    /// `Win32`, `Win64`, `Dot_Net`, …
    #[serde(default)]
    pub file_type: Option<String>,
    /// Week index of the first submission.
    #[serde(default)]
    pub week_id: Option<i64>,
    /// SHA-256 of the sample (hex).
    #[serde(default)]
    pub sha256: Option<String>,
}

impl Meta {
    /// The binary label, `None` for unlabeled lines.
    pub fn binary_label(&self) -> Option<u8> {
        match self.label {
            Some(0) => Some(0),
            Some(1) => Some(1),
            _ => None,
        }
    }

    /// The week as `u16`, `None` when missing or out of range.
    pub fn week(&self) -> Option<u16> {
        self.week_id.and_then(|w| u16::try_from(w).ok())
    }
}

/// Parses the metadata fields of one line.
///
/// # Errors
/// The line is not a JSON object with fields of the expected types.
pub fn parse_meta(line: &[u8]) -> serde_json::Result<Meta> {
    serde_json::from_slice(line)
}

/// Parses the raw features of one line.
///
/// # Errors
/// The line is not a raw-feature record.
pub fn parse_record(line: &[u8]) -> serde_json::Result<RawFeatures> {
    serde_json::from_slice(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8], max: usize) -> Vec<Option<Vec<u8>>> {
        let mut r = LineReader::with_limit(input, max);
        let mut out = Vec::new();
        while let Some(l) = r.next_line().unwrap() {
            out.push(match l {
                Line::Data(d) => Some(d.to_vec()),
                Line::TooLong => None,
            });
        }
        out
    }

    #[test]
    fn splits_lines_and_enforces_the_limit() {
        assert_eq!(
            lines(b"ab\r\ncdef\n\ngh", 3),
            vec![
                Some(b"ab".to_vec()),
                None,
                Some(Vec::new()),
                Some(b"gh".to_vec())
            ]
        );
        assert!(lines(b"", 3).is_empty());
        // A long line across many small buffer refills.
        let long = [b'x'; 100];
        let mut input = long.to_vec();
        input.extend_from_slice(b"\nok\n");
        let reader = io::BufReader::with_capacity(7, &input[..]);
        let mut r = LineReader::with_limit(reader, 50);
        assert_eq!(r.next_line().unwrap(), Some(Line::TooLong));
        assert_eq!(r.next_line().unwrap(), Some(Line::Data(b"ok")));
        assert_eq!(r.next_line().unwrap(), None);
        let reader = io::BufReader::with_capacity(7, &input[..]);
        let mut r = LineReader::with_limit(reader, 100);
        assert_eq!(r.next_line().unwrap(), Some(Line::Data(&long[..])));
    }

    #[test]
    fn meta_fields() {
        let m = parse_meta(br#"{"label":1,"file_type":"Win32","week_id":3,"sha256":"ab","x":[1]}"#)
            .unwrap();
        assert_eq!(m.binary_label(), Some(1));
        assert_eq!(m.week(), Some(3));
        assert_eq!(m.file_type.as_deref(), Some("Win32"));
        let m = parse_meta(br#"{"label":-1,"week_id":-2}"#).unwrap();
        assert_eq!(m.binary_label(), None);
        assert_eq!(m.week(), None);
        assert!(parse_meta(b"[1,2]").is_err());
        assert!(parse_meta(br#"{"label":"1"}"#).is_err());
    }

    #[test]
    fn record_reuses_the_raw_feature_shape() {
        let budget = av_core::Budget::new(av_core::ScanLimits::default());
        let raw = av_ml::features::extract(b"MZ not really a PE", &budget).unwrap();
        let mut json = serde_json::to_value(&raw).unwrap();
        json["label"] = serde_json::json!(0);
        json["family"] = serde_json::json!("none");
        let line = serde_json::to_vec(&json).unwrap();
        assert_eq!(parse_record(&line).unwrap(), raw);
        assert_eq!(parse_meta(&line).unwrap().binary_label(), Some(0));
        assert!(parse_record(br#"{"label":0}"#).is_err());
    }
}
