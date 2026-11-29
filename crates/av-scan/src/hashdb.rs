// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! SHA-256 hash database of known-malicious files.
//!
//! Text format (one entry per line, UTF-8):
//!
//! ```text
//! # comment
//! <64 hex chars>  <optional free-text name>
//! ```
//!
//! Only SHA-256 is used for verdicts (MD5/SHA-1 collisions make them unsuitable, THREAT_MODEL
//! T-35). Signal ID: `HASH-SHA256`.
//!
//! Parser of untrusted input (hash DB files come from updates): covered by the `hashdb_parse`
//! fuzz target.

use std::collections::HashMap;

use av_core::{Signal, SignalSource};
use sha2::{Digest, Sha256};

/// Signal ID for a hash database match.
pub const HASH_SHA256: &str = "HASH-SHA256";

/// Maximum accepted name length per entry (longer names are truncated).
const MAX_NAME_LEN: usize = 256;

/// A 32-byte SHA-256 digest.
pub type Sha256Digest = [u8; 32];

/// Computes the SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Sha256Digest {
    Sha256::digest(data).into()
}

/// Lower-case hex encoding.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Parses exactly 64 hex characters into a digest.
#[must_use]
pub fn parse_sha256_hex(s: &str) -> Option<Sha256Digest> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let (hi, lo) = match pair {
            [h, l] => (hex_val(*h)?, hex_val(*l)?),
            _ => return None,
        };
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// Error while loading a hash database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDbError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for HashDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hash database line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for HashDbError {}

/// In-memory set of known-malicious SHA-256 digests with optional names.
#[derive(Debug, Clone, Default)]
pub struct HashDb {
    entries: HashMap<Sha256Digest, String>,
}

impl HashDb {
    /// An empty database.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses the text format. Rejects the whole file on the first malformed line (a partially
    /// loaded signature database would silently weaken detection).
    ///
    /// # Errors
    /// The first malformed line.
    pub fn parse(text: &str) -> Result<Self, HashDbError> {
        let mut db = Self::new();
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (hex, name) = match line.split_once(char::is_whitespace) {
                Some((h, n)) => (h, n.trim()),
                None => (line, ""),
            };
            let digest = parse_sha256_hex(hex).ok_or_else(|| HashDbError {
                line: line_no,
                message: "expected 64 hexadecimal characters (SHA-256)".to_string(),
            })?;
            let name: String = name.chars().take(MAX_NAME_LEN).collect();
            db.entries.insert(digest, name);
        }
        Ok(db)
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the database is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds an entry.
    pub fn insert(&mut self, digest: Sha256Digest, name: impl Into<String>) {
        self.entries.insert(digest, name.into());
    }

    /// Whether `digest` is in the database (used for the clean-hash list, D-64, which shares
    /// this text format and never produces a signal).
    #[must_use]
    pub fn contains(&self, digest: &Sha256Digest) -> bool {
        self.entries.contains_key(digest)
    }

    /// Looks up a digest and returns a decisive `Malicious` signal on a match.
    #[must_use]
    pub fn check(&self, digest: &Sha256Digest) -> Option<Signal> {
        self.entries.get(digest).map(|name| {
            let what = if name.is_empty() {
                "known malicious file"
            } else {
                name.as_str()
            };
            Signal::malicious(
                SignalSource::Hash,
                100,
                100,
                HASH_SHA256,
                format!(
                    "SHA-256 {} matches the hash database ({what})",
                    to_hex(digest)
                ),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_roundtrip_and_rejects_bad_input() {
        let d = sha256(b"x");
        assert_eq!(parse_sha256_hex(&to_hex(&d)), Some(d));
        assert_eq!(parse_sha256_hex(&to_hex(&d).to_uppercase()), Some(d));
        assert!(parse_sha256_hex("zz").is_none());
        assert!(parse_sha256_hex(&"g".repeat(64)).is_none());
        assert!(parse_sha256_hex(&"a".repeat(63)).is_none());
        assert!(parse_sha256_hex("é".repeat(32).as_str()).is_none());
    }

    #[test]
    fn parse_and_check() {
        let d = sha256(b"evil");
        let text = format!("# header\n\n{}  Test.Family\n", to_hex(&d));
        let db = HashDb::parse(&text).unwrap();
        assert_eq!(db.len(), 1);
        let s = db.check(&d).unwrap();
        assert_eq!(s.id, HASH_SHA256);
        assert_eq!(s.source, SignalSource::Hash);
        assert!(s.reason.contains("Test.Family"));
        assert!(db.check(&sha256(b"good")).is_none());
    }

    #[test]
    fn malformed_line_rejects_whole_file() {
        let d = to_hex(&sha256(b"evil"));
        let err = HashDb::parse(&format!("{d}\nnot-a-hash\n")).unwrap_err();
        assert_eq!(err.line, 2);
    }

    #[test]
    fn long_names_are_truncated() {
        let d = sha256(b"evil");
        let db = HashDb::parse(&format!("{} {}", to_hex(&d), "n".repeat(10_000))).unwrap();
        assert!(db.check(&d).unwrap().reason.len() < 1000);
    }
}
