//! Platform-neutral scan evaluation and the bounded JSON Lines findings record.
//!
//! Privacy (`docs/PRIVACY.md`): scripts can contain secrets, so a record never carries content
//! beyond the bounded, sanitised excerpts of the hits; it carries rule ids, the SHA-256 of the
//! scanned bytes, the host's app name, sizes and the session id.
#![deny(clippy::indexing_slicing)]

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::script::{Hit, MAX_CONTENT_BYTES, ScriptEngine, unsafe_char};

/// Longest app/content name kept in a record (characters).
pub const MAX_NAME_CHARS: usize = 260;
/// The provider stops appending once the log reaches this size.
pub const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

/// Metadata of one AMSI scan request (all host-supplied, untrusted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanInput {
    /// `AMSI_ATTRIBUTE_APP_NAME` (e.g. `PowerShell_C:\...\powershell.exe_10.0...`).
    pub app: String,
    /// `AMSI_ATTRIBUTE_CONTENT_NAME` (file name, URL or empty).
    pub content_name: String,
    /// `AMSI_ATTRIBUTE_SESSION`.
    pub session: u64,
    /// `AMSI_ATTRIBUTE_CONTENT_SIZE` as reported by the host.
    pub size: u64,
    /// The scanned bytes are a prefix of the content (size cap or read failure).
    pub partial: bool,
}

/// One JSON Lines record (only written for scans with at least one hit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanRecord {
    /// Milliseconds since the Unix epoch.
    pub ts_unix_ms: u64,
    /// `scan` (`IAntimalwareProvider::Scan`) or `notify` (`IAntimalwareProvider2::Notify`).
    pub event: &'static str,
    /// Host process id.
    pub pid: u32,
    /// Bounded, sanitised app name.
    pub app: String,
    /// Bounded, sanitised content name.
    pub content_name: String,
    /// AMSI session id (0 = none).
    pub session: u64,
    /// Content size reported by the host.
    pub size: u64,
    /// Bytes actually scanned.
    pub scanned: u64,
    /// Whether only a prefix was scanned.
    pub partial: bool,
    /// SHA-256 (hex) of the scanned bytes.
    pub sha256: String,
    /// `reported` (passive) or `blocked` (`AMSI_RESULT_DETECTED` returned).
    pub action: &'static str,
    /// Rules that fired.
    pub findings: Vec<Hit>,
}

impl ScanRecord {
    /// The record as one JSON line ending in `\n`.
    #[must_use]
    pub fn to_line(&self) -> Option<String> {
        let mut s = serde_json::to_string(self).ok()?;
        s.push('\n');
        Some(s)
    }
}

/// Result of [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// `AMSI_RESULT_DETECTED` must be returned (blocking enabled and a high/critical hit).
    pub block: bool,
    /// Record to log (`None` when nothing matched).
    pub record: Option<ScanRecord>,
}

/// Whether the host is known to pass UTF-16LE text (PowerShell, JScript, VBScript, WSH).
#[must_use]
pub fn host_prefers_utf16(app: &str) -> bool {
    let lower = app
        .get(..app.len().min(16))
        .unwrap_or("")
        .to_ascii_lowercase();
    ["powershell", "jscript", "vbscript", "wscript", "cscript"]
        .iter()
        .any(|p| lower.starts_with(p))
}

/// Truncates to [`MAX_NAME_CHARS`] characters and replaces control/bidi characters with `?`.
#[must_use]
pub fn bounded_name(s: &str) -> String {
    s.chars()
        .take(MAX_NAME_CHARS)
        .map(|c| if unsafe_char(c) { '?' } else { c })
        .collect()
}

/// Lowercase hex SHA-256.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Scans `content` (truncated here to [`MAX_CONTENT_BYTES`]) and builds the record.
#[must_use]
pub fn evaluate(
    engine: &ScriptEngine,
    content: &[u8],
    input: &ScanInput,
    event: &'static str,
    block_enabled: bool,
    pid: u32,
    ts_unix_ms: u64,
) -> Evaluation {
    let scanned = content.get(..MAX_CONTENT_BYTES).unwrap_or(content);
    let partial = input.partial || scanned.len() < content.len();
    let hits = engine.scan_bytes(scanned, host_prefers_utf16(&input.app));
    if hits.is_empty() {
        return Evaluation {
            block: false,
            record: None,
        };
    }
    let block = block_enabled && hits.iter().any(|h| h.severity.blocks());
    let record = ScanRecord {
        ts_unix_ms,
        event,
        pid,
        app: bounded_name(&input.app),
        content_name: bounded_name(&input.content_name),
        session: input.session,
        size: input.size,
        scanned: u64::try_from(scanned.len()).unwrap_or(u64::MAX),
        partial,
        sha256: sha256_hex(scanned),
        action: if block { "blocked" } else { "reported" },
        findings: hits,
    };
    Evaluation {
        block,
        record: Some(record),
    }
}
