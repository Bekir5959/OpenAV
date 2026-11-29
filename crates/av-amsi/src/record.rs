// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Platform-neutral scan evaluation and the bounded JSON Lines findings record.
//!
//! Privacy (`docs/PRIVACY.md`): scripts can contain secrets, so a record never carries content
//! beyond the bounded, sanitised excerpts of the hits; it carries rule ids, the SHA-256 of the
//! scanned bytes, the host's app name, sizes and the session id.
#![deny(clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::script::{Hit, MAX_HITS, ScanLimits, ScanOutcome, ScriptEngine, unsafe_char};
use crate::session::SessionMemory;

/// Longest app/content name kept in a record (characters).
pub const MAX_NAME_CHARS: usize = 260;
/// The provider stops appending once the log reaches this size (lost records are counted and
/// reported through the event-log fallback, `docs/THREAT_MODEL.md` T-89).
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
    /// The content could not be read completely (read failure, short or oversized read).
    pub partial: bool,
}

/// One JSON Lines record: written for scans with at least one hit, and (rate-limited by the
/// caller) for scans that left content unscanned.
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
    /// Whether content was left unscanned (size/time budget or read failure).
    pub partial: bool,
    /// SHA-256 (hex) of the scanned bytes.
    pub sha256: String,
    /// `reported` (passive), `blocked` (`AMSI_RESULT_DETECTED` returned) or `unscanned` (no
    /// hit, but part of the content could not be scanned).
    pub action: &'static str,
    /// Records of this process lost before this one (log unavailable, locked or full).
    pub dropped: u64,
    /// `unscanned` records suppressed by the rate limit before this one.
    pub suppressed: u64,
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

/// Result of [`evaluate`] / [`evaluate_outcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// `AMSI_RESULT_DETECTED` must be returned (blocking enabled and a high/critical hit).
    pub block: bool,
    /// Record to log (`None` when nothing matched and everything was scanned).
    pub record: Option<ScanRecord>,
}

/// Per-request context of [`evaluate_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// `scan` or `notify`.
    pub event: &'static str,
    /// Blocking mode (`HKLM\...\Block` = 1).
    pub block_enabled: bool,
    /// Host process id.
    pub pid: u32,
    /// Milliseconds since the Unix epoch.
    pub ts_unix_ms: u64,
}

/// A process-local rate limit: at most one event per interval, counting the suppressed ones.
#[derive(Debug)]
pub struct RateLimit {
    interval_ms: u64,
    last_ms: AtomicU64,
    suppressed: AtomicU64,
}

impl RateLimit {
    const NEVER: u64 = u64::MAX;

    /// A limit of one event per `interval_ms`.
    #[must_use]
    pub const fn new(interval_ms: u64) -> Self {
        Self {
            interval_ms,
            last_ms: AtomicU64::new(Self::NEVER),
            suppressed: AtomicU64::new(0),
        }
    }

    /// `Some(events suppressed since the last allowed one)` when an event may be emitted now;
    /// `None` (and the event is counted as suppressed) otherwise. A clock that went backwards
    /// allows the event.
    pub fn allow(&self, now_ms: u64) -> Option<u64> {
        let last = self.last_ms.load(Ordering::Acquire);
        let due =
            last == Self::NEVER || now_ms < last || now_ms.saturating_sub(last) >= self.interval_ms;
        if due
            && self
                .last_ms
                .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::AcqRel));
        }
        self.suppressed.fetch_add(1, Ordering::AcqRel);
        None
    }
}

/// Whether the host is known to pass UTF-16LE text (PowerShell, JScript, VBScript, WSH).
#[must_use]
pub fn host_prefers_utf16(app: &str) -> bool {
    ["powershell", "jscript", "vbscript", "wscript", "cscript"]
        .iter()
        .any(|p| {
            app.as_bytes()
                .get(..p.len())
                .is_some_and(|b| b.eq_ignore_ascii_case(p.as_bytes()))
        })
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
    hex(&Sha256::digest(bytes))
}

/// Lowercase hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Scans in-memory `content` with the default limits (no session memory) and builds the record.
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
    let outcome = engine.scan_content(
        content,
        host_prefers_utf16(&input.app),
        ScanLimits::default(),
    );
    let meta = Meta {
        event,
        block_enabled,
        pid,
        ts_unix_ms,
    };
    evaluate_outcome(engine, &outcome, input, &meta, None)
}

/// Builds the evaluation of a finished scan. With `memory`, conditions are combined across the
/// scans of one AMSI session ([`SessionMemory`]).
#[must_use]
pub fn evaluate_outcome(
    engine: &ScriptEngine,
    outcome: &ScanOutcome,
    input: &ScanInput,
    meta: &Meta,
    memory: Option<&mut SessionMemory>,
) -> Evaluation {
    let mut hits = engine.hits(outcome);
    if let Some(memory) = memory {
        hits.extend(memory.merge(engine, input.session, meta.ts_unix_ms, outcome));
        hits.sort_by(|a, b| a.rule.cmp(&b.rule));
        hits.truncate(MAX_HITS);
    }
    let partial = input.partial || outcome.budget_exhausted;
    if hits.is_empty() && !partial {
        return Evaluation {
            block: false,
            record: None,
        };
    }
    let block = meta.block_enabled && hits.iter().any(|h| h.severity.blocks());
    let action = if block {
        "blocked"
    } else if hits.is_empty() {
        "unscanned"
    } else {
        "reported"
    };
    let record = ScanRecord {
        ts_unix_ms: meta.ts_unix_ms,
        event: meta.event,
        pid: meta.pid,
        app: bounded_name(&input.app),
        content_name: bounded_name(&input.content_name),
        session: input.session,
        size: input.size,
        scanned: outcome.scanned,
        partial,
        sha256: hex(&outcome.sha256),
        action,
        dropped: 0,
        suppressed: 0,
        findings: hits,
    };
    Evaluation {
        block,
        record: Some(record),
    }
}
