// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tamper-evident event log (Phase 9 WP A, D-161, D-162).
//!
//! The service's single source of truth for alarms, detections, responses and update events.
//! One JSON object per line (JSON Lines) in `events.jsonl`; every record carries
//!
//! * `seq` — a sequence number that grows by exactly one per record, across segments (a gap is
//!   visible even when a whole segment is removed);
//! * `prev` — the SHA-256 of the previous record's line (64 zeros for the first record of a
//!   fresh log), so editing, removing or reordering a record breaks the chain;
//! * `mac` — HMAC-SHA256 over the canonical record under a per-installation [`LogKey`], so a
//!   process that can write the file but cannot read the key (the key file is private to the
//!   service) cannot forge or recompute records.
//!
//! The chain alone cannot see a cut-off tail. The **anchor** (`events.anchor`, rewritten
//! atomically after every append) holds the head (`seq` + line hash) under its own MAC; a log
//! shorter than its anchor, or an anchor that does not match the line it names, is tampering.
//! The running writer also keeps the head in memory, so replacing log *and* anchor with an older,
//! validly MAC'd pair is caught by [`Log::check`] while the service runs.
//!
//! **Damaged logs are never extended blindly and never deleted:** [`Log::open`] seals a log that
//! fails verification (renames it to `events.<n>.damaged.jsonl`) and starts a new segment whose
//! first record is the `log.tampered` alarm, continuing the sequence numbers.
//!
//! **Write failures are never silent** ([`Log::append`]): the error is returned, the record is
//! counted as lost, the count goes into the next record that is written (`lost`), and every
//! lost record is handed to a [`Fallback`] (the Windows Application event log in the service,
//! stderr by default).
//!
//! What it does not give (THREAT_MODEL T-206..T-208): an administrator who can read the key can
//! rewrite log, anchor and key consistently while the service is stopped; the external witness
//! (the Windows event log) narrows but does not close that.
//!
//! The log is untrusted input when read back: [`verify`] is strict, bounded and covered by the
//! `tlog_verify` fuzz target.

// Crate parses untrusted input (log and anchor files): use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

mod key;
mod log;
mod record;
mod time;

pub use key::{KEY_LEN, LogKey};
pub use log::{
    ANCHOR_FILE, Anchor, Fallback, LOG_FILE, Log, LogError, LogOptions, OpenReport, StderrFallback,
    verify_log_dir,
};
pub use record::{
    Entry, GENESIS, MAX_DETAIL_TEXT, MAX_FIELD_VALUE, MAX_FIELDS, MAX_LINE_LEN, MAX_LOG_LEN,
    Record, Severity, Tamper, TamperKind, Verified, chain_hash, verify, verify_from,
};
pub use time::rfc3339_utc;
