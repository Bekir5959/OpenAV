// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! What the desktop app reads and asks for (Phase 12 WP E, D-307, D-308): findings, the vault,
//! activity counters and scan jobs. Every type is bounded by [`Bounded::check`] on the
//! receiving side as well as by the frame limit.

use av_core::{Explanation, Verdict};
use serde::{Deserialize, Serialize};

/// Most findings per page.
pub const MAX_FINDINGS_PAGE: u32 = 200;
/// Most vault entries returned.
pub const MAX_VAULT_ITEMS: usize = 1000;
/// Most hourly activity buckets returned (eight days).
pub const MAX_HOURS: usize = 192;
/// Most past scans returned.
pub const MAX_SCANS: usize = 50;
/// Most files in a scan's attention list.
pub const MAX_ATTENTION: usize = 200;
/// Longest path or reason text in these types.
pub const MAX_PATH: usize = 4096;
/// Longest short text (names, codes).
pub const MAX_SHORT: usize = 256;
/// Most signal IDs in a finding summary.
pub const MAX_SUMMARY_SIGNALS: usize = 8;
/// Most incompleteness reasons in a finding.
pub const MAX_REASONS: usize = 16;

/// How a finding was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FoundBy {
    /// Real-time protection.
    Realtime,
    /// An on-demand scan.
    Scan,
    /// The driver's pre-execution check.
    Execution,
}

/// One finding in a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSummary {
    /// Identifier (grows with every finding).
    pub id: u64,
    /// Unix seconds.
    pub at: i64,
    /// How it was found.
    pub found_by: FoundBy,
    /// The file's path when it was found.
    pub path: String,
    /// Verdict.
    pub verdict: Verdict,
    /// Score.
    pub score: i32,
    /// The file was scanned completely.
    pub complete: bool,
    /// Someone opened it in the app.
    pub reviewed: bool,
    /// An administrator trusted its SHA-256.
    pub trusted: bool,
    /// It is in the vault now.
    pub in_vault: bool,
    /// The first harmful signal IDs.
    pub signals: Vec<String>,
}

/// One finding with everything the record page shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingRecord {
    /// The list fields.
    pub summary: FindingSummary,
    /// SHA-256 (hex) of the whole file.
    pub sha256: String,
    /// Size in bytes.
    pub size: Option<u64>,
    /// Mark-of-the-Web zone (`3`: internet), when the file had one.
    pub zone: Option<u32>,
    /// Why the scan was incomplete.
    pub reasons: Vec<String>,
    /// How the verdict was reached (the engine's own breakdown).
    pub explanation: Option<Box<Explanation>>,
    /// The response the policy planned.
    pub response_planned: String,
    /// What was done.
    pub response_taken: String,
    /// Why the response was softened, if it was.
    pub softened: Option<String>,
    /// The vault entry holding the file.
    pub vault_id: Option<String>,
    /// The exact path when `summary.path` had to be shortened to [`MAX_PATH`] bytes (audit B-8).
    /// The service keeps it to act on the file and never sends it to clients; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_path: Option<String>,
}

/// Longest exact path a finding keeps: 32,767 UTF-16 units, up to three UTF-8 bytes each.
pub const MAX_FULL_PATH: usize = 32_767 * 3;

/// Who moved a file into the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MovedBy {
    /// A user, from the app or the command line.
    User,
    /// The service's automatic response.
    Automatic,
}

/// One vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultItem {
    /// Entry identifier.
    pub id: String,
    /// Where the file was.
    pub original_path: String,
    /// The verdict it was moved with (`malicious`, `suspicious`, or empty when unknown).
    pub verdict: String,
    /// When (RFC 3339, UTC).
    pub quarantined_at: String,
    /// Size in bytes.
    pub size: u64,
    /// Who moved it.
    pub moved_by: MovedBy,
}

/// Files handled in one UTC hour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HourCounts {
    /// Unix seconds at the start of the hour (UTC).
    pub hour: i64,
    /// Files scanned (real-time and on demand).
    pub scanned: u64,
    /// Suspicious results.
    pub suspicious: u64,
    /// Malicious results.
    pub malicious: u64,
    /// Files that could not be scanned completely.
    pub not_scanned: u64,
}

/// What an on-demand scan covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    /// The requesting user's Downloads and Desktop folders and temporary directory.
    Quick,
    /// Every fixed drive.
    Full,
    /// One folder.
    Folder,
}

/// A finished scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanSummary {
    /// Identifier.
    pub id: u64,
    /// Kind.
    pub kind: ScanKind,
    /// What was scanned (the folder, or the kind's roots joined with `; `).
    pub scope: String,
    /// Unix seconds.
    pub started: i64,
    /// Unix seconds.
    pub ended: i64,
    /// Files scanned.
    pub files: u64,
    /// Suspicious files.
    pub suspicious: u64,
    /// Malicious files.
    pub malicious: u64,
    /// Files not scanned completely.
    pub not_scanned: u64,
    /// Stopped before the end.
    pub stopped: bool,
}

/// A file a scan wants the user to look at (never a clean one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanItem {
    /// `suspicious`, `malicious` or `not_scanned`.
    pub status: String,
    /// The file.
    pub path: String,
    /// Why (signal IDs, or why it could not be scanned).
    pub reason: String,
    /// The finding recorded for it.
    pub finding: Option<u64>,
}

/// Where a scan job is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    /// Counting the files.
    Counting,
    /// Scanning.
    Running,
    /// Paused by the user.
    Paused,
    /// Finished.
    Done,
    /// Stopped by the user.
    Stopped,
    /// Failed (see `error`).
    Failed,
}

/// The current or last scan job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanState {
    /// Identifier.
    pub id: u64,
    /// Kind.
    pub kind: ScanKind,
    /// What is scanned.
    pub scope: String,
    /// Phase.
    pub phase: ScanPhase,
    /// Unix seconds.
    pub started: i64,
    /// Files counted (`None` while counting).
    pub total: Option<u64>,
    /// Files handled so far.
    pub done: u64,
    /// Clean files.
    pub clean: u64,
    /// Suspicious files.
    pub suspicious: u64,
    /// Malicious files.
    pub malicious: u64,
    /// Files not scanned completely.
    pub not_scanned: u64,
    /// The file being scanned.
    pub current: String,
    /// Files that need attention (bounded; `attention_more` counts the rest).
    pub attention: Vec<ScanItem>,
    /// Attention items not listed.
    pub attention_more: u64,
    /// Why the job failed.
    pub error: Option<String>,
}

/// Controls for a running scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanAction {
    /// Pause.
    Pause,
    /// Resume.
    Resume,
    /// Stop.
    Stop,
}

/// The configuration switches the app shows (Phase 12 WP E, D-309).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Switches {
    /// The response mode is `policy` (off: `passive`, detect and report only).
    pub respond: bool,
    /// Real-time file protection.
    pub realtime: bool,
    /// Newly arrived drives are scanned.
    pub devices: bool,
    /// The ransomware guard and behaviour engine run (rollback of their changes).
    pub guard: bool,
    /// The guard may terminate a convicted process tree.
    pub terminate: bool,
    /// The guard may block a convicted image's network.
    pub block_network: bool,
    /// Suspicious processes' memory is scanned.
    pub memory_scan: bool,
    /// The driver dispatcher is connected.
    pub driver: bool,
    /// The driver denies what the service blocks.
    pub driver_enforce: bool,
    /// The network monitor runs (D-321).
    #[serde(default)]
    pub network: bool,
}

/// A switch the app may change (administrator CLI, through a UAC prompt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Switch {
    /// Respond to malicious files (`policy`) or only report (`passive`).
    Respond,
    /// Stop malicious processes (`guard.terminate`).
    Terminate,
    /// Roll back ransomware changes (`guard.enabled`).
    Rollback,
    /// Cut a suspicious process's network access (`guard.block_network`).
    BlockNetwork,
    /// Watch network connections (`network.enabled`, D-321).
    NetworkMonitor,
}

/// Bounds a received value (the receiving side never trusts the sender's sizes).
pub trait Bounded {
    /// Checks every length.
    ///
    /// # Errors
    /// The first violated bound.
    fn check(&self) -> Result<(), String>;
}

fn text(name: &str, s: &str, max: usize) -> Result<(), String> {
    if s.len() > max {
        Err(format!("{name} too long"))
    } else {
        Ok(())
    }
}

impl Bounded for FindingSummary {
    fn check(&self) -> Result<(), String> {
        text("path", &self.path, MAX_PATH)?;
        if self.signals.len() > MAX_SUMMARY_SIGNALS {
            return Err("too many signals".into());
        }
        self.signals
            .iter()
            .try_for_each(|s| text("signal", s, MAX_SHORT))
    }
}

impl Bounded for FindingRecord {
    fn check(&self) -> Result<(), String> {
        self.summary.check()?;
        text("sha256", &self.sha256, 64)?;
        if self.reasons.len() > MAX_REASONS {
            return Err("too many reasons".into());
        }
        for r in &self.reasons {
            text("reason", r, MAX_PATH)?;
        }
        text("response", &self.response_planned, MAX_SHORT)?;
        text("response", &self.response_taken, MAX_SHORT)?;
        if let Some(s) = &self.softened {
            text("softened", s, MAX_SHORT)?;
        }
        if let Some(v) = &self.vault_id {
            text("vault id", v, MAX_SHORT)?;
        }
        if let Some(p) = &self.full_path {
            text("full path", p, MAX_FULL_PATH)?;
        }
        if let Some(e) = &self.explanation {
            let n = 64;
            if e.signals.len() > n
                || e.breakdown.contributions.len() > n
                || e.breakdown.sources.len() > n
                || e.breakdown.decisive.len() > n
            {
                return Err("explanation too large".into());
            }
            text("object", &e.object, MAX_PATH)?;
            for s in &e.signals {
                text("signal", &s.id, MAX_SHORT)?;
                text("reason", &s.reason, MAX_PATH)?;
                if s.attack.len() > 16 {
                    return Err("too many ATT&CK ids".into());
                }
            }
        }
        Ok(())
    }
}

impl Bounded for VaultItem {
    fn check(&self) -> Result<(), String> {
        text("id", &self.id, MAX_SHORT)?;
        text("path", &self.original_path, MAX_PATH)?;
        text("verdict", &self.verdict, MAX_SHORT)?;
        text("date", &self.quarantined_at, MAX_SHORT)
    }
}

impl Bounded for ScanSummary {
    fn check(&self) -> Result<(), String> {
        text("scope", &self.scope, MAX_PATH)
    }
}

impl Bounded for ScanState {
    fn check(&self) -> Result<(), String> {
        text("scope", &self.scope, MAX_PATH)?;
        text("current", &self.current, MAX_PATH)?;
        if self.attention.len() > MAX_ATTENTION {
            return Err("attention list too long".into());
        }
        for i in &self.attention {
            text("status", &i.status, MAX_SHORT)?;
            text("path", &i.path, MAX_PATH)?;
            text("reason", &i.reason, MAX_PATH)?;
        }
        if let Some(e) = &self.error {
            text("error", e, MAX_PATH)?;
        }
        Ok(())
    }
}

/// Cuts `s` to at most `max` bytes at a character boundary (the service bounds what it sends).
#[must_use]
pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_owned()
}
