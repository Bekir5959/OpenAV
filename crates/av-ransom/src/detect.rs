// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Ransomware detection (Phase 8 WP A, P-VK-7/8, D-138, D-139).
//!
//! The engine consumes [`Activity`] records — one per observed file change, produced by the
//! embedder from a behaviour [`Event`] plus what it learned through its own handle (file
//! identity, content evidence, canary and note checks) — and keeps bounded counters:
//!
//! * **per process instance** ([`ProcessKey`] = pid + creation time) and **per family** (a
//!   parent and its direct children, counted only when at least two children contribute, so a
//!   launcher that spreads the work over workers is judged as one; shells, Explorer and service
//!   hosts are never a family head), plus a **machine-wide** window for activity spread over many
//!   processes;
//! * **distinct files** by identity ([`FileIdentity`]: volume + file id, or a path hash when the
//!   file vanished before it could be identified — counted, never ignored), so rename chains do
//!   not inflate or hide the count;
//! * **several horizons** (60 s and 10 min) and **lifetime** counters (slow encryption).
//!
//! Nothing is excluded from counting; locations only change a file's **weight** (below the
//! protected root, temp, cache and build folders weigh 0.25, everything else 1.0).
//!
//! Indicators (each a [`Signal`] of source [`SignalSource::Ransom`]; none scores more than
//! [`MAX_INDICATOR_SCORE`], so one alone stays below `Malicious` and two independent ones can
//! reach it, D-138):
//!
//! | Id | Score | Fires when |
//! |---|---|---|
//! | [`FILE_BURST_ID`] | 50 | weighted distinct pre-existing files modified, renamed or deleted ≥ 20 within 60 s or ≥ 60 within 10 min |
//! | [`CONTENT_ID`] | 60 | ≥ 5 distinct files with content evidence (magic lost, entropy rise, …) and ≥ 50 % of the files touched |
//! | [`EXTENSION_ID`] | 40 | ≥ 5 distinct files renamed to a different, unknown extension |
//! | [`NOTE_ID`] | 50 | a file recognised as a ransom note was written |
//! | [`CANARY_ID`] | 70 | a canary file was modified, renamed or deleted |
//! | [`SPREAD_ID`] | 40 | machine-wide: ≥ 10 files with content evidence from ≥ 3 processes within an hour (no subject to stop; reported) |
//!
//! Every bound that drops state increments a counter in [`RansomMetrics`] — never silent;
//! processes with evidence are evicted last.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use av_behavior::{DeviceMap, Event, ProcessKey, ProcessTree, TreeLimits};
use av_core::{Decision, FileRef, Policy, Signal, SignalSource, decide};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sample::ContentEvidence;

/// Distinct-file burst indicator.
pub const FILE_BURST_ID: &str = "RANSOM-FILE-BURST";
/// Content-evidence indicator.
pub const CONTENT_ID: &str = "RANSOM-CONTENT";
/// Extension-change indicator.
pub const EXTENSION_ID: &str = "RANSOM-EXTENSION";
/// Ransom-note indicator.
pub const NOTE_ID: &str = "RANSOM-NOTE";
/// Canary indicator.
pub const CANARY_ID: &str = "RANSOM-CANARY";
/// Machine-wide spread indicator.
pub const SPREAD_ID: &str = "RANSOM-SPREAD";
/// Highest score of any indicator (pinned by a test against the policy cap).
pub const MAX_INDICATOR_SCORE: u16 = 70;

const TICKS: u64 = 10_000_000;

/// Identity of a file for distinct counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileIdentity {
    /// Volume + file id from a handle.
    Id {
        /// Volume / device.
        volume: u64,
        /// File index (128-bit NTFS id / inode), as 32 hex digits in JSON (serde's tagged
        /// enums cannot carry `u128` numbers).
        #[serde(with = "hex_u128")]
        index: u128,
    },
    /// The file could not be opened (gone or locked): a 64-bit hash of the lower-cased path.
    Path {
        /// Hash of the normalized path.
        hash: u64,
    },
}

mod hex_u128 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's `with` passes a reference
    pub(super) fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:032x}"))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let s = String::deserialize(d)?;
        if s.len() != 32 {
            return Err(D::Error::custom("file index must be 32 hex digits"));
        }
        u128::from_str_radix(&s, 16).map_err(D::Error::custom)
    }
}

impl FileIdentity {
    /// From a file id.
    #[must_use]
    pub fn id(r: FileRef) -> Self {
        Self::Id {
            volume: r.volume,
            index: r.index,
        }
    }

    /// From a path (lower-cased, `/` → `\`).
    #[must_use]
    pub fn path(path: &str) -> Self {
        let norm = path.to_lowercase().replace('/', "\\");
        let d = Sha256::digest(norm.as_bytes());
        let mut b = [0u8; 8];
        b.copy_from_slice(d.get(..8).unwrap_or(&[0u8; 8]));
        Self::Path {
            hash: u64::from_le_bytes(b),
        }
    }
}

/// What happened to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    /// Content written.
    Modify,
    /// Renamed or moved (`Activity::from` holds the old path).
    Rename,
    /// Deleted.
    Delete,
    /// A new file was created.
    Create,
}

/// One observed file change, enriched by the embedder.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Activity {
    /// Event time (FILETIME ticks).
    pub time: u64,
    /// Acting process (`ProcessKey::NONE` when the writer is unknown, e.g. SMB or a dev
    /// sensor without attribution).
    pub process: ProcessKey,
    /// What happened.
    pub op: FileOp,
    /// Current path (for a rename: the new path).
    pub path: String,
    /// Old path of a rename.
    pub from: Option<String>,
    /// File identity.
    pub file: FileIdentity,
    /// The file existed before this process first touched it (user data, not its own output).
    pub pre_existing: bool,
    /// Content evidence measured by the embedder after the change.
    pub evidence: Option<ContentEvidence>,
    /// The file is one of our canaries.
    pub canary: bool,
    /// The file was recognised as a ransom note.
    pub note: bool,
}

/// Engine bounds and thresholds.
#[derive(Debug, Clone, PartialEq)]
pub struct RansomConfig {
    /// Short burst horizon in seconds.
    pub burst_short_secs: u64,
    /// Weighted files within the short horizon.
    pub burst_short_weight: f64,
    /// Long burst horizon in seconds.
    pub burst_long_secs: u64,
    /// Weighted files within the long horizon.
    pub burst_long_weight: f64,
    /// Distinct files with content evidence.
    pub content_min_files: u32,
    /// Share of touched files with content evidence.
    pub content_min_share: f64,
    /// Distinct files renamed to an unknown extension.
    pub extension_min_files: u32,
    /// Machine-wide window in seconds.
    pub spread_window_secs: u64,
    /// Machine-wide files with evidence.
    pub spread_min_files: usize,
    /// Machine-wide distinct processes.
    pub spread_min_processes: usize,
    /// Process / family states kept.
    pub max_states: usize,
    /// File marks kept per state.
    pub max_files_per_state: usize,
    /// Process-tree bounds.
    pub tree: TreeLimits,
    /// Decision policy.
    pub policy: Policy,
    /// Protected roots: location weights look only at the part of a path below the longest
    /// matching root (a protected folder that itself lies under a temp-named folder is user
    /// data). Empty: the whole path is weighed.
    pub roots: Vec<String>,
}

impl Default for RansomConfig {
    fn default() -> Self {
        Self {
            burst_short_secs: 60,
            burst_short_weight: 20.0,
            burst_long_secs: 600,
            burst_long_weight: 60.0,
            content_min_files: 5,
            content_min_share: 0.5,
            extension_min_files: 5,
            spread_window_secs: 3600,
            spread_min_files: 10,
            spread_min_processes: 3,
            max_states: 4096,
            max_files_per_state: 16_384,
            tree: TreeLimits::default(),
            policy: Policy::default(),
            roots: Vec::new(),
        }
    }
}

/// An indicator raised for a subject.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RansomAlert {
    /// Process (or family head) the indicator belongs to; `ProcessKey::NONE` for machine-wide.
    pub subject: ProcessKey,
    /// The indicator was raised for the family (subject and its children together).
    pub family: bool,
    /// When.
    pub time: u64,
    /// The indicator.
    pub signal: Signal,
    /// The subject's decision over all its ransom indicators after this one.
    pub decision: Decision,
}

/// Engine counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RansomMetrics {
    /// Activities observed.
    pub activities: u64,
    /// Indicators raised.
    pub alerts: u64,
    /// States evicted because the table was full.
    pub state_evictions: u64,
    /// File marks not kept because a state's table was full (those files may count twice).
    pub file_overflow: u64,
    /// Burst-window entries dropped by the bound.
    pub window_overflow: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct FileMark {
    modified: bool,
    evidence: bool,
    extension: bool,
    touched: bool,
}

#[derive(Debug, Clone, Default)]
struct State {
    files: HashMap<FileIdentity, FileMark>,
    window: VecDeque<(u64, f64)>,
    touched: u32,
    modified: u32,
    content: u32,
    extension: u32,
    notes: u32,
    canary: bool,
    contributors: BTreeSet<ProcessKey>,
    raised: BTreeMap<&'static str, Signal>,
    last: u64,
}

impl State {
    fn has_evidence(&self) -> bool {
        self.content > 0 || self.canary || self.notes > 0
    }
}

/// Image names that are never a family head (session, shell and service boundaries).
const BOUNDARIES: &[&str] = &[
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "services.exe",
    "svchost.exe",
    "winlogon.exe",
    "wininit.exe",
    "userinit.exe",
    "smss.exe",
    "csrss.exe",
    "lsass.exe",
    "system",
    "conhost.exe",
    "windowsterminal.exe",
    "init",
    "systemd",
    "sshd",
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "login",
];

/// Lower-weight locations (temp, cache, build output, VCS internals).
const LOW_WEIGHT: &[&str] = &[
    "\\temp\\",
    "\\tmp\\",
    "\\cache\\",
    "\\caches\\",
    "\\node_modules\\",
    "\\target\\",
    "\\obj\\",
    "\\build\\",
    "\\.git\\",
    "\\inetcache\\",
];

/// The weight of a change at `path`.
#[must_use]
pub fn weight(path: &str) -> f64 {
    let p = path.to_lowercase().replace('/', "\\");
    if LOW_WEIGHT.iter().any(|w| p.contains(w)) {
        0.25
    } else {
        1.0
    }
}

/// The weight of a change at `path`, looking only below the longest of `roots` that contains it.
#[must_use]
pub fn weight_below(path: &str, roots: &[String]) -> f64 {
    let norm = |s: &str| s.to_lowercase().replace('/', "\\");
    let p = norm(path);
    let rest = roots
        .iter()
        .map(|r| norm(r))
        .filter(|r| !r.is_empty())
        .filter_map(|r| {
            let r = r.trim_end_matches('\\').to_owned();
            p.strip_prefix(&r)
                .filter(|rest| rest.is_empty() || rest.starts_with('\\'))
                .map(|rest| (r.len(), rest.to_owned()))
        })
        .max_by_key(|(len, _)| *len)
        .map_or(p.clone(), |(_, rest)| rest);
    weight(&rest)
}

fn extension(path: &str) -> &str {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    name.rsplit_once('.').map_or("", |(_, e)| e)
}

/// The ransomware detection engine. See the module documentation.
#[derive(Debug)]
pub struct RansomEngine {
    cfg: RansomConfig,
    tree: ProcessTree,
    procs: HashMap<ProcessKey, State>,
    families: HashMap<ProcessKey, State>,
    spread: VecDeque<(u64, ProcessKey)>,
    spread_raised: Option<Signal>,
    metrics: RansomMetrics,
}

/// Which table a state lives in.
#[derive(Clone, Copy)]
enum Table {
    Process,
    Family,
}

impl RansomEngine {
    /// A new engine.
    #[must_use]
    pub fn new(cfg: RansomConfig, devices: DeviceMap) -> Self {
        Self {
            tree: ProcessTree::new(cfg.tree, devices),
            cfg,
            procs: HashMap::new(),
            families: HashMap::new(),
            spread: VecDeque::new(),
            spread_raised: None,
            metrics: RansomMetrics::default(),
        }
    }

    /// The process tree (fed by [`RansomEngine::apply_event`]).
    #[must_use]
    pub fn tree(&self) -> &ProcessTree {
        &self.tree
    }

    /// Counters.
    #[must_use]
    pub fn metrics(&self) -> RansomMetrics {
        self.metrics
    }

    /// Feeds a behaviour event to the process tree (process starts and stops).
    pub fn apply_event(&mut self, event: &Event) {
        self.tree.apply(event);
    }

    /// The ransom indicators raised for `subject` (process or family head), and for
    /// `ProcessKey::NONE` the machine-wide one.
    #[must_use]
    pub fn signals(&self, subject: &ProcessKey) -> Vec<Signal> {
        if *subject == ProcessKey::NONE {
            return self.spread_raised.iter().cloned().collect();
        }
        let mut v: Vec<Signal> = Vec::new();
        for table in [&self.procs, &self.families] {
            if let Some(s) = table.get(subject) {
                v.extend(s.raised.values().cloned());
            }
        }
        v
    }

    /// The decision over `subject`'s ransom indicators (own and family).
    #[must_use]
    pub fn decision(&self, subject: &ProcessKey) -> Decision {
        decide(&self.signals(subject), &self.cfg.policy)
    }

    /// Processes that contributed to `head`'s family state.
    #[must_use]
    pub fn family_members(&self, head: &ProcessKey) -> Vec<ProcessKey> {
        self.families
            .get(head)
            .map(|s| s.contributors.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Consumes one activity; returns the indicators it raised.
    pub fn observe(&mut self, a: &Activity) -> Vec<RansomAlert> {
        self.metrics.activities = self.metrics.activities.saturating_add(1);
        let mut out = Vec::new();
        if a.process != ProcessKey::NONE {
            self.update(Table::Process, a.process, a, &mut out);
            if let Some(head) = self.family_head(&a.process) {
                self.update(Table::Family, head, a, &mut out);
            }
        }
        self.update_spread(a, &mut out);
        self.metrics.alerts = self
            .metrics
            .alerts
            .saturating_add(u64::try_from(out.len()).unwrap_or(u64::MAX));
        out
    }

    fn family_head(&self, p: &ProcessKey) -> Option<ProcessKey> {
        let node = self.tree.get(p)?;
        let parent = node.creator.or(node.parent)?;
        if parent == ProcessKey::NONE {
            return None;
        }
        let pnode = self.tree.get(&parent)?;
        if pnode.placeholder {
            return None;
        }
        let name = pnode.image_name()?.to_lowercase();
        (!BOUNDARIES.contains(&name.as_str())).then_some(parent)
    }

    fn table(&mut self, t: Table) -> &mut HashMap<ProcessKey, State> {
        match t {
            Table::Process => &mut self.procs,
            Table::Family => &mut self.families,
        }
    }

    fn make_room(&mut self, t: Table, key: ProcessKey) {
        let max = self.cfg.max_states.max(1);
        let table = self.table(t);
        if table.contains_key(&key) || table.len() < max {
            return;
        }
        let victim = table
            .iter()
            .min_by_key(|(k, s)| (s.has_evidence(), s.last, **k))
            .map(|(k, _)| *k);
        if let Some(k) = victim {
            table.remove(&k);
            self.metrics.state_evictions = self.metrics.state_evictions.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn update(&mut self, t: Table, key: ProcessKey, a: &Activity, out: &mut Vec<RansomAlert>) {
        self.make_room(t, key);
        let cfg = self.cfg.clone();
        let max_files = cfg.max_files_per_state.max(1);
        let mut overflow = 0u64;
        let mut window_overflow = 0u64;
        let table = self.table(t);
        let st = table.entry(key).or_default();
        st.last = st.last.max(a.time);
        st.contributors.insert(a.process);
        let mark = if st.files.contains_key(&a.file) || st.files.len() < max_files {
            Some(*st.files.entry(a.file).or_default())
        } else {
            overflow = 1;
            None
        };
        let mut m = mark.unwrap_or_default();
        if a.canary {
            st.canary = true;
        }
        if a.note {
            st.notes = st.notes.saturating_add(1);
        }
        let changes_existing =
            a.pre_existing && matches!(a.op, FileOp::Modify | FileOp::Rename | FileOp::Delete);
        if (changes_existing || a.evidence.is_some()) && !m.touched {
            m.touched = true;
            st.touched = st.touched.saturating_add(1);
        }
        if changes_existing && !m.modified {
            m.modified = true;
            st.modified = st.modified.saturating_add(1);
            st.window
                .push_back((a.time, weight_below(&a.path, &cfg.roots)));
            if st.window.len() > 65_536 {
                st.window.pop_front();
                window_overflow = 1;
            }
        }
        if a.evidence.is_some() && !m.evidence {
            m.evidence = true;
            st.content = st.content.saturating_add(1);
        }
        if a.op == FileOp::Rename
            && let Some(from) = &a.from
        {
            let (old, new) = (extension(from), extension(&a.path));
            if !old.eq_ignore_ascii_case(new) && !crate::magic::known_extension(new) && !m.extension
            {
                m.extension = true;
                st.extension = st.extension.saturating_add(1);
            }
        }
        if mark.is_some() {
            st.files.insert(a.file, m);
        }
        let long_since = a
            .time
            .saturating_sub(cfg.burst_long_secs.saturating_mul(TICKS));
        while st.window.front().is_some_and(|(t0, _)| *t0 < long_since) {
            st.window.pop_front();
        }
        let short_since = a
            .time
            .saturating_sub(cfg.burst_short_secs.saturating_mul(TICKS));
        let short: f64 = st
            .window
            .iter()
            .filter(|(t0, _)| *t0 >= short_since)
            .map(|(_, w)| *w)
            .sum();
        let long: f64 = st.window.iter().map(|(_, w)| *w).sum();

        let family = matches!(t, Table::Family);
        let eligible = !family || st.contributors.len() >= 2;
        let mut fresh: Vec<Signal> = Vec::new();
        let who = if family { "family of pid" } else { "pid" };
        if eligible {
            let mut raise = |id: &'static str, score: u16, conf: u8, reason: String| {
                if !st.raised.contains_key(id) {
                    let sig = Signal::suspicious(SignalSource::Ransom, conf, score, id, reason)
                        .with_attack(["T1486"]);
                    st.raised.insert(id, sig.clone());
                    fresh.push(sig);
                }
            };
            if short >= cfg.burst_short_weight || long >= cfg.burst_long_weight {
                raise(
                    FILE_BURST_ID,
                    50,
                    60,
                    format!(
                        "{who} {}: {} distinct existing files changed (weighted {short:.1} in {} s, {long:.1} in {} s)",
                        key.pid, st.modified, cfg.burst_short_secs, cfg.burst_long_secs
                    ),
                );
            }
            let share = f64::from(st.content) / f64::from(st.touched.max(1));
            if st.content >= cfg.content_min_files && share >= cfg.content_min_share {
                raise(
                    CONTENT_ID,
                    60,
                    75,
                    format!(
                        "{who} {}: {} files lost their signature or became high-entropy ({:.0} % of {} touched)",
                        key.pid,
                        st.content,
                        share * 100.0,
                        st.touched
                    ),
                );
            }
            if st.extension >= cfg.extension_min_files {
                raise(
                    EXTENSION_ID,
                    40,
                    60,
                    format!(
                        "{who} {}: {} files renamed to an unknown extension",
                        key.pid, st.extension
                    ),
                );
            }
            if st.notes > 0 {
                raise(
                    NOTE_ID,
                    50,
                    75,
                    format!("{who} {}: wrote a ransom note ({})", key.pid, a.path),
                );
            }
            if st.canary {
                raise(
                    CANARY_ID,
                    70,
                    90,
                    format!("{who} {}: changed a canary file", key.pid),
                );
            }
        }
        let signals: Vec<Signal> = st.raised.values().cloned().collect();
        let policy = cfg.policy;
        self.metrics.file_overflow = self.metrics.file_overflow.saturating_add(overflow);
        self.metrics.window_overflow = self.metrics.window_overflow.saturating_add(window_overflow);
        if !fresh.is_empty() {
            let decision = decide(&signals, &policy);
            for signal in fresh {
                out.push(RansomAlert {
                    subject: key,
                    family,
                    time: a.time,
                    signal,
                    decision: decision.clone(),
                });
            }
        }
    }

    fn update_spread(&mut self, a: &Activity, out: &mut Vec<RansomAlert>) {
        if a.evidence.is_none() {
            return;
        }
        let since = a
            .time
            .saturating_sub(self.cfg.spread_window_secs.saturating_mul(TICKS));
        self.spread.push_back((a.time, a.process));
        while self.spread.front().is_some_and(|(t, _)| *t < since) {
            self.spread.pop_front();
        }
        while self.spread.len() > 65_536 {
            self.spread.pop_front();
            self.metrics.window_overflow = self.metrics.window_overflow.saturating_add(1);
        }
        let procs: BTreeSet<ProcessKey> = self.spread.iter().map(|(_, p)| *p).collect();
        if self.spread_raised.is_none()
            && self.spread.len() >= self.cfg.spread_min_files
            && procs.len() >= self.cfg.spread_min_processes
        {
            let sig = Signal::suspicious(
                SignalSource::Ransom,
                50,
                40,
                SPREAD_ID,
                format!(
                    "{} files with encryption-like changes from {} processes within {} s (machine-wide)",
                    self.spread.len(),
                    procs.len(),
                    self.cfg.spread_window_secs
                ),
            )
            .with_attack(["T1486"]);
            self.spread_raised = Some(sig.clone());
            out.push(RansomAlert {
                subject: ProcessKey::NONE,
                family: false,
                time: a.time,
                decision: decide(std::slice::from_ref(&sig), &self.cfg.policy),
                signal: sig,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_behavior::{EventKind, EventSource};
    use av_core::Verdict;

    const S: u64 = TICKS;

    fn key(pid: u32) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: u64::from(pid) * 7,
        }
    }

    fn start(e: &mut RansomEngine, pid: u32, parent: u32, image: &str) {
        e.apply_event(&Event {
            time: u64::from(pid),
            process: key(pid),
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent: key(parent),
                image: image.to_owned(),
                command_line: image.to_owned(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: EventSource::Synthetic,
        });
    }

    fn act(pid: u32, t: u64, op: FileOp, i: u32) -> Activity {
        Activity {
            time: t,
            process: key(pid),
            op,
            path: format!(r"C:\Users\u\Documents\f{i}.docx"),
            from: None,
            file: FileIdentity::Id {
                volume: 1,
                index: u128::from(i),
            },
            pre_existing: true,
            evidence: None,
            canary: false,
            note: false,
        }
    }

    fn enc() -> Option<ContentEvidence> {
        Some(ContentEvidence::MagicMismatch {
            claimed: crate::magic::Magic::Zip,
            found: None,
        })
    }

    fn ids(alerts: &[RansomAlert]) -> BTreeSet<&str> {
        alerts.iter().map(|a| a.signal.id.as_str()).collect()
    }

    #[test]
    fn scores_stay_below_malicious_alone() {
        assert!(i32::from(MAX_INDICATOR_SCORE) < Policy::default().malicious_threshold);
    }

    #[test]
    fn burst_plus_content_is_malicious_burst_alone_is_not() {
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        let mut all = Vec::new();
        for i in 0..25 {
            all.extend(e.observe(&act(10, 100 * S + u64::from(i) * S / 10, FileOp::Modify, i)));
        }
        assert_eq!(ids(&all), BTreeSet::from([FILE_BURST_ID]));
        assert_eq!(e.decision(&key(10)).verdict, Verdict::Suspicious);
        // A bulk editor: the same burst without content evidence stays Suspicious; with
        // evidence on five files it becomes Malicious.
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        let mut all = Vec::new();
        for i in 0..25 {
            let mut a = act(10, 100 * S + u64::from(i) * S / 10, FileOp::Modify, i);
            a.evidence = enc();
            all.extend(e.observe(&a));
        }
        assert_eq!(ids(&all), BTreeSet::from([FILE_BURST_ID, CONTENT_ID]));
        assert_eq!(e.decision(&key(10)).verdict, Verdict::Malicious);
        assert!(
            all.last()
                .is_some_and(|a| a.decision.verdict == Verdict::Malicious)
        );
    }

    #[test]
    fn slow_encryption_is_caught_by_lifetime_content_and_extension() {
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        let mut all = Vec::new();
        for i in 0..6 {
            // One file per minute: no burst, ever.
            let mut a = act(20, u64::from(i) * 60 * S, FileOp::Rename, i);
            a.from = Some(format!(r"C:\Users\u\Documents\f{i}.docx"));
            a.path = format!(r"C:\Users\u\Documents\f{i}.docx.x7k2q");
            a.evidence = enc();
            all.extend(e.observe(&a));
        }
        assert_eq!(ids(&all), BTreeSet::from([CONTENT_ID, EXTENSION_ID]));
        assert_eq!(e.decision(&key(20)).verdict, Verdict::Malicious);
    }

    #[test]
    fn renames_to_known_extensions_and_new_files_do_not_count() {
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        let mut all = Vec::new();
        for i in 0..40 {
            // A compiler writing new outputs.
            let mut a = act(30, S + u64::from(i), FileOp::Create, i);
            a.pre_existing = false;
            a.path = format!(r"C:\src\target\debug\o{i}.o");
            all.extend(e.observe(&a));
            // Bulk rename to a known extension.
            let mut r = act(31, S + u64::from(i), FileOp::Rename, 100 + i);
            r.from = Some(format!(r"C:\p\IMG_{i}.jpeg"));
            r.path = format!(r"C:\p\IMG_{i}.jpg");
            all.extend(e.observe(&r));
        }
        assert!(!ids(&all).contains(EXTENSION_ID));
        assert_eq!(e.decision(&key(30)).verdict, Verdict::Clean);
        // The bulk renamer did touch 40 existing files: a burst, Suspicious at most.
        assert_eq!(e.decision(&key(31)).verdict, Verdict::Suspicious);
    }

    #[test]
    fn rename_chains_count_one_file() {
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        for n in 0..50 {
            let mut a = act(40, S + n, FileOp::Rename, 1);
            a.path = format!(r"C:\Users\u\Documents\f.v{n}");
            e.observe(&a);
        }
        assert_eq!(e.decision(&key(40)).verdict, Verdict::Clean);
    }

    #[test]
    fn family_of_workers_is_judged_together_but_not_through_a_shell() {
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        start(&mut e, 1, 0, r"C:\Windows\explorer.exe");
        start(&mut e, 50, 1, r"C:\Users\u\Downloads\launcher.exe");
        start(&mut e, 51, 50, r"C:\Users\u\Downloads\launcher.exe");
        start(&mut e, 52, 50, r"C:\Users\u\Downloads\launcher.exe");
        let mut all = Vec::new();
        for i in 0..8 {
            // Each worker: 4 files, too few for any per-process indicator.
            let pid = if i % 2 == 0 { 51 } else { 52 };
            let mut a = act(pid, S + u64::from(i), FileOp::Modify, i);
            a.evidence = enc();
            all.extend(e.observe(&a));
        }
        assert!(all.iter().any(|a| a.family && a.subject == key(50)));
        assert!(
            all.iter().all(|a| a.subject != key(1)),
            "explorer is a boundary"
        );
        assert_eq!(e.decision(&key(50)).verdict, Verdict::Suspicious);
        assert_eq!(e.family_members(&key(50)), vec![key(51), key(52)]);
        // One child alone never makes its parent a family subject.
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        start(&mut e, 60, 1, r"C:\ci\test-harness.exe");
        start(&mut e, 61, 60, r"C:\ci\av-sim.exe");
        let mut all = Vec::new();
        for i in 0..30 {
            let mut a = act(61, S + u64::from(i), FileOp::Modify, i);
            a.evidence = enc();
            all.extend(e.observe(&a));
        }
        assert!(all.iter().all(|a| a.subject == key(61)));
        assert_eq!(e.decision(&key(60)).verdict, Verdict::Clean);
    }

    #[test]
    fn canary_note_and_spread() {
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        let mut a = act(70, S, FileOp::Modify, 1);
        a.canary = true;
        let c = e.observe(&a);
        assert_eq!(ids(&c), BTreeSet::from([CANARY_ID]));
        assert_eq!(c[0].decision.verdict, Verdict::Suspicious);
        let mut n = act(70, 2 * S, FileOp::Create, 2);
        n.note = true;
        let c = e.observe(&n);
        assert_eq!(ids(&c), BTreeSet::from([NOTE_ID]));
        assert_eq!(c[0].decision.verdict, Verdict::Malicious);
        // Machine-wide: four processes with three files each.
        let mut e = RansomEngine::new(RansomConfig::default(), DeviceMap::new());
        let mut all = Vec::new();
        for i in 0..12 {
            let mut a = act(80 + i % 4, S + u64::from(i), FileOp::Modify, i);
            a.evidence = enc();
            all.extend(e.observe(&a));
        }
        assert!(
            all.iter()
                .any(|a| a.signal.id == SPREAD_ID && a.subject == ProcessKey::NONE)
        );
    }

    #[test]
    fn state_table_is_bounded_and_keeps_evidence_longest() {
        let cfg = RansomConfig {
            max_states: 4,
            ..RansomConfig::default()
        };
        let mut e = RansomEngine::new(cfg, DeviceMap::new());
        // A slow encryptor with evidence, then a flood of other processes.
        let mut a = act(1, S, FileOp::Modify, 1);
        a.evidence = enc();
        e.observe(&a);
        for pid in 2..40 {
            e.observe(&act(pid, 2 * S + u64::from(pid), FileOp::Modify, pid));
        }
        assert!(e.metrics().state_evictions > 0);
        for i in 2..6 {
            let mut a = act(1, 100 * S + u64::from(i), FileOp::Modify, i);
            a.evidence = enc();
            e.observe(&a);
        }
        assert!(
            e.signals(&key(1)).iter().any(|s| s.id == CONTENT_ID),
            "the encryptor's state survived the flood"
        );
    }

    #[test]
    fn path_identity_is_case_and_separator_insensitive() {
        assert_eq!(
            FileIdentity::path(r"C:\Users\U\a.TXT"),
            FileIdentity::path("c:/users/u/a.txt")
        );
        assert_ne!(FileIdentity::path("a"), FileIdentity::path("b"));
        assert!((weight(r"C:\Users\u\AppData\Local\Temp\x.txt") - 0.25).abs() < f64::EPSILON);
        assert!((weight(r"C:\Users\u\AppData\Roaming\App\x.txt") - 1.0).abs() < f64::EPSILON);
        // Below a protected root only the remainder is weighed.
        let roots = vec!["/tmp/run1/Users/ann".to_owned()];
        assert!((weight_below("/tmp/run1/Users/ann/doc.txt", &roots) - 1.0).abs() < f64::EPSILON);
        assert!(
            (weight_below("/tmp/run1/Users/ann/build/x.o", &roots) - 0.25).abs() < f64::EPSILON
        );
        assert!(
            (weight_below("/tmp/run1/Users/annex/doc.txt", &roots) - 0.25).abs() < f64::EPSILON
        );
        assert!((weight_below("/tmp/other.txt", &[]) - 0.25).abs() < f64::EPSILON);
    }
}
