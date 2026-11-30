// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The ransomware guard: one pipeline from behaviour events to detection, opt-in response and
//! rollback (Phase 8 WP A–D, D-149). `av-cli guard` drives it with the ETW sensor (Windows) or
//! the polling development sensor (Linux); the Phase 9 service will drive the same type.
//!
//! Per event:
//!
//! 1. the behaviour engine sees it (B-0002 shadow-copy deletion, B-0005 rename burst, … — their
//!    signals join the ransom indicators in one decision per process);
//! 2. a file event of another process under a protected folder becomes an [`Activity`]: the
//!    guard opens the file itself (no links followed) for its identity and a bounded content
//!    sample, checks canaries and note patterns, takes a backup copy on first sight, and appends
//!    the activity with the process's ancestors to the journal;
//! 3. the ransom engine counts it; when the combined decision of a process (ransom + behaviour
//!    signals) reaches `Malicious`, [`av_core::plan_response`] plans the response and the
//!    opt-in [`ResponseMode`] limits it: suspend / terminate the process tree (each process
//!    checked by PID + creation time; protected processes never), block its image's network
//!    access (WFP, opt-in), quarantine its image (never victim files, never interpreters);
//! 4. the rollback of a stopped tree runs after a drain delay (events of writes made before the
//!    stop still arrive from the sensor), from the journal and the backup cache, with the
//!    last-writer rule.
//!
//! Outside the protected folders events are counted (`out_of_scope`), not processed; the guard's
//! own process and its state directory are never counted.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use av_behavior::{DeviceMap, Engine, EngineConfig, Event, EventKind, ProcessKey, RuleSet};
use av_core::{
    Decision, Policy, ResponseFacts, ResponseMode, ResponsePlan, ResponseTaken, Signal, StopAction,
    Verdict, decide, plan_response,
};
use av_fs::open_file_no_follow;
use serde::Serialize;

use crate::backup::{BackupCache, BackupConfig, BackupStats, walk_files};
use crate::canary::CanarySet;
use crate::detect::{Activity, FileIdentity, FileOp, RansomConfig, RansomEngine, RansomMetrics};
use crate::journal::{MAX_ANCESTORS, Proc, Record};
use crate::netblock::NetworkBlock;
use crate::note::{MAX_NOTE_BYTES, match_note, note_name_hint};
use crate::process;
use crate::rollback::{self, Convicted, StepResult};
use crate::sample::{ContentState, assess, sample_reader};

/// Script hosts, interpreters and LOLBins: the image is trusted, the code is not (V-1 b, V-9).
pub const INTERPRETERS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msbuild.exe",
    "installutil.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "bash",
    "sh",
    "python3",
    "perl",
    "node",
];

/// Activities kept in memory for rollback planning (older ones stay in the journal file).
pub const MAX_ACTIVITIES: usize = 1_000_000;

/// What the static scanner says about a process image, for the response policy (V-1 b).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ImageFacts {
    /// OS-verified signer on the trusted list, or a clean-hash hit.
    pub trusted: bool,
    /// A signer of the image is on a block or PUA signer list (also when only claimed).
    pub listed_signer: bool,
    /// The image's signature does not match its content.
    pub hash_mismatch: bool,
}

/// Judges process images. The embedder implements it with the scanner (`av-cli`); the guard
/// never decides trust itself.
pub trait ImageJudge {
    /// The facts about `image`.
    fn judge(&self, image: &Path) -> ImageFacts;
}

/// Trusts nothing and lists nothing (tests, or no scanner available).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTrust;

impl ImageJudge for NoTrust {
    fn judge(&self, _image: &Path) -> ImageFacts {
        ImageFacts::default()
    }
}

/// Guard configuration.
#[derive(Debug, Clone)]
pub struct GuardOptions {
    /// Protected folders (baseline backup, canaries, scope).
    pub protect: Vec<PathBuf>,
    /// State directory (backup store, journal); private to the user.
    pub state_dir: PathBuf,
    /// What the user allows (all off = passive).
    pub mode: ResponseMode,
    /// Block the convicted image's network access (Windows, WFP dynamic session).
    pub block_network: bool,
    /// Plant canary files in the protected folders.
    pub canaries: bool,
    /// Copy the protected folders into the backup cache at start.
    pub baseline: bool,
    /// Files walked by the baseline at most.
    pub baseline_max_files: usize,
    /// Backup quota.
    pub backup: BackupConfig,
    /// Detection thresholds.
    pub ransom: RansomConfig,
    /// Delay between stopping a process tree and planning its rollback.
    pub drain: Duration,
}

impl Default for GuardOptions {
    fn default() -> Self {
        Self {
            protect: Vec::new(),
            state_dir: PathBuf::new(),
            mode: ResponseMode::default(),
            block_network: false,
            canaries: false,
            baseline: true,
            baseline_max_files: 200_000,
            backup: BackupConfig::default(),
            ransom: RansomConfig::default(),
            drain: Duration::from_secs(6),
        }
    }
}

/// One step of a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActionResult {
    /// Process concerned (zero key for image/network actions).
    pub target: ProcessKey,
    /// `suspend`, `terminate`, `block-network`, `quarantine-image`, `skip`.
    pub action: String,
    /// Whether it succeeded.
    pub ok: bool,
    /// Details.
    pub detail: String,
}

/// Output records of the guard.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum GuardRecord {
    /// The guard is ready.
    Started {
        /// Protected folders.
        protected: Vec<String>,
        /// Files copied by the baseline.
        baseline_files: u64,
        /// Baseline entries that could not be read or copied.
        baseline_errors: u64,
        /// Canaries planted.
        canaries: usize,
        /// Journal lines that could not be read (damaged state).
        journal_bad_lines: usize,
    },
    /// A behaviour rule fired.
    Behavior {
        /// Rule id.
        rule_id: String,
        /// Subject process.
        subject: ProcessKey,
        /// Its image.
        image: Option<String>,
        /// The behaviour engine's decision.
        verdict: Verdict,
    },
    /// A ransomware indicator was raised.
    Indicator {
        /// Indicator id.
        id: String,
        /// Subject (process or family head; zero key = machine-wide).
        subject: ProcessKey,
        /// Raised for the family.
        family: bool,
        /// Reason text.
        reason: String,
        /// The combined decision (ransom + behaviour) after it.
        decision: Decision,
    },
    /// A process tree was judged `Malicious`; what was planned and done.
    Response {
        /// Convicted subject.
        subject: ProcessKey,
        /// Its image.
        image: Option<String>,
        /// The decision.
        decision: Decision,
        /// Facts used by the policy.
        facts: ResponseFacts,
        /// Planned response.
        planned: ResponsePlan,
        /// Response allowed by the mode.
        taken: ResponseTaken,
        /// Each action.
        actions: Vec<ActionResult>,
    },
    /// A rollback finished.
    Rollback {
        /// Convicted subject.
        subject: ProcessKey,
        /// Each step.
        steps: Vec<StepResult>,
    },
    /// Something did not work (never silent).
    Warning {
        /// Message.
        message: String,
    },
}

/// Counters of a guard run.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct GuardSummary {
    /// Events seen.
    pub events: u64,
    /// File activities processed (in scope).
    pub activities: u64,
    /// File events outside the protected folders (not processed).
    pub out_of_scope: u64,
    /// Indicators raised.
    pub indicators: u64,
    /// Subjects with a `Suspicious` decision.
    pub suspicious: u64,
    /// Subjects with a `Malicious` decision.
    pub malicious: u64,
    /// Responses carried out.
    pub responses: u64,
    /// Rollback steps that completed.
    pub restored: u64,
    /// Rollback steps that failed or could not be done.
    pub rollback_failed: u64,
    /// Lost-event notices from the sensor.
    pub lost: u64,
    /// Activities not kept in memory (the journal still has them).
    pub activities_dropped: u64,
    /// Warnings emitted.
    pub warnings: u64,
    /// Backup cache counters.
    pub backup: BackupStats,
    /// Ransom engine counters.
    pub ransom: RansomMetrics,
}

impl GuardSummary {
    /// 2 Malicious, 1 Suspicious, 3 incomplete (lost events, evictions, failed backups or
    /// rollback steps, warnings), else 0.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.malicious > 0 {
            2
        } else if self.suspicious > 0 {
            1
        } else if self.lost > 0
            || self.warnings > 0
            || self.rollback_failed > 0
            || self.backup.failed > 0
            || self.backup.evicted > 0
            || self.ransom.state_evictions > 0
            || self.activities_dropped > 0
        {
            3
        } else {
            0
        }
    }
}

#[derive(Debug, Clone)]
struct FileInfo {
    path: String,
    before: Option<ContentState>,
    first: Option<(ProcessKey, bool)>,
    evidence_for: BTreeSet<ProcessKey>,
    sampled: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Pending {
    subject: ProcessKey,
    members: Vec<ProcessKey>,
    due: Instant,
}

/// The guard. See the module documentation.
pub struct Guard {
    opts: GuardOptions,
    devices: DeviceMap,
    behavior: Engine,
    ransom: RansomEngine,
    cache: BackupCache,
    canaries: CanarySet,
    activities: Vec<Record>,
    files: HashMap<FileIdentity, FileInfo>,
    by_path: HashMap<String, FileIdentity>,
    responded: BTreeSet<ProcessKey>,
    suspicious: BTreeSet<ProcessKey>,
    malicious: BTreeSet<ProcessKey>,
    pending: Vec<Pending>,
    netblock: Option<NetworkBlock>,
    trust: Box<dyn ImageJudge + Send>,
    own_pid: u32,
    ancestors: Vec<u32>,
    policy: Policy,
    summary: GuardSummary,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("protect", &self.opts.protect)
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// Current time as FILETIME ticks (the ETW clock).
#[must_use]
pub fn filetime_now() -> u64 {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    d.as_secs()
        .saturating_add(EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(d.subsec_nanos() / 100))
}

fn norm(path: &str) -> String {
    if cfg!(windows) {
        path.to_lowercase().replace('/', "\\")
    } else {
        path.to_owned()
    }
}

/// Whether `path` is `root` or below it, compared by path components (both separators on
/// Windows; callers pass both sides through [`norm`], which settles case there).
fn under(path: &str, root: &str) -> bool {
    !root.is_empty() && Path::new(path).starts_with(Path::new(root))
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The extension that says what the content was: the last one, or the inner one when the last
/// is unknown (`report.pdf.locked` → `pdf`).
fn claim_ext(path: &str) -> String {
    let name = file_name(path);
    let mut parts = name.rsplit('.');
    let last = parts.next().unwrap_or("");
    if name.contains('.')
        && !crate::magic::known_extension(last)
        && name.matches('.').count() >= 2
        && let Some(inner) = parts.next()
    {
        return inner.to_owned();
    }
    if name.contains('.') {
        last.to_owned()
    } else {
        String::new()
    }
}

fn identity_and_state(path: &Path) -> Option<(FileIdentity, ContentState)> {
    let f = open_file_no_follow(path, false).ok()?;
    let id = f.id();
    let size = f.file().metadata().ok()?.len();
    let mut file = f.file();
    let state = sample_reader(&mut file, size).ok()?;
    Some((
        FileIdentity::id(av_core::FileRef {
            volume: id.volume,
            index: id.index,
        }),
        state,
    ))
}

impl Guard {
    /// Opens the state, takes the baseline, plants canaries.
    ///
    /// # Errors
    /// A message (state directory unsafe, rules invalid, WFP unavailable when requested).
    pub fn start(
        opts: GuardOptions,
        rules: RuleSet,
        devices: DeviceMap,
        trust: Box<dyn ImageJudge + Send>,
    ) -> Result<(Self, Vec<GuardRecord>), String> {
        if opts.protect.is_empty() {
            return Err("no protected folder given".to_owned());
        }
        let protect: Vec<PathBuf> = opts
            .protect
            .iter()
            .map(|p| std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display())))
            .collect::<Result<_, _>>()?;
        if std::fs::symlink_metadata(&opts.state_dir).is_err() {
            std::fs::create_dir(&opts.state_dir)
                .and_then(|()| av_fs::make_new_dir_private(&opts.state_dir))
                .map_err(|e| format!("{}: {e}", opts.state_dir.display()))?;
        }
        let state_dir = std::fs::canonicalize(&opts.state_dir)
            .map_err(|e| format!("{}: {e}", opts.state_dir.display()))?;
        if protect.iter().any(|p| state_dir.starts_with(p)) {
            return Err("the state directory must not be inside a protected folder".to_owned());
        }
        let (cache, parsed) = BackupCache::open(&state_dir, opts.backup)
            .map_err(|e| format!("state directory: {e}"))?;
        let behavior = Engine::new(rules, EngineConfig::default(), devices.clone())
            .map_err(|e| e.to_string())?;
        let netblock = if opts.block_network {
            Some(NetworkBlock::open()?)
        } else {
            None
        };
        let policy = opts.ransom.policy.clone();
        let mut ransom = opts.ransom.clone();
        ransom.roots = protect.iter().map(|p| av_fs::display_path(p)).collect();
        let opts = GuardOptions {
            protect,
            state_dir,
            ransom,
            ..opts
        };
        let mut guard = Self {
            ransom: RansomEngine::new(opts.ransom.clone(), devices.clone()),
            opts,
            devices,
            behavior,
            cache,
            canaries: CanarySet::default(),
            activities: parsed
                .records
                .iter()
                .filter(|r| matches!(r, Record::Activity { .. }))
                .cloned()
                .collect(),
            files: HashMap::new(),
            by_path: HashMap::new(),
            responded: BTreeSet::new(),
            suspicious: BTreeSet::new(),
            malicious: BTreeSet::new(),
            pending: Vec::new(),
            netblock,
            trust,
            own_pid: std::process::id(),
            ancestors: process::ancestors_of_self(),
            policy,
            summary: GuardSummary::default(),
        };
        let mut records = Vec::new();
        let (mut baseline_files, mut baseline_errors) = (0u64, 0u64);
        if guard.opts.baseline {
            let (files, errors) = walk_files(
                &guard.opts.protect,
                guard.opts.baseline_max_files,
                std::slice::from_ref(&guard.opts.state_dir),
            );
            baseline_errors = u64::try_from(errors.len()).unwrap_or(u64::MAX);
            for (p, e) in errors.iter().take(20) {
                records.push(GuardRecord::Warning {
                    message: format!("baseline: {}: {e}", p.display()),
                });
            }
            for path in files {
                let Some((id, state)) = identity_and_state(&path) else {
                    baseline_errors = baseline_errors.saturating_add(1);
                    continue;
                };
                // The display form (no verbatim prefix) is the form sensor paths take.
                let p = av_fs::display_path(&path);
                if !guard.cache.has(&id) {
                    match guard.cache.capture(&path, id, Some(state), filetime_now) {
                        Ok(_) => baseline_files = baseline_files.saturating_add(1),
                        Err(e) => {
                            baseline_errors = baseline_errors.saturating_add(1);
                            records.push(GuardRecord::Warning {
                                message: format!("baseline: {p}: {e}"),
                            });
                        }
                    }
                }
                guard.by_path.insert(norm(&p), id);
                guard.files.insert(
                    id,
                    FileInfo {
                        path: p,
                        before: Some(state),
                        first: None,
                        evidence_for: BTreeSet::new(),
                        sampled: None,
                    },
                );
            }
        }
        if guard.opts.canaries {
            guard.canaries =
                CanarySet::plant(&guard.opts.protect).map_err(|e| format!("canaries: {e}"))?;
        }
        records.push(GuardRecord::Started {
            protected: guard
                .opts
                .protect
                .iter()
                .map(|p| av_fs::display_path(p))
                .collect(),
            baseline_files,
            baseline_errors,
            canaries: guard.canaries.canaries().len(),
            journal_bad_lines: parsed.bad_lines.len(),
        });
        guard.count_warnings(&records);
        Ok((guard, records))
    }

    fn count_warnings(&mut self, records: &[GuardRecord]) {
        let n = records
            .iter()
            .filter(|r| matches!(r, GuardRecord::Warning { .. }))
            .count();
        self.summary.warnings = self
            .summary
            .warnings
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }

    /// Counters so far.
    #[must_use]
    pub fn summary(&self) -> GuardSummary {
        GuardSummary {
            backup: self.cache.stats(),
            ransom: self.ransom.metrics(),
            ..self.summary
        }
    }

    fn native(&self, raw: &str) -> String {
        if cfg!(windows) {
            self.devices.to_dos(raw)
        } else {
            raw.to_owned()
        }
    }

    fn in_scope(&self, path: &str) -> bool {
        let p = norm(path);
        let state = norm(&av_fs::display_path(&self.opts.state_dir));
        if under(&p, &state) {
            return false;
        }
        self.opts
            .protect
            .iter()
            .any(|r| under(&p, &norm(&av_fs::display_path(r))))
    }

    /// Processes one sensor event; returns the records it produced.
    pub fn on_event(&mut self, ev: &Event) -> Vec<GuardRecord> {
        let mut out = Vec::new();
        self.summary.events = self.summary.events.saturating_add(1);
        if let EventKind::Lost { .. } = ev.kind {
            self.summary.lost = self.summary.lost.saturating_add(1);
        }
        let alerts = self.behavior.process(ev);
        self.ransom.apply_event(ev);
        let mut subjects: Vec<ProcessKey> = Vec::new();
        for a in alerts {
            out.push(GuardRecord::Behavior {
                rule_id: a.rule_id.clone(),
                subject: a.subject,
                image: a.subject_image.clone(),
                verdict: a.decision.verdict,
            });
            subjects.push(a.subject);
        }
        if let Some(activity) = self.activity(ev) {
            self.summary.activities = self.summary.activities.saturating_add(1);
            let rec = self.record_of(&activity);
            if let Err(e) = self.cache.journal().append(&rec) {
                out.push(GuardRecord::Warning {
                    message: format!("journal: {e}"),
                });
            }
            if self.activities.len() < MAX_ACTIVITIES {
                self.activities.push(rec);
            } else {
                self.summary.activities_dropped = self.summary.activities_dropped.saturating_add(1);
            }
            for alert in self.ransom.observe(&activity) {
                self.summary.indicators = self.summary.indicators.saturating_add(1);
                let decision = self.combined(&alert.subject);
                out.push(GuardRecord::Indicator {
                    id: alert.signal.id.clone(),
                    subject: alert.subject,
                    family: alert.family,
                    reason: alert.signal.reason.clone(),
                    decision,
                });
                subjects.push(alert.subject);
            }
        }
        for s in subjects {
            self.check(s, &mut out);
        }
        self.run_due(false, &mut out);
        self.count_warnings(&out);
        out
    }

    /// Runs pending work without an event (idle sensors).
    pub fn tick(&mut self) -> Vec<GuardRecord> {
        let mut out = Vec::new();
        self.run_due(false, &mut out);
        self.count_warnings(&out);
        out
    }

    fn combined(&self, subject: &ProcessKey) -> Decision {
        let mut signals: Vec<Signal> = self.ransom.signals(subject);
        signals.extend(self.behavior.signals(subject));
        decide(&signals, &self.policy)
    }

    fn record_of(&self, a: &Activity) -> Record {
        let tree = self.ransom.tree();
        let ancestors: Vec<Proc> = tree
            .ancestors(&a.process)
            .into_iter()
            .take(MAX_ANCESTORS)
            .map(Proc::from)
            .collect();
        let creator = tree.get(&a.process).and_then(|n| n.creator).map(Proc::from);
        Record::Activity {
            time: a.time,
            process: a.process.into(),
            ancestors,
            creator,
            op: a.op,
            path: a.path.clone(),
            from: a.from.clone(),
            file: a.file,
            pre_existing: a.pre_existing,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn activity(&mut self, ev: &Event) -> Option<Activity> {
        let (op, path, from) = match &ev.kind {
            EventKind::FileCreate { path } => (FileOp::Create, self.native(path), None),
            EventKind::FileWrite { path } => (FileOp::Modify, self.native(path), None),
            EventKind::FileDelete { path } => (FileOp::Delete, self.native(path), None),
            EventKind::FileRename { from, to } => {
                let f = (!from.is_empty()).then(|| self.native(from));
                (FileOp::Rename, self.native(to), f)
            }
            _ => return None,
        };
        if ev.process.pid == self.own_pid {
            return None;
        }
        let scoped = self.in_scope(&path) || from.as_deref().is_some_and(|f| self.in_scope(f));
        if !scoped {
            self.summary.out_of_scope = self.summary.out_of_scope.saturating_add(1);
            return None;
        }
        // Identity and current content through our own handle.
        let opened = (op != FileOp::Delete)
            .then(|| identity_and_state(Path::new(&path)))
            .flatten();
        let known = self
            .by_path
            .get(&norm(from.as_deref().unwrap_or(&path)))
            .copied()
            .or_else(|| self.by_path.get(&norm(&path)).copied());
        let file = opened
            .map(|(id, _)| id)
            .or(known)
            .unwrap_or_else(|| FileIdentity::path(from.as_deref().unwrap_or(&path)));
        let after = opened.map(|(_, s)| s);
        if let Some(f) = &from {
            self.by_path.remove(&norm(f));
        }
        if op == FileOp::Delete {
            self.by_path.remove(&norm(&path));
        } else {
            self.by_path.insert(norm(&path), file);
        }
        let info = self.files.entry(file).or_insert_with(|| FileInfo {
            path: from.clone().unwrap_or_else(|| path.clone()),
            before: None,
            first: None,
            evidence_for: BTreeSet::new(),
            sampled: None,
        });
        if info.first.is_none() {
            info.first = Some((ev.process, op == FileOp::Create));
        }
        let pre_existing = match info.first {
            Some((p, created)) => !(created && p == ev.process),
            None => true,
        };
        let original_path = info.path.clone();
        let before = info.before;
        // Content evidence (sampled at most once a second per file, once per process).
        let mut evidence = None;
        if let Some(after) = after
            && !info.evidence_for.contains(&ev.process)
            && info
                .sampled
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
        {
            info.sampled = Some(Instant::now());
            let ext_source = from.as_deref().unwrap_or(&original_path);
            evidence = assess(&claim_ext(ext_source), before.as_ref(), &after);
            if evidence.is_some() {
                info.evidence_for.insert(ev.process);
            }
        }
        let canary = self.canaries.contains(Some(&file), &path)
            || from
                .as_deref()
                .is_some_and(|f| self.canaries.contains(Some(&file), f));
        let note = matches!(op, FileOp::Create | FileOp::Modify)
            && note_name_hint(file_name(&path))
            && read_prefix(Path::new(&path)).is_some_and(|b| match_note(&b).is_note());
        // Backup on first sight (best effort; the baseline is the reliable copy).
        if op != FileOp::Delete && pre_existing && !self.cache.has(&file) && opened.is_some() {
            let _ = self
                .cache
                .capture(Path::new(&path), file, after, filetime_now);
        }
        Some(Activity {
            time: ev.time,
            process: ev.process,
            op,
            path,
            from,
            file,
            pre_existing,
            evidence,
            canary,
            note,
        })
    }

    fn check(&mut self, subject: ProcessKey, out: &mut Vec<GuardRecord>) {
        if subject == ProcessKey::NONE {
            return;
        }
        let d = self.combined(&subject);
        match d.verdict {
            Verdict::Suspicious => {
                if self.suspicious.insert(subject) {
                    self.summary.suspicious = self.summary.suspicious.saturating_add(1);
                }
            }
            Verdict::Malicious => {
                if self.malicious.insert(subject) {
                    self.summary.malicious = self.summary.malicious.saturating_add(1);
                }
                if self.responded.insert(subject) {
                    self.respond(subject, d, out);
                }
            }
            Verdict::Clean => {}
        }
    }

    #[allow(clippy::too_many_lines)]
    fn respond(&mut self, subject: ProcessKey, decision: Decision, out: &mut Vec<GuardRecord>) {
        self.summary.responses = self.summary.responses.saturating_add(1);
        let mut actions = Vec::new();
        let inspected = process::inspect(subject, &self.ancestors);
        let (image, protected, alive) = match &inspected {
            Ok(f) => (f.image.clone(), f.protected.clone(), true),
            Err(e) => {
                actions.push(ActionResult {
                    target: subject,
                    action: "skip".to_owned(),
                    ok: true,
                    detail: format!("process not running any more ({e}); nothing to stop"),
                });
                (None, None, false)
            }
        };
        let image_name = image
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_lowercase());
        let interpreter = image_name
            .as_deref()
            .is_some_and(|n| INTERPRETERS.contains(&n));
        let image_sha = image.as_ref().and_then(|p| sha256_file(p));
        let judged = image
            .as_ref()
            .map(|p| self.trust.judge(p))
            .unwrap_or_default();
        let facts = ResponseFacts {
            trusted_image: judged.trusted,
            interpreter,
            // The foreground CLI has no memory-scanner feed; the Phase 9 service adds it.
            memory_finding: false,
            listed_signer: judged.listed_signer,
            hash_mismatch: judged.hash_mismatch,
            protected,
            image_known: image_sha.is_some(),
        };
        let planned = plan_response(Verdict::Malicious, &facts);
        let taken = planned.take(self.opts.mode);
        // The tree: the subject, its known descendants and (family conviction) the members.
        let mut targets: Vec<ProcessKey> = vec![subject];
        for d in self.ransom.tree().descendants(&subject) {
            if !targets.contains(&d) {
                targets.push(d);
            }
        }
        for m in self.ransom.family_members(&subject) {
            if !targets.contains(&m) {
                targets.push(m);
            }
        }
        if alive && taken.stop >= StopAction::Suspend {
            for t in &targets {
                let r = match process::inspect(*t, &self.ancestors) {
                    Ok(f) if f.protected.is_some() => ActionResult {
                        target: *t,
                        action: "skip".to_owned(),
                        ok: true,
                        detail: format!("not touched: {}", f.protected.unwrap_or_default()),
                    },
                    Ok(_) => match process::suspend(*t) {
                        Ok(()) => ActionResult {
                            target: *t,
                            action: "suspend".to_owned(),
                            ok: true,
                            detail: String::new(),
                        },
                        Err(e) => ActionResult {
                            target: *t,
                            action: "suspend".to_owned(),
                            ok: false,
                            detail: e,
                        },
                    },
                    Err(e) => ActionResult {
                        target: *t,
                        action: "skip".to_owned(),
                        ok: true,
                        detail: format!("not running: {e}"),
                    },
                };
                actions.push(r);
            }
        }
        if alive && taken.stop == StopAction::Terminate {
            let suspended: Vec<ProcessKey> = actions
                .iter()
                .filter(|a| a.action == "suspend" && a.ok)
                .map(|a| a.target)
                .collect();
            for t in suspended {
                let r = process::terminate(t);
                actions.push(ActionResult {
                    target: t,
                    action: "terminate".to_owned(),
                    ok: r.is_ok(),
                    detail: r.err().unwrap_or_default(),
                });
            }
        }
        if let (Some(nb), Some(img)) = (self.netblock.as_mut(), image.as_ref())
            && facts.protected.is_none()
        {
            let r = nb.block_image(img);
            actions.push(ActionResult {
                target: ProcessKey::NONE,
                action: "block-network".to_owned(),
                ok: r.is_ok(),
                detail: r
                    .err()
                    .unwrap_or_else(|| img.to_string_lossy().into_owned()),
            });
        }
        if taken.quarantine_image
            && taken.stop == StopAction::Terminate
            && let (Some(img), Some(sha)) = (image.as_ref(), image_sha)
        {
            // The image is released once the process has exited.
            let mut r = Err(String::new());
            for _ in 0..20 {
                r = self
                    .cache
                    .store()
                    .quarantine(
                        img,
                        &av_quarantine::QuarantineRequest {
                            expected_sha256: Some(sha),
                            reason: format!("image of convicted process {}", subject.pid),
                            verdict: Some("Malicious (ransomware guard)".to_owned()),
                            force: false,
                        },
                    )
                    .map(|o| o.id)
                    .map_err(|e| e.to_string());
                if r.is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            actions.push(ActionResult {
                target: subject,
                action: "quarantine-image".to_owned(),
                ok: r.is_ok(),
                detail: match r {
                    Ok(id) => format!("{} → item {id}", img.display()),
                    Err(e) => e,
                },
            });
        }
        if taken.rollback {
            let stopped = !alive
                || actions
                    .iter()
                    .any(|a| a.target == subject && a.ok && (a.action == "suspend"));
            if stopped {
                self.pending.push(Pending {
                    subject,
                    members: targets.clone(),
                    due: Instant::now()
                        .checked_add(self.opts.drain)
                        .unwrap_or_else(Instant::now),
                });
            } else {
                actions.push(ActionResult {
                    target: subject,
                    action: "skip".to_owned(),
                    ok: false,
                    detail: "rollback not started: the process tree is still running".to_owned(),
                });
            }
        }
        if actions.iter().any(|a| !a.ok) {
            out.push(GuardRecord::Warning {
                message: format!("response to pid {} incomplete", subject.pid),
            });
        }
        out.push(GuardRecord::Response {
            subject,
            image: image.map(|p| p.to_string_lossy().into_owned()),
            decision,
            facts,
            planned,
            taken,
            actions,
        });
    }

    fn run_due(&mut self, all: bool, out: &mut Vec<GuardRecord>) {
        let now = Instant::now();
        let (due, later): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| all || p.due <= now);
        self.pending = later;
        for p in due {
            let convicted =
                Convicted::new(p.subject.into(), p.members.iter().map(|m| Proc::from(*m)));
            let steps = rollback::plan(&self.activities, &convicted, &self.cache);
            let results =
                rollback::execute(&steps, &mut self.cache, p.subject.into(), &filetime_now);
            for r in &results {
                if r.ok {
                    self.summary.restored = self.summary.restored.saturating_add(1);
                } else {
                    self.summary.rollback_failed = self.summary.rollback_failed.saturating_add(1);
                }
            }
            out.push(GuardRecord::Rollback {
                subject: p.subject,
                steps: results,
            });
        }
    }

    /// Ends the run: due and pending rollbacks run now, canaries are removed, the journal is
    /// flushed. Returns the last records and the summary.
    pub fn finish(mut self) -> (Vec<GuardRecord>, GuardSummary) {
        let mut out = Vec::new();
        if !self.pending.is_empty() {
            // Wait for the drain of the youngest pending rollback (bounded by the option).
            if let Some(due) = self.pending.iter().map(|p| p.due).max() {
                let wait = due.saturating_duration_since(Instant::now());
                std::thread::sleep(wait.min(self.opts.drain));
            }
        }
        self.run_due(true, &mut out);
        match self.canaries.remove_all() {
            Ok((_, left)) => {
                for (p, why) in left {
                    out.push(GuardRecord::Warning {
                        message: format!("canary {} not removed: {why}", p.display()),
                    });
                }
            }
            Err(e) => out.push(GuardRecord::Warning {
                message: format!("canaries: {e}"),
            }),
        }
        if let Err(e) = self.cache.journal().flush() {
            out.push(GuardRecord::Warning {
                message: format!("journal: {e}"),
            });
        }
        self.count_warnings(&out);
        let summary = self.summary();
        (out, summary)
    }

    /// Plans and runs a rollback for `subject` from a journal (offline, `av-cli guard
    /// rollback`): `members` are extra processes of the convicted set. The process tree must
    /// already be stopped.
    ///
    /// # Errors
    /// State-directory errors.
    pub fn offline_rollback(
        state_dir: &Path,
        backup: BackupConfig,
        subject: ProcessKey,
        members: &[ProcessKey],
        execute: bool,
    ) -> Result<(Vec<rollback::Step>, Vec<StepResult>, usize), String> {
        let (mut cache, parsed) =
            BackupCache::open(state_dir, backup).map_err(|e| format!("state directory: {e}"))?;
        let convicted = Convicted::new(subject.into(), members.iter().map(|m| Proc::from(*m)));
        let steps = rollback::plan(&parsed.records, &convicted, &cache);
        let results = if execute {
            rollback::execute(&steps, &mut cache, subject.into(), &filetime_now)
        } else {
            Vec::new()
        };
        Ok((steps, results, parsed.bad_lines.len()))
    }

    /// Rollbacks planned but not yet run (waiting for the drain delay).
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The subjects judged `Malicious` so far.
    #[must_use]
    pub fn malicious(&self) -> Vec<ProcessKey> {
        self.malicious.iter().copied().collect()
    }

    /// Per-subject view of the decisions (for reports).
    #[must_use]
    pub fn decisions(&self) -> BTreeMap<ProcessKey, Decision> {
        self.suspicious
            .iter()
            .chain(self.malicious.iter())
            .map(|k| (*k, self.combined(k)))
            .collect()
    }
}

fn read_prefix(path: &Path) -> Option<Vec<u8>> {
    let f = open_file_no_follow(path, false).ok()?;
    let mut buf = Vec::new();
    f.file()
        .take(u64::try_from(MAX_NOTE_BYTES).unwrap_or(0))
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

fn sha256_file(path: &Path) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let f = open_file_no_follow(path, false).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut file = f.file();
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if total > av_quarantine::DEFAULT_MAX_FILE_SIZE {
            return None;
        }
        h.update(buf.get(..n)?);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_extensions_and_scope_helpers() {
        assert_eq!(claim_ext("/d/report.pdf.locked"), "pdf");
        assert_eq!(claim_ext("/d/report.pdf"), "pdf");
        assert_eq!(claim_ext("/d/archive.tar.gz"), "gz");
        assert_eq!(claim_ext("/d/README"), "");
        assert!(under("/a/b/c", "/a/b"));
        assert!(!under("/a/bc", "/a/b"));
        assert!(under("/a/b", "/a/b"));
        assert!(under("/a/b/c", "/a/b/"), "a trailing separator on the root");
        assert!(!under("/a/b/c", ""), "an empty root contains nothing");
        #[cfg(windows)]
        {
            // The forms the guard compares on Windows: lower-cased display paths.
            assert!(under(r"c:\users\ann\doc.txt", r"c:\users\ann"));
            assert!(under(r"c:\users\ann", r"c:\users\ann\"));
            assert!(!under(r"c:\users\annex\doc.txt", r"c:\users\ann"));
            assert!(!under(r"d:\users\ann\doc.txt", r"c:\users\ann"));
            assert!(under(r"\\srv\share\docs\a.txt", r"\\srv\share\docs"));
        }
        let t = filetime_now();
        assert!(t > 133_000_000_000_000_000, "after 2022: {t}");
    }

    #[test]
    fn exit_codes() {
        let mut s = GuardSummary::default();
        assert_eq!(s.exit_code(), 0);
        s.lost = 1;
        assert_eq!(s.exit_code(), 3);
        s.suspicious = 1;
        assert_eq!(s.exit_code(), 1);
        s.malicious = 1;
        assert_eq!(s.exit_code(), 2);
    }
}
