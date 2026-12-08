// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The ransomware guard: one pipeline from behaviour events to detection, opt-in response and
//! rollback (Phase 8 WP A–D, D-149). `av-cli guard` drives it with the ETW sensor (Windows) or
//! the polling development sensor (Linux). It runs only as that foreground command: the
//! service (`av-service`) does not drive it yet (D-233).
//!
//! Per event:
//!
//! 1. the behaviour engine sees it (B-0002 shadow-copy deletion, B-0005 rename burst, … — their
//!    signals join the ransom indicators in one decision per process);
//! 2. a file event of another process under a protected folder becomes an [`Activity`]: the
//!    guard opens the file itself (no links followed) for its identity and a bounded content
//!    sample, checks canaries and note patterns, takes a backup copy on first sight, and appends
//!    the activity with the process's ancestors and that content sample to the journal;
//! 3. the ransom engine counts it; when the combined decision of a process (ransom + behaviour
//!    signals) reaches `Malicious`, [`av_core::plan_response`] plans the response and the
//!    opt-in [`ResponseMode`] limits it: suspend / terminate the process tree (each process
//!    checked by PID + creation time; protected processes never), block its image's network
//!    access (WFP, opt-in), quarantine its image (never victim files, never interpreters);
//! 4. the rollback of a stopped tree runs once the sensor has delivered everything up to the stop
//!    (an event at least one second younger than the stop, or [`Guard::advance`]), never before
//!    the drain delay and at the latest after [`GuardOptions::max_drain`] (events of writes made before the
//!    stop still arrive from the sensor), from the journal and the backup cache, with the
//!    last-writer rule.
//!
//! Outside the protected folders events are counted (`out_of_scope`), not processed; the guard's
//! own process and its state directory are never counted.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use av_behavior::{
    DeviceMap, Engine, EngineConfig, Event, EventKind, Integrity, ProcessKey, RuleSet,
};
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
/// The project's one list lives in `av-core` (D-234); the service's default response uses the
/// same one.
pub use av_core::INTERPRETERS;

/// Activities kept in memory for rollback planning by default; the oldest are evicted first
/// (they stay in the journal file until it is compacted).
pub const MAX_ACTIVITIES: usize = 1_000_000;
/// Files tracked in memory by default (identity, original path, first writer); the entries
/// seen longest ago are evicted first.
pub const MAX_FILES: usize = 1_000_000;
/// Processes with results from other components kept at most (the oldest go first).
pub const MAX_EXTERNAL_SUBJECTS: usize = 4096;
/// Signals from other components kept per process at most.
pub const MAX_EXTERNAL_SIGNALS: usize = 64;
/// Image judgements kept (by SHA-256 of the image).
pub const MAX_JUDGED: usize = 4096;
/// Judgements started ahead of a response that may run at the same time.
const MAX_JUDGING: usize = 16;
/// Convicted images whose judgement is still awaited after the response (D-478).
const MAX_LATE_JUDGEMENTS: usize = 64;
/// How long after a response a missing judgement is still waited for (D-478).
pub const LATE_JUDGEMENT_WINDOW: Duration = Duration::from_secs(300);
/// Pause before a failed judgement of a convicted image is asked again (D-478).
const LATE_JUDGEMENT_RETRY: Duration = Duration::from_secs(5);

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

/// Milliseconds between an event's time (FILETIME, 100 ns since 1601) and now; 0 for an event
/// time that is not in the past.
fn early_delay_ms(event_time: u64) -> u64 {
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos() / 100).unwrap_or(u64::MAX));
    now.saturating_add(UNIX_EPOCH_FILETIME)
        .saturating_sub(event_time)
        / 10_000
}

/// Judges process images. The embedder implements it with the scanner (`av-cli`); the guard
/// never decides trust itself.
pub trait ImageJudge {
    /// The facts about `image`, or `None` when it could not be judged (unreadable, no scanner
    /// free, scan failed). "Not judged" is not "judged untrusted": the guard never caches it
    /// and never convicts at once or lets the image be block-listed because of it (D-442).
    fn judge(&self, image: &Path) -> Option<ImageFacts>;
}

/// Where the image of a convicted process is quarantined. The service passes its own store, so
/// every quarantined item is in one place (Phase 9.5 WP 0); without one the guard uses the
/// store of its backup cache.
pub trait ImageQuarantine {
    /// Quarantines `image`; the item id.
    ///
    /// # Errors
    /// Why it was not quarantined.
    fn quarantine(
        &self,
        image: &Path,
        request: &av_quarantine::QuarantineRequest,
    ) -> Result<String, String>;
}

impl ImageQuarantine for av_quarantine::Store {
    fn quarantine(
        &self,
        image: &Path,
        request: &av_quarantine::QuarantineRequest,
    ) -> Result<String, String> {
        av_quarantine::Store::quarantine(self, image, request)
            .map(|o| o.id)
            .map_err(|e| e.to_string())
    }
}

/// Trusts nothing and lists nothing (tests, or no scanner available).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoTrust;

impl ImageJudge for NoTrust {
    fn judge(&self, _image: &Path) -> Option<ImageFacts> {
        Some(ImageFacts::default())
    }
}

/// Guard configuration.
#[derive(Debug, Clone)]
pub struct GuardOptions {
    /// Protected folders (baseline backup, canaries, scope). Empty: behaviour-only mode (the
    /// behaviour rules and the response, no file scope).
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
    /// Least delay between stopping a process tree and planning its rollback.
    pub drain: Duration,
    /// Longest wait for the sensor to deliver the events up to the stop; the rollback then runs
    /// with what is known and a warning says so.
    pub max_drain: Duration,
    /// Activities kept in memory for rollback planning (the oldest are evicted first).
    pub max_activities: usize,
    /// Files tracked in memory (the entries seen longest ago are evicted first).
    pub max_files: usize,
    /// Longest wait for the image judge in a response; without an answer the image counts as
    /// untrusted (no softening) and a warning says so. Judging starts as soon as a process
    /// becomes `Suspicious`, so the answer is usually ready.
    pub judge_timeout: Duration,
    /// Convict an elevated process whose image nothing vouches for at its first destructive
    /// behaviour (shadow-copy deletion B-0002, raw disk write B-0007), without waiting for the
    /// score (Phase 13 WP 3, D-436).
    pub freeze_elevated_unknown: bool,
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
            max_drain: Duration::from_secs(120),
            max_activities: MAX_ACTIVITIES,
            max_files: MAX_FILES,
            judge_timeout: Duration::from_secs(3),
            freeze_elevated_unknown: true,
        }
    }
}

/// Behaviour rules whose first hit convicts an elevated unknown process (Phase 13 WP 3): the
/// rule ID and whether the rule's subject is the tool the actor started (`vssadmin.exe` for
/// B-0002), so the walk to the actor begins at the subject's parent.
pub const DESTRUCTIVE_RULES: &[(&str, bool)] = &[("B-0002", true), ("B-0007", false)];

/// Ancestors walked at most from a destructive rule's subject to its actor.
const MAX_ACTOR_WALK: usize = 8;

/// The signal ID of a conviction by [`DESTRUCTIVE_RULES`].
pub const ELEVATED_UNKNOWN_ID: &str = "GUARD-ELEVATED-UNKNOWN";

/// Whether `path` is a local drive path (`X:\…`) with a component shaped like an 8.3 alias:
/// a base of at most 8 characters holding `~` followed by a digit, and an extension of at most
/// 3 (`RUNNER~1`, `PROGRA~2.OLD`). Office's `~$report.docx` or `~WRD0001.tmp` are not aliases;
/// UNC and device paths are never expanded (the service would query a remote share from the
/// event thread, audit M-4).
#[cfg_attr(not(windows), allow(dead_code))]
fn has_short_component(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive = bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && bytes.get(2) == Some(&b'\\');
    drive
        && path.split('\\').skip(1).any(|c| {
            let (base, ext) = c.rsplit_once('.').unwrap_or((c, ""));
            base.len() <= 8
                && ext.len() <= 3
                && base
                    .split_once('~')
                    .is_some_and(|(_, n)| n.bytes().next().is_some_and(|d| d.is_ascii_digit()))
        })
}

/// `path` with 8.3 short components expanded (`C:\Users\RUNNER~1\…` →
/// `C:\Users\runneradmin\…`).
///
/// A file event names the file as its opener spelled it, short components included, while the
/// protected folders are kept in their canonical long form: without this a process writing
/// through a short path was out of scope, canaries included (full CI focus run 47850365692,
/// D-467). A file that no longer exists (deleted, renamed away) has its parent expanded and its
/// own name kept; a path that cannot be expanded is returned unchanged. Only local drive paths
/// with an alias-shaped component are queried ([`has_short_component`]), so other paths cost
/// nothing (audit M-2).
#[cfg(windows)]
fn long_names(path: String) -> String {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

    /// Upper bound of a long path (UTF-16 units, the NT limit).
    const MAX: u32 = 32_768;
    /// The first buffer: most paths fit, a longer one is retried at its reported size.
    const FIRST: u32 = 520;
    fn expand(p: &str) -> Option<String> {
        let wide: Vec<u16> = std::ffi::OsStr::new(p)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut len = FIRST;
        loop {
            let mut buf = vec![0u16; usize::try_from(len).ok()?];
            // SAFETY: `wide` is NUL-terminated and outlives the call; `buf` is writable for
            // exactly `len` UTF-16 units and that length is passed. The return value is the
            // length without the NUL, the required size with the NUL (at least `len`) when `buf`
            // is too small, or 0 on failure.
            let n = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), len) };
            if n == 0 {
                return None;
            }
            if n < len {
                buf.truncate(usize::try_from(n).ok()?);
                return std::ffi::OsString::from_wide(&buf).into_string().ok();
            }
            if n > MAX || len == MAX {
                return None;
            }
            len = n.min(MAX);
        }
    }
    if !has_short_component(&path) {
        return path;
    }
    if let Some(long) = expand(&path) {
        return long;
    }
    match path.rsplit_once('\\') {
        Some((parent, name)) if has_short_component(parent) => {
            expand(parent).map_or(path.clone(), |p| format!("{p}\\{name}"))
        }
        _ => path,
    }
}

#[cfg(not(windows))]
fn long_names(path: String) -> String {
    path
}

/// The signal ID of a conviction at the first canary write (Phase 13 WP 4).
pub const CANARY_WRITER_ID: &str = "GUARD-CANARY-WRITER";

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
        /// SHA-256 (lowercase hex) of the image, read through the process when it was judged;
        /// the service blocks this content from running again (Phase 13 WP 2).
        image_sha256: Option<String>,
        /// The decision.
        decision: Decision,
        /// Facts used by the policy.
        facts: ResponseFacts,
        /// Whether `facts` come from a completed judgement of the image. `false` (judge busy,
        /// late or failed, image unreadable): the image must not be block-listed (D-442).
        image_judged: bool,
        /// Planned response.
        planned: ResponsePlan,
        /// Response allowed by the mode.
        taken: ResponseTaken,
        /// Each action.
        actions: Vec<ActionResult>,
    },
    /// Another component (memory scanner, static scan, AMSI) reported about a process.
    External {
        /// The process.
        subject: ProcessKey,
        /// Ids of the signals reported.
        ids: Vec<String>,
        /// The report is a memory-scanner finding (no response softening for the process).
        memory_finding: bool,
        /// The combined decision after it.
        decision: Decision,
    },
    /// A rollback finished.
    Rollback {
        /// Convicted subject.
        subject: ProcessKey,
        /// Each step.
        steps: Vec<StepResult>,
    },
    /// Times of the early path of the elevated-unknown rule (D-458; a diagnostic, no decision):
    /// how late an early process start arrived and how long the image judgement took.
    Timing {
        /// The elevated process the times belong to.
        subject: ProcessKey,
        /// The times, in milliseconds.
        message: String,
    },
    /// The judgement of a convicted image that the response did not have (judge busy, late or
    /// failed) arrived afterwards (D-478); the embedder decides on the block list with it.
    LateJudgement {
        /// The convicted subject of that response.
        subject: ProcessKey,
        /// Its image.
        image: String,
        /// SHA-256 (lowercase hex) of the image, as in the response.
        image_sha256: String,
        /// The judgement.
        facts: ImageFacts,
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
    /// Activities evicted from memory, oldest first (the journal still has them until it is
    /// compacted; a rollback cannot use them).
    pub activities_dropped: u64,
    /// File entries evicted from memory (seen longest ago first).
    pub files_evicted: u64,
    /// Journal compactions while running.
    pub journal_compactions: u64,
    /// Warnings emitted.
    pub warnings: u64,
    /// Backup cache counters.
    pub backup: BackupStats,
    /// Ransom engine counters.
    pub ransom: RansomMetrics,
}

impl GuardSummary {
    /// 2 Malicious, 1 Suspicious, 3 incomplete (lost events, evictions, failed or refused
    /// backups or rollback steps, warnings), else 0.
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
            || self.backup.skipped_quota > 0
            || self.backup.journal_failed > 0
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
    /// When the guard last saw the file (the guard's own counter): eviction order.
    seen: u64,
}

/// What other components reported about one process.
#[derive(Debug, Clone, Default)]
struct External {
    signals: Vec<Signal>,
    memory_finding: bool,
}

/// A convicted image that the response could not judge in time (D-478). Only images that
/// would have been block-listed with an untrusted judgement are kept: not an interpreter, not
/// protected.
struct LateJudgement {
    subject: ProcessKey,
    image: PathBuf,
    sha: [u8; 32],
    since: Instant,
    next_try: Instant,
}

#[derive(Debug, Clone)]
struct Pending {
    subject: ProcessKey,
    members: Vec<ProcessKey>,
    /// Not before (the drain delay).
    due: Instant,
    /// FILETIME of the stop: the sensor must have delivered events up to here.
    stopped_at: u64,
    /// At the latest.
    deadline: Instant,
    /// Processes of the tree that were still running and could not be stopped (protected,
    /// stop refused or not allowed): the rollback waits until every one has exited, however
    /// long that takes (re-checked at most once per [`BLOCKER_RECHECK`]).
    blockers: Vec<ProcessKey>,
    /// When the blockers were last checked.
    checked: Instant,
    /// A warning that the deferral outlasted `max_drain` was emitted.
    long_warned: bool,
    /// The stop the response was allowed to take; applied to processes the tree starts while
    /// the rollback is deferred.
    stop: StopAction,
}

/// The offline rollback command for `subject` and its tree `members`.
fn rollback_command(state_dir: &Path, subject: ProcessKey, members: &[ProcessKey]) -> String {
    let mut cmd = format!(
        "av-cli guard rollback --state \"{}\" --process {}:{}",
        av_fs::display_path(state_dir),
        subject.pid,
        subject.start_time
    );
    for m in members.iter().filter(|m| **m != subject) {
        cmd.push_str(&format!(" --member {}:{}", m.pid, m.start_time));
    }
    cmd.push_str(" --execute");
    cmd
}

/// What happened to a process the tree started while its rollback was deferred.
enum Late {
    /// Not running, stopped or already gone.
    Stopped,
    /// Running and not stopped; its exit can be observed.
    Blocker,
    /// Running and its exit cannot be observed.
    Unverifiable,
}

/// Applies the response's allowed `stop` to `key` (name protection never applies: it belongs
/// to the convicted tree). Returns the outcome and a description.
fn late_stop(key: ProcessKey, stop: StopAction, ancestors: &[u32]) -> (Late, String) {
    let facts = match process::inspect(key, ancestors) {
        Err(e) => return (Late::Stopped, format!("not running ({e})")),
        Ok(f) => f,
    };
    let held = if facts.observable {
        Late::Blocker
    } else {
        Late::Unverifiable
    };
    if let Some(why) = facts.protection(false) {
        return (held, format!("not touched: {why}"));
    }
    if stop < StopAction::Suspend {
        return (held, "running; stopping is not allowed".to_owned());
    }
    if let Some(why) = &facts.stop_refused {
        return (held, stop_refused_alarm(key, why));
    }
    match process::suspend(key) {
        Ok(process::Acted::AlreadyGone(why)) => (Late::Stopped, why),
        Err(e) => (held, format!("suspend failed: {e}")),
        Ok(process::Acted::Done) if facts.suspend_only.is_some() => (
            Late::Stopped,
            format!("suspended ({})", facts.suspend_only.unwrap_or_default()),
        ),
        Ok(process::Acted::Done) if stop == StopAction::Terminate => {
            match process::terminate(key) {
                Ok(_) => (Late::Stopped, "suspended and terminated".to_owned()),
                Err(e) => (Late::Stopped, format!("suspended; terminate failed: {e}")),
            }
        }
        Ok(process::Acted::Done) => (Late::Stopped, "suspended".to_owned()),
    }
}

/// The alarm text for a process of a convicted tree that refuses to be stopped (D-224): the
/// operating system does not protect it, it denied the stop rights itself.
fn stop_refused_alarm(key: ProcessKey, why: &str) -> String {
    format!(
        "ALARM: process {}:{} of a convicted tree refuses to be stopped and is NOT protected \
         by the operating system ({why}); it keeps running — run the guard as an elevated \
         administrator (SeDebugPrivilege) or stop it by hand",
        key.pid, key.start_time
    )
}

/// `PID:START` of each key, as `av-cli guard rollback` takes them.
fn keys_text(keys: &[ProcessKey]) -> String {
    keys.iter()
        .map(|k| format!("{}:{}", k.pid, k.start_time))
        .collect::<Vec<_>>()
        .join(", ")
}

/// How often the blockers of a deferred rollback are checked again.
const BLOCKER_RECHECK: Duration = Duration::from_secs(1);

/// The sensor has delivered everything up to a stop once it delivered an event this much younger
/// (FILETIME ticks, one second: events from one moment can carry slightly different stamps).
const WATERMARK_MARGIN: u64 = 10_000_000;

/// The service builds and owns the guard on one thread (Phase 9.5 WP 0): the guard itself is
/// not `Send` on Windows (`NetworkBlock` holds raw WFP handles), so everything needed to build
/// it on that thread must be. Checked at compile time, also by the Windows type-check.
const _: () = {
    const fn sendable<T: Send>() {}
    sendable::<GuardOptions>();
    sendable::<RuleSet>();
    sendable::<DeviceMap>();
    sendable::<Box<dyn ImageJudge + Send + Sync>>();
};

/// The guard. See the module documentation.
pub struct Guard {
    opts: GuardOptions,
    devices: DeviceMap,
    behavior: Engine,
    /// Sees only early process starts ([`Guard::on_early_start`], D-456): the rules and the
    /// process tree for a conviction before the ordered events arrive.
    early: Engine,
    ransom: RansomEngine,
    cache: BackupCache,
    canaries: CanarySet,
    activities: VecDeque<Record>,
    files: HashMap<FileIdentity, FileInfo>,
    by_path: HashMap<String, FileIdentity>,
    /// Counter for [`FileInfo::seen`].
    file_clock: u64,
    /// Results from other components per process ([`Guard::external`]), oldest first.
    external: VecDeque<(ProcessKey, External)>,
    responded: BTreeSet<ProcessKey>,
    /// The convicted set of every response so far: one incident is often split over several
    /// convictions, and no convicted process is ever "someone else" to a rollback's
    /// last-writer rule.
    convicted: Vec<Convicted>,
    /// When each file was last handled by a completed rollback step (this run and earlier
    /// runs in the journal): one incident never restores a file twice.
    rolled_back: BTreeMap<FileIdentity, u64>,
    suspicious: BTreeSet<ProcessKey>,
    malicious: BTreeSet<ProcessKey>,
    pending: Vec<Pending>,
    /// Newest event time delivered by the sensor (FILETIME ticks).
    sensor_time: u64,
    netblock: Option<NetworkBlock>,
    trust: Arc<dyn ImageJudge + Send + Sync>,
    /// Image judgements by SHA-256 of the image, oldest first.
    judged: VecDeque<([u8; 32], ImageFacts)>,
    /// Judgements running on their own threads (started when a process became `Suspicious`,
    /// or by a response that stopped waiting for them).
    judging: HashMap<[u8; 32], mpsc::Receiver<Option<ImageFacts>>>,
    /// When each judgement was requested (for [`GuardRecord::Timing`]; bounded by `MAX_JUDGED`).
    judge_requested: HashMap<[u8; 32], Instant>,
    /// Convicted images whose judgement is still awaited (D-478).
    late_judgements: Vec<LateJudgement>,
    /// How long after its own time the early start being processed arrived.
    early_delay_ms: Option<u64>,
    /// Image paths already pre-judged at process start, with the size and modification time
    /// they had then, oldest first (D-448, audit M-4): a further start of the same unchanged
    /// file is neither hashed again nor judged. Only the pre-judgement uses it; responses
    /// always hash the live image.
    prejudged: VecDeque<(PathBuf, u64, Option<SystemTime>)>,
    /// The embedder's quarantine store ([`Guard::with_quarantine`]).
    quarantine: Option<Box<dyn ImageQuarantine + Send>>,
    /// Why `SeDebugPrivilege` could not be enabled, if so (said with a refused stop).
    debug_privilege: Option<String>,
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
        trust: Box<dyn ImageJudge + Send + Sync>,
    ) -> Result<(Self, Vec<GuardRecord>), String> {
        Self::start_reporting(opts, rules, devices, trust, &mut || {})
    }

    /// [`Guard::start`] that calls `progress` while the baseline copies files (every 256
    /// files), so an embedder that supervises its components sees the start making progress
    /// (Phase 9.5 WP A).
    ///
    /// # Errors
    /// As [`Guard::start`].
    pub fn start_reporting(
        opts: GuardOptions,
        rules: RuleSet,
        devices: DeviceMap,
        trust: Box<dyn ImageJudge + Send + Sync>,
        progress: &mut dyn FnMut(),
    ) -> Result<(Self, Vec<GuardRecord>), String> {
        // No protected folder is the behaviour-only mode (Phase 9.5 WP 0): the behaviour rules
        // and the response run, no file is in scope (no baseline, journal activity or rollback).
        if opts.protect.is_empty() && opts.canaries {
            return Err("canary files need a protected folder".to_owned());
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
        let early = Engine::new(rules.clone(), EngineConfig::default(), devices.clone())
            .map_err(|e| e.to_string())?;
        let behavior = Engine::new(rules, EngineConfig::default(), devices.clone())
            .map_err(|e| e.to_string())?;
        let netblock = if opts.block_network {
            Some(NetworkBlock::open()?)
        } else {
            None
        };
        // A stop must also reach a process that denies the stop rights in its own DACL
        // (D-224). Only asked for when the user allowed stopping; without it (not elevated)
        // such a refusal is reported as an alarm when it happens.
        let debug_privilege = if opts.mode.allow_suspend || opts.mode.allow_terminate {
            process::enable_debug_privilege().err()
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
            early,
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
            file_clock: 0,
            external: VecDeque::new(),
            responded: BTreeSet::new(),
            convicted: Vec::new(),
            rolled_back: rollback::rolled_back(&parsed.records),
            suspicious: BTreeSet::new(),
            malicious: BTreeSet::new(),
            pending: Vec::new(),
            sensor_time: 0,
            netblock,
            trust: Arc::from(trust),
            judged: VecDeque::new(),
            judging: HashMap::new(),
            prejudged: VecDeque::new(),
            judge_requested: HashMap::new(),
            late_judgements: Vec::new(),
            early_delay_ms: None,
            quarantine: None,
            debug_privilege,
            own_pid: std::process::id(),
            ancestors: process::ancestors_of_self(),
            policy,
            summary: GuardSummary::default(),
        };
        // The newest activities of the journal, within the memory cap.
        let excess = guard
            .activities
            .len()
            .saturating_sub(guard.opts.max_activities);
        guard.activities.drain(..excess);
        guard.summary.activities_dropped = u64::try_from(excess).unwrap_or(u64::MAX);
        let mut records = Vec::new();
        if parsed.dropped_activities > 0 {
            records.push(GuardRecord::Warning {
                message: format!(
                    "the journal grew beyond its limit: the {} oldest activity records were \
                     dropped; files changed only in them cannot be rolled back",
                    parsed.dropped_activities
                ),
            });
        }
        if let Some(e) = &parsed.compact_error {
            records.push(GuardRecord::Warning {
                message: format!("the journal is larger than its limit and was not compacted: {e}"),
            });
        }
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
            for (n, path) in files.into_iter().enumerate() {
                if n % 256 == 0 {
                    progress();
                }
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
                        seen: 0,
                    },
                );
            }
            guard.evict_files();
        }
        // Canaries an earlier run left behind (crash, kill) go first, whether or not this run
        // plants its own.
        match CanarySet::reconcile(&guard.opts.state_dir) {
            Ok((removed, left)) => {
                if removed > 0 {
                    records.push(GuardRecord::Warning {
                        message: format!(
                            "{removed} canary file(s) left behind by an earlier run were removed"
                        ),
                    });
                }
                for (p, why) in left {
                    records.push(GuardRecord::Warning {
                        message: format!(
                            "canary {} of an earlier run not removed: {why}",
                            p.display()
                        ),
                    });
                }
            }
            Err(e) => records.push(GuardRecord::Warning {
                message: format!("canary list of an earlier run: {e}"),
            }),
        }
        if guard.opts.canaries {
            guard.canaries =
                CanarySet::plant(&guard.opts.protect).map_err(|e| format!("canaries: {e}"))?;
            if let Err(e) = guard.canaries.save(&guard.opts.state_dir) {
                let _ = guard.canaries.remove_all();
                return Err(format!("canary list: {e}"));
            }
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

    /// The judgement of an image already known, or ready from a thread that ran it.
    fn cached_judgement(&mut self, sha: [u8; 32]) -> Option<ImageFacts> {
        if let Some(rx) = self.judging.get(&sha) {
            match rx.try_recv() {
                Ok(Some(facts)) => {
                    self.judging.remove(&sha);
                    self.remember_judgement(sha, facts);
                }
                // A judgement that failed is not kept: the next one asks again.
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.judging.remove(&sha);
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        self.judged.iter().find(|(k, _)| *k == sha).map(|(_, f)| *f)
    }

    fn remember_judgement(&mut self, sha: [u8; 32], facts: ImageFacts) {
        if self.judged.iter().any(|(k, _)| *k == sha) {
            return;
        }
        if self.judged.len() >= MAX_JUDGED {
            self.judged.pop_front();
        }
        self.judged.push_back((sha, facts));
    }

    /// Starts judging `image` (content `sha`) on its own thread, unless known or running.
    fn start_judging(&mut self, image: &Path, sha: [u8; 32]) {
        if self.cached_judgement(sha).is_some() || self.judging.contains_key(&sha) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let judge = Arc::clone(&self.trust);
        let image = image.to_path_buf();
        let started = std::thread::Builder::new()
            .name("openav-judge".to_owned())
            .spawn(move || {
                let _ = tx.send(judge.judge(&image));
            });
        if started.is_ok() {
            self.judging.insert(sha, rx);
            if self.judge_requested.len() >= MAX_JUDGED {
                self.judge_requested.clear();
            }
            self.judge_requested.insert(sha, Instant::now());
        }
    }

    /// The judgement for a response: known, or waited for at most
    /// [`GuardOptions::judge_timeout`]. `None` when there is no completed judgement (timeout
    /// or failure): a warning says so, nothing is cached (a late judgement goes on and is kept
    /// when it arrives), and the callers neither convict at once nor report the image as
    /// judged (D-442).
    fn judge_image(
        &mut self,
        image: &Path,
        sha: [u8; 32],
        out: &mut Vec<GuardRecord>,
    ) -> Option<ImageFacts> {
        if let Some(f) = self.cached_judgement(sha) {
            return Some(f);
        }
        self.start_judging(image, sha);
        let answer = self
            .judging
            .get(&sha)
            .map(|rx| rx.recv_timeout(self.opts.judge_timeout));
        match answer {
            Some(Ok(Some(facts))) => {
                self.judging.remove(&sha);
                self.remember_judgement(sha, facts);
                Some(facts)
            }
            Some(Err(mpsc::RecvTimeoutError::Timeout)) => {
                out.push(GuardRecord::Warning {
                    message: format!(
                        "the image judge did not answer within {:?}: {} is not judged",
                        self.opts.judge_timeout,
                        image.display()
                    ),
                });
                None
            }
            Some(Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected)) | None => {
                self.judging.remove(&sha);
                out.push(GuardRecord::Warning {
                    message: format!("the image judge failed: {} is not judged", image.display()),
                });
                None
            }
        }
    }

    /// Quarantines the images of convicted processes in `store` (the service's) instead of the
    /// backup cache's store.
    #[must_use]
    pub fn with_quarantine(mut self, store: Box<dyn ImageQuarantine + Send>) -> Self {
        self.quarantine = Some(store);
        self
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
            long_names(self.devices.to_dos(raw))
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
        // Only ordered events move the watermark: `Lost` notices are stamped with the time
        // they are emitted, ahead of records still held back for reordering.
        if !matches!(ev.kind, EventKind::Lost { .. }) {
            self.sensor_time = self.sensor_time.max(ev.time);
        }
        if let EventKind::Lost { .. } = ev.kind {
            self.summary.lost = self.summary.lost.saturating_add(1);
        }
        let alerts = self.behavior.process(ev);
        self.ransom.apply_event(ev);
        if matches!(ev.kind, EventKind::ProcessStart { .. }) {
            let _ = self.prejudge_elevated(ev.process, false);
        }
        let mut subjects: Vec<ProcessKey> = Vec::new();
        // Processes convicted at once, with the reasons added to their decision.
        let mut actors: Vec<(ProcessKey, [String; 2])> = Vec::new();
        for a in alerts {
            out.push(GuardRecord::Behavior {
                rule_id: a.rule_id.clone(),
                subject: a.subject,
                image: a.subject_image.clone(),
                verdict: a.decision.verdict,
            });
            subjects.push(a.subject);
            if let Some(actor) = self.elevated_unknown_actor(&a.rule_id, a.subject, false, &mut out)
            {
                actors.push((actor, [ELEVATED_UNKNOWN_ID.to_owned(), a.rule_id.clone()]));
            }
        }
        if let Some((activity, state)) = self.activity(ev) {
            self.summary.activities = self.summary.activities.saturating_add(1);
            let rec = self.record_of(&activity, state);
            if let Err(e) = self.cache.journal().append(&rec) {
                out.push(GuardRecord::Warning {
                    message: format!("journal: {e}"),
                });
            }
            match self.cache.journal().compact_if_large() {
                Ok(true) => {
                    self.summary.journal_compactions =
                        self.summary.journal_compactions.saturating_add(1);
                }
                Ok(false) => {}
                Err(e) => out.push(GuardRecord::Warning {
                    message: format!("journal compaction: {e}"),
                }),
            }
            // The oldest activity makes room: a recent conviction must find its writes.
            self.activities.push_back(rec);
            while self.activities.len() > self.opts.max_activities {
                self.activities.pop_front();
                self.summary.activities_dropped = self.summary.activities_dropped.saturating_add(1);
            }
            for alert in self.ransom.observe(&activity) {
                self.summary.indicators = self.summary.indicators.saturating_add(1);
                // Only the writer's own indicator: a family indicator names the family head,
                // which need not have written the canary (audit M-7); it stays at its score.
                if alert.signal.id == crate::detect::CANARY_ID
                    && !alert.family
                    && self.canary_writer_convicted(alert.subject, &mut out)
                {
                    actors.push((
                        alert.subject,
                        [CANARY_WRITER_ID.to_owned(), alert.signal.id.clone()],
                    ));
                }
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
        // Immediate convictions first (Phase 13 WP 3, WP 4): the response must not wait for the
        // score of the next indicators.
        for (actor, reasons) in actors {
            self.freeze_actor(actor, reasons, &mut out);
        }
        for s in subjects {
            self.check(s, &mut out);
        }
        self.run_due(false, &mut out);
        self.count_warnings(&out);
        out
    }

    /// Processes an early copy of a process start: an event the sensor delivers ahead of its
    /// ordered stream ([`av_behavior::EventSource::Early`], D-456), which reaches
    /// [`Self::on_event`] only after the sensor's reorder holdback (3 s for ETW). Only the
    /// elevated-unknown rule acts on it: the image of an elevated process is judged from here
    /// on, and a destructive tool it starts (a [`DESTRUCTIVE_RULES`] hit on the start itself)
    /// convicts it now, under the same conditions as in the ordered path (D-436, D-442). The
    /// event changes nothing else: no score, no record of the behaviour, no sensor time; the
    /// ordered event still does all of that, and a process convicted here is not convicted
    /// again. Events that are not process starts are ignored.
    pub fn on_early_start(&mut self, ev: &Event) -> Vec<GuardRecord> {
        let mut out = Vec::new();
        if !self.opts.freeze_elevated_unknown || !matches!(ev.kind, EventKind::ProcessStart { .. })
        {
            return out;
        }
        let alerts = self.early.process(ev);
        self.early_delay_ms = Some(early_delay_ms(ev.time));
        if self.prejudge_elevated(ev.process, true) {
            out.push(GuardRecord::Timing {
                subject: ev.process,
                message: format!(
                    "early start arrived {} ms after its event time; image judgement requested",
                    early_delay_ms(ev.time)
                ),
            });
        }
        for a in alerts {
            if let Some(actor) = self.elevated_unknown_actor(&a.rule_id, a.subject, true, &mut out)
            {
                self.freeze_actor(
                    actor,
                    [ELEVATED_UNKNOWN_ID.to_owned(), a.rule_id.clone()],
                    &mut out,
                );
            }
        }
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
        if let Some(e) = self.external_of(subject) {
            signals.extend(e.signals.iter().cloned());
        }
        decide(&signals, &self.policy)
    }

    fn external_of(&self, subject: &ProcessKey) -> Option<&External> {
        self.external
            .iter()
            .find(|(k, _)| k == subject)
            .map(|(_, e)| e)
    }

    /// Results about `subject` from another component (the memory scanner, a static scan of
    /// its image, AMSI; Phase 9.5 WP 0). The signals join the process's ransom and behaviour
    /// signals in its decision (repeats of a (source, id) pair are kept once); a
    /// `memory_finding` cancels the response softening for a trusted image. A decision that
    /// becomes `Malicious` is answered like any other. Results that arrive after the process
    /// was answered count for the decision and the record, not for a second response.
    pub fn external(
        &mut self,
        subject: ProcessKey,
        signals: Vec<Signal>,
        memory_finding: bool,
    ) -> Vec<GuardRecord> {
        let mut out = Vec::new();
        if subject == ProcessKey::NONE {
            return out;
        }
        let ids: Vec<String> = signals.iter().map(|s| s.id.clone()).collect();
        let at = match self.external.iter().position(|(k, _)| *k == subject) {
            Some(i) => i,
            None => {
                if self.external.len() >= MAX_EXTERNAL_SUBJECTS {
                    self.external.pop_front();
                }
                self.external.push_back((subject, External::default()));
                self.external.len().saturating_sub(1)
            }
        };
        if let Some((_, e)) = self.external.get_mut(at) {
            e.memory_finding |= memory_finding;
            for s in signals {
                let known = e
                    .signals
                    .iter()
                    .any(|k| k.source == s.source && k.id == s.id);
                if !known && e.signals.len() < MAX_EXTERNAL_SIGNALS {
                    e.signals.push(s);
                }
            }
        }
        out.push(GuardRecord::External {
            subject,
            ids,
            memory_finding,
            decision: self.combined(&subject),
        });
        self.check(subject, &mut out);
        self.run_due(false, &mut out);
        self.count_warnings(&out);
        out
    }

    fn record_of(&self, a: &Activity, state: Option<ContentState>) -> Record {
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
            state,
        }
    }

    /// The activity of a file event in scope, with the content sample taken through the
    /// guard's own handle (the journal keeps it: the rollback's last-writer rule needs it).
    #[allow(clippy::too_many_lines)]
    fn activity(&mut self, ev: &Event) -> Option<(Activity, Option<ContentState>)> {
        // Our own file events go before any name translation: expanding a short name opens its
        // directories, which are file events of this process again; translated first, they fed
        // back into the guard without end (focus run 47854451018 never finished, D-469).
        if ev.process.pid == self.own_pid {
            return None;
        }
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
        if !self.files.contains_key(&file) {
            self.evict_files();
        }
        self.file_clock = self.file_clock.saturating_add(1);
        let seen = self.file_clock;
        let info = self.files.entry(file).or_insert_with(|| FileInfo {
            path: from.clone().unwrap_or_else(|| path.clone()),
            before: None,
            first: None,
            evidence_for: BTreeSet::new(),
            sampled: None,
            seen,
        });
        info.seen = seen;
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
        // Backup on first sight (best effort; the baseline is the reliable copy). The copy is
        // taken after the event that changed the file: a late copy, which never pushes a
        // baseline copy out of the cache (D-227). Failures are counted in the cache's stats.
        if op != FileOp::Delete && pre_existing && !self.cache.has(&file) && opened.is_some() {
            let _ = self
                .cache
                .capture_late(Path::new(&path), file, after, filetime_now);
        }
        Some((
            Activity {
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
            },
            after,
        ))
    }

    /// Keeps the file table within [`GuardOptions::max_files`]: when it is full, the tenth seen
    /// longest ago is evicted (with its path entries). An evicted file loses its baseline state
    /// and first writer: later content evidence for it is weaker, its backup copies stay.
    fn evict_files(&mut self) {
        let cap = self.opts.max_files.max(1);
        if self.files.len() < cap && self.by_path.len() < cap.saturating_mul(2) {
            return;
        }
        let mut order: Vec<(u64, FileIdentity)> =
            self.files.iter().map(|(id, f)| (f.seen, *id)).collect();
        let keep = cap
            .saturating_sub((cap / 10).saturating_add(1))
            .min(order.len());
        let cut = order.len().saturating_sub(keep);
        if cut > 0 && cut < order.len() {
            order.select_nth_unstable(cut);
        }
        for (_, id) in order.iter().take(cut) {
            self.files.remove(id);
        }
        self.summary.files_evicted = self
            .summary
            .files_evicted
            .saturating_add(u64::try_from(cut).unwrap_or(u64::MAX));
        let files = &self.files;
        self.by_path.retain(|_, id| files.contains_key(id));
        // Paths of files still tracked can outnumber them (hard links, renames without the
        // old name): drop the excess, which only costs an identity lookup through the file.
        let path_cap = cap.saturating_mul(2);
        if self.by_path.len() >= path_cap {
            let excess = self.by_path.len().saturating_sub(cap);
            let gone: Vec<String> = self.by_path.keys().take(excess).cloned().collect();
            for k in gone {
                self.by_path.remove(&k);
            }
        }
    }

    /// The process behind a destructive behaviour (see [`DESTRUCTIVE_RULES`]) when it runs
    /// elevated (high or system integrity) and nothing vouches for its image: the walk from the
    /// rule's subject (or the parent of the tool it started) passes script hosts and
    /// interpreters (`cmd.exe` between the program and `vssadmin.exe`) and stops at the first
    /// other process. A trusted, unelevated or unknown process there ends the walk without an
    /// actor: the score decides as before. `early` walks the tree of the early process starts
    /// ([`Self::on_early_start`]) instead of the ordered one.
    fn elevated_unknown_actor(
        &mut self,
        rule_id: &str,
        subject: ProcessKey,
        early: bool,
        out: &mut Vec<GuardRecord>,
    ) -> Option<ProcessKey> {
        if !self.opts.freeze_elevated_unknown {
            return None;
        }
        let &(_, tool) = DESTRUCTIVE_RULES.iter().find(|(id, _)| *id == rule_id)?;
        let tree = if early {
            self.early.tree()
        } else {
            self.ransom.tree()
        };
        let mut chain = vec![subject];
        chain.extend(tree.ancestors(&subject));
        let mut actor = None;
        for key in chain
            .into_iter()
            .skip(usize::from(tool))
            .take(MAX_ACTOR_WALK)
        {
            let node = tree.get(&key)?;
            if node.placeholder {
                return None;
            }
            if av_core::is_interpreter(node.image.as_deref()?) {
                continue;
            }
            if !matches!(node.integrity, Some(Integrity::High | Integrity::System)) {
                return None;
            }
            actor = Some(key);
            break;
        }
        let actor = actor?;
        if self.responded.contains(&actor) {
            return None;
        }
        // An exited actor has no image: untrusted, and its tree is still stopped.
        let Ok(inspected) = process::inspect(actor, &self.ancestors) else {
            return Some(actor);
        };
        // The live image, read through the process. A running actor whose image cannot be
        // observed, read or judged (judge busy, late or failed) is not convicted here: the
        // score decides (D-442).
        let image = inspected.image?;
        let sha = sha256_file(&image)?;
        let waiting = Instant::now();
        let judged = self.judge_image(&image, sha, out);
        if early {
            out.push(GuardRecord::Timing {
                subject: actor,
                message: format!(
                    "early {rule_id} start of {}:{} arrived {} ms after its event time; image \
                     judgement {} after waiting {} ms, requested {} ms ago",
                    subject.pid,
                    subject.start_time,
                    self.early_delay_ms.unwrap_or(0),
                    match judged {
                        Some(f) if f.trusted => "trusted",
                        Some(_) => "untrusted",
                        None => "not complete",
                    },
                    waiting.elapsed().as_millis(),
                    self.judge_requested
                        .get(&sha)
                        .map_or(0, |t| t.elapsed().as_millis()),
                ),
            });
        }
        (!judged?.trusted).then_some(actor)
    }

    /// Starts judging the image of an elevated process when it starts (Phase 13 WP 3, D-448):
    /// at its first destructive step [`Self::elevated_unknown_actor`] then finds the judgement
    /// done or under way instead of starting it there and waiting up to
    /// [`GuardOptions::judge_timeout`] while the program goes on. Interpreters are skipped (the
    /// walk passes them); judgements are cached by content, so each image is scanned once.
    /// `early`: the process is known from an early start ([`Self::on_early_start`]).
    /// Returns whether a judgement was requested by this call.
    fn prejudge_elevated(&mut self, key: ProcessKey, early: bool) -> bool {
        if !self.opts.freeze_elevated_unknown || self.judging.len() >= MAX_JUDGING {
            return false;
        }
        let tree = if early {
            self.early.tree()
        } else {
            self.ransom.tree()
        };
        let Some(node) = tree.get(&key) else {
            return false;
        };
        if node.placeholder
            || !matches!(node.integrity, Some(Integrity::High | Integrity::System))
            || node.image.as_deref().is_none_or(av_core::is_interpreter)
        {
            return false;
        }
        let Some(image) = process::inspect(key, &self.ancestors)
            .ok()
            .and_then(|facts| facts.image)
        else {
            return false;
        };
        // A process start of an image already seen unchanged costs one metadata query on the
        // event thread, not a hash of the whole file.
        let Ok(meta) = std::fs::metadata(&image) else {
            return false;
        };
        let seen = (image.clone(), meta.len(), meta.modified().ok());
        if self.prejudged.contains(&seen) {
            return false;
        }
        if self.prejudged.len() >= MAX_JUDGED {
            self.prejudged.pop_front();
        }
        self.prejudged.push_back(seen);
        let Some(sha) = sha256_file(&image) else {
            return false;
        };
        let before = self.judging.len();
        self.start_judging(&image, sha);
        self.judging.len() > before
    }

    /// Whether the writer of a canary file is convicted at once (Phase 13 WP 4): every writer
    /// but a trusted program that is not a script host or interpreter (Explorer deleting a
    /// folder, a signed backup or sync tool). A script host is convicted: the script it runs is
    /// the culprit, and the response policy stops the process without touching its image.
    fn canary_writer_convicted(&mut self, subject: ProcessKey, out: &mut Vec<GuardRecord>) -> bool {
        if subject == ProcessKey::NONE || self.responded.contains(&subject) {
            return false;
        }
        let Ok(inspected) = process::inspect(subject, &self.ancestors) else {
            // Gone: untrusted, and its tree is still stopped.
            return true;
        };
        // A running subject that cannot be observed (PID 0/4, the guard's own ancestors, no
        // creation time) or whose image cannot be read: the score decides (D-442).
        let Some(image) = inspected.image else {
            return false;
        };
        if av_core::is_interpreter(&image.to_string_lossy()) {
            return true;
        }
        let Some(sha) = sha256_file(&image) else {
            return false;
        };
        // Only a completed judgement convicts: a busy, late or failed judge leaves the score.
        self.judge_image(&image, sha, out)
            .is_some_and(|judged| !judged.trusted)
    }

    /// Convicts `actor` at once (an elevated unknown process at a destructive step, see
    /// [`Self::elevated_unknown_actor`], or a canary writer): its decision gains `reasons` (the
    /// guard's ID and the rule or indicator) and its tree gets the Malicious response; the
    /// `Response` record's decision shows them.
    fn freeze_actor(
        &mut self,
        actor: ProcessKey,
        reasons: [String; 2],
        out: &mut Vec<GuardRecord>,
    ) {
        if self.responded.contains(&actor) {
            return;
        }
        let mut d = self.combined(&actor);
        d.verdict = Verdict::Malicious;
        d.score = d.score.max(self.policy.malicious_threshold);
        d.reasons.extend(reasons);
        d.reasons.sort();
        d.reasons.dedup();
        self.convict(actor, d, out);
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
                    // A response may follow: its image judgement starts now.
                    if let Ok(facts) = process::inspect(subject, &self.ancestors)
                        && let Some(image) = facts.image
                        && let Some(sha) = sha256_file(&image)
                        && self.judging.len() < MAX_JUDGING
                    {
                        self.start_judging(&image, sha);
                    }
                }
            }
            Verdict::Malicious => self.convict(subject, d, out),
            Verdict::Clean => {}
        }
    }

    /// A `Malicious` decision for `subject`: counted, and answered once with its own response.
    /// A member of an earlier response's tree still gets its own response — that response may
    /// have been softened, refused or unable to stop it, and its image may differ; files an
    /// earlier rollback already handled are not planned again (rollback::plan).
    fn convict(&mut self, subject: ProcessKey, d: Decision, out: &mut Vec<GuardRecord>) {
        if self.malicious.insert(subject) {
            self.summary.malicious = self.summary.malicious.saturating_add(1);
        }
        if self.responded.insert(subject) {
            self.respond(subject, d, out);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn respond(&mut self, subject: ProcessKey, decision: Decision, out: &mut Vec<GuardRecord>) {
        self.summary.responses = self.summary.responses.saturating_add(1);
        let mut actions = Vec::new();
        // The subject's image and protection (a subject that is not running any more has
        // neither; its tree is still walked below: a dropper often exits after starting its
        // worker).
        let inspected = process::inspect(subject, &self.ancestors).ok();
        let image = inspected.as_ref().and_then(|f| f.image.clone());
        let subject_by_name = self.subject_name_protection(subject, image.as_deref());
        let protected = inspected.and_then(|f| f.protection(subject_by_name).map(str::to_owned));
        let interpreter = image
            .as_ref()
            .is_some_and(|p| av_core::is_interpreter(&p.to_string_lossy()));
        let image_sha = image.as_ref().and_then(|p| sha256_file(p));
        let judgement = match (&image, image_sha) {
            (Some(p), Some(sha)) => self.judge_image(p, sha, out),
            // An image that cannot be read (for its hash) cannot be judged either:
            // `image_known` below says why.
            _ => None,
        };
        // Without a completed judgement the response treats the image as untrusted (the score
        // convicted the process already); `image_judged` tells the embedder it was not judged.
        let judged = judgement.unwrap_or_default();
        let facts = ResponseFacts {
            trusted_image: judged.trusted,
            interpreter,
            // A memory-scanner finding reported through `external` (none when the guard runs
            // as a foreground command without the service's memory feed).
            memory_finding: self.external_of(&subject).is_some_and(|e| e.memory_finding),
            listed_signer: judged.listed_signer,
            hash_mismatch: judged.hash_mismatch,
            protected,
            image_known: image_sha.is_some(),
        };
        if let (None, false, None, Some(p), Some(sha)) = (
            judgement,
            interpreter,
            facts.protected.as_ref(),
            &image,
            image_sha,
        ) {
            self.await_late_judgement(subject, p, sha, out);
        }
        let planned = plan_response(Verdict::Malicious, &facts);
        let taken = planned.take(self.opts.mode);
        // The tree: the subject, its known descendants and (family conviction) the members.
        let mut targets: Vec<ProcessKey> = vec![subject];
        for d in self.ransom.tree().descendants(&subject) {
            if !targets.contains(&d) {
                targets.push(d);
            }
        }
        // A subject convicted from early starts (D-456): its descendants are known only from
        // the early tree until their ordered starts arrive.
        for d in self.early.tree().descendants(&subject) {
            if !targets.contains(&d) {
                targets.push(d);
            }
        }
        for m in self.ransom.family_members(&subject) {
            if !targets.contains(&m) {
                targets.push(m);
            }
        }
        self.convicted.push(Convicted::new(
            subject.into(),
            targets.iter().map(|t| Proc::from(*t)),
        ));
        // Every target is checked, whatever the subject's state: stopped means each one is
        // suspended, already stopped or not running, and no stop failed.
        // Running processes that are not stopped: `blockers` can be watched until they exit
        // (the rollback is deferred), `unverifiable` cannot (the rollback is refused).
        let mut blockers: Vec<ProcessKey> = Vec::new();
        let mut unverifiable: Vec<ProcessKey> = Vec::new();
        let mut suspended: Vec<ProcessKey> = Vec::new();
        for t in &targets {
            let mut hold = |observable: bool| {
                if observable {
                    blockers.push(*t);
                } else {
                    unverifiable.push(*t);
                }
            };
            let action = |action: &str, ok: bool, detail: String| ActionResult {
                target: *t,
                action: action.to_owned(),
                ok,
                detail,
            };
            // Name protection never shields a process of the convicted tree: a real service
            // host is a child of services.exe / wininit.exe, never of the attacker.
            let by_name = *t == subject && subject_by_name;
            let facts = match process::inspect(*t, &self.ancestors) {
                Err(e) => {
                    actions.push(action("not-running", true, e));
                    continue;
                }
                Ok(f) => f,
            };
            let r = match target_plan(&facts, by_name, taken.stop) {
                TargetPlan::Protected(why) => {
                    hold(facts.observable);
                    action("skip", true, format!("not touched: {why}"))
                }
                // The stop rights were refused and nothing says the process is protected: it
                // denied them itself. Never a quiet "skip" (D-224).
                TargetPlan::Refused(why) => {
                    hold(facts.observable);
                    let mut alarm = stop_refused_alarm(*t, &why);
                    if let Some(e) = &self.debug_privilege {
                        alarm.push_str(&format!("; SeDebugPrivilege is not enabled: {e}"));
                    }
                    out.push(GuardRecord::Warning {
                        message: alarm.clone(),
                    });
                    action("stop-refused", false, alarm)
                }
                TargetPlan::Suspend { terminate, note } => match process::suspend(*t) {
                    Ok(process::Acted::Done) => {
                        // A process marked critical without being a system image stays
                        // suspended (a terminated critical process stops the machine).
                        if terminate {
                            suspended.push(*t);
                        }
                        action("suspend", true, note)
                    }
                    Ok(process::Acted::AlreadyGone(why)) => action("already-stopped", true, why),
                    Err(e) => {
                        hold(facts.observable);
                        action("suspend", false, e)
                    }
                },
                TargetPlan::Leave => {
                    hold(facts.observable);
                    continue;
                }
            };
            actions.push(r);
        }
        if taken.stop == StopAction::Terminate {
            for t in suspended {
                actions.push(match process::terminate(t) {
                    Ok(process::Acted::Done) => ActionResult {
                        target: t,
                        action: "terminate".to_owned(),
                        ok: true,
                        detail: String::new(),
                    },
                    Ok(process::Acted::AlreadyGone(why)) => ActionResult {
                        target: t,
                        action: "already-stopped".to_owned(),
                        ok: true,
                        detail: why,
                    },
                    // Still suspended: stopped, but the termination is reported as failed.
                    Err(e) => ActionResult {
                        target: t,
                        action: "terminate".to_owned(),
                        ok: false,
                        detail: e,
                    },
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
            let request = av_quarantine::QuarantineRequest {
                expected_sha256: Some(sha),
                reason: format!("image of convicted process {}", subject.pid),
                verdict: Some("Malicious (ransomware guard)".to_owned()),
                force: false,
            };
            for _ in 0..20 {
                r = match &self.quarantine {
                    Some(store) => store.quarantine(img, &request),
                    None => ImageQuarantine::quarantine(self.cache.store(), img, &request),
                };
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
        if taken.rollback && !unverifiable.is_empty() {
            // Their exit cannot be observed (PID 0/4, our own process tree, unknown creation
            // time): no deferral that could never end.
            actions.push(ActionResult {
                target: subject,
                action: "skip".to_owned(),
                ok: false,
                detail: format!(
                    "rollback not started: process(es) {} of the tree are running and cannot \
                     be verified; run `{}` once they have exited",
                    keys_text(&unverifiable),
                    self.rollback_command(subject, &targets)
                ),
            });
        } else if taken.rollback {
            let now = Instant::now();
            if !blockers.is_empty() {
                let detail = format!(
                    "process(es) {} of the tree are still running; the rollback runs once they \
                     have exited",
                    keys_text(&blockers)
                );
                out.push(GuardRecord::Warning {
                    message: format!(
                        "rollback of {}:{} deferred: {detail}",
                        subject.pid, subject.start_time
                    ),
                });
                actions.push(ActionResult {
                    target: subject,
                    action: "rollback-deferred".to_owned(),
                    ok: true,
                    detail,
                });
            }
            self.pending.push(Pending {
                subject,
                members: targets.clone(),
                due: now.checked_add(self.opts.drain).unwrap_or(now),
                stopped_at: filetime_now(),
                deadline: now
                    .checked_add(self.opts.drain.max(self.opts.max_drain))
                    .unwrap_or(now),
                blockers,
                checked: now,
                long_warned: false,
                stop: taken.stop,
            });
        }
        if actions.iter().any(|a| !a.ok) {
            out.push(GuardRecord::Warning {
                message: format!("response to pid {} incomplete", subject.pid),
            });
        }
        out.push(GuardRecord::Response {
            subject,
            image: image.map(|p| p.to_string_lossy().into_owned()),
            image_sha256: image_sha.map(|d| d.iter().map(|b| format!("{b:02x}")).collect()),
            decision,
            facts,
            image_judged: judgement.is_some(),
            planned,
            taken,
            actions,
        });
    }

    /// Keeps waiting, after the response, for the judgement of a convicted image that the
    /// response did not have (D-478): judge busy (no idle worker), late or failed. Without it
    /// the image of a convicted tree would never reach the block list.
    fn await_late_judgement(
        &mut self,
        subject: ProcessKey,
        image: &Path,
        sha: [u8; 32],
        out: &mut Vec<GuardRecord>,
    ) {
        if self.late_judgements.iter().any(|l| l.sha == sha) {
            return;
        }
        if self.late_judgements.len() >= MAX_LATE_JUDGEMENTS {
            out.push(GuardRecord::Warning {
                message: format!(
                    "too many convicted images await a judgement: {} is not block-listed",
                    image.display()
                ),
            });
            return;
        }
        let now = Instant::now();
        self.late_judgements.push(LateJudgement {
            subject,
            image: image.to_path_buf(),
            sha,
            since: now,
            next_try: now.checked_add(LATE_JUDGEMENT_RETRY).unwrap_or(now),
        });
    }

    /// Reports the late judgements that arrived, asks again after a failed one and gives up
    /// after [`LATE_JUDGEMENT_WINDOW`] (with a warning).
    fn collect_late_judgements(&mut self, out: &mut Vec<GuardRecord>) {
        if self.late_judgements.is_empty() {
            return;
        }
        let now = Instant::now();
        let waiting = std::mem::take(&mut self.late_judgements);
        for mut l in waiting {
            if let Some(facts) = self.cached_judgement(l.sha) {
                out.push(GuardRecord::LateJudgement {
                    subject: l.subject,
                    image: l.image.to_string_lossy().into_owned(),
                    image_sha256: l.sha.iter().map(|b| format!("{b:02x}")).collect(),
                    facts,
                });
                continue;
            }
            if now.saturating_duration_since(l.since) >= LATE_JUDGEMENT_WINDOW {
                out.push(GuardRecord::Warning {
                    message: format!(
                        "no judgement of the convicted image {} within {:?}: it is not \
                         block-listed",
                        l.image.display(),
                        LATE_JUDGEMENT_WINDOW
                    ),
                });
                continue;
            }
            // A failed judgement is not kept (`cached_judgement` dropped it): ask again.
            if !self.judging.contains_key(&l.sha) && now >= l.next_try {
                self.start_judging(&l.image, l.sha);
                l.next_try = now.checked_add(LATE_JUDGEMENT_RETRY).unwrap_or(now);
            }
            self.late_judgements.push(l);
        }
    }

    fn run_due(&mut self, all: bool, out: &mut Vec<GuardRecord>) {
        self.collect_late_judgements(out);
        let now = Instant::now();
        // Deferred rollbacks: drop blockers that have exited; once none is left the tree is
        // stopped now, and the usual drain and watermark apply from this moment.
        let mut refused: Vec<usize> = Vec::new();
        for (index, p) in self.pending.iter_mut().enumerate() {
            if p.blockers.is_empty() || now.saturating_duration_since(p.checked) < BLOCKER_RECHECK {
                continue;
            }
            p.checked = now;
            p.blockers
                .retain(|k| process::inspect(*k, &self.ancestors).is_ok());
            if p.blockers.is_empty()
                && take_late(
                    &self.ransom,
                    &self.ancestors,
                    &self.opts.state_dir,
                    p,
                    "deferred",
                    out,
                )
                .is_err()
            {
                refused.push(index);
                continue;
            }
            if p.blockers.is_empty() {
                p.due = now.checked_add(self.opts.drain).unwrap_or(now);
                p.stopped_at = filetime_now();
                p.deadline = now
                    .checked_add(self.opts.drain.max(self.opts.max_drain))
                    .unwrap_or(now);
            } else if !p.long_warned && p.deadline <= now {
                p.long_warned = true;
                out.push(GuardRecord::Warning {
                    message: format!(
                        "rollback of {}:{} is still deferred after {} s: process(es) {} of the \
                         tree are running",
                        p.subject.pid,
                        p.subject.start_time,
                        self.opts.max_drain.as_secs(),
                        keys_text(&p.blockers)
                    ),
                });
            }
        }
        for index in refused.into_iter().rev() {
            if index < self.pending.len() {
                self.pending.remove(index);
            }
        }
        let sensor_time = self.sensor_time;
        let delivered = |p: &Pending| sensor_time >= p.stopped_at.saturating_add(WATERMARK_MARGIN);
        let is_due = |p: &Pending| {
            p.blockers.is_empty() && (all || (p.due <= now && (delivered(p) || p.deadline <= now)))
        };
        // Audit M-15: right before a rollback runs, the processes its tree started that the
        // response has not seen yet (their start arrived late) get the same handling as those
        // found when the last blocker exits: stopped, a blocker, or the rollback is refused. A
        // newly stopped one restarts the drain, so its writes up to its stop are delivered.
        let mut refused: Vec<usize> = Vec::new();
        for (index, p) in self.pending.iter_mut().enumerate() {
            if !is_due(p) {
                continue;
            }
            let before = p.members.len();
            if take_late(
                &self.ransom,
                &self.ancestors,
                &self.opts.state_dir,
                p,
                "pending",
                out,
            )
            .is_err()
            {
                refused.push(index);
                continue;
            }
            if p.members.len() > before && p.blockers.is_empty() && !all {
                p.due = now.checked_add(self.opts.drain).unwrap_or(now);
                p.stopped_at = filetime_now();
                p.deadline = now
                    .checked_add(self.opts.drain.max(self.opts.max_drain))
                    .unwrap_or(now);
            }
        }
        for index in refused.into_iter().rev() {
            if index < self.pending.len() {
                self.pending.remove(index);
            }
        }
        let (due, later): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|p| is_due(p));
        self.pending = later;
        for p in due {
            if !delivered(&p) {
                out.push(GuardRecord::Warning {
                    message: format!(
                        "rollback of pid {} runs before the sensor delivered every event up to \
                         the stop; later writes of the tree may be missing from it",
                        p.subject.pid
                    ),
                });
            }
            let convicted =
                Convicted::new(p.subject.into(), p.members.iter().map(|m| Proc::from(*m)));
            // Every conviction so far is an attacker to this plan, not only this tree.
            let steps = rollback::plan(
                self.activities.make_contiguous(),
                &convicted,
                &self.convicted,
                &self.cache,
                &self.rolled_back,
            );
            let results =
                rollback::execute(&steps, &mut self.cache, p.subject.into(), &filetime_now);
            let handled_at = filetime_now();
            // The same rule as for the journal's records (rollback::rolled_back): only a
            // complete restore at the original path, or a created file that is gone, counts
            // as handled (D-226).
            for r in results.iter().filter(|r| rollback::handled(r)) {
                self.rolled_back.insert(r.step.file(), handled_at);
            }
            for r in &results {
                if r.ok {
                    self.summary.restored = self.summary.restored.saturating_add(1);
                } else {
                    self.summary.rollback_failed = self.summary.rollback_failed.saturating_add(1);
                }
            }
            let retry = unfinished_retry(&p, &results, &self.ancestors, &self.opts);
            out.push(GuardRecord::Rollback {
                subject: p.subject,
                steps: results,
            });
            if let Some((again, message)) = retry {
                out.push(GuardRecord::Warning { message });
                self.pending.push(again);
            }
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
        let recheck = Instant::now()
            .checked_sub(BLOCKER_RECHECK)
            .unwrap_or_else(Instant::now);
        for p in &mut self.pending {
            p.checked = recheck;
        }
        self.run_due(true, &mut out);
        let left: Vec<(ProcessKey, Vec<ProcessKey>, Vec<ProcessKey>)> = self
            .pending
            .iter()
            .map(|p| (p.subject, p.members.clone(), p.blockers.clone()))
            .collect();
        for (subject, members, blockers) in left {
            out.push(GuardRecord::Warning {
                message: format!(
                    "rollback of {}:{} not run: process(es) {} of its tree are still running; \
                     run `{}` once they have exited",
                    subject.pid,
                    subject.start_time,
                    keys_text(&blockers),
                    self.rollback_command(subject, &members)
                ),
            });
        }
        let removed = self.canaries.remove_all();
        if let Err(e) = CanarySet::forget(&self.opts.state_dir) {
            out.push(GuardRecord::Warning {
                message: format!("canary list: {e}"),
            });
        }
        match removed {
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
    /// Returns the plan, the results, the number of damaged journal lines and the number of
    /// activity records dropped from an oversized journal (D-228).
    ///
    /// # Errors
    /// State-directory errors.
    pub fn offline_rollback(
        state_dir: &Path,
        backup: BackupConfig,
        subject: ProcessKey,
        members: &[ProcessKey],
        execute: bool,
    ) -> Result<(Vec<rollback::Step>, Vec<StepResult>, usize, u64), String> {
        let (mut cache, parsed) =
            BackupCache::open(state_dir, backup).map_err(|e| format!("state directory: {e}"))?;
        let convicted = Convicted::new(subject.into(), members.iter().map(|m| Proc::from(*m)));
        // The journal's own rollback records keep files handled earlier from being restored
        // twice. Offline the convicted set is exactly what the caller names (`--member`); no
        // other conviction is known here.
        let steps = rollback::plan(&parsed.records, &convicted, &[], &cache, &BTreeMap::new());
        let results = if execute {
            rollback::execute(&steps, &mut cache, subject.into(), &filetime_now)
        } else {
            Vec::new()
        };
        Ok((
            steps,
            results,
            parsed.bad_lines.len(),
            parsed.dropped_activities,
        ))
    }

    /// The offline rollback command for `subject` and its tree `members`.
    fn rollback_command(&self, subject: ProcessKey, members: &[ProcessKey]) -> String {
        rollback_command(&self.opts.state_dir, subject, members)
    }

    /// Whether name protection may shield the convicted `subject` running `image` (D-225).
    /// Decided from operating-system facts at the time of the response: the subject's **live
    /// parent** must be the system program that starts `image`, at its exact path
    /// (`services.exe` for a service host, `winlogon.exe` for the desktop window manager, …;
    /// [`process::system_parent_images_for`], D-239; older than the subject, so not a reused
    /// PID). What the process tree does
    /// not know never grants protection — a launcher that starts a hollowed genuine
    /// `svchost.exe` and exits leaves it without a live system parent. The tree is used only
    /// as evidence against: a creator the sensor recorded that is not that parent (parent-PID
    /// spoofing) removes the protection.
    fn subject_name_protection(&self, subject: ProcessKey, image: Option<&Path>) -> bool {
        let Some(image) = image else {
            return false;
        };
        let parent = process::live_parent(subject);
        let creator = self
            .ransom
            .tree()
            .get(&subject)
            .and_then(|n| n.creator)
            .filter(|c| *c != ProcessKey::NONE);
        name_protection_allowed(
            parent.as_ref(),
            creator,
            &process::system_parent_images_for(image),
        )
    }

    /// Tells the guard that its sensor has delivered every event up to `sensor_time` (FILETIME
    /// ticks), also when nothing changed (a polling sensor after a complete scan). Pending
    /// rollbacks wait for this point to pass their stop time.
    pub fn advance(&mut self, sensor_time: u64) {
        self.sensor_time = self.sensor_time.max(sensor_time);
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

/// What the response does with one running process of the convicted tree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TargetPlan {
    /// Protected by the operating system (or, for the subject, by its name): never touched.
    Protected(String),
    /// A stop is allowed but the process refused the stop rights and is not protected: alarm.
    Refused(String),
    /// Suspend it; `terminate` says whether a termination may follow.
    Suspend { terminate: bool, note: String },
    /// Stopping is not allowed by the mode: left running.
    Leave,
}

/// Decides [`TargetPlan`] from the inspected facts (D-224): protection first, then the
/// allowed stop; a refusal is reported only when a stop was allowed at all.
fn target_plan(facts: &process::ProcessFacts, by_name: bool, stop: StopAction) -> TargetPlan {
    if let Some(why) = facts.protection(by_name) {
        return TargetPlan::Protected(why.to_owned());
    }
    if stop < StopAction::Suspend {
        return TargetPlan::Leave;
    }
    if let Some(why) = &facts.stop_refused {
        return TargetPlan::Refused(why.clone());
    }
    TargetPlan::Suspend {
        terminate: facts.suspend_only.is_none(),
        note: facts.suspend_only.clone().unwrap_or_default(),
    }
}

/// See [`Guard::subject_name_protection`]: a live system parent, and no recorded creator
/// that is someone else.
fn name_protection_allowed(
    parent: Option<&process::ParentFacts>,
    recorded_creator: Option<ProcessKey>,
    system_parents: &[PathBuf],
) -> bool {
    process::started_by_system(parent, system_parents)
        && recorded_creator.is_none_or(|c| parent.is_some_and(|p| p.key == c))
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

/// D-275, D-276: a rollback that ran while members of its tree still exist (stopped by
/// suspension only) is queued again. A suspended member keeps its handles, so a file it holds
/// open cannot be moved away (an undone step), and an operation it was inside when it was
/// suspended (an emptying open, a write) completes after the stop and reaches the journal after
/// the first run planned. The live members are its blockers, so the usual deferral applies: the
/// rollback is planned and run again once every one of them has exited, and files handled by
/// the first run are not planned again. `None` when no member is left (nothing more can change:
/// the result stands). The second element is the warning to record.
fn unfinished_retry(
    p: &Pending,
    results: &[StepResult],
    ancestors: &[u32],
    opts: &GuardOptions,
) -> Option<(Pending, String)> {
    let undone = results.iter().filter(|r| !r.ok).count();
    // Only members whose exit can be observed: a deferral must be able to end.
    let holders: Vec<ProcessKey> = p
        .members
        .iter()
        .copied()
        .filter(|k| process::inspect(*k, ancestors).is_ok_and(|facts| facts.observable))
        .collect();
    if holders.is_empty() {
        return None;
    }
    let state = if undone == 0 {
        "every step completed".to_owned()
    } else {
        format!("{undone} step(s) not completed")
    };
    let message = format!(
        "rollback of {}:{}: {state} while process(es) {} of the stopped tree still exist (a \
         suspended process keeps its files open and may finish an operation it was inside); the \
         rollback is run again once they have exited, or run `{}` then",
        p.subject.pid,
        p.subject.start_time,
        keys_text(&holders),
        rollback_command(&opts.state_dir, p.subject, &p.members)
    );
    let now = Instant::now();
    let again = Pending {
        subject: p.subject,
        members: p.members.clone(),
        due: now,
        stopped_at: p.stopped_at,
        deadline: now
            .checked_add(opts.drain.max(opts.max_drain))
            .unwrap_or(now),
        blockers: holders,
        checked: now,
        long_warned: false,
        stop: p.stop,
    };
    Some((again, message))
}

/// Processes the tree of a pending rollback started that it does not know yet (descendants and
/// family members not among `p.members`) get the response's allowed stop: stopped ones join the
/// members, running ones that are not stopped become blockers. `Err` when one cannot be
/// observed (the rollback is refused, with the offline command in a warning).
fn take_late(
    ransom: &RansomEngine,
    ancestors: &[u32],
    state_dir: &Path,
    p: &mut Pending,
    phase: &str,
    out: &mut Vec<GuardRecord>,
) -> Result<(), ()> {
    // Only those new to the convicted set are looked at (members the response suspended stay
    // suspended and must not block).
    let mut later: Vec<ProcessKey> = ransom.tree().descendants(&p.subject);
    later.extend(ransom.family_members(&p.subject));
    let mut unverifiable: Vec<ProcessKey> = Vec::new();
    for k in later {
        if p.members.contains(&k) {
            continue;
        }
        p.members.push(k);
        let what = late_stop(k, p.stop, ancestors);
        out.push(GuardRecord::Warning {
            message: format!(
                "process {}:{} started by the tree of {}:{} while its rollback was {phase}: {}",
                k.pid, k.start_time, p.subject.pid, p.subject.start_time, what.1
            ),
        });
        match what.0 {
            Late::Stopped => {}
            Late::Blocker => p.blockers.push(k),
            Late::Unverifiable => unverifiable.push(k),
        }
    }
    if unverifiable.is_empty() {
        return Ok(());
    }
    out.push(GuardRecord::Warning {
        message: format!(
            "rollback of {}:{} not started: process(es) {} of the tree are running and cannot be \
             verified; run `{}` once they have exited",
            p.subject.pid,
            p.subject.start_time,
            keys_text(&unverifiable),
            rollback_command(state_dir, p.subject, &p.members)
        ),
    });
    Err(())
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

    /// Audit M-2/M-4: only alias-shaped components of local drive paths are expanded.
    #[test]
    fn only_alias_shaped_drive_paths_count_as_short() {
        for short in [
            r"C:\Users\RUNNER~1\AppData\Local\Temp\x.txt",
            r"D:\PROGRA~2.OLD\a",
            r"c:\data\REPORT~1.DOC",
        ] {
            assert!(has_short_component(short), "{short}");
        }
        for long in [
            r"C:\Users\me\Documents\~$report.docx",
            r"C:\Temp\~WRD0001.tmp",
            r"C:\Temp\~DF1234.TMP",
            r"C:\Users\averyLongName~1\x",
            r"\\server\share\RUNNER~1\x",
            r"\\?\UNC\server\share\A~1",
            r"C:\plain\path.txt",
            "",
        ] {
            assert!(!has_short_component(long), "{long}");
        }
    }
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

    /// A stopped tree's rollback waits until the sensor has delivered events up to the stop
    /// (late ETW events of writes made before it), and runs with a warning at the deadline.
    #[test]
    fn rollback_waits_for_the_sensor_to_pass_the_stop() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let (mut g, _) = Guard::start(opts, rules, DeviceMap::new(), Box::new(NoTrust)).unwrap();
        let subject = ProcessKey {
            pid: 4242,
            start_time: 1,
        };
        let stop = 1_000 * WATERMARK_MARGIN;
        let far = Instant::now() + Duration::from_secs(600);
        g.pending.push(Pending {
            subject,
            members: vec![subject],
            due: Instant::now(),
            stopped_at: stop,
            deadline: far,
            blockers: Vec::new(),
            checked: Instant::now(),
            long_warned: false,
            stop: StopAction::None,
        });
        let rollback =
            |r: &[GuardRecord]| r.iter().any(|x| matches!(x, GuardRecord::Rollback { .. }));
        g.advance(stop);
        assert!(
            !rollback(&g.tick()),
            "events up to the stop itself are not enough"
        );
        assert_eq!(g.pending(), 1);
        g.advance(stop + WATERMARK_MARGIN);
        let out = g.tick();
        assert!(rollback(&out) && g.pending() == 0, "{out:?}");
        assert!(!out.iter().any(|x| matches!(x, GuardRecord::Warning { .. })));
        // At the deadline it runs anyway, with a warning.
        g.pending.push(Pending {
            subject,
            members: vec![subject],
            due: Instant::now(),
            stopped_at: u64::MAX / 2,
            deadline: Instant::now(),
            blockers: Vec::new(),
            checked: Instant::now(),
            long_warned: false,
            stop: StopAction::None,
        });
        let out = g.tick();
        assert!(rollback(&out), "{out:?}");
        assert!(out.iter().any(|x| matches!(x, GuardRecord::Warning { message } if message.contains("before the sensor"))));
    }

    fn test_guard(base: &Path, mode: ResponseMode) -> Guard {
        let docs = base.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            mode,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        Guard::start(opts, rules, DeviceMap::new(), Box::new(NoTrust))
            .unwrap()
            .0
    }

    /// `Lost` notices carry their emission time, ahead of records the sensor still holds back:
    /// they never move the watermark, so a rollback keeps waiting for the real events.
    #[test]
    fn lost_notices_do_not_release_a_rollback() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let subject = ProcessKey {
            pid: 4243,
            start_time: 1,
        };
        let stop = 1_000 * WATERMARK_MARGIN;
        g.pending.push(Pending {
            subject,
            members: vec![subject],
            due: Instant::now(),
            stopped_at: stop,
            deadline: Instant::now() + Duration::from_secs(600),
            blockers: Vec::new(),
            checked: Instant::now(),
            long_warned: false,
            stop: StopAction::None,
        });
        let lost = Event {
            time: stop + 10 * WATERMARK_MARGIN,
            process: ProcessKey::NONE,
            thread_id: None,
            kind: EventKind::Lost {
                count: 3,
                reason: "file events dropped".to_owned(),
            },
            source: av_behavior::EventSource::Synthetic,
        };
        let out = g.on_event(&lost);
        assert!(
            !out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. })),
            "{out:?}"
        );
        assert_eq!(g.pending(), 1, "still waiting for ordered events");
        assert_eq!(g.summary().lost, 1);
        let ordered = Event {
            kind: EventKind::FileWrite {
                path: "/elsewhere/x".to_owned(),
            },
            ..lost
        };
        let out = g.on_event(&ordered);
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. })),
            "{out:?}"
        );
    }

    /// A subject that already exited does not end the response: its live child (the worker a
    /// dropper started) is still suspended and terminated, and the rollback is planned only
    /// because every process of the tree is stopped.
    #[cfg(target_os = "linux")]
    #[test]
    fn exited_subject_with_a_live_child_is_still_stopped() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: false,
            allow_rollback: true,
        };
        let mut g = test_guard(&base, mode);
        let mut dropper = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut worker = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let d = process::key_of(dropper.id()).unwrap();
        let w = process::key_of(worker.id()).unwrap();
        dropper.kill().unwrap();
        for _ in 0..200 {
            if process::inspect(d, &[]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let start = |key: ProcessKey, parent: ProcessKey| Event {
            time: key.start_time,
            process: key,
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent,
                image: "/usr/bin/sleep".to_owned(),
                command_line: "sleep 30".to_owned(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: av_behavior::EventSource::Synthetic,
        };
        g.on_event(&start(d, ProcessKey::NONE));
        g.on_event(&start(w, d));
        let decision = decide(
            &[
                Signal::suspicious(av_core::SignalSource::Ransom, 70, 60, "RANSOM-CONTENT", "x"),
                Signal::suspicious(av_core::SignalSource::Ransom, 60, 50, "RANSOM-NOTE", "y"),
            ],
            &g.policy,
        );
        assert_eq!(decision.verdict, Verdict::Malicious);
        let mut out = Vec::new();
        g.respond(d, decision, &mut out);
        let actions = out
            .iter()
            .find_map(|r| match r {
                GuardRecord::Response { actions, .. } => Some(actions.clone()),
                _ => None,
            })
            .unwrap();
        let has = |k: ProcessKey, a: &str| {
            actions
                .iter()
                .any(|x| x.target == k && x.action == a && x.ok)
        };
        assert!(has(d, "not-running"), "{actions:#?}");
        assert!(has(w, "suspend") && has(w, "terminate"), "{actions:#?}");
        assert!(actions.iter().all(|a| a.ok), "{actions:#?}");
        assert_eq!(
            g.pending(),
            1,
            "the rollback is planned: the whole tree is stopped"
        );
        assert!(
            !worker.wait().unwrap().success(),
            "the worker was terminated"
        );
        dropper.wait().unwrap();
    }

    /// A rollback blocked by a tree process that could not be stopped waits until that process
    /// has exited (re-checked), then runs with the usual watermark — it is never dropped.
    #[cfg(target_os = "linux")]
    #[test]
    fn deferred_rollback_runs_once_the_blocker_exits() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let mut blocker = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let b = process::key_of(blocker.id()).unwrap();
        let subject = ProcessKey {
            pid: 4244,
            start_time: 1,
        };
        let past = Instant::now() - Duration::from_secs(2);
        g.pending.push(Pending {
            subject,
            members: vec![subject, b],
            due: past,
            stopped_at: 0,
            deadline: past,
            blockers: vec![b],
            checked: past,
            long_warned: false,
            stop: StopAction::None,
        });
        let rollback =
            |r: &[GuardRecord]| r.iter().any(|x| matches!(x, GuardRecord::Rollback { .. }));
        g.advance(filetime_now());
        assert!(
            !rollback(&g.tick()),
            "the blocker still runs: no rollback, not even at the deadline"
        );
        assert_eq!(g.pending[0].blockers, vec![b]);
        blocker.kill().unwrap();
        blocker.wait().unwrap();
        g.pending[0].checked = past;
        let out = g.tick();
        assert!(g.pending[0].blockers.is_empty(), "{out:?}");
        assert!(
            !rollback(&out),
            "the watermark now counts from the blocker's exit"
        );
        g.advance(filetime_now() + 2 * WATERMARK_MARGIN);
        let out = g.tick();
        assert!(rollback(&out) && g.pending() == 0, "{out:?}");
    }

    #[cfg(any(target_os = "linux", windows))]
    fn start_event(key: ProcessKey, parent: ProcessKey) -> Event {
        Event {
            time: key.start_time,
            process: key,
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent,
                image: "/usr/bin/sleep".to_owned(),
                command_line: "sleep 30".to_owned(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: av_behavior::EventSource::Synthetic,
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    fn malicious(g: &Guard) -> Decision {
        decide(
            &[
                Signal::suspicious(av_core::SignalSource::Ransom, 70, 60, "RANSOM-CONTENT", "x"),
                Signal::suspicious(av_core::SignalSource::Ransom, 60, 50, "RANSOM-NOTE", "y"),
            ],
            &g.policy,
        )
    }

    #[cfg(target_os = "linux")]
    fn response_actions(out: &[GuardRecord]) -> Vec<ActionResult> {
        out.iter()
            .find_map(|r| match r {
                GuardRecord::Response { actions, .. } => Some(actions.clone()),
                _ => None,
            })
            .unwrap()
    }

    /// D-275: a rollback with an undone step is queued again while a member of its tree still
    /// exists (suspended, not terminated), waits for that member's exit and then runs again; a
    /// rollback whose steps all completed, or whose tree is gone, is final.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unfinished_rollback_is_run_again_once_the_suspended_tree_has_exited() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let mut holder = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let h = process::key_of(holder.id()).unwrap();
        let subject = ProcessKey {
            pid: 4244,
            start_time: 1,
        };
        let past = Instant::now() - Duration::from_secs(2);
        let done = Pending {
            subject,
            members: vec![subject, h],
            due: past,
            stopped_at: 0,
            deadline: past,
            blockers: Vec::new(),
            checked: past,
            long_warned: false,
            stop: StopAction::Suspend,
        };
        let step = |ok: bool| StepResult {
            step: rollback::Step::RemoveCreated {
                file: FileIdentity::Id {
                    volume: 1,
                    index: 1,
                },
                path: "/docs/held.txt".to_owned(),
                expected: rollback::Expected {
                    changed: 0,
                    state: None,
                },
            },
            ok,
            outcome: if ok { "created-gone" } else { "failed" }.to_owned(),
            detail: String::new(),
        };
        // D-276: even a complete first run is run again while a member lives, because an
        // operation the suspended member was inside completes after the plan.
        let (complete, complete_message) =
            unfinished_retry(&done, &[step(true)], &g.ancestors, &g.opts)
                .expect("a live member: one more run after its exit");
        assert!(
            complete_message.contains("every step completed"),
            "{complete_message}"
        );
        assert_eq!(complete.blockers, vec![h], "only the live member blocks");
        let gone = Pending {
            members: vec![subject],
            ..done.clone()
        };
        assert!(
            unfinished_retry(&gone, &[step(false)], &g.ancestors, &g.opts).is_none(),
            "no member is left: a retry would change nothing"
        );
        assert!(
            unfinished_retry(&gone, &[step(true)], &g.ancestors, &g.opts).is_none(),
            "a complete rollback without a live member is final"
        );
        let (again, message) =
            unfinished_retry(&done, &[step(true), step(false)], &g.ancestors, &g.opts).unwrap();
        assert_eq!(again.blockers, vec![h], "only the live member blocks");
        assert_eq!(again.members, done.members);
        assert!(
            message.contains("1 step(s) not completed") && message.contains("guard rollback"),
            "{message}"
        );
        g.pending.push(again);
        let rollback =
            |r: &[GuardRecord]| r.iter().any(|x| matches!(x, GuardRecord::Rollback { .. }));
        g.advance(filetime_now() + 2 * WATERMARK_MARGIN);
        g.pending[0].checked = past;
        assert!(
            !rollback(&g.tick()) && g.pending() == 1,
            "the retry waits while the suspended member exists"
        );
        holder.kill().unwrap();
        holder.wait().unwrap();
        g.pending[0].checked = past;
        let mut out = g.tick();
        g.advance(filetime_now() + 2 * WATERMARK_MARGIN);
        out.extend(g.tick());
        assert!(rollback(&out) && g.pending() == 0, "{out:?}");
    }

    /// D-275 on the real thing (Windows CI run 46740683194): the tree is stopped by suspension
    /// only and a file is still open for writing, so the attacker's version cannot be moved
    /// away (sharing violation; `av-fs` never opens a file that others may write). The first
    /// rollback puts the original next to it and reports the step as undone; once the
    /// suspended process has exited the rollback runs again and the original is back at its
    /// own path, byte-identical.
    #[cfg(windows)]
    #[test]
    fn a_file_held_by_the_suspended_tree_is_rolled_back_after_its_exit() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        let doc = docs.join("avsim-doc-000.txt");
        let original = "original text of the document\n".repeat(40).into_bytes();
        std::fs::write(&doc, &original).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_rollback: true,
            ..ResponseMode::default()
        };
        let mut g = test_guard(&base, mode);
        // Events must be younger than the baseline copies (plus the capture margin).
        std::thread::sleep(Duration::from_millis(400));
        let mut child = std::process::Command::new("ping")
            .args(["-n", "120", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let k = process::key_of(child.id()).unwrap();
        g.on_event(&start_event(k, ProcessKey::NONE));
        std::fs::write(&doc, vec![0xA5u8; 4096]).unwrap();
        g.on_event(&Event {
            time: filetime_now(),
            process: k,
            thread_id: None,
            kind: EventKind::FileWrite {
                path: av_fs::display_path(&doc),
            },
            source: av_behavior::EventSource::Synthetic,
        });
        // The handle the suspended process would keep: open for writing.
        let held = std::fs::OpenOptions::new().write(true).open(&doc).unwrap();
        let steps = |out: &[GuardRecord]| -> Vec<Vec<StepResult>> {
            out.iter()
                .filter_map(|r| match r {
                    GuardRecord::Rollback { steps, .. } => Some(steps.clone()),
                    _ => None,
                })
                .collect()
        };
        let past = Instant::now() - Duration::from_secs(2);
        let far = |g: &mut Guard| g.advance(filetime_now() + 100 * WATERMARK_MARGIN);

        let mut out = Vec::new();
        g.convict(k, malicious(&g), &mut out);
        far(&mut g);
        out.extend(g.tick());
        let first = steps(&out);
        assert_eq!(first.len(), 1, "{out:#?}");
        assert_eq!(first[0].len(), 1, "{out:#?}");
        assert!(
            !first[0][0].ok && first[0][0].outcome == "restored-incomplete",
            "{first:#?}"
        );
        assert_eq!(
            std::fs::read(rollback::beside(&doc.to_string_lossy())).unwrap(),
            original,
            "the original is next to the held file meanwhile"
        );
        assert_eq!(g.pending(), 1, "the rollback is queued again: {out:#?}");
        assert_eq!(g.pending[0].blockers, vec![k]);

        // The suspended process still exists: nothing runs, however long it takes.
        drop(held);
        g.pending[0].checked = past;
        far(&mut g);
        let out = g.tick();
        assert!(steps(&out).is_empty() && g.pending() == 1, "{out:#?}");

        child.kill().unwrap();
        child.wait().unwrap();
        g.pending[0].checked = past;
        let mut out = g.tick();
        far(&mut g);
        out.extend(g.tick());
        let second = steps(&out);
        assert_eq!(second.len(), 1, "{out:#?}");
        assert!(
            second[0].iter().all(|s| s.ok) && second[0].iter().any(|s| s.outcome == "restored"),
            "{second:#?}"
        );
        assert_eq!(std::fs::read(&doc).unwrap(), original);
        assert_eq!(g.pending(), 0);
    }

    /// Through `respond`: a running tree that may not be stopped (rollback allowed, stopping
    /// not) defers the rollback with a warning; it runs once the process has exited.
    #[cfg(target_os = "linux")]
    #[test]
    fn respond_defers_the_rollback_while_the_tree_runs() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_rollback: true,
            ..ResponseMode::default()
        };
        let mut g = test_guard(&base, mode);
        let mut proc = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let k = process::key_of(proc.id()).unwrap();
        let mut out = Vec::new();
        g.respond(k, malicious(&g), &mut out);
        let actions = response_actions(&out);
        assert!(
            actions
                .iter()
                .any(|a| a.action == "rollback-deferred" && a.ok),
            "{actions:#?}"
        );
        assert!(out.iter().any(
            |r| matches!(r, GuardRecord::Warning { message } if message.contains("deferred"))
        ));
        assert_eq!(g.pending[0].blockers, vec![k]);
        assert!(
            !out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. }))
        );
        proc.kill().unwrap();
        proc.wait().unwrap();
        g.pending[0].checked = Instant::now() - Duration::from_secs(2);
        let _ = g.tick();
        assert!(g.pending[0].blockers.is_empty());
        g.advance(filetime_now() + 2 * WATERMARK_MARGIN);
        let out = g.tick();
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. })),
            "{out:?}"
        );
    }

    /// A tree process whose exit cannot be observed (unknown creation time) refuses the
    /// rollback at once — failed action, warning, the offline command with PID:START — instead
    /// of a deferral that could never end.
    #[cfg(target_os = "linux")]
    #[test]
    fn unverifiable_tree_process_refuses_the_rollback() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: false,
            allow_rollback: true,
        };
        let mut g = test_guard(&base, mode);
        let mut proc = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let k = process::key_of(proc.id()).unwrap();
        let unknown = ProcessKey {
            pid: 999_999,
            start_time: 0,
        };
        g.on_event(&start_event(k, ProcessKey::NONE));
        g.on_event(&start_event(unknown, k));
        let mut out = Vec::new();
        g.respond(k, malicious(&g), &mut out);
        let actions = response_actions(&out);
        let refused = actions
            .iter()
            .find(|a| a.action == "skip" && !a.ok)
            .unwrap_or_else(|| panic!("{actions:#?}"));
        assert!(refused.detail.contains("999999:0"), "{}", refused.detail);
        assert!(
            refused
                .detail
                .contains(&format!("--process {}:{}", k.pid, k.start_time))
        );
        assert!(out.iter().any(
            |r| matches!(r, GuardRecord::Warning { message } if message.contains("incomplete"))
        ));
        assert_eq!(g.pending(), 0, "no deferral that could never end");
        assert!(
            !proc.wait().unwrap().success(),
            "the verifiable process was still stopped"
        );
    }

    #[cfg(target_os = "linux")]
    fn state_of(pid: u32) -> char {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        s.rsplit_once(')')
            .and_then(|(_, r)| r.split_whitespace().next())
            .and_then(|f| f.chars().next())
            .unwrap_or('?')
    }

    /// A suspend-only stop (trusted image, or terminate not allowed): members the response
    /// suspended never block the deferred rollback when the last blocker exits; a process the
    /// tree started meanwhile gets the same allowed stop (suspended) and joins the convicted set.
    #[cfg(target_os = "linux")]
    #[test]
    fn suspended_members_do_not_block_and_late_processes_are_stopped() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_rollback: true,
            ..ResponseMode::default()
        };
        let mut g = test_guard(&base, mode);
        let spawn = || {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        let (mut subject, mut sibling, mut blocker, mut late) =
            (spawn(), spawn(), spawn(), spawn());
        let k = process::key_of(subject.id()).unwrap();
        let c = process::key_of(sibling.id()).unwrap();
        let b = process::key_of(blocker.id()).unwrap();
        let n = process::key_of(late.id()).unwrap();
        g.on_event(&start_event(k, ProcessKey::NONE));
        g.on_event(&start_event(c, k));
        let mut out = Vec::new();
        g.respond(k, malicious(&g), &mut out);
        let actions = response_actions(&out);
        assert!(
            actions
                .iter()
                .filter(|a| a.action == "suspend" && a.ok)
                .count()
                == 2,
            "{actions:#?}"
        );
        assert!(
            !actions.iter().any(|a| a.action == "terminate"),
            "suspend only"
        );
        // A process of the tree that could not be stopped, and one started while deferred.
        g.pending[0].blockers.push(b);
        g.on_event(&start_event(n, k));
        blocker.kill().unwrap();
        blocker.wait().unwrap();
        g.pending[0].checked = Instant::now() - Duration::from_secs(2);
        let out = g.tick();
        assert!(
            g.pending[0].blockers.is_empty(),
            "suspended members never block: {out:?}"
        );
        assert!(g.pending[0].members.contains(&n));
        assert!(
            out.iter().any(
                |r| matches!(r, GuardRecord::Warning { message } if message.contains("suspended"))
            ),
            "{out:?}"
        );
        for _ in 0..200 {
            if state_of(n.pid) == 'T' {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            state_of(n.pid),
            'T',
            "the late process got the allowed stop"
        );
        g.advance(filetime_now() + 2 * WATERMARK_MARGIN);
        let out = g.tick();
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. })),
            "{out:?}"
        );
        for child in [&mut subject, &mut sibling, &mut late] {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    /// Audit M-15: a rollback without blockers looks for processes its tree started (their
    /// start arrived after the response) right before it runs: they get the allowed stop and
    /// the drain starts again, so the rollback does not race a process still writing.
    #[cfg(target_os = "linux")]
    #[test]
    fn late_processes_are_stopped_before_a_rollback_without_blockers() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_rollback: true,
            ..ResponseMode::default()
        };
        let mut g = test_guard(&base, mode);
        let spawn = || {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        let (mut subject, mut late) = (spawn(), spawn());
        let k = process::key_of(subject.id()).unwrap();
        let n = process::key_of(late.id()).unwrap();
        g.on_event(&start_event(k, ProcessKey::NONE));
        let mut out = Vec::new();
        g.respond(k, malicious(&g), &mut out);
        assert_eq!(g.pending.len(), 1);
        assert!(g.pending[0].blockers.is_empty());
        // The sensor has delivered everything up to the stop: the rollback is due.
        let stopped_at = g.pending[0].stopped_at;
        // The start of a child of the subject arrives only now, before the rollback ran.
        let mut late_start = start_event(n, k);
        late_start.time = late_start.time.max(stopped_at + WATERMARK_MARGIN);
        let out = g.on_event(&late_start);
        assert!(
            !out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. })),
            "the rollback waits for the late process's writes: {out:?}"
        );
        assert!(g.pending[0].members.contains(&n));
        assert!(
            g.pending[0].stopped_at > stopped_at,
            "the drain starts again from the late stop"
        );
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Warning { message }
                if message.contains("while its rollback was pending"))),
            "{out:?}"
        );
        for _ in 0..200 {
            if state_of(n.pid) == 'T' {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            state_of(n.pid),
            'T',
            "the late process got the allowed stop"
        );
        g.advance(filetime_now() + 2 * WATERMARK_MARGIN);
        let out = g.tick();
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. })),
            "{out:?}"
        );
        for child in [&mut subject, &mut late] {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    /// A process the tree started while deferred whose exit cannot be observed (unknown
    /// creation time) refuses the rollback with the offline command instead of blocking.
    #[cfg(target_os = "linux")]
    #[test]
    fn unverifiable_late_process_refuses_the_deferred_rollback() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let mut blocker = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let b = process::key_of(blocker.id()).unwrap();
        let subject = ProcessKey {
            pid: 4245,
            start_time: 1,
        };
        let unknown = ProcessKey {
            pid: 999_998,
            start_time: 0,
        };
        g.on_event(&start_event(subject, ProcessKey::NONE));
        g.on_event(&start_event(unknown, subject));
        let past = Instant::now() - Duration::from_secs(2);
        g.pending.push(Pending {
            subject,
            members: vec![subject],
            due: past,
            stopped_at: 0,
            deadline: past,
            blockers: vec![b],
            checked: past,
            long_warned: false,
            stop: StopAction::Terminate,
        });
        blocker.kill().unwrap();
        blocker.wait().unwrap();
        let out = g.tick();
        assert_eq!(g.pending(), 0, "{out:?}");
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Warning { message }
            if message.contains("cannot be verified") && message.contains("--process 4245:1"))),
            "{out:?}"
        );
        assert!(
            !out.iter()
                .any(|r| matches!(r, GuardRecord::Rollback { .. }))
        );
    }

    /// Name protection of the convicted subject comes from operating-system facts at the
    /// time of the response (D-225), never from what the process tree does not know: a
    /// subject whose parent is unknown to the tree, a placeholder or missing — the cases a
    /// launcher creates by exiting or by starting before the guard — is **not** shielded, and
    /// neither is one whose live parent is an ordinary process.
    #[cfg(target_os = "linux")]
    #[test]
    fn subject_name_protection_comes_from_the_live_parent() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        // Every subject is taken to run a name-protected image, so the parent decides.
        let protected_image = process::protected_images().remove(0);
        assert!(!process::system_parent_images_for(&protected_image).is_empty());
        let image = Some(protected_image.as_path());
        let mut launcher = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let l = process::key_of(launcher.id()).unwrap();
        let hollowed = ProcessKey {
            pid: 4246,
            start_time: 5,
        };
        let orphan = ProcessKey {
            pid: 4247,
            start_time: 6,
        };
        let under_placeholder = ProcessKey {
            pid: 4248,
            start_time: 7,
        };
        let unseen_parent = ProcessKey {
            pid: 4249,
            start_time: 8,
        };
        g.on_event(&start_event(l, ProcessKey::NONE));
        g.on_event(&start_event(hollowed, l));
        g.on_event(&start_event(orphan, ProcessKey::NONE));
        g.on_event(&start_event(under_placeholder, unseen_parent));
        assert!(
            !g.subject_name_protection(hollowed, image),
            "started by a running unprotected launcher"
        );
        assert!(
            !g.subject_name_protection(orphan, image),
            "no parent known to the tree: no live system parent either"
        );
        assert!(
            !g.subject_name_protection(under_placeholder, image),
            "a parent the guard never saw grants nothing"
        );
        assert!(
            !g.subject_name_protection(
                ProcessKey {
                    pid: 4250,
                    start_time: 9
                },
                image
            ),
            "not in the tree"
        );
        // A real running process whose live parent is this test (an ordinary program), and
        // which the tree has never seen: not shielded.
        assert!(
            !g.subject_name_protection(l, image),
            "the live parent is not a system parent"
        );
        launcher.kill().unwrap();
        launcher.wait().unwrap();
    }

    /// D-224 in the response: a process that refuses the stop rights without being protected
    /// is an alarm (never a quiet skip), a self-made critical process is suspended but not
    /// terminated, and real protection still wins.
    #[test]
    fn refused_and_critical_targets_are_not_skipped_quietly() {
        let facts = |protected: Option<&str>, refused: Option<&str>, only: Option<&str>| {
            process::ProcessFacts {
                image: None,
                protected: protected.map(str::to_owned),
                stop_refused: refused.map(str::to_owned),
                suspend_only: only.map(str::to_owned),
                name_protected: Some("session-critical system process".to_owned()),
                observable: true,
            }
        };
        let refused = facts(None, Some("access denied"), None);
        for stop in [StopAction::Suspend, StopAction::Terminate] {
            assert_eq!(
                target_plan(&refused, false, stop),
                TargetPlan::Refused("access denied".to_owned())
            );
        }
        assert_eq!(
            target_plan(&refused, false, StopAction::None),
            TargetPlan::Leave,
            "no alarm about a stop that was not allowed anyway"
        );
        assert!(
            matches!(
                target_plan(&refused, true, StopAction::Terminate),
                TargetPlan::Protected(_)
            ),
            "the subject's name protection (live system parent) still applies"
        );
        assert!(matches!(
            target_plan(
                &facts(Some("protected process"), Some("x"), None),
                false,
                StopAction::Terminate
            ),
            TargetPlan::Protected(_)
        ));
        assert_eq!(
            target_plan(
                &facts(None, None, Some("marked critical")),
                false,
                StopAction::Terminate
            ),
            TargetPlan::Suspend {
                terminate: false,
                note: "marked critical".to_owned()
            }
        );
        assert_eq!(
            target_plan(&facts(None, None, None), false, StopAction::Terminate),
            TargetPlan::Suspend {
                terminate: true,
                note: String::new()
            }
        );
        let alarm = stop_refused_alarm(
            ProcessKey {
                pid: 7,
                start_time: 9,
            },
            "access denied",
        );
        assert!(
            alarm.starts_with("ALARM") && alarm.contains("7:9") && alarm.contains("NOT protected")
        );
    }

    /// The rule behind it: a live system parent at its exact path, and no recorded creator
    /// that is someone else (parent-PID spoofing).
    #[test]
    fn name_protection_needs_a_system_parent_and_no_other_creator() {
        let image = if cfg!(windows) {
            r"C:\Windows\System32\services.exe"
        } else {
            "/usr/lib/systemd/systemd"
        };
        let parents = vec![PathBuf::from(image)];
        let services = process::ParentFacts {
            key: ProcessKey {
                pid: 700,
                start_time: 3,
            },
            image: Some(PathBuf::from(image)),
        };
        let launcher = process::ParentFacts {
            key: ProcessKey {
                pid: 900,
                start_time: 4,
            },
            image: Some(PathBuf::from(if cfg!(windows) {
                r"C:\Users\a\launcher.exe"
            } else {
                "/tmp/launcher"
            })),
        };
        assert!(name_protection_allowed(Some(&services), None, &parents));
        assert!(name_protection_allowed(
            Some(&services),
            Some(services.key),
            &parents
        ));
        assert!(
            !name_protection_allowed(Some(&services), Some(launcher.key), &parents),
            "the sensor recorded another creator: spoofed parent"
        );
        assert!(!name_protection_allowed(Some(&launcher), None, &parents));
        assert!(
            !name_protection_allowed(None, None, &parents),
            "no live parent"
        );
    }

    /// The tree's head is convicted first but cannot be touched (unknown creation time: a
    /// process older than the guard), so its response stops nothing; the child convicted later
    /// still gets its own response and is suspended and terminated.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_member_convicted_after_an_unstoppable_head_is_stopped() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: false,
            allow_rollback: true,
        };
        let mut g = test_guard(&base, mode);
        let head = ProcessKey {
            pid: 999_997,
            start_time: 0,
        };
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let c = process::key_of(child.id()).unwrap();
        g.on_event(&start_event(head, ProcessKey::NONE));
        g.on_event(&start_event(c, head));
        let mut out = Vec::new();
        g.convict(head, malicious(&g), &mut out);
        let first = response_actions(&out);
        assert!(!first.iter().any(|a| a.action == "suspend"), "{first:#?}");
        assert_ne!(state_of(c.pid), 'T', "the head's response stopped nothing");
        let mut out = Vec::new();
        g.convict(c, malicious(&g), &mut out);
        let second = response_actions(&out);
        let ok = |a: &str| {
            second
                .iter()
                .any(|x| x.target == c && x.action == a && x.ok)
        };
        assert!(ok("suspend") && ok("terminate"), "{second:#?}");
        assert!(!child.wait().unwrap().success(), "the child was terminated");
        assert_eq!(g.summary().responses, 2);
    }

    /// The children variant of the Windows acceptance run, through the guard itself: two
    /// workers of one launcher encrypt and rename one file each. The sensor delivers each write
    /// after the file was renamed away, reports the second worker's rename without its old
    /// name, and then attributes a write on that renamed file to a process outside the tree.
    /// The guard journals its own sample of the file with every activity; the foreign event
    /// left the attacker's content as it was, so the rollback of the launcher's tree puts
    /// both files back at their original paths, and the worker convicted on its own
    /// afterwards changes nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn tree_rollback_ignores_an_unchanged_write_by_another_process() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        let originals = [
            (
                docs.join("avsim-doc-000.docx"),
                b"PK\x03\x04 first original".to_vec(),
            ),
            (
                docs.join("avsim-doc-001.docx"),
                b"PK\x03\x04 second original".to_vec(),
            ),
        ];
        for (p, data) in &originals {
            std::fs::write(p, data).unwrap();
        }
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: false,
            allow_rollback: true,
        };
        let mut g = test_guard(&base, mode);
        // Events must be younger than the baseline copies (plus the capture margin).
        std::thread::sleep(Duration::from_millis(400));
        let t0 = filetime_now();
        // Not running any more when the guard responds (the tree finished or was killed).
        let key = |pid: u32, start_time: u64| ProcessKey { pid, start_time };
        let launcher = key(999_990, t0 - 30);
        let workers = [key(999_991, t0 - 20), key(999_992, t0 - 10)];
        let system = key(4, 5);
        g.on_event(&start_event(launcher, ProcessKey::NONE));
        for w in workers {
            g.on_event(&start_event(w, launcher));
        }
        let file_event = |time: u64, process: ProcessKey, kind: EventKind| Event {
            time,
            process,
            thread_id: None,
            kind,
            source: av_behavior::EventSource::Synthetic,
        };
        let shown = |p: &Path| av_fs::display_path(p);
        let locked = |p: &Path| PathBuf::from(format!("{}.avsimlocked", p.display()));
        for (i, ((p, _), w)) in originals.iter().zip(workers).enumerate() {
            let n = u64::try_from(i).unwrap() * 1000;
            std::fs::write(p, vec![0xA5 ^ u8::try_from(i).unwrap(); 4096]).unwrap();
            std::fs::rename(p, locked(p)).unwrap();
            g.on_event(&file_event(
                t0 + n,
                w,
                EventKind::FileWrite { path: shown(p) },
            ));
            g.on_event(&file_event(
                t0 + n + 1,
                w,
                EventKind::FileRename {
                    // The second rename comes without its old name.
                    from: if i == 0 { shown(p) } else { String::new() },
                    to: shown(&locked(p)),
                },
            ));
        }
        g.on_event(&file_event(
            t0 + 5000,
            system,
            EventKind::FileWrite {
                path: shown(&locked(&originals[1].0)),
            },
        ));
        // The journal has the foreign write with a sample (the guard opened the file).
        assert!(
            g.activities.iter().any(|r| matches!(r,
                Record::Activity { process, state: Some(_), .. } if ProcessKey::from(*process) == system)),
            "{:#?}",
            g.activities
        );
        let listing = |dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let rollbacks = |out: &[GuardRecord]| -> Vec<StepResult> {
            out.iter()
                .filter_map(|r| match r {
                    GuardRecord::Rollback { steps, .. } => Some(steps.clone()),
                    _ => None,
                })
                .flatten()
                .collect()
        };

        let mut out = Vec::new();
        g.convict(launcher, malicious(&g), &mut out);
        g.advance(filetime_now() + 100 * WATERMARK_MARGIN);
        out.extend(g.tick());
        let steps = rollbacks(&out);
        assert_eq!(steps.len(), 2, "{out:#?}");
        assert!(
            steps
                .iter()
                .all(|s| s.ok && matches!(s.step, rollback::Step::Restore { .. })),
            "{steps:#?}"
        );
        assert_eq!(listing(&docs), ["avsim-doc-000.docx", "avsim-doc-001.docx"]);
        for (p, data) in &originals {
            assert_eq!(&std::fs::read(p).unwrap(), data);
        }

        // The second worker is convicted on its own afterwards: its files are handled.
        let mut out = Vec::new();
        g.convict(workers[1], malicious(&g), &mut out);
        g.advance(filetime_now() + 100 * WATERMARK_MARGIN);
        out.extend(g.tick());
        assert!(rollbacks(&out).is_empty(), "{out:#?}");
        assert_eq!(listing(&docs), ["avsim-doc-000.docx", "avsim-doc-001.docx"]);
        assert_eq!(g.summary().rollback_failed, 0);
    }

    #[cfg(target_os = "linux")]
    fn started(
        key: ProcessKey,
        parent: ProcessKey,
        image: &str,
        command_line: &str,
        integrity: av_behavior::Integrity,
    ) -> Event {
        Event {
            time: filetime_now(),
            process: key,
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent,
                image: image.to_owned(),
                command_line: command_line.to_owned(),
                command_line_truncated: false,
                integrity: Some(integrity),
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: av_behavior::EventSource::Synthetic,
        }
    }

    /// The response records of `out`: (subject, decision reasons).
    #[cfg(target_os = "linux")]
    fn responses(out: &[GuardRecord]) -> Vec<(ProcessKey, Vec<String>)> {
        out.iter()
            .filter_map(|r| match r {
                GuardRecord::Response {
                    subject, decision, ..
                } => Some((*subject, decision.reasons.clone())),
                _ => None,
            })
            .collect()
    }

    /// Runs `actor` (with `integrity`) → `cmd.exe` → `vssadmin delete shadows` through `g`.
    #[cfg(target_os = "linux")]
    fn shadow_delete_chain(
        g: &mut Guard,
        actor: ProcessKey,
        integrity: av_behavior::Integrity,
    ) -> Vec<GuardRecord> {
        shadow_delete_events(actor, integrity)
            .iter()
            .flat_map(|ev| g.on_event(ev))
            .collect()
    }

    /// The process starts of `actor` (with `integrity`) → `cmd.exe` → `vssadmin delete shadows`.
    #[cfg(target_os = "linux")]
    fn shadow_delete_events(actor: ProcessKey, integrity: av_behavior::Integrity) -> [Event; 3] {
        use av_behavior::Integrity::High;
        let root = ProcessKey {
            pid: 4000,
            start_time: 1,
        };
        let shell = ProcessKey {
            pid: 4602,
            start_time: 3,
        };
        let tool = ProcessKey {
            pid: 4603,
            start_time: 4,
        };
        [
            started(
                actor,
                root,
                r"C:\Users\u\Downloads\setup-unknown.exe",
                "setup-unknown.exe",
                integrity,
            ),
            started(
                shell,
                actor,
                r"C:\Windows\System32\cmd.exe",
                "cmd.exe /c vssadmin delete shadows /all /quiet",
                High,
            ),
            started(
                tool,
                shell,
                r"C:\Windows\System32\vssadmin.exe",
                "vssadmin delete shadows /all /quiet",
                High,
            ),
        ]
    }

    /// D-456: the early copies of the process starts convict an elevated unknown program at
    /// its first shadow-copy deletion, before any ordered event has arrived; the ordered
    /// events that follow record the behaviour and do not answer a second time. Early starts
    /// convict nobody the ordered path would not: an unelevated actor, a trusted image, or the
    /// rule switched off.
    #[cfg(target_os = "linux")]
    #[test]
    fn early_starts_convict_before_the_ordered_events_arrive() {
        use av_behavior::EventSource::Early;
        let actor = ProcessKey {
            pid: 4601,
            start_time: 2,
        };
        let early = |g: &mut Guard, integrity| -> Vec<GuardRecord> {
            shadow_delete_events(actor, integrity)
                .into_iter()
                .flat_map(|ev| {
                    g.on_early_start(&Event {
                        source: Early,
                        ..ev
                    })
                })
                .collect()
        };
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let out = early(&mut g, av_behavior::Integrity::High);
        let r = responses(&out);
        assert_eq!(r.len(), 1, "{out:#?}");
        assert_eq!(r[0].0, actor);
        assert!(r[0].1.iter().any(|x| x == ELEVATED_UNKNOWN_ID), "{r:?}");
        assert!(r[0].1.iter().any(|x| x == "B-0002"), "{r:?}");
        assert!(g.malicious().contains(&actor));
        // The response carries one action per process of the early tree (the actor, its shell
        // and the tool), as the ordered path's does; none of them runs here.
        let actions: Vec<(u32, &str, bool)> = out
            .iter()
            .filter_map(|r| match r {
                GuardRecord::Response { actions, .. } => Some(actions),
                _ => None,
            })
            .flatten()
            .map(|a| (a.target.pid, a.action.as_str(), a.ok))
            .collect();
        assert_eq!(
            actions,
            [
                (4601, "not-running", true),
                (4602, "not-running", true),
                (4603, "not-running", true)
            ],
            "{out:#?}"
        );
        // Nothing but the response: the ordered events own the records, the score and the tree.
        assert!(
            !out.iter()
                .any(|r| matches!(r, GuardRecord::Behavior { .. })),
            "{out:#?}"
        );
        assert_eq!(g.summary().events, 0);
        let out = shadow_delete_chain(&mut g, actor, av_behavior::Integrity::High);
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Behavior { rule_id, .. } if rule_id == "B-0002")),
            "{out:#?}"
        );
        assert!(responses(&out).is_empty(), "answered twice: {out:#?}");
        assert_eq!(g.summary().responses, 1);

        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let out = early(&mut g, av_behavior::Integrity::Medium);
        assert!(out.is_empty(), "unelevated: {out:#?}");

        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let opts = GuardOptions {
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            freeze_elevated_unknown: false,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(NoTrust))
            .unwrap()
            .0;
        let out = early(&mut g, av_behavior::Integrity::High);
        assert!(out.is_empty(), "switched off: {out:#?}");
    }

    /// Phase 13 WP 3: an elevated program nothing vouches for is convicted at its first
    /// shadow-copy deletion, through the shell it used; the same chain unelevated is left to
    /// the score.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_elevated_unknown_program_is_convicted_at_its_first_shadow_delete() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let actor = ProcessKey {
            pid: 4601,
            start_time: 2,
        };
        let mut g = test_guard(&base, ResponseMode::default());
        let out = shadow_delete_chain(&mut g, actor, av_behavior::Integrity::High);
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Behavior { rule_id, .. } if rule_id == "B-0002")),
            "{out:#?}"
        );
        let r = responses(&out);
        assert_eq!(r.len(), 1, "{out:#?}");
        assert_eq!(r[0].0, actor);
        assert!(r[0].1.iter().any(|x| x == ELEVATED_UNKNOWN_ID), "{r:?}");
        assert!(r[0].1.iter().any(|x| x == "B-0002"), "{r:?}");
        assert!(g.malicious().contains(&actor));

        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mut g = test_guard(&base, ResponseMode::default());
        let out = shadow_delete_chain(&mut g, actor, av_behavior::Integrity::Medium);
        assert!(responses(&out).is_empty(), "unelevated: {out:#?}");

        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            freeze_elevated_unknown: false,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(NoTrust))
            .unwrap()
            .0;
        let out = shadow_delete_chain(&mut g, actor, av_behavior::Integrity::High);
        assert!(responses(&out).is_empty(), "switched off: {out:#?}");
    }

    /// Phase 13 WP 3: a trusted elevated program (a signed system tool) running the same
    /// commands is not convicted by the rule; the same live process judged untrusted is.
    /// D-448: an elevated process is judged when it starts, before any destructive step; an
    /// unelevated process and an elevated interpreter are not.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_elevated_process_is_judged_when_it_starts() {
        let mut holder = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = process::key_of(holder.id()).unwrap();
        let root = ProcessKey {
            pid: 4000,
            start_time: 1,
        };
        let judging = |image: &str, integrity: av_behavior::Integrity| {
            let t = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(t.path()).unwrap();
            let opts = GuardOptions {
                state_dir: base.join("state"),
                drain: Duration::ZERO,
                ..GuardOptions::default()
            };
            let judge = FailingJudge {
                failures: 0,
                calls: std::sync::Arc::default(),
            };
            let calls = std::sync::Arc::clone(&judge.calls);
            let rules = av_behavior::builtin::builtin_rules().unwrap();
            let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(judge))
                .unwrap()
                .0;
            let out = g.on_event(&started(key, root, image, "x", integrity));
            assert!(responses(&out).is_empty(), "{out:#?}");
            let in_flight = g.judging.len();
            if in_flight > 0 {
                let deadline = Instant::now() + Duration::from_secs(30);
                while calls.load(std::sync::atomic::Ordering::SeqCst) == 0
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
                // A second start of the unchanged image is neither hashed nor judged again
                // (audit M-4).
                let out = g.on_event(&started(key, root, image, "x", integrity));
                assert!(responses(&out).is_empty(), "{out:#?}");
                assert_eq!(g.prejudged.len(), 1);
                std::thread::sleep(Duration::from_millis(200));
                assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            }
            in_flight
        };
        let elevated = judging("/usr/bin/sleep", av_behavior::Integrity::High);
        let system = judging("/usr/bin/sleep", av_behavior::Integrity::System);
        let unelevated = judging("/usr/bin/sleep", av_behavior::Integrity::Medium);
        let interpreter = judging(r"C:\Windows\System32\cmd.exe", av_behavior::Integrity::High);
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!((elevated, system), (1, 1));
        assert_eq!((unelevated, interpreter), (0, 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_trusted_elevated_program_is_not_convicted_at_a_shadow_delete() {
        let mut holder = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let actor = process::key_of(holder.id()).unwrap();
        let run = |judge: Box<dyn ImageJudge + Send + Sync>| {
            let t = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(t.path()).unwrap();
            let docs = base.join("docs");
            std::fs::create_dir_all(&docs).unwrap();
            let opts = GuardOptions {
                protect: vec![docs],
                state_dir: base.join("state"),
                drain: Duration::ZERO,
                ..GuardOptions::default()
            };
            let rules = av_behavior::builtin::builtin_rules().unwrap();
            let mut g = Guard::start(opts, rules, DeviceMap::new(), judge)
                .unwrap()
                .0;
            responses(&shadow_delete_chain(
                &mut g,
                actor,
                av_behavior::Integrity::High,
            ))
        };
        let trusted = run(Box::new(TrustAll));
        let untrusted = run(Box::new(NoTrust));
        // Audit I-1 (D-442): a judge that cannot answer is not a judgement "untrusted".
        let unjudged = run(Box::new(FailingJudge::always()));
        let _ = holder.kill();
        let _ = holder.wait();
        assert!(unjudged.is_empty(), "{unjudged:?}");
        assert!(trusted.is_empty(), "{trusted:?}");
        assert_eq!(untrusted.len(), 1, "{untrusted:?}");
        assert_eq!(untrusted[0].0, actor);
    }

    /// Phase 13 WP 4: the first write to a canary convicts its writer at once (a live process
    /// judged untrusted), with the canary as its only indicator; the same write by a trusted
    /// program that is not a script host stays at the indicator's score.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_first_canary_write_convicts_an_untrusted_writer() {
        let mut holder = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let writer = process::key_of(holder.id()).unwrap();
        let run_as = |judge: Box<dyn ImageJudge + Send + Sync>,
                      judge_timeout: Duration,
                      writer: ProcessKey| {
            let t = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(t.path()).unwrap();
            let docs = base.join("docs");
            std::fs::create_dir_all(&docs).unwrap();
            let opts = GuardOptions {
                protect: vec![docs],
                state_dir: base.join("state"),
                drain: Duration::ZERO,
                canaries: true,
                judge_timeout,
                ..GuardOptions::default()
            };
            let rules = av_behavior::builtin::builtin_rules().unwrap();
            let mut g = Guard::start(opts, rules, DeviceMap::new(), judge)
                .unwrap()
                .0;
            let canary = g.canaries.canaries()[0].path.clone();
            std::fs::write(&canary, b"encrypted").unwrap();
            let out = g.on_event(&Event {
                time: filetime_now(),
                process: writer,
                thread_id: None,
                kind: EventKind::FileWrite {
                    path: canary.to_string_lossy().into_owned(),
                },
                source: av_behavior::EventSource::Synthetic,
            });
            let indicators: Vec<String> = out
                .iter()
                .filter_map(|r| match r {
                    GuardRecord::Indicator { id, .. } => Some(id.clone()),
                    _ => None,
                })
                .collect();
            (indicators, responses(&out))
        };
        let run = |judge| run_as(judge, Duration::from_secs(3), writer);
        let (indicators, untrusted) = run(Box::new(NoTrust));
        let (_, trusted) = run(Box::new(TrustAll));
        // Audit I-1 (D-442): a judge that fails, or answers too late, is not a judgement
        // "untrusted": the canary indicator stays at its score.
        let (failed_indicators, failed) = run(Box::new(FailingJudge::always()));
        let slow = SlowJudge {
            delay: Duration::from_secs(2),
            trusted: false,
            calls: std::sync::Arc::default(),
        };
        let (late_indicators, late) = run_as(Box::new(slow), Duration::from_millis(100), writer);
        // Audit M-2: a subject that cannot be observed (the System process) is not convicted.
        let system = ProcessKey {
            pid: 4,
            start_time: 1,
        };
        let (system_indicators, by_system) =
            run_as(Box::new(NoTrust), Duration::from_secs(3), system);
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(failed_indicators, [crate::detect::CANARY_ID]);
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(late_indicators, [crate::detect::CANARY_ID]);
        assert!(late.is_empty(), "{late:?}");
        assert_eq!(system_indicators, [crate::detect::CANARY_ID]);
        assert!(by_system.is_empty(), "{by_system:?}");
        assert_eq!(indicators, [crate::detect::CANARY_ID]);
        assert_eq!(untrusted.len(), 1, "{untrusted:?}");
        assert_eq!(untrusted[0].0, writer);
        assert!(untrusted[0].1.iter().any(|r| r == CANARY_WRITER_ID));
        assert!(trusted.is_empty(), "{trusted:?}");
    }

    /// Audit M-7 (WP 1-4): a canary change counted for a family convicts nobody at once. Only
    /// the process that wrote the canary is judged; its family head (here an untrusted launcher
    /// whose trusted child wrote the canary) is left to the score.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_family_canary_alert_does_not_convict_the_family_head() {
        let mut head_proc = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut writer_proc = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let head = process::key_of(head_proc.id()).unwrap();
        let writer = process::key_of(writer_proc.id()).unwrap();
        let sibling = ProcessKey {
            pid: 4710,
            start_time: 5,
        };
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let plain = docs.join("plain.txt");
        std::fs::write(&plain, b"text").unwrap();
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            canaries: true,
            freeze_elevated_unknown: false,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(TrustNamed("cat")))
            .unwrap()
            .0;
        let medium = av_behavior::Integrity::Medium;
        let mut out = g.on_event(&started(
            head,
            ProcessKey::NONE,
            "/opt/x/launcher",
            "launcher",
            medium,
        ));
        out.extend(g.on_event(&started(sibling, head, "/opt/x/helper", "helper", medium)));
        out.extend(g.on_event(&started(writer, head, "/usr/bin/cat", "cat", medium)));
        let write = |key: ProcessKey, path: &Path| Event {
            time: filetime_now(),
            process: key,
            thread_id: None,
            kind: EventKind::FileWrite {
                path: path.to_string_lossy().into_owned(),
            },
            source: av_behavior::EventSource::Synthetic,
        };
        // The sibling makes the family eligible (two contributors), then the trusted child
        // changes a canary.
        out.extend(g.on_event(&write(sibling, &plain)));
        let canary = g.canaries.canaries()[0].path.clone();
        std::fs::write(&canary, b"encrypted").unwrap();
        out.extend(g.on_event(&write(writer, &canary)));
        let _ = head_proc.kill();
        let _ = head_proc.wait();
        let _ = writer_proc.kill();
        let _ = writer_proc.wait();
        let family_canary = out.iter().any(|r| {
            matches!(r, GuardRecord::Indicator { id, subject, .. }
                if id == crate::detect::CANARY_ID && *subject == head)
        });
        assert!(
            family_canary,
            "the family indicator is still raised: {out:#?}"
        );
        assert!(responses(&out).is_empty(), "{:?}", responses(&out));
    }

    /// Trusts exactly the images with this file name.
    #[cfg(target_os = "linux")]
    struct TrustNamed(&'static str);
    #[cfg(target_os = "linux")]
    impl ImageJudge for TrustNamed {
        fn judge(&self, image: &Path) -> Option<ImageFacts> {
            Some(ImageFacts {
                trusted: image.file_name().is_some_and(|n| n == self.0),
                ..ImageFacts::default()
            })
        }
    }

    /// Trusts every image (to see the softening).
    #[cfg(target_os = "linux")]
    struct TrustAll;
    #[cfg(target_os = "linux")]
    impl ImageJudge for TrustAll {
        fn judge(&self, _image: &Path) -> Option<ImageFacts> {
            Some(ImageFacts {
                trusted: true,
                ..ImageFacts::default()
            })
        }
    }

    /// Cannot judge the first `failures` images it is asked about (no scanner free), then
    /// calls every image untrusted; counts its calls.
    #[cfg(target_os = "linux")]
    struct FailingJudge {
        failures: usize,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    #[cfg(target_os = "linux")]
    impl FailingJudge {
        fn always() -> Self {
            Self {
                failures: usize::MAX,
                calls: std::sync::Arc::default(),
            }
        }
    }
    #[cfg(target_os = "linux")]
    impl ImageJudge for FailingJudge {
        fn judge(&self, _image: &Path) -> Option<ImageFacts> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (n >= self.failures).then(ImageFacts::default)
        }
    }

    #[cfg(target_os = "linux")]
    fn image_judged_of(out: &[GuardRecord]) -> bool {
        out.iter()
            .find_map(|r| match r {
                GuardRecord::Response { image_judged, .. } => Some(*image_judged),
                _ => None,
            })
            .unwrap()
    }

    /// Audit I-1 (D-442): a judgement that failed is not kept. The response to the first
    /// process is not judged; the next process with the same image asks the judge again and
    /// gets its completed judgement.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_judgement_is_not_cached() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let judge = FailingJudge {
            failures: 1,
            calls: std::sync::Arc::clone(&calls),
        };
        let docs = base.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(judge))
            .unwrap()
            .0;
        let spawn = || {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        let mut first = spawn();
        let key = process::key_of(first.id()).unwrap();
        g.on_event(&start_event(key, ProcessKey::NONE));
        let mut out = Vec::new();
        g.respond(key, malicious(&g), &mut out);
        assert!(!image_judged_of(&out), "{out:#?}");
        assert!(!facts_of(&out).trusted_image);
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Warning { message }
                if message.contains("judge failed"))),
            "{out:#?}"
        );
        assert!(g.judged.is_empty() && g.judging.is_empty());
        let mut second = spawn();
        let other = process::key_of(second.id()).unwrap();
        g.on_event(&start_event(other, ProcessKey::NONE));
        let mut out = Vec::new();
        g.respond(other, malicious(&g), &mut out);
        assert!(image_judged_of(&out), "{out:#?}");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(g.judged.len(), 1);
        for c in [&mut first, &mut second] {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Phase 9.5 WP 0: results from other components join the decision; a memory finding
    /// cancels the softening of a trusted image (terminate stays terminate).
    #[cfg(target_os = "linux")]
    #[test]
    fn external_memory_findings_convict_and_cancel_softening() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: false,
            allow_rollback: false,
        };
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            mode,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(TrustAll))
            .unwrap()
            .0;
        let planned_for = |g: &mut Guard, memory: bool| {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap();
            let key = process::key_of(child.id()).unwrap();
            g.on_event(&start_event(key, ProcessKey::NONE));
            // A YARA rule matched a region of the process (the memory scanner's decisive
            // finding).
            let signal = Signal::malicious(
                av_core::SignalSource::Yara,
                95,
                100,
                "MEM_TEST_PAYLOAD",
                "a payload in memory",
            );
            let out = g.external(key, vec![signal], memory);
            let _ = child.kill();
            let _ = child.wait();
            assert!(
                out.iter()
                    .any(|r| matches!(r, GuardRecord::External { subject, .. } if *subject == key)),
                "{out:#?}"
            );
            out.into_iter()
                .find_map(|r| match r {
                    GuardRecord::Response { facts, planned, .. } => Some((facts, planned)),
                    _ => None,
                })
                .expect("the external signal convicts")
        };
        let (facts, softened) = planned_for(&mut g, false);
        assert!(facts.trusted_image && !facts.memory_finding);
        assert_eq!(
            softened.stop,
            av_core::StopAction::Suspend,
            "a trusted image is softened: {softened:?}"
        );
        let (facts, plain) = planned_for(&mut g, true);
        assert!(facts.trusted_image && facts.memory_finding);
        assert_eq!(
            plain.stop,
            av_core::StopAction::Terminate,
            "a memory finding cancels the softening: {plain:?}"
        );
    }

    /// Records what it was asked to quarantine.
    #[cfg(target_os = "linux")]
    struct FakeStore(std::sync::Arc<std::sync::Mutex<Vec<PathBuf>>>);
    #[cfg(target_os = "linux")]
    impl ImageQuarantine for FakeStore {
        fn quarantine(
            &self,
            image: &Path,
            request: &av_quarantine::QuarantineRequest,
        ) -> Result<String, String> {
            assert!(request.expected_sha256.is_some());
            self.0.lock().unwrap().push(image.to_path_buf());
            Ok("item-1".to_owned())
        }
    }

    /// Phase 9.5 WP 0: the embedder's store receives the convicted image.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_injected_store_receives_the_convicted_image() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: true,
            allow_rollback: false,
        };
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut g = test_guard(&base, mode)
            .with_quarantine(Box::new(FakeStore(std::sync::Arc::clone(&asked))));
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = process::key_of(child.id()).unwrap();
        g.on_event(&start_event(key, ProcessKey::NONE));
        let mut out = Vec::new();
        g.respond(key, malicious(&g), &mut out);
        let _ = child.kill();
        let _ = child.wait();
        let actions = out
            .iter()
            .find_map(|r| match r {
                GuardRecord::Response { actions, .. } => Some(actions.clone()),
                _ => None,
            })
            .unwrap();
        let q = actions
            .iter()
            .find(|a| a.action == "quarantine-image")
            .expect("the image is quarantined");
        assert!(q.ok && q.detail.ends_with("item item-1"), "{q:?}");
        let asked = asked.lock().unwrap();
        assert_eq!(asked.len(), 1);
        assert!(asked[0].ends_with("sleep"), "{asked:?}");
    }

    /// A judge that answers after `delay` and counts its calls.
    #[cfg(target_os = "linux")]
    struct SlowJudge {
        delay: Duration,
        trusted: bool,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    #[cfg(target_os = "linux")]
    impl ImageJudge for SlowJudge {
        fn judge(&self, _image: &Path) -> Option<ImageFacts> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.delay);
            Some(ImageFacts {
                trusted: self.trusted,
                ..ImageFacts::default()
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn judged_guard(base: &Path, judge: SlowJudge, timeout: Duration) -> Guard {
        let docs = base.join("docs");
        std::fs::create_dir_all(&docs).unwrap();
        let opts = GuardOptions {
            protect: vec![docs],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            mode: ResponseMode {
                allow_suspend: true,
                allow_terminate: true,
                allow_quarantine: false,
                allow_rollback: false,
            },
            judge_timeout: timeout,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        Guard::start(opts, rules, DeviceMap::new(), Box::new(judge))
            .unwrap()
            .0
    }

    #[cfg(target_os = "linux")]
    fn facts_of(out: &[GuardRecord]) -> ResponseFacts {
        out.iter()
            .find_map(|r| match r {
                GuardRecord::Response { facts, .. } => Some(facts.clone()),
                _ => None,
            })
            .unwrap()
    }

    /// D-478: the judgement a response did not wait for is reported when it arrives, so the
    /// embedder can still block-list the convicted image.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_late_judgement_of_a_convicted_image_is_reported_when_it_arrives() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let judge = SlowJudge {
            delay: Duration::from_millis(600),
            trusted: false,
            calls: std::sync::Arc::clone(&calls),
        };
        let mut g = judged_guard(&base, judge, Duration::from_millis(50));
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = process::key_of(child.id()).unwrap();
        g.on_event(&start_event(key, ProcessKey::NONE));
        let mut out = Vec::new();
        g.respond(key, malicious(&g), &mut out);
        let _ = child.kill();
        let _ = child.wait();
        assert!(!image_judged_of(&out), "{out:#?}");
        let response_sha = out
            .iter()
            .find_map(|r| match r {
                GuardRecord::Response { image_sha256, .. } => image_sha256.clone(),
                _ => None,
            })
            .unwrap();
        assert!(
            !out.iter()
                .any(|r| matches!(r, GuardRecord::LateJudgement { .. })),
            "reported before it arrived: {out:#?}"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let late = loop {
            let found = g.tick().into_iter().find_map(|r| match r {
                GuardRecord::LateJudgement {
                    subject,
                    image_sha256,
                    facts,
                    ..
                } => Some((subject, image_sha256, facts)),
                _ => None,
            });
            if let Some(found) = found {
                break found;
            }
            assert!(Instant::now() < deadline, "no late judgement reported");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(late.0, key);
        assert_eq!(late.1, response_sha);
        assert!(!late.2.trusted);
        // Reported once.
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !g.tick()
                .iter()
                .any(|r| matches!(r, GuardRecord::LateJudgement { .. }))
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Phase 9.5 WP 0: a judge that does not answer in time does not hold the response up:
    /// the image counts as untrusted and a warning says so.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_slow_judge_makes_the_image_untrusted_not_the_response_late() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let judge = SlowJudge {
            delay: Duration::from_secs(5),
            trusted: true,
            calls: std::sync::Arc::clone(&calls),
        };
        let mut g = judged_guard(&base, judge, Duration::from_millis(200));
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = process::key_of(child.id()).unwrap();
        g.on_event(&start_event(key, ProcessKey::NONE));
        let started = Instant::now();
        let mut out = Vec::new();
        g.respond(key, malicious(&g), &mut out);
        let _ = child.kill();
        let _ = child.wait();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!facts_of(&out).trusted_image);
        assert!(
            !image_judged_of(&out),
            "a late judgement is not a judgement"
        );
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::Warning { message }
                if message.contains("did not answer"))),
            "{out:#?}"
        );
    }

    /// Phase 9.5 WP 0: judging starts when a process becomes `Suspicious`; the response uses
    /// that judgement, and a second process with the same image uses the cached one.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_judgement_starts_at_suspicion_and_is_cached_by_content() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let judge = SlowJudge {
            delay: Duration::from_millis(300),
            trusted: true,
            calls: std::sync::Arc::clone(&calls),
        };
        let mut g = judged_guard(&base, judge, Duration::from_secs(10));
        let spawn = || {
            std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .unwrap()
        };
        let mut first = spawn();
        let key = process::key_of(first.id()).unwrap();
        g.on_event(&start_event(key, ProcessKey::NONE));
        let hint = Signal::suspicious(
            av_core::SignalSource::Ransom,
            60,
            50,
            "RANSOM-NOTE",
            "a note",
        );
        let out = g.external(key, vec![hint], false);
        assert!(
            out.iter()
                .any(|r| matches!(r, GuardRecord::External { decision, .. }
                if decision.verdict == Verdict::Suspicious)),
            "{out:#?}"
        );
        // The judgement runs in the background now.
        for _ in 0..100 {
            if calls.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let mut out = Vec::new();
        g.respond(key, malicious(&g), &mut out);
        assert!(facts_of(&out).trusted_image);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        // Same image, another process: the cached judgement.
        let mut second = spawn();
        let other = process::key_of(second.id()).unwrap();
        g.on_event(&start_event(other, ProcessKey::NONE));
        let mut out = Vec::new();
        g.respond(other, malicious(&g), &mut out);
        assert!(facts_of(&out).trusted_image);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        for c in [&mut first, &mut second] {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Phase 9.5 WP 0: without protected folders the guard runs the behaviour rules only; no
    /// file is in scope, and canaries without a folder are refused.
    #[test]
    fn behaviour_only_mode_has_no_file_scope() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let opts = GuardOptions {
            state_dir: base.join("state"),
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let (mut g, records) = Guard::start(
            opts.clone(),
            rules.clone(),
            DeviceMap::new(),
            Box::new(NoTrust),
        )
        .unwrap();
        assert!(records.iter().any(|r| matches!(r,
            GuardRecord::Started { protected, baseline_files: 0, canaries: 0, .. } if protected.is_empty())));
        let p = ProcessKey {
            pid: 999_970,
            start_time: 1,
        };
        g.on_event(&Event {
            time: 10,
            process: p,
            thread_id: None,
            kind: EventKind::FileWrite {
                path: av_fs::display_path(&base.join("a.docx")),
            },
            source: av_behavior::EventSource::Synthetic,
        });
        let s = g.summary();
        assert_eq!(s.events, 1);
        assert_eq!(s.activities, 0);
        assert_eq!(s.out_of_scope, 1);
        let canaries = GuardOptions {
            canaries: true,
            ..opts
        };
        assert!(Guard::start(canaries, rules, DeviceMap::new(), Box::new(NoTrust)).is_err());
    }

    /// Phase 9.5 WP 0: weeks of activity stay within the memory caps (the oldest activities
    /// and the files seen longest ago go first), and a recent conviction still rolls back.
    #[cfg(target_os = "linux")]
    #[test]
    fn long_runs_stay_within_the_caps_and_recent_files_still_roll_back() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        let victim = docs.join("avsim-doc-recent.docx");
        let original = b"PK\x03\x04 the original".to_vec();
        std::fs::write(&victim, &original).unwrap();
        let opts = GuardOptions {
            protect: vec![docs.clone()],
            state_dir: base.join("state"),
            drain: Duration::ZERO,
            mode: ResponseMode {
                allow_suspend: true,
                allow_terminate: true,
                allow_quarantine: false,
                allow_rollback: true,
            },
            max_activities: 500,
            max_files: 200,
            ..GuardOptions::default()
        };
        let rules = av_behavior::builtin::builtin_rules().unwrap();
        let mut g = Guard::start(opts, rules, DeviceMap::new(), Box::new(NoTrust))
            .unwrap()
            .0;
        std::thread::sleep(Duration::from_millis(400));
        let t0 = filetime_now();
        let key = |pid: u32, start_time: u64| ProcessKey { pid, start_time };
        let busy = key(999_980, t0 - 50);
        let attacker = key(999_981, t0 - 40);
        g.on_event(&start_event(busy, ProcessKey::NONE));
        g.on_event(&start_event(attacker, ProcessKey::NONE));
        let event = |time: u64, process: ProcessKey, kind: EventKind| Event {
            time,
            process,
            thread_id: None,
            kind,
            source: av_behavior::EventSource::Synthetic,
        };
        // A long, harmless history over many (missing) files.
        let history = 20_000u64;
        for n in 0..history {
            let path = av_fs::display_path(&docs.join(format!("tmp-{n}.txt")));
            g.on_event(&event(t0 + n, busy, EventKind::FileWrite { path }));
            assert!(g.activities.len() <= 500);
            assert!(g.files.len() <= 200);
            assert!(g.by_path.len() <= 400);
        }
        let summary = g.summary();
        assert!(summary.activities_dropped >= history - 500, "{summary:?}");
        assert!(summary.files_evicted > 0, "{summary:?}");
        // The attack comes last: its write is in memory and is rolled back.
        std::fs::write(&victim, vec![0xA5; 4096]).unwrap();
        g.on_event(&event(
            t0 + history + 10,
            attacker,
            EventKind::FileWrite {
                path: av_fs::display_path(&victim),
            },
        ));
        let mut out = Vec::new();
        g.convict(attacker, malicious(&g), &mut out);
        g.advance(filetime_now() + 100 * WATERMARK_MARGIN);
        out.extend(g.tick());
        let restored = out.iter().any(|r| {
            matches!(r, GuardRecord::Rollback { steps, .. }
                if steps.iter().any(|s| s.ok && matches!(s.step, rollback::Step::Restore { .. })))
        });
        assert!(restored, "{out:#?}");
        assert_eq!(std::fs::read(&victim).unwrap(), original);
    }

    /// Windows CI run 62: the tree was stopped while each worker was inside the open that
    /// truncates its next file (`TRUNCATE_EXISTING`), before any write. The sensor reports
    /// such an open as a write (the content is gone), so the rollback of the launcher's tree
    /// restores the emptied files in place, next to the files that were encrypted and
    /// renamed; the workers convicted on their own afterwards find nothing left to do.
    #[cfg(target_os = "linux")]
    #[test]
    fn files_emptied_by_an_overwriting_open_are_rolled_back() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        let originals: Vec<(PathBuf, Vec<u8>)> = (0..4u8)
            .map(|i| {
                (
                    docs.join(format!("avsim-doc-00{i}.txt")),
                    format!("original text of document {i}\n")
                        .repeat(40)
                        .into_bytes(),
                )
            })
            .collect();
        for (p, data) in &originals {
            std::fs::write(p, data).unwrap();
        }
        let mode = ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: false,
            allow_rollback: true,
        };
        let mut g = test_guard(&base, mode);
        // Events must be younger than the baseline copies (plus the capture margin).
        std::thread::sleep(Duration::from_millis(400));
        let t0 = filetime_now();
        // Not running any more when the guard responds (the tree was killed).
        let key = |pid: u32, start_time: u64| ProcessKey { pid, start_time };
        let launcher = key(999_990, t0 - 30);
        let workers = [key(999_991, t0 - 20), key(999_992, t0 - 10)];
        g.on_event(&start_event(launcher, ProcessKey::NONE));
        for w in workers {
            g.on_event(&start_event(w, launcher));
        }
        let file_event = |time: u64, process: ProcessKey, kind: EventKind| Event {
            time,
            process,
            thread_id: None,
            kind,
            source: av_behavior::EventSource::Synthetic,
        };
        let shown = |p: &Path| av_fs::display_path(p);
        let locked = |p: &Path| PathBuf::from(format!("{}.avsimlocked", p.display()));
        // Each worker encrypts and renames one file (0, 1) and is stopped inside the
        // truncating open of its next one (2, 3).
        for (i, w) in workers.iter().enumerate() {
            let n = u64::try_from(i).unwrap() * 1000;
            let (done, _) = &originals[i];
            std::fs::write(done, vec![0xA5 ^ u8::try_from(i).unwrap(); 4096]).unwrap();
            std::fs::rename(done, locked(done)).unwrap();
            let (emptied, _) = &originals[i + 2];
            std::fs::File::create(emptied).unwrap();
            g.on_event(&file_event(
                t0 + n,
                *w,
                EventKind::FileWrite { path: shown(done) },
            ));
            g.on_event(&file_event(
                t0 + n + 1,
                *w,
                EventKind::FileRename {
                    from: shown(done),
                    to: shown(&locked(done)),
                },
            ));
            g.on_event(&file_event(
                t0 + n + 2,
                *w,
                EventKind::FileWrite {
                    path: shown(emptied),
                },
            ));
        }
        let listing = |dir: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let rollbacks = |out: &[GuardRecord]| -> Vec<Vec<StepResult>> {
            out.iter()
                .filter_map(|r| match r {
                    GuardRecord::Rollback { steps, .. } => Some(steps.clone()),
                    _ => None,
                })
                .collect()
        };

        // The family head first, then each worker on its own (as in the run).
        let mut out = Vec::new();
        g.convict(launcher, malicious(&g), &mut out);
        for w in workers {
            g.convict(w, malicious(&g), &mut out);
        }
        g.advance(filetime_now() + 100 * WATERMARK_MARGIN);
        out.extend(g.tick());
        let steps = rollbacks(&out);
        assert_eq!(steps.len(), 3, "{out:#?}");
        assert_eq!(steps[0].len(), 4, "{out:#?}");
        assert!(
            steps[0].iter().all(|s| s.ok && s.outcome == "restored"),
            "{steps:#?}"
        );
        assert!(steps[1].is_empty() && steps[2].is_empty(), "{steps:#?}");
        let names: Vec<String> = originals
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(listing(&docs), names);
        for (p, data) in &originals {
            assert_eq!(&std::fs::read(p).unwrap(), data, "{}", p.display());
        }
        assert_eq!(g.summary().rollback_failed, 0);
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
