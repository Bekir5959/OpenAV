// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The ransomware guard and the behaviour engine inside the service (Phase 9.5 WP A, D-262).
//!
//! One protection-hub thread — the supervised component `guard` — builds and owns the
//! [`Guard`] (it is not `Send` on Windows) and takes everything from one bounded inbox: sensor
//! events, watermarks, results of other components ([`ServiceCore::guard_external`]) and its
//! once-a-second tick. The sensor runs on its own thread and only sends: a full inbox drops the
//! event and counts it, and the hub turns the count into a `Lost` event for the guard and a
//! warning. A sensor that ends — an error, or an ETW session stopped from outside
//! (`tamper.etw`) — is restarted with back-off while the guard and its state stay. The
//! baseline runs on the hub after the sensor started and reports progress.
//!
//! Guard records become log records within the `av-tlog` field budget: `guard.started`,
//! `behavior.alert`, `guard.indicator`, `guard.external`, `guard.response` (an alarm: never
//! rate limited) after up to [`MAX_ACTION_RECORDS`] `guard.action` records of its own (written
//! first, so the response never shows without them), `guard.rollback`
//! (an alarm) and `guard.warning`. Every response gets an incident id; the full response and
//! rollback records are appended to `guard/incidents.jsonl` under that id.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use av_behavior::{Event, EventKind, EventSource, ProcessKey};
use av_core::{ResponseMode as Allowed, Signal};
use av_ransom::guard::{Guard, GuardOptions, GuardRecord, ImageFacts, ImageJudge, ImageQuarantine};
use av_tlog::{Entry, Severity};

use crate::components::{Component, State};
use crate::config::{GuardConfig, ResponseMode};
use crate::core::ServiceCore;

/// Messages the hub takes from its inbox.
#[derive(Debug, Clone)]
pub enum HubMsg {
    /// A sensor event.
    Event(Event),
    /// An early copy of a process start, ahead of the ordered events (D-456).
    Early(Event),
    /// The sensor has delivered every event up to this time (FILETIME ticks; development
    /// sensors that scan completely).
    Advance(u64),
    /// Results about a process from another component (memory scanner, driver dispatcher).
    External {
        /// The process.
        subject: ProcessKey,
        /// Its signals.
        signals: Vec<Signal>,
        /// A memory-scanner finding.
        memory_finding: bool,
    },
}

/// How a sensor run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensorEnd {
    /// It was asked to stop (or its sink was closed).
    Stopped,
    /// It ended without being asked to: its ETW session was stopped from outside.
    StoppedExternally,
}

/// A source of events for the guard (ETW on Windows, the directory poller elsewhere, a scripted
/// source in tests).
pub trait GuardSensor: Send {
    /// Runs until `stop` is set, `sink` returns `false`, or it fails.
    ///
    /// # Errors
    /// Why the sensor could not run (it is restarted with back-off).
    fn run(
        &mut self,
        sink: &mut dyn FnMut(HubMsg) -> bool,
        stop: &AtomicBool,
    ) -> Result<SensorEnd, String>;
}

/// Builds a sensor from the guard configuration and the guard's state directory.
pub type MakeSensor = dyn Fn(&GuardConfig, &Path) -> Box<dyn GuardSensor> + Send + Sync;

/// Makes a new sensor for every (re)start.
#[derive(Clone)]
pub struct SensorFactory(pub Arc<MakeSensor>);

impl std::fmt::Debug for SensorFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SensorFactory")
    }
}

/// Capacity of the hub's inbox; events that do not fit are counted as lost.
pub const INBOX_CAPACITY: usize = 65_536;
/// ETW session name of the service's guard (the CLI uses its own and never stops this one).
pub const SESSION_NAME: &str = "OpenAV-Service-Guard";
/// Longest time between two progress reports of the hub (the baseline reports while it runs).
pub const GUARD_STALL: Duration = Duration::from_secs(300);
/// Per-action records logged per response at most (the full list is in the incident file).
pub const MAX_ACTION_RECORDS: usize = 8;
/// Largest incident file; beyond it no more details are appended (a warning says so once).
pub const MAX_INCIDENT_BYTES: u64 = 64 * 1024 * 1024;
/// Incident detail file in the guard directory.
pub const INCIDENT_FILE: &str = "incidents.jsonl";
/// Longest wait before a stopped sensor is started again.
const SENSOR_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The hub's inbox, for other components ([`ServiceCore::guard_external`]).
#[derive(Debug, Default)]
pub(crate) struct Inbox {
    tx: Mutex<Option<SyncSender<HubMsg>>>,
}

impl Inbox {
    fn set(&self, tx: Option<SyncSender<HubMsg>>) {
        *self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tx;
    }

    fn send(&self, msg: HubMsg) -> bool {
        let tx = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        tx.is_some_and(|t| t.try_send(msg).is_ok())
    }
}

impl ServiceCore {
    /// Hands results about `subject` from another component to the guard (its decision and,
    /// with `memory_finding`, no response softening). `false` when the guard does not run or
    /// its inbox is full.
    pub fn guard_external(
        &self,
        subject: ProcessKey,
        signals: Vec<Signal>,
        memory_finding: bool,
    ) -> bool {
        self.inner.guard_inbox.send(HubMsg::External {
            subject,
            signals,
            memory_finding,
        })
    }
}

/// What the guard may do under the service's response mode.
#[must_use]
pub fn allowed(mode: ResponseMode, cfg: &GuardConfig) -> Allowed {
    match mode {
        ResponseMode::Passive => Allowed::default(),
        ResponseMode::Policy => Allowed {
            allow_suspend: true,
            allow_rollback: true,
            allow_terminate: cfg.terminate,
            allow_quarantine: cfg.quarantine_image,
        },
    }
}

/// The guard's options from the service configuration.
#[must_use]
pub fn guard_options(core: &ServiceCore) -> GuardOptions {
    let cfg = &core.config().guard;
    let passive = core.config().response == ResponseMode::Passive;
    GuardOptions {
        protect: cfg.protect.clone(),
        state_dir: core.layout().guard_dir(),
        mode: allowed(core.config().response, cfg),
        block_network: cfg.block_network && !passive,
        // Canaries need a protected folder; without one the guard runs the behaviour rules only.
        canaries: cfg.canaries && !cfg.protect.is_empty(),
        baseline: cfg.baseline,
        baseline_max_files: cfg.baseline_max_files,
        backup: av_ransom::backup::BackupConfig {
            max_total_bytes: cfg.backup_quota_mb.saturating_mul(1024 * 1024),
            ..av_ransom::backup::BackupConfig::default()
        },
        ..GuardOptions::default()
    }
}

/// Judges process images with the service's sandboxed workers.
struct WorkerJudge(ServiceCore);

impl ImageJudge for WorkerJudge {
    fn judge(&self, image: &Path) -> Option<ImageFacts> {
        // An image that cannot be read, or a scan that fails (no idle worker, D-283), is "not
        // judged", never "untrusted" (D-442).
        let data = read_image(image).ok()?;
        let name = image
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let r = self.0.scan_bytes(&name, &data).ok()?;
        Some(ImageFacts {
            trusted: r.reputation == av_core::Reputation::Known
                && !r.listed_signer
                && !r.hash_mismatch,
            listed_signer: r.listed_signer,
            hash_mismatch: r.hash_mismatch,
        })
    }
}

fn read_image(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = av_fs::open_file_no_follow(path, false)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut data = Vec::new();
    f.file()
        .take(u64::try_from(av_worker::proto::MAX_DATA).unwrap_or(u64::MAX))
        .read_to_end(&mut data)?;
    Ok(data)
}

/// Quarantines convicted images in the service's quarantine store (one store for every
/// quarantined item).
struct ServiceStore(ServiceCore);

impl ImageQuarantine for ServiceStore {
    fn quarantine(
        &self,
        image: &Path,
        request: &av_quarantine::QuarantineRequest,
    ) -> Result<String, String> {
        let store = self.0.quarantine_store()?;
        let store = store.as_ref().ok_or("quarantine store unavailable")?;
        store
            .quarantine(image, request)
            .map(|o| o.id)
            .map_err(|e| e.to_string())
    }
}

/// The platform's sensor.
#[must_use]
pub fn platform_sensor(cfg: &GuardConfig, state_dir: &Path) -> Box<dyn GuardSensor> {
    #[cfg(windows)]
    {
        let _ = (cfg, state_dir);
        Box::new(EtwSensor)
    }
    #[cfg(not(windows))]
    {
        Box::new(PollSensor {
            roots: cfg.protect.clone(),
            exclude: vec![state_dir.to_path_buf()],
            max_files: cfg.baseline_max_files,
            poll: Duration::from_secs(1),
        })
    }
}

/// The ETW sensor under the service's own session name.
#[cfg(windows)]
struct EtwSensor;

#[cfg(windows)]
impl GuardSensor for EtwSensor {
    fn run(
        &mut self,
        sink: &mut dyn FnMut(HubMsg) -> bool,
        stop: &AtomicBool,
    ) -> Result<SensorEnd, String> {
        let cfg = av_behavior::EtwConfig {
            session_name: SESSION_NAME.to_owned(),
            // The elevated-unknown rule must act within the reorder holdback (D-456).
            early_starts: true,
            ..av_behavior::EtwConfig::default()
        };
        let stats = av_behavior::win::run_etw_sensor(
            &cfg,
            &mut |ev| {
                sink(if ev.source == av_behavior::EventSource::Early {
                    HubMsg::Early(ev)
                } else {
                    HubMsg::Event(ev)
                })
            },
            stop,
        )
        .map_err(|e| e.to_string())?;
        Ok(if stats.session_stopped_externally {
            SensorEnd::StoppedExternally
        } else {
            SensorEnd::Stopped
        })
    }
}

/// The development sensor: complete scans of the protected folders, without process
/// attribution (machine-wide indicators only).
#[cfg(not(windows))]
struct PollSensor {
    roots: Vec<PathBuf>,
    exclude: Vec<PathBuf>,
    max_files: usize,
    poll: Duration,
}

#[cfg(not(windows))]
impl GuardSensor for PollSensor {
    fn run(
        &mut self,
        sink: &mut dyn FnMut(HubMsg) -> bool,
        stop: &AtomicBool,
    ) -> Result<SensorEnd, String> {
        let mut poller = av_ransom::devsensor::DirPoller::new(
            self.roots.clone(),
            self.exclude.clone(),
            self.max_files,
        );
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(self.poll);
            let t = av_ransom::guard::filetime_now();
            for ev in poller.poll(ProcessKey::NONE, t) {
                if !sink(HubMsg::Event(ev)) {
                    return Ok(SensorEnd::Stopped);
                }
            }
            if !sink(HubMsg::Advance(t)) {
                return Ok(SensorEnd::Stopped);
            }
        }
        Ok(SensorEnd::Stopped)
    }
}

/// Runs the sensor until `stop`, restarting it with back-off; never touches the guard.
fn sensor_loop(
    core: &ServiceCore,
    factory: &SensorFactory,
    tx: &SyncSender<HubMsg>,
    lost: &AtomicU64,
    stop: &AtomicBool,
) {
    let cfg = core.config().guard.clone();
    let state_dir = core.layout().guard_dir();
    let mut backoff = Duration::from_secs(1);
    while !stop.load(Ordering::Acquire) {
        let mut sensor = (factory.0)(&cfg, &state_dir);
        let started = Instant::now();
        let mut sink = |msg: HubMsg| match tx.try_send(msg) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                lost.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        };
        let end = sensor.run(&mut sink, stop);
        if stop.load(Ordering::Acquire) || core.is_shutting_down() {
            return;
        }
        match end {
            Ok(SensorEnd::StoppedExternally) => core.alarm(
                "tamper.etw",
                "the guard's ETW session was stopped from outside; the sensor is restarted",
            ),
            Ok(SensorEnd::Stopped) => core.record(Entry::new(
                Severity::Warning,
                "guard.sensor_stopped",
                "guard",
                "the guard's sensor ended without being asked to; it is restarted",
            )),
            Err(e) => core.record(Entry::new(
                Severity::Warning,
                "guard.sensor_failed",
                "guard",
                &format!("the guard's sensor failed and is restarted: {e}"),
            )),
        }
        // Events may be missing while it is down.
        lost.fetch_add(1, Ordering::Relaxed);
        if started.elapsed() > Duration::from_secs(300) {
            backoff = Duration::from_secs(1);
        }
        if core.sleep(backoff) {
            return;
        }
        backoff = backoff.saturating_mul(2).min(SENSOR_BACKOFF_MAX);
    }
}

/// Subjects whose incident id is remembered at most; the oldest is forgotten first (audit B-9).
const MAX_OPEN_INCIDENTS: usize = 4096;

/// Response incidents and the file with their full records.
struct Incidents {
    file: PathBuf,
    /// Start stamp of this guard run (seconds since 1970), part of every id so that ids stay
    /// unique in the incident file across component restarts (audit B-9).
    run: u64,
    next: u64,
    by_subject: BTreeMap<ProcessKey, String>,
    /// Subjects in the order their incidents were opened, for the bound.
    order: VecDeque<ProcessKey>,
    full_warned: bool,
}

impl Incidents {
    fn new(dir: &Path, run: u64) -> Self {
        Self {
            file: dir.join(INCIDENT_FILE),
            run,
            next: 1,
            by_subject: BTreeMap::new(),
            order: VecDeque::new(),
            full_warned: false,
        }
    }

    fn open(&mut self, subject: ProcessKey) -> String {
        let id = format!(
            "{}-{}-{:x}-{}",
            subject.pid, subject.start_time, self.run, self.next
        );
        self.next = self.next.saturating_add(1);
        if self.by_subject.insert(subject, id.clone()).is_some() {
            self.order.retain(|k| *k != subject);
        }
        self.order.push_back(subject);
        while self.order.len() > MAX_OPEN_INCIDENTS {
            if let Some(old) = self.order.pop_front() {
                self.by_subject.remove(&old);
            }
        }
        id
    }

    fn of(&self, subject: &ProcessKey) -> String {
        self.by_subject.get(subject).cloned().unwrap_or_default()
    }

    /// Appends `record` under `incident`; `Err` once when the file is full or unwritable.
    fn append(&mut self, incident: &str, record: &GuardRecord) -> Result<(), String> {
        let size = std::fs::metadata(&self.file).map_or(0, |m| m.len());
        if size >= MAX_INCIDENT_BYTES {
            if self.full_warned {
                return Ok(());
            }
            self.full_warned = true;
            return Err(format!(
                "{} reached {MAX_INCIDENT_BYTES} bytes: no more incident details are kept",
                self.file.display()
            ));
        }
        let line = serde_json::json!({"incident": incident, "record": record});
        let mut text = line.to_string();
        text.push('\n');
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .map_err(|e| format!("{}: {e}", self.file.display()))
    }
}

fn key_text(k: &ProcessKey) -> String {
    format!("{}:{}", k.pid, k.start_time)
}

fn verdict_text(v: av_core::Verdict) -> &'static str {
    match v {
        av_core::Verdict::Clean => "clean",
        av_core::Verdict::Suspicious => "suspicious",
        av_core::Verdict::Malicious => "malicious",
    }
}

/// Writes one guard record as log records.
fn log_record(core: &ServiceCore, incidents: &mut Incidents, rec: &GuardRecord) {
    match rec {
        GuardRecord::Started {
            protected,
            baseline_files,
            baseline_errors,
            canaries,
            journal_bad_lines,
        } => core.record(
            Entry::new(
                Severity::Info,
                "guard.started",
                "guard",
                "ransomware guard on",
            )
            .field("protected", protected.len())
            .field("baseline_files", baseline_files)
            .field("baseline_errors", baseline_errors)
            .field("canaries", canaries)
            .field("journal_bad_lines", journal_bad_lines),
        ),
        GuardRecord::Behavior {
            rule_id,
            subject,
            image,
            verdict,
        } => core.record(
            Entry::new(
                Severity::Warning,
                "behavior.alert",
                "guard",
                &format!("behaviour rule {rule_id} fired"),
            )
            .field("rule", rule_id)
            .field("subject", key_text(subject))
            .field("image", image.as_deref().unwrap_or(""))
            .field("verdict", verdict_text(*verdict)),
        ),
        GuardRecord::Indicator {
            id,
            subject,
            family,
            reason,
            decision,
        } => core.record(
            Entry::new(Severity::Warning, "guard.indicator", "guard", reason)
                .field("indicator", id)
                .field("subject", key_text(subject))
                .field("family", family)
                .field("verdict", verdict_text(decision.verdict))
                .field("score", decision.score),
        ),
        GuardRecord::External {
            subject,
            ids,
            memory_finding,
            decision,
        } => core.record(
            Entry::new(
                Severity::Info,
                "guard.external",
                "guard",
                "results from another component",
            )
            .field("subject", key_text(subject))
            .field("signals", ids.join(","))
            .field("memory_finding", memory_finding)
            .field("verdict", verdict_text(decision.verdict)),
        ),
        GuardRecord::Response {
            subject,
            image,
            image_sha256,
            decision,
            facts,
            image_judged,
            planned,
            taken,
            actions,
        } => {
            let incident = incidents.open(*subject);
            remember_convicted(
                core,
                &incident,
                image.as_deref(),
                image_sha256.as_deref(),
                decision.verdict,
                facts,
                *image_judged,
            );
            // Suspended processes are frozen in the driver too (Phase 13 WP 5, D-441).
            for a in actions.iter().filter(|a| a.ok && a.action == "suspend") {
                core.freeze_process(a.target);
            }
            for a in actions.iter().take(MAX_ACTION_RECORDS) {
                core.record(
                    Entry::new(
                        if a.ok {
                            Severity::Info
                        } else {
                            Severity::Warning
                        },
                        "guard.action",
                        "guard",
                        &a.detail,
                    )
                    .field("incident", &incident)
                    .field("target", key_text(&a.target))
                    .field("action", &a.action)
                    .field("ok", a.ok),
                );
            }
            // The response record is written after its action records: a reader that sees the
            // response finds its actions too (D-456).
            let failed = actions.iter().filter(|a| !a.ok).count();
            core.record(
                Entry::new(
                    Severity::Alarm,
                    "guard.response",
                    "guard",
                    &format!(
                        "process tree of {} convicted: {} action(s), {failed} failed",
                        key_text(subject),
                        actions.len()
                    ),
                )
                .field("incident", &incident)
                .field("subject", key_text(subject))
                .field("image", image.as_deref().unwrap_or(""))
                .field("verdict", verdict_text(decision.verdict))
                .field("score", decision.score)
                .field("reasons", decision.reasons.join(","))
                .field("planned_stop", format!("{:?}", planned.stop).to_lowercase())
                .field("taken_stop", format!("{:?}", taken.stop).to_lowercase())
                .field("rollback", taken.rollback)
                .field("quarantine_image", taken.quarantine_image)
                .field("memory_finding", facts.memory_finding)
                .field("actions_failed", failed),
            );
            if let Err(e) = incidents.append(&incident, rec) {
                core.record(Entry::new(Severity::Warning, "guard.warning", "guard", &e));
            }
        }
        GuardRecord::Rollback { subject, steps } => {
            let incident = incidents.of(subject);
            let restored = steps.iter().filter(|s| s.ok).count();
            core.record(
                Entry::new(
                    Severity::Alarm,
                    "guard.rollback",
                    "guard",
                    &format!(
                        "rollback for {}: {restored} of {} step(s) done",
                        key_text(subject),
                        steps.len()
                    ),
                )
                .field("incident", &incident)
                .field("subject", key_text(subject))
                .field("restored", restored)
                .field("failed", steps.len().saturating_sub(restored)),
            );
            for st in steps.iter().filter(|s| !s.ok).take(MAX_ACTION_RECORDS) {
                core.record(
                    Entry::new(
                        Severity::Warning,
                        "guard.rollback_step",
                        "guard",
                        &st.detail,
                    )
                    .field("incident", &incident)
                    .field("outcome", &st.outcome),
                );
            }
            if let Err(e) = incidents.append(&incident, rec) {
                core.record(Entry::new(Severity::Warning, "guard.warning", "guard", &e));
            }
        }
        GuardRecord::LateJudgement {
            subject,
            image,
            image_sha256,
            facts,
        } => {
            // The response had no judgement (D-442), so it block-listed nothing; an untrusted
            // judgement arriving now completes it (D-478). Interpreters and protected processes
            // never get here.
            core.record(
                Entry::new(
                    Severity::Info,
                    "guard.late_judgement",
                    "guard",
                    "the judgement of a convicted image arrived after the response",
                )
                .field("subject", key_text(subject))
                .field("image", image)
                .field("sha256", image_sha256)
                .field("trusted", facts.trusted),
            );
            if !facts.trusted {
                let incident = incidents.of(subject);
                if let Err(e) = core.block_content(image_sha256, image, &incident) {
                    core.record(
                        Entry::new(Severity::Warning, "blocklist.refused", "guard", &e)
                            .field("incident", &incident)
                            .field("image", image)
                            .field("sha256", image_sha256),
                    );
                }
            }
        }
        GuardRecord::Timing { subject, message } => core.record(
            Entry::new(Severity::Info, "guard.timing", "guard", message)
                .field("subject", key_text(subject)),
        ),
        GuardRecord::Warning { message } => core.record(Entry::new(
            Severity::Warning,
            "guard.warning",
            "guard",
            message,
        )),
    }
}

/// Whether a convicted process tree's image may go on the block list (Phase 13 WP 2): only for
/// a Malicious decision, never for a trusted image (OS-verified trusted signer or clean hash), a
/// script host or interpreter (the image is innocent, the code it ran is not) or a process that
/// must not be touched — and only when the image was judged: facts without a completed
/// judgement (judge busy, late or failed) say "untrusted" about any program (D-442).
fn blockable(verdict: av_core::Verdict, facts: &av_core::ResponseFacts, judged: bool) -> bool {
    verdict == av_core::Verdict::Malicious
        && judged
        && !facts.trusted_image
        && !facts.interpreter
        && facts.protected.is_none()
}

/// Puts the image of a convicted process tree on the block list, so the driver refuses the
/// same content at its next start and every scan calls it Malicious.
fn remember_convicted(
    core: &ServiceCore,
    incident: &str,
    image: Option<&str>,
    sha256: Option<&str>,
    verdict: av_core::Verdict,
    facts: &av_core::ResponseFacts,
    judged: bool,
) {
    let Some(sha256) = sha256 else {
        return;
    };
    if !blockable(verdict, facts, judged) {
        return;
    }
    let image = image.unwrap_or("");
    if let Err(e) = core.block_content(sha256, image, incident) {
        core.record(
            Entry::new(Severity::Warning, "blocklist.refused", "guard", &e)
                .field("incident", incident)
                .field("image", image)
                .field("sha256", sha256),
        );
    }
}

fn log_all(core: &ServiceCore, incidents: &mut Incidents, records: &[GuardRecord]) {
    for r in records {
        log_record(core, incidents, r);
    }
    // A process that became suspicious gets its memory scanned while the result can still
    // change the response (Phase 9.5 WP B); the feed skips processes it already scanned.
    if core.config().guard.memory_scan {
        for subject in suspicious_subjects(records) {
            core.request_memscan(subject);
        }
    }
}

/// The processes `records` show as suspicious, and convicted ones (their memory is scanned for
/// the record even when the response came first); machine-wide subjects and results of the
/// memory scanner itself excluded.
fn suspicious_subjects(records: &[GuardRecord]) -> Vec<ProcessKey> {
    let mut out: Vec<ProcessKey> = Vec::new();
    for r in records {
        let subject = match r {
            GuardRecord::Behavior {
                subject,
                verdict: av_core::Verdict::Suspicious,
                ..
            } => *subject,
            GuardRecord::Indicator {
                subject, decision, ..
            }
            | GuardRecord::External {
                subject,
                decision,
                memory_finding: false,
                ..
            } if decision.verdict == av_core::Verdict::Suspicious => *subject,
            GuardRecord::Response { subject, .. } => *subject,
            _ => continue,
        };
        if subject != ProcessKey::NONE && !out.contains(&subject) {
            out.push(subject);
        }
    }
    out
}

/// One run of the `guard` component: sensor thread, guard, inbox loop until shutdown.
///
/// # Errors
/// The guard could not start (it is restarted by the supervisor).
pub fn run_hub(core: &ServiceCore, component: &Component) -> Result<(), String> {
    let epoch = core.config_epoch();
    if !core.config().guard.enabled {
        component.set(State::Disabled("off in the configuration".into()));
        core.wait_reconfigured(epoch);
        return Ok(());
    }
    let (tx, rx) = mpsc::sync_channel::<HubMsg>(INBOX_CAPACITY);
    let lost = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let factory = core
        .options()
        .guard_sensor
        .clone()
        .unwrap_or_else(|| SensorFactory(Arc::new(platform_sensor)));
    // The sensor first, so that the baseline below does not open a window without events.
    let sensor = {
        let core = core.clone();
        let tx = tx.clone();
        let lost = Arc::clone(&lost);
        let stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("av-service-guard-sensor".into())
            .spawn(move || sensor_loop(&core, &factory, &tx, &lost, &stop))
            .map_err(|e| format!("guard sensor thread: {e}"))?
    };
    let stop_sensor = |sensor: std::thread::JoinHandle<()>| {
        stop.store(true, Ordering::Release);
        let _ = sensor.join();
    };
    let rules = match av_cli::behave::load_rules(None) {
        Ok(r) => r,
        Err(e) => {
            stop_sensor(sensor);
            return Err(e);
        }
    };
    let started = Guard::start_reporting(
        guard_options(core),
        rules,
        av_cli::behave::platform_devices(),
        Box::new(WorkerJudge(core.clone())),
        &mut || component.progress(),
    );
    let (guard, records) = match started {
        Ok(g) => g,
        Err(e) => {
            stop_sensor(sensor);
            return Err(format!("the guard did not start: {e}"));
        }
    };
    let mut guard = guard.with_quarantine(Box::new(ServiceStore(core.clone())));
    let run = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut incidents = Incidents::new(&core.layout().guard_dir(), run);
    log_all(core, &mut incidents, &records);
    core.inner.guard_inbox.set(Some(tx));
    component.set(State::Running);
    let mut last_tick = Instant::now();
    while !core.must_stop(epoch) {
        let out = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(HubMsg::Event(ev)) => guard.on_event(&ev),
            Ok(HubMsg::Early(ev)) => guard.on_early_start(&ev),
            Ok(HubMsg::Advance(t)) => {
                guard.advance(t);
                Vec::new()
            }
            Ok(HubMsg::External {
                subject,
                signals,
                memory_finding,
            }) => guard.external(subject, signals, memory_finding),
            Err(RecvTimeoutError::Timeout) => Vec::new(),
            Err(RecvTimeoutError::Disconnected) => break,
        };
        log_all(core, &mut incidents, &out);
        let dropped = lost.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            let reason = "the guard's inbox was full or its sensor restarted".to_owned();
            let out = guard.on_event(&Event {
                time: av_ransom::guard::filetime_now(),
                process: ProcessKey::NONE,
                thread_id: None,
                kind: EventKind::Lost {
                    count: dropped,
                    reason: reason.clone(),
                },
                source: EventSource::Synthetic,
            });
            log_all(core, &mut incidents, &out);
            core.record(
                Entry::new(Severity::Warning, "guard.lost", "guard", &reason)
                    .field("count", dropped),
            );
        }
        if last_tick.elapsed() >= Duration::from_secs(1) {
            last_tick = Instant::now();
            let out = guard.tick();
            log_all(core, &mut incidents, &out);
            component.progress();
        }
    }
    core.inner.guard_inbox.set(None);
    stop_sensor(sensor);
    let (records, _summary) = guard.finish();
    log_all(core, &mut incidents, &records);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pid: u32) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: 1000 + u64::from(pid),
        }
    }

    /// Phase 13 WP 2: only the image of a Malicious tree that is neither trusted, an
    /// interpreter nor protected goes on the block list.
    #[test]
    fn only_untrusted_non_interpreter_images_of_malicious_trees_are_blockable() {
        let plain = av_core::ResponseFacts::default();
        assert!(blockable(av_core::Verdict::Malicious, &plain, true));
        assert!(!blockable(av_core::Verdict::Suspicious, &plain, true));
        assert!(!blockable(av_core::Verdict::Clean, &plain, true));
        let trusted = av_core::ResponseFacts {
            trusted_image: true,
            ..av_core::ResponseFacts::default()
        };
        assert!(!blockable(av_core::Verdict::Malicious, &trusted, true));
        let interpreter = av_core::ResponseFacts {
            interpreter: true,
            ..av_core::ResponseFacts::default()
        };
        assert!(!blockable(av_core::Verdict::Malicious, &interpreter, true));
        let protected = av_core::ResponseFacts {
            protected: Some("critical process".into()),
            ..av_core::ResponseFacts::default()
        };
        assert!(!blockable(av_core::Verdict::Malicious, &protected, true));
    }

    /// Audit B-9: ids differ between guard runs for the same subject, and the map of open
    /// incidents is bounded, forgetting the oldest subject first.
    #[test]
    fn incident_ids_are_unique_across_runs_and_the_map_is_bounded() {
        let dir = Path::new("unused");
        let mut first = Incidents::new(dir, 0x10);
        let mut second = Incidents::new(dir, 0x11);
        let a = first.open(key(7));
        let b = second.open(key(7));
        assert_ne!(a, b, "a restarted guard does not reuse an id");
        assert_eq!(first.of(&key(7)), a);

        let mut many = Incidents::new(dir, 1);
        let total = u32::try_from(MAX_OPEN_INCIDENTS).unwrap() + 10;
        for pid in 0..total {
            many.open(key(pid));
        }
        assert_eq!(many.by_subject.len(), MAX_OPEN_INCIDENTS);
        assert_eq!(many.order.len(), MAX_OPEN_INCIDENTS);
        assert!(
            many.of(&key(0)).is_empty(),
            "the oldest subject is forgotten"
        );
        assert!(!many.of(&key(total - 1)).is_empty());
        // Reopening a remembered subject moves it to the newest end instead of duplicating it.
        let again = many.open(key(20));
        assert_eq!(many.order.len(), MAX_OPEN_INCIDENTS);
        assert_eq!(many.of(&key(20)), again);
    }

    /// Audit I-1 (D-442): the block list takes only an image with a completed judgement that
    /// does not call it trusted; facts without a judgement look "untrusted" for any program.
    #[test]
    fn only_a_judged_untrusted_image_is_blockable() {
        let facts = |trusted_image: bool| av_core::ResponseFacts {
            trusted_image,
            interpreter: false,
            memory_finding: false,
            listed_signer: false,
            hash_mismatch: false,
            protected: None,
            image_known: true,
        };
        let malicious = av_core::Verdict::Malicious;
        assert!(blockable(malicious, &facts(false), true));
        assert!(!blockable(malicious, &facts(false), false), "not judged");
        assert!(!blockable(malicious, &facts(true), true), "judged trusted");
        assert!(!blockable(
            av_core::Verdict::Suspicious,
            &facts(false),
            true
        ));
    }
}
