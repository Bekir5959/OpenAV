// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The platform-neutral service core (Phase 9 WP E, D-171).
//!
//! One [`ServiceCore`] owns the private data directory ([`Layout`]), the configuration, the
//! tamper-evident event log (`av-tlog`, the single place every alarm, detection, response and
//! update lands), the definition store (`av-update`), the pool of sandboxed parsing workers
//! (`av-worker`) and the IPC verbs (`av-ipc`). The loops that drive it (IPC accept, heartbeat,
//! monitor, real-time) are started by [`crate::host`].

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use av_ipc::message::{DefinitionsStatus, LogStatus, RealtimeStatus};
use av_ipc::policy::{ClientRole, authorize, file_sha256};
use av_ipc::{
    AllowedImage, BindError, ClientIdentity, Endpoint, Request, Response, Server, ServiceStatus,
    Verifier,
};
use av_sandbox::{SandboxCommand, SandboxPolicy};
use av_tlog::{Entry, Fallback, Log, LogKey, LogOptions, Severity};
use av_update::{DefinitionStore, DirSource, Keyset, Manifest, Validator};
use av_worker::client::{WorkerClient, WorkerPool, WorkerSpec};
use av_worker::report::WorkerReport;

use crate::components::{Component, Registry, State};
use crate::config::{Config, Layout, ResponseMode};
use crate::integrity::{Finding, IntegrityMonitor, ProtectedItem};
use crate::platform;
use crate::response::{Action, Facts, is_interpreter, plan_file};

/// How long an `authorise_stop` stays valid.
pub const STOP_AUTHORISATION: Duration = Duration::from_secs(60);
/// Most records per kind per minute (the excess is counted and reported in the next admitted
/// record of that kind, never dropped silently).
const RATE_LIMIT_PER_MINUTE: u32 = 30;

/// Automatic quarantines per minute at most; beyond that a detection is alerted but its file is
/// left in place (D-258: a compromised worker cannot make the service move a flood of user
/// files).
const QUARANTINES_PER_MINUTE: u32 = 20;
/// File in `run/` the service writes when it stops on request (authorised or system shutdown):
/// the watchdog then leaves it stopped. Removed at every start.
pub const STOP_MARKER: &str = "stopped-on-request";
/// Least time between two attempts to start a missing worker pool.
pub const WORKER_RETRY: Duration = Duration::from_secs(10);
/// How long one monitor check may run (plus four monitor intervals) before the heartbeat
/// stops making progress.
pub const MONITOR_STALL: Duration = Duration::from_secs(300);
/// First wait before a supervised component is restarted after an error or a panic; it
/// doubles with every restart in a row up to [`RESTART_BACKOFF_MAX`].
pub const RESTART_BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// Longest wait before a supervised component is restarted.
pub const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A component that ran this long before it failed starts again from the first back-off.
pub const RESTART_BACKOFF_RESET: Duration = Duration::from_secs(300);
/// Time between heartbeats (the progress the watchdog requires).
pub const HEARTBEAT: Duration = Duration::from_secs(1);
/// The programs of an installation (without the executable suffix).
pub const PROGRAMS: &[&str] = &[
    "av-service",
    "av-worker",
    "av-cli",
    "av-agent",
    "av-tray",
    "av-desktop",
    "av-rar-worker",
    "av-emu-worker",
];

/// Seconds since the Unix epoch.
#[must_use]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Everything the core needs to start.
#[derive(Debug, Clone)]
pub struct CoreOptions {
    /// The private data directory.
    pub data_dir: PathBuf,
    /// The directory of the installed programs.
    pub install_dir: PathBuf,
    /// The IPC endpoint.
    pub endpoint: Endpoint,
    /// Allowed client images; `None`: `av-cli` (CLI), `av-agent`, `av-tray` and `av-desktop`
    /// (agent) and `av-service` (watchdog) of the install directory.
    pub clients: Option<Vec<AllowedImage>>,
    /// Trusted update keys; `None`: the compiled-in root keyset. Only embedders and tests pass
    /// another one; the service program never does.
    pub root_keyset: Option<Keyset>,
    /// The worker program; `None`: `av-worker` in the install directory.
    pub worker_program: Option<PathBuf>,
    /// The SCM names of the service and the watchdog (Windows; their configuration is
    /// monitored and the watchdog restarted). `None` in console mode.
    pub scm_names: Option<(String, String)>,
    /// The guard's event source; `None`: the platform sensor (ETW on Windows, the directory
    /// poller elsewhere). Tests pass a scripted one.
    pub guard_sensor: Option<crate::guard::SensorFactory>,
    /// The driver's port; `None`: the minifilter's communication port (Windows). Tests pass a
    /// `MockPort`.
    pub driver_port: Option<crate::driver::PortFactory>,
    /// The processes the driver protects; `None`: the service and its watchdog. A test-only
    /// hook (the service program never sets it): tests change the set while the port stays
    /// connected (audit A-6, D-290).
    pub protected_pids: Option<crate::driver::PidSource>,
    /// How long an on-demand scan may stay paused; `None`: `scan::PAUSE_LIMIT`. A test-only
    /// hook (the service program never sets it): tests cannot wait half an hour (audit A-3,
    /// D-291).
    pub scan_pause_limit: Option<Duration>,
    /// Changes the service's launch protection; `None`: the service control manager, for the
    /// service named in `scm_names`. A test-only hook (the service program never sets it).
    pub launch_protector: Option<LaunchProtector>,
    /// How long an `authorise_stop` stays valid; `None`: [`STOP_AUTHORISATION`]. A test-only
    /// hook (the service program never sets it): tests cannot wait a minute for the expiry.
    pub stop_authorisation: Option<Duration>,
}

/// Arms (`true`) or lifts (`false`) the service's launch protection.
pub type ProtectLaunch = dyn Fn(bool) -> Result<(), String> + Send + Sync;

/// A replacement for the service control manager's launch protection setting (tests).
#[derive(Clone)]
pub struct LaunchProtector(pub Arc<ProtectLaunch>);

impl std::fmt::Debug for LaunchProtector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LaunchProtector")
    }
}

impl CoreOptions {
    /// Options for a data directory with the programs next to the running executable.
    ///
    /// # Errors
    /// The running executable's directory is unknown.
    pub fn for_data_dir(data_dir: &Path) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
        let install_dir = exe.parent().ok_or("own directory unknown")?.to_path_buf();
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            install_dir,
            endpoint: Endpoint::default_for(data_dir),
            clients: None,
            root_keyset: None,
            worker_program: None,
            scm_names: None,
            guard_sensor: None,
            driver_port: None,
            protected_pids: None,
            scan_pause_limit: None,
            launch_protector: None,
            stop_authorisation: None,
        })
    }
}

/// `dir/name` with the platform's executable suffix.
#[must_use]
pub fn program(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

/// Per-kind rate limit: (window start, admitted in the window, suppressed since the last
/// admitted record).
#[derive(Debug, Default)]
struct Limiter {
    windows: HashMap<String, (Instant, u32, u64)>,
}

impl Limiter {
    /// `Some(suppressed before)` when the record may be written.
    fn admit(&mut self, kind: &str) -> Option<u64> {
        let now = Instant::now();
        let slot = self.windows.entry(kind.to_string()).or_insert((now, 0, 0));
        if now.duration_since(slot.0) >= Duration::from_secs(60) {
            *slot = (now, 0, slot.2);
        }
        if slot.1 >= RATE_LIMIT_PER_MINUTE {
            slot.2 = slot.2.saturating_add(1);
            return None;
        }
        slot.1 = slot.1.saturating_add(1);
        Some(std::mem::take(&mut slot.2))
    }

    /// Takes the suppressed counts of every kind whose window has ended (all of them when
    /// `all`), so they are written even when no later record of that kind comes.
    fn take_pending(&mut self, all: bool) -> Vec<(String, u64)> {
        let now = Instant::now();
        let mut out = Vec::new();
        for (kind, slot) in &mut self.windows {
            let ended = now.duration_since(slot.0) >= Duration::from_secs(60);
            if slot.2 > 0 && (all || ended) {
                out.push((kind.clone(), std::mem::take(&mut slot.2)));
            }
        }
        out.sort();
        out
    }
}

/// Real-time counters (status).
#[derive(Debug, Default)]
pub(crate) struct RtStats {
    /// Real-time protection is running.
    pub(crate) active: AtomicBool,
    pub(crate) scanned: AtomicU64,
    pub(crate) detections: AtomicU64,
    /// Work lost or abandoned (pipeline notices, unscanned files).
    pub(crate) lost: AtomicU64,
}

/// Watchdog alarms remembered for de-duplication (each names its own episode and pid).
const WATCHDOG_SEEN: usize = 64;

pub(crate) struct Inner {
    pub(crate) opts: CoreOptions,
    pub(crate) layout: Layout,
    /// The configuration in force (replaced by `set_config`, Phase 9.5 WP D).
    config: std::sync::RwLock<Arc<Config>>,
    /// Grows with every configuration change; components restart when it moved.
    config_epoch: AtomicU64,
    /// Held while the configuration file is replaced and while the integrity monitor checks,
    /// so a check never sees the new file against the old baseline.
    config_lock: Mutex<()>,
    key: LogKey,
    pub(crate) log: Mutex<Log>,
    pub(crate) store: Mutex<DefinitionStore>,
    pool: Mutex<Option<Arc<WorkerPool>>>,
    /// When the last attempt to start a missing worker pool was made.
    pool_retry: Mutex<Option<Instant>>,
    verifier: Verifier,
    findings: Mutex<BTreeSet<String>>,
    alarms: AtomicU64,
    pub(crate) progress: AtomicU64,
    /// Unix seconds when the running monitor check started (0: the monitor is idle).
    monitor_busy_since: AtomicU64,
    started: Instant,
    stop_until: Mutex<Option<Instant>>,
    shutdown: AtomicBool,
    wake: (Mutex<bool>, Condvar),
    limiter: Mutex<Limiter>,
    /// Automatic quarantines in the current minute (window start, count), D-258.
    quarantines: Mutex<(Instant, u32)>,
    /// The supervised components (Phase 9.5 WP 1).
    pub(crate) components: Arc<Registry>,
    /// The integrity monitor's component.
    monitor: Component,
    /// The guard hub's inbox (Phase 9.5 WP A).
    pub(crate) guard_inbox: crate::guard::Inbox,
    /// The memory-scanner feed's inbox (Phase 9.5 WP B).
    pub(crate) memscan_inbox: crate::memscan::Inbox,
    /// The dedicated worker pool of the memory-scanner feed (YARA through `Match`).
    memscan_pool: Mutex<Option<Arc<WorkerPool>>>,
    /// When the last attempt to start the memory-scanner pool was made.
    memscan_retry: Mutex<Option<Instant>>,
    /// Verdicts of complete scans by file identity and state (Phase 9.5 WP C).
    pub(crate) verdicts: crate::driver::VerdictCache,
    /// The driver dispatcher's state for `status`.
    pub(crate) driver: crate::driver::DriverRuntime,
    /// The driver dispatcher's pre-warmed exec-profile pool, with the main pool's definitions
    /// fingerprint it was started for (the exec profile has its own fingerprint).
    driver_pool: Mutex<Option<(Arc<WorkerPool>, [u8; 32])>>,
    /// When the last attempt to start the exec pool was made.
    driver_retry: Mutex<Option<Instant>>,
    /// The newest watchdog alarms recorded (kind, detail): the watchdog delivers at least once
    /// and resends an alarm whose answer timed out, so the same alarm is recorded once (D-259).
    /// Seeded from the log at start: the resend may reach the next service instance (D-274).
    watchdog_seen: Mutex<std::collections::VecDeque<(String, String)>>,
    quarantine: Mutex<Option<av_quarantine::Store>>,
    pub(crate) rt: RtStats,
    /// Findings, activity and scan history for the desktop app (Phase 12 WP E2).
    pub(crate) app: crate::findings::Findings,
    /// The on-demand scan job (Phase 12 WP E3).
    pub(crate) scans: crate::scan::Jobs,
    integrity_ok: AtomicBool,
    log_intact: AtomicBool,
    admission: crate::admission::Admission,
    integrity: IntegrityMonitor,
    /// Processes the guard suspended, frozen in the driver while they run (Phase 13 WP 5).
    pub(crate) frozen: Mutex<Vec<av_behavior::ProcessKey>>,
}

/// The newest watchdog alarms (kind, detail) of the current log segment, oldest first, at
/// most [`WATCHDOG_SEEN`]: a resend of an alarm an earlier service instance recorded but whose
/// answer the watchdog never got is recognised after a restart (D-274). An unreadable segment
/// seeds nothing (the log's own check reports it).
fn watchdog_alarms_in(log: &Log) -> std::collections::VecDeque<(String, String)> {
    let mut seen = std::collections::VecDeque::new();
    if let Ok(records) = log.read_current() {
        for r in records
            .into_iter()
            .filter(|r| r.source == "watchdog" && r.severity == Severity::Alarm)
        {
            if seen.len() >= WATCHDOG_SEEN {
                seen.pop_front();
            }
            seen.push_back((r.kind, r.detail));
        }
    }
    seen
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceCore")
            .field("data", &self.layout.data)
            .finish_non_exhaustive()
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panicked holder must not take the whole service down: keep using the data.
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The running service core (cheap to clone; every clone is the same service).
#[derive(Debug, Clone)]
pub struct ServiceCore {
    pub(crate) inner: Arc<Inner>,
}

impl ServiceCore {
    /// Opens the data directory, the event log (sealing a damaged one), the definition store
    /// and starts the worker pool on the active definition set.
    ///
    /// # Errors
    /// The data directory, configuration, key or log cannot be used.
    pub fn start(opts: CoreOptions) -> Result<Self, String> {
        let layout = Layout::new(&opts.data_dir);
        layout
            .create()
            .map_err(|e| format!("data directory: {e}"))?;
        let config_path = layout.config_file();
        if !config_path.exists() {
            std::fs::write(&config_path, crate::config::DEFAULT_CONFIG)
                .map_err(|e| format!("configuration: {e}"))?;
        }
        let config = Config::load(&config_path)?;
        let (key, created) =
            LogKey::load_or_create(&layout.key_file()).map_err(|e| format!("key: {e}"))?;
        let fallback: Arc<dyn Fallback> = platform::fallback();
        let (log, report) = Log::open(
            &layout.log_dir(),
            key.clone(),
            LogOptions {
                expect_existing: !created,
                source: "service".to_string(),
                ..LogOptions::default()
            },
            fallback,
        )
        .map_err(|e| format!("event log: {e}"))?;
        let root_keyset = match &opts.root_keyset {
            Some(k) => k.clone(),
            None => av_update::root_keyset().map_err(|e| format!("root keyset: {e}"))?,
        };
        let (store, store_findings) = DefinitionStore::open(
            &layout.definitions_dir(),
            key.clone(),
            root_keyset,
            &config.channel,
        )
        .map_err(|e| format!("definition store: {e}"))?;
        let clients = opts
            .clients
            .clone()
            .unwrap_or_else(|| default_clients(&opts.install_dir));
        let app = crate::findings::Findings::open(&layout.findings_dir())?;
        let components = Arc::new(Registry::default());
        // Its stall is judged by `monitor_stalled` (a check running too long; idle is fine).
        let monitor = components.register("monitor", None);
        let watchdog_seen = watchdog_alarms_in(&log);
        let core = Self {
            inner: Arc::new(Inner {
                opts,
                layout,
                config: std::sync::RwLock::new(Arc::new(config)),
                config_epoch: AtomicU64::new(0),
                config_lock: Mutex::new(()),
                key,
                log: Mutex::new(log),
                store: Mutex::new(store),
                pool: Mutex::new(None),
                pool_retry: Mutex::new(None),
                verifier: Verifier::new(clients),
                findings: Mutex::new(BTreeSet::new()),
                alarms: AtomicU64::new(0),
                progress: AtomicU64::new(0),
                monitor_busy_since: AtomicU64::new(0),
                started: Instant::now(),
                stop_until: Mutex::new(None),
                shutdown: AtomicBool::new(false),
                wake: (Mutex::new(false), Condvar::new()),
                limiter: Mutex::new(Limiter::default()),
                quarantines: Mutex::new((Instant::now(), 0)),
                watchdog_seen: Mutex::new(watchdog_seen),
                components,
                monitor,
                guard_inbox: crate::guard::Inbox::default(),
                memscan_inbox: crate::memscan::Inbox::default(),
                memscan_pool: Mutex::new(None),
                memscan_retry: Mutex::new(None),
                verdicts: crate::driver::VerdictCache::default(),
                driver: crate::driver::DriverRuntime::default(),
                driver_pool: Mutex::new(None),
                driver_retry: Mutex::new(None),
                quarantine: Mutex::new(None),
                rt: RtStats::default(),
                app,
                scans: crate::scan::Jobs::default(),
                integrity_ok: AtomicBool::new(true),
                log_intact: AtomicBool::new(report.damaged.is_none()),
                admission: crate::admission::Admission::default(),
                integrity: IntegrityMonitor::new(),
                frozen: Mutex::new(Vec::new()),
            }),
        };
        if let Some((tamper, sealed)) = &report.damaged {
            // The log wrote its own `log.tampered` record into the new segment; the service
            // adds the `tamper.log` alarm every protected item has (D-176).
            core.record(
                Entry::new(
                    Severity::Alarm,
                    "tamper.log",
                    "monitor",
                    &format!("the event log did not verify at start: {tamper}"),
                )
                .field("item", "event log")
                .field("sealed_as", sealed),
            );
        }
        core.record(
            Entry::new(
                Severity::Info,
                "service.starting",
                "service",
                "service starting",
            )
            .field("pid", std::process::id())
            .field("version", env!("CARGO_PKG_VERSION")),
        );
        for f in store_findings {
            let kind = match f {
                av_update::SetFinding::State(_) => "tamper.update_state",
                _ => "tamper.definitions",
            };
            core.alarm(kind, &f.to_string());
        }
        // A trusted or block list that exists but could not be loaded starts empty: say so
        // (audit M-1, D-442).
        for warning in core.inner.app.load_warnings() {
            core.record(Entry::new(
                Severity::Warning,
                "findings.list_unreadable",
                "service",
                warning,
            ));
        }
        core.cross_check_counter();
        crate::integrity::protect_defaults(&core);
        core.load_definitions();
        let defs = core.definitions_status();
        core.record(
            Entry::new(
                Severity::Info,
                "service.started",
                "service",
                "service running",
            )
            .field("pid", std::process::id())
            .field("response", core.config().response.name())
            .field(
                "definitions",
                defs.active
                    .map_or_else(|| "compiled-in".to_string(), |c| format!("set {c}")),
            ),
        );
        match std::fs::remove_file(core.inner.layout.run_dir().join(STOP_MARKER)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => core.record(Entry::new(
                Severity::Warning,
                "service.stop_marker",
                "service",
                &format!("cannot remove the stop marker: {e}"),
            )),
        }
        let pid_file = core.inner.layout.run_dir().join("service.pid");
        if let Err(e) = std::fs::write(&pid_file, std::process::id().to_string()) {
            core.record(Entry::new(
                Severity::Warning,
                "service.pid_file",
                "service",
                &format!("cannot write {}: {e}", pid_file.display()),
            ));
        }
        Ok(core)
    }

    /// The data layout.
    #[must_use]
    pub fn layout(&self) -> &Layout {
        &self.inner.layout
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> Arc<Config> {
        Arc::clone(
            &self
                .inner
                .config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the configuration (Phase 9.5 WP D, the `set_config` verb): the text is
    /// validated, written to the configuration file (aside, then renamed), the integrity
    /// monitor's baseline of that file moves to the new digest in the same step (no
    /// `tamper.config` for an authorised change; a manual edit still raises it),
    /// `config.changed` is recorded and the configuration counter moves, which restarts the
    /// components that read it.
    ///
    /// # Errors
    /// Invalid text, or the file could not be written (nothing changes then).
    pub fn set_config(&self, text: &str, client: &ClientIdentity) -> Result<(), String> {
        let config = Config::parse(text)?;
        let path = self.inner.layout.config_file();
        let digest = crate::integrity::sha256(text.as_bytes());
        {
            let _held = lock(&self.inner.config_lock);
            let tmp = path.with_extension("toml.new");
            {
                use std::io::Write;
                let mut f =
                    std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
                f.write_all(text.as_bytes())
                    .and_then(|()| f.sync_all())
                    .map_err(|e| format!("{}: {e}", tmp.display()))?;
            }
            std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
            self.inner.integrity.rebaseline("configuration", digest);
            *self
                .inner
                .config
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(config);
            self.inner.config_epoch.fetch_add(1, Ordering::AcqRel);
        }
        self.record(
            Entry::new(
                Severity::Warning,
                "config.changed",
                "service",
                "the configuration was replaced through set_config",
            )
            .field("sha256", av_update::hex(&digest))
            .field("pid", client.peer.pid)
            .field("user", &client.peer.user),
        );
        Ok(())
    }

    /// Waits until the configuration changes or the service shuts down (a component that is off
    /// in the configuration, Phase 9.5 WP D).
    pub fn wait_reconfigured(&self, epoch: u64) {
        while self.config_epoch() == epoch && !self.sleep(Duration::from_millis(500)) {}
    }

    /// Whether the component that started at `epoch` must stop: shutdown or a new
    /// configuration.
    #[must_use]
    pub fn must_stop(&self, epoch: u64) -> bool {
        self.is_shutting_down() || self.config_epoch() != epoch
    }

    /// The configuration change counter (components restart when it moved since they started).
    #[must_use]
    pub fn config_epoch(&self) -> u64 {
        self.inner.config_epoch.load(Ordering::Acquire)
    }

    /// Re-arms (`on`) or lifts the service's anti-malware launch protection when the
    /// configuration asks for it and the service runs under the SCM (D-446): re-armed at every
    /// start, lifted for an authorised stop (once the service runs protected, only the service
    /// itself may change the setting). Returns what was done, for the caller's answer
    /// (`None`: nothing to do).
    ///
    /// # Errors
    /// The setting could not be changed; the failure is also recorded as a warning.
    pub fn set_launch_protection(&self, on: bool) -> Result<Option<String>, String> {
        if !self.config().launch_protected {
            return Ok(None);
        }
        let opts = &self.inner.opts;
        let changed = match (&opts.launch_protector, opts.scm_names.as_ref()) {
            (Some(protector), _) => (protector.0)(on),
            (None, Some((service, _))) => platform::set_launch_protected(service, on),
            (None, None) => return Ok(None),
        };
        let (kind, done) = if on {
            ("service.launch_protected", "launch protection armed")
        } else {
            ("service.launch_unprotected", "launch protection lifted")
        };
        match changed {
            Ok(()) => {
                self.record(Entry::new(Severity::Info, kind, "service", done));
                Ok(Some(done.to_owned()))
            }
            Err(e) => {
                let text = format!("launch protection not changed: {e}");
                self.record(Entry::new(Severity::Warning, kind, "service", &text));
                Err(text)
            }
        }
    }

    /// Ends the stop authorisation that is valid until `until` once it has passed unused, and
    /// re-arms the launch protection that was lifted for it (audit M-6, D-450). A newer
    /// authorisation or a stop that used it leaves nothing to do.
    pub fn expire_stop_authorisation(&self, until: Instant) {
        {
            let mut slot = lock(&self.inner.stop_until);
            if *slot != Some(until) || Instant::now() <= until {
                return;
            }
            *slot = None;
        }
        self.record(Entry::new(
            Severity::Info,
            "service.stop_authorisation_expired",
            "service",
            "the stop authorisation expired unused",
        ));
        // A failure is recorded by the call; the setting is armed again at the next start.
        let _ = self.set_launch_protection(true);
    }

    /// Runs [`Self::expire_stop_authorisation`] when the authorisation's `valid` time is over.
    fn watch_stop_authorisation(&self, until: Instant, valid: Duration) {
        let core = self.clone();
        let spawned = std::thread::Builder::new()
            .name("stop-authorisation".into())
            .spawn(move || {
                // A little past the deadline, so that it has passed when the check runs.
                if !core.sleep(valid.saturating_add(Duration::from_millis(50))) {
                    core.expire_stop_authorisation(until);
                }
            });
        if let Err(e) = spawned {
            self.record(Entry::new(
                Severity::Warning,
                "service.launch_protected",
                "service",
                &format!(
                    "launch protection stays lifted until the next start or stop request: {e}"
                ),
            ));
        }
    }

    /// The options the core was started with.
    #[must_use]
    pub fn options(&self) -> &CoreOptions {
        &self.inner.opts
    }

    /// Appends a record (a record that cannot be written is counted by the log and reported
    /// through its fallback). Alarms are counted and never rate-limited; every other kind is
    /// rate-limited per kind, and what was suppressed is written later as a count (D-258).
    pub fn record(&self, entry: Entry) {
        let entry = if entry.severity == Severity::Alarm {
            self.inner.alarms.fetch_add(1, Ordering::Relaxed);
            entry
        } else {
            let Some(suppressed) = lock(&self.inner.limiter).admit(&entry.kind) else {
                return;
            };
            if suppressed > 0 {
                entry.field("suppressed_before", suppressed)
            } else {
                entry
            }
        };
        // An error is counted, carried into the next record and handed to the fallback by the
        // log itself (D-161): nothing to add here.
        let _ = lock(&self.inner.log).append(entry);
    }

    /// Writes one `log.suppressed` record per kind whose rate-limit window ended with records
    /// suppressed (`all`: every kind with a count, at shutdown), so a burst is never only an
    /// unwritten number (D-258).
    pub fn flush_suppressed(&self, all: bool) {
        let pending = lock(&self.inner.limiter).take_pending(all);
        for (kind, count) in pending {
            let e = Entry::new(
                Severity::Warning,
                "log.suppressed",
                "service",
                "records suppressed by the per-kind rate limit",
            )
            .field("suppressed_kind", &kind)
            .field("count", count);
            let _ = lock(&self.inner.log).append(e);
        }
    }

    /// Records an alarm.
    pub fn alarm(&self, kind: &str, detail: &str) {
        self.record(Entry::new(Severity::Alarm, kind, "service", detail));
    }

    /// The update state's counter must not be below the highest counter the log saw applied
    /// (a restored older state file next to an intact log).
    fn cross_check_counter(&self) {
        let records = match lock(&self.inner.log).read_current() {
            Ok(r) => r,
            Err(t) => {
                // Without a verifiable log there is nothing to compare the state with: that is
                // itself a finding, never a silent pass (D-258).
                self.alarm(
                    "tamper.update_state",
                    &format!("the event log cannot be verified for the update counter check: {t}"),
                );
                return;
            }
        };
        let logged = records
            .iter()
            .filter(|r| r.kind == "update.applied")
            .filter_map(|r| r.fields.get("counter").and_then(|c| c.parse::<u64>().ok()))
            .max();
        let state = lock(&self.inner.store).state().counter;
        if let Some(max) = logged
            && state < max
        {
            self.alarm(
                "tamper.update_state",
                &format!(
                    "update state counter {state} is below the logged counter {max} (rollback)"
                ),
            );
        }
    }

    /// How a worker for the definition set in `set` (`None`: compiled-in) is started.
    pub(crate) fn worker_spec(&self, set: Option<&Path>) -> WorkerSpec {
        let o = &self.inner.opts;
        let program = o
            .worker_program
            .clone()
            .unwrap_or_else(|| program(&o.install_dir, av_worker::WORKER_NAME));
        let tmp = self.inner.layout.worker_dir();
        let mut args: Vec<std::ffi::OsString> = vec!["serve".into()];
        if let Some(dir) = set {
            args.push("--definitions".into());
            args.push(dir.as_os_str().to_owned());
        }
        let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = vec![
            ("TEMP".into(), tmp.as_os_str().to_owned()),
            ("TMP".into(), tmp.as_os_str().to_owned()),
            ("TMPDIR".into(), tmp.as_os_str().to_owned()),
        ];
        if let Some(root) = std::env::var_os("SystemRoot") {
            env.push(("SystemRoot".into(), root));
        }
        let program_dir = program
            .parent()
            .map_or_else(|| o.install_dir.clone(), Path::to_path_buf);
        WorkerSpec {
            command: SandboxCommand {
                program,
                args,
                env,
                current_dir: tmp.clone(),
            },
            policy: SandboxPolicy {
                profile: "OpenAV.Worker".to_string(),
                memory_limit: 3 * 1024 * 1024 * 1024,
                max_processes: 8,
                read_dirs: vec![program_dir, self.inner.layout.definitions_dir()],
                write_dirs: vec![tmp],
            },
            ready_timeout: Duration::from_secs(120),
            scan_timeout: Duration::from_secs(150),
        }
    }

    /// Starts the worker pool for the active set; falls back to the previous set and then to
    /// the compiled-in definitions when a set does not load (every step an alarm).
    fn load_definitions(&self) {
        for _ in 0..3 {
            let active = lock(&self.inner.store).active();
            let dir = match active {
                Ok(a) => a.map(|a| a.dir),
                Err(f) => {
                    self.alarm("tamper.definitions", &f.to_string());
                    None
                }
            };
            match WorkerPool::new(self.worker_spec(dir.as_deref())) {
                Ok(pool) => {
                    *lock(&self.inner.pool) = Some(Arc::new(pool));
                    return;
                }
                Err(e) if dir.is_some() => {
                    self.alarm(
                        "definitions.load_failed",
                        &format!("the active definition set does not load ({e}); falling back"),
                    );
                    let fell = lock(&self.inner.store).fall_back();
                    match fell {
                        Ok(Some(counter)) => self.record(
                            Entry::new(
                                Severity::Warning,
                                "definitions.fallback",
                                "update",
                                &format!("definition set {counter} (last known good) re-activated"),
                            )
                            .field("counter", counter),
                        ),
                        Ok(None) => self.record(Entry::new(
                            Severity::Warning,
                            "definitions.fallback",
                            "update",
                            "no earlier set: the compiled-in definitions are used",
                        )),
                        Err(e) => {
                            self.alarm("definitions.load_failed", &format!("fallback failed: {e}"));
                            break;
                        }
                    }
                }
                Err(e) => {
                    self.alarm(
                        "worker.unavailable",
                        &format!("the parsing worker does not start: {e}"),
                    );
                    *lock(&self.inner.pool) = None;
                    return;
                }
            }
        }
        match WorkerPool::new(self.worker_spec(None)) {
            Ok(pool) => *lock(&self.inner.pool) = Some(Arc::new(pool)),
            Err(e) => {
                self.alarm(
                    "worker.unavailable",
                    &format!("the parsing worker does not start: {e}"),
                );
                *lock(&self.inner.pool) = None;
            }
        }
    }

    /// The worker pool; when none runs (its start failed, e.g. transiently at service start),
    /// a new start is attempted at most every [`WORKER_RETRY`] — a service must not stay
    /// without scanning until the next update. Every attempt's outcome is recorded.
    ///
    /// # Errors
    /// No pool runs and none could be started now (the reason, or that the last attempt was
    /// too recent).
    pub(crate) fn pool_or_restart(&self) -> Result<Arc<WorkerPool>, String> {
        if let Some(pool) = self.pool() {
            return Ok(pool);
        }
        {
            let mut last = lock(&self.inner.pool_retry);
            if last.is_some_and(|t| t.elapsed() < WORKER_RETRY) {
                return Err(
                    "no parsing worker is running (the next start attempt is pending)".into(),
                );
            }
            *last = Some(Instant::now());
        }
        // The active set as it is (no fallback here: a start that fails again must not make a
        // good set lose its place; the start-up and update paths decide about fallbacks).
        let dir = lock(&self.inner.store)
            .active()
            .ok()
            .flatten()
            .map(|a| a.dir);
        match WorkerPool::new(self.worker_spec(dir.as_deref())) {
            Ok(pool) => {
                let pool = Arc::new(pool);
                *lock(&self.inner.pool) = Some(Arc::clone(&pool));
                self.record(Entry::new(
                    Severity::Warning,
                    "worker.restarted",
                    "service",
                    "the parsing worker was missing and has been started again",
                ));
                Ok(pool)
            }
            Err(e) => {
                self.alarm(
                    "worker.unavailable",
                    &format!("the parsing worker does not start: {e}"),
                );
                Err(format!("no parsing worker is running: {e}"))
            }
        }
    }

    pub(crate) fn pool(&self) -> Option<Arc<WorkerPool>> {
        lock(&self.inner.pool).clone()
    }

    /// The definitions fingerprint of the running workers (zeros when none run).
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.pool().map_or([0; 32], |p| p.fingerprint())
    }

    fn definitions_status(&self) -> DefinitionsStatus {
        let store = lock(&self.inner.store);
        let state = store.state();
        DefinitionsStatus {
            active: state.active.as_ref().map(|a| a.counter),
            counter: state.counter,
            expires_at: state.active.as_ref().map(|a| a.expires_at),
            stale: store.stale(now_unix()),
            fingerprint: av_update::hex(&self.fingerprint()),
        }
    }

    /// The answer to `status`.
    #[must_use]
    pub fn status(&self) -> ServiceStatus {
        let (head, lost) = {
            let log = lock(&self.inner.log);
            (log.head().0, log.lost_total())
        };
        ServiceStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            uptime_secs: self.inner.started.elapsed().as_secs(),
            response_mode: self.config().response.name().to_string(),
            definitions: self.definitions_status(),
            log: LogStatus {
                head_seq: head,
                lost_records: lost,
                intact: self.inner.log_intact.load(Ordering::Relaxed),
            },
            alarms: self.inner.alarms.load(Ordering::Relaxed),
            integrity_ok: self.inner.integrity_ok.load(Ordering::Relaxed),
            realtime: self.inner.rt.active.load(Ordering::Relaxed).then(|| {
                let rt = &self.inner.rt;
                RealtimeStatus {
                    roots: self
                        .config()
                        .realtime
                        .roots
                        .iter()
                        .map(|r| r.display().to_string())
                        .collect(),
                    scanned: rt.scanned.load(Ordering::Relaxed),
                    detections: rt.detections.load(Ordering::Relaxed),
                    lost: rt.lost.load(Ordering::Relaxed),
                }
            }),
            components: self.inner.components.snapshot(),
            driver: self.inner.driver.status(),
        }
    }

    /// Re-reads the current log segment and compares it with the writer (no side effect):
    /// the result and the sequence number of the newest record (Phase 12 WP F, D-314).
    pub(crate) fn check_log(&self) -> (Result<(), av_tlog::Tamper>, u64) {
        let log = lock(&self.inner.log);
        (log.check(), log.head().0)
    }

    /// Runs every integrity check now; findings that are new since the last check are recorded
    /// as alarms. Returns all current findings (`kind: detail`).
    pub fn check_integrity(&self) -> Vec<String> {
        let mut current: Vec<Finding> = Vec::new();
        // The event log: a finding seals it and starts a new segment, which opens with the
        // log's own `log.tampered` record; the `tamper.log` alarm follows it there.
        let log_check = lock(&self.inner.log).check();
        if let Err(t) = log_check {
            self.inner.log_intact.store(false, Ordering::Relaxed);
            let sealed = lock(&self.inner.log).reseal(&t);
            let mut f = Finding::plain(
                "tamper.log",
                &match &sealed {
                    Ok(name) => format!("{t} (sealed as {name})"),
                    Err(e) => format!("{t} (sealing failed: {e})"),
                },
            );
            f.fields.push(("item", "event log".to_string()));
            if let Ok(name) = sealed {
                f.fields.push(("sealed_as", name));
            }
            current.push(f);
        }
        {
            let store = lock(&self.inner.store);
            for f in store.verify_active() {
                current.push(Finding::plain("tamper.definitions", &f.to_string()));
            }
            if let Err(f) = store.check_state() {
                current.push(Finding::plain("tamper.update_state", &f.to_string()));
            }
            if store.stale(now_unix()) {
                current.push(Finding::plain(
                    "update.stale",
                    "the active definition set has expired (no update, or updates are being withheld)",
                ));
            }
        }
        // Binaries, configuration, key, data directory, SCM registration (D-176).
        {
            // Not while set_config replaces the configuration file and its baseline.
            let _held = lock(&self.inner.config_lock);
            current.extend(self.inner.integrity.check());
        }
        self.report_findings(current)
    }

    /// Protects one more item from the next check on (registration API for the other parts of
    /// the service, D-176): its baseline is taken now.
    ///
    /// # Errors
    /// See [`IntegrityMonitor::register`].
    pub fn protect(&self, item: ProtectedItem) -> Result<(), String> {
        self.inner.integrity.register(item)
    }

    /// Names of the items the integrity monitor protects.
    #[must_use]
    pub fn protected_items(&self) -> Vec<String> {
        self.inner.integrity.items()
    }

    /// Runs [`ServiceCore::check_integrity`] every `monitor_interval_secs` until shutdown.
    pub fn run_monitor(&self) {
        let interval = Duration::from_secs(self.config().monitor_interval_secs);
        self.inner.monitor.set(State::Running);
        while !self.sleep(interval) {
            let now = u64::try_from(now_unix()).unwrap_or(0).max(1);
            self.inner.monitor_busy_since.store(now, Ordering::Relaxed);
            let _ = self.check_integrity();
            self.inner.monitor_busy_since.store(0, Ordering::Relaxed);
            self.inner.monitor.set(State::Running);
            self.inner.monitor.progress();
        }
        self.inner
            .monitor
            .set(State::Disabled("service stopping".into()));
    }

    /// Records the findings that are new since the last check and remembers the current set.
    pub(crate) fn report_findings(&self, current: Vec<Finding>) -> Vec<String> {
        let keys: BTreeSet<String> = current.iter().map(Finding::line).collect();
        let fresh: Vec<Finding> = {
            let mut known = lock(&self.inner.findings);
            let fresh = current
                .iter()
                .filter(|f| !known.contains(&f.line()))
                .cloned()
                .collect();
            // A log finding is resolved by the reseal; everything else stays known until it
            // clears (and is reported again if it comes back).
            *known = keys
                .iter()
                .filter(|k| !k.starts_with("tamper.log"))
                .cloned()
                .collect();
            fresh
        };
        for f in fresh {
            let severity = if f.kind == "update.stale" {
                Severity::Warning
            } else {
                Severity::Alarm
            };
            let mut e = Entry::new(severity, &f.kind, "monitor", &f.detail);
            for (k, v) in &f.fields {
                e = e.field(k, v);
            }
            self.record(e);
        }
        self.inner.integrity_ok.store(
            keys.iter().all(|k| k.starts_with("update.stale")),
            Ordering::Relaxed,
        );
        keys.into_iter().collect()
    }

    /// Called for a stop request from the service control manager. Returns whether the
    /// service stops.
    /// A stop is accepted only within [`STOP_AUTHORISATION`] after an administrator's
    /// `authorise_stop` over IPC, and each authorisation allows one stop. Anything else is
    /// refused with a `tamper.stop_attempt` alarm and the service keeps running (D-176). A
    /// system shutdown is not a stop request and is never refused.
    pub fn request_stop(&self) -> bool {
        let authorisation = lock(&self.inner.stop_until).take();
        let authorised = authorisation.is_some_and(|until| Instant::now() <= until);
        if !authorised {
            if authorisation.is_some() {
                // An expired authorisation its timer has not ended yet: the launch protection
                // lifted for it is armed again (a failure is recorded by the call).
                let _ = self.set_launch_protection(true);
            }
            self.alarm(
                "tamper.stop_attempt",
                "a stop request without a prior authorise_stop was refused; the service keeps running",
            );
            return false;
        }
        self.record(Entry::new(
            Severity::Info,
            "service.stopping",
            "service",
            "authorised stop requested",
        ));
        self.mark_stopped_on_request();
        true
    }

    /// Writes [`STOP_MARKER`] so the watchdog leaves the stopped service alone.
    pub fn mark_stopped_on_request(&self) {
        let path = self.inner.layout.run_dir().join(STOP_MARKER);
        if let Err(e) = std::fs::write(&path, std::process::id().to_string()) {
            self.record(Entry::new(
                Severity::Warning,
                "service.stop_marker",
                "service",
                &format!(
                    "cannot write the stop marker (the watchdog will restart the service): {e}"
                ),
            ));
        }
    }

    /// Asks every loop to end (after a stop or a system shutdown).
    pub fn shutdown(&self) {
        self.flush_suppressed(true);
        self.inner.shutdown.store(true, Ordering::Release);
        let (m, cv) = &self.inner.wake;
        *lock(m) = true;
        cv.notify_all();
    }

    /// Whether [`ServiceCore::shutdown`] was called.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutdown.load(Ordering::Acquire)
    }

    /// Sleeps up to `d` or until shutdown; `true` when shutting down.
    pub fn sleep(&self, d: Duration) -> bool {
        let (m, cv) = &self.inner.wake;
        let guard = lock(m);
        let (guard, _) = cv
            .wait_timeout_while(guard, d, |stop| !*stop)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard
    }

    /// One heartbeat: the event log can be locked (no loop holds it forever) and the progress
    /// counter grows. The watchdog requires this progress, not just an answer (T-01).
    pub fn heartbeat(&self) {
        drop(lock(&self.inner.log));
        self.flush_suppressed(false);
        // A component that stopped making progress stops the heartbeat's (Phase 9.5 WP 1).
        let check = self.inner.components.check(Instant::now());
        for stall in &check.new_stalls {
            self.alarm(
                "component.stalled",
                &format!(
                    "component {} made no progress for {} s; the heartbeat stops so that the \
                     watchdog restarts the service",
                    stall.name,
                    stall.since.as_secs()
                ),
            );
        }
        if self.monitor_stalled() {
            // A monitor check that hangs stops the progress: the watchdog restarts the service
            // (D-172) instead of a service whose self-protection silently stopped checking.
            self.inner.monitor.set(State::Degraded(
                "an integrity check has been running too long".into(),
            ));
            return;
        }
        if !check.all_progressing {
            return;
        }
        self.inner.progress.fetch_add(1, Ordering::Relaxed);
    }

    /// The supervised components.
    #[must_use]
    pub fn components(&self) -> &Arc<Registry> {
        &self.inner.components
    }

    /// Runs `body` as the component `name` on its own thread until it returns `Ok` or the
    /// service shuts down. An error or a panic is recorded (`component.restarted`, with the
    /// reason and the wait), the component shows degraded, and `body` runs again after a
    /// back-off that doubles from [`RESTART_BACKOFF_FIRST`] to [`RESTART_BACKOFF_MAX`] (a run
    /// longer than [`RESTART_BACKOFF_RESET`] starts it over). `body` reports its own progress
    /// and states through the component; with a `stall_limit` the heartbeat waits for it.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn supervise<F>(
        &self,
        name: &'static str,
        stall_limit: Option<Duration>,
        body: F,
    ) -> std::io::Result<std::thread::JoinHandle<()>>
    where
        F: Fn(&ServiceCore, &Component) -> Result<(), String> + Send + 'static,
    {
        let core = self.clone();
        let component = self.inner.components.register(name, stall_limit);
        std::thread::Builder::new()
            .name(format!("av-service-{name}"))
            .spawn(move || {
                let mut backoff = RESTART_BACKOFF_FIRST;
                loop {
                    let started = Instant::now();
                    let epoch = core.config_epoch();
                    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        body(&core, &component)
                    }));
                    if core.is_shutting_down() {
                        break;
                    }
                    let why = match run {
                        // The configuration changed: start again with it, at once (D-267).
                        Ok(Ok(())) if core.config_epoch() != epoch => {
                            core.record(
                                Entry::new(
                                    Severity::Info,
                                    "component.reconfigured",
                                    "service",
                                    &format!(
                                        "component {name} restarted with the new configuration"
                                    ),
                                )
                                .field("component", name),
                            );
                            component.set(State::Starting);
                            continue;
                        }
                        Ok(Ok(())) => break,
                        Ok(Err(e)) => e,
                        Err(p) => format!("panic: {}", panic_text(p.as_ref())),
                    };
                    if started.elapsed() >= RESTART_BACKOFF_RESET {
                        backoff = RESTART_BACKOFF_FIRST;
                    }
                    component.restarted();
                    component.set(State::Degraded(format!("restarting: {why}")));
                    core.record(
                        Entry::new(
                            Severity::Warning,
                            "component.restarted",
                            "service",
                            &format!("component {name} failed and is restarted: {why}"),
                        )
                        .field("component", name)
                        .field("backoff_secs", backoff.as_secs()),
                    );
                    if core.sleep(backoff) {
                        break;
                    }
                    backoff = backoff.saturating_mul(2).min(RESTART_BACKOFF_MAX);
                }
                component.set(State::Disabled("stopped".into()));
            })
    }

    /// Whether the monitor's current check has been running for longer than
    /// [`MONITOR_STALL`] plus four monitor intervals.
    fn monitor_stalled(&self) -> bool {
        let since = self.inner.monitor_busy_since.load(Ordering::Relaxed);
        if since == 0 {
            return false;
        }
        let limit = MONITOR_STALL
            .as_secs()
            .saturating_add(self.config().monitor_interval_secs.saturating_mul(4));
        u64::try_from(now_unix()).unwrap_or(0).saturating_sub(since) > limit
    }

    /// Runs [`ServiceCore::heartbeat`] every [`HEARTBEAT`] until shutdown.
    pub fn run_heartbeat(&self) {
        loop {
            self.heartbeat();
            if self.sleep(HEARTBEAT) {
                return;
            }
        }
    }

    /// The progress counter (grows with every heartbeat).
    #[must_use]
    pub fn progress(&self) -> u64 {
        self.inner.progress.load(Ordering::Relaxed)
    }

    /// Verifies and installs an update directory; on success the workers are restarted on the
    /// new set.
    ///
    /// # Errors
    /// The refusal (also logged: `update.rejected`, an alarm when it indicates tampering).
    pub fn apply_update(&self, dir: &Path) -> Result<String, String> {
        let validator = SetValidator { core: self };
        let result = lock(&self.inner.store).apply(&DirSource::new(dir), &validator, now_unix());
        match result {
            Ok(av_update::ApplyOutcome::Applied {
                counter,
                rotated_to,
                previous,
            }) => {
                let mut e = Entry::new(
                    Severity::Info,
                    "update.applied",
                    "update",
                    &format!("definition set {counter} active"),
                )
                .field("counter", counter)
                .field("source", dir.display());
                if let Some(v) = rotated_to {
                    e = e.field("keyset_version", v);
                }
                if let Some(p) = previous {
                    e = e.field("previous", p);
                }
                self.record(e);
                self.load_definitions();
                Ok(format!("definition set {counter} is active"))
            }
            Err(e) => {
                let severity = if e.is_alarm() {
                    Severity::Alarm
                } else {
                    Severity::Warning
                };
                self.record(
                    Entry::new(severity, "update.rejected", "update", &e.to_string())
                        .field("source", dir.display()),
                );
                Err(e.to_string())
            }
        }
    }

    /// Serves one IPC connection of the identified `peer`: verify its image, read one
    /// request (within the deadline for that kind of client, D-230), authorise, answer.
    pub(crate) fn serve_connection(&self, mut conn: av_ipc::Conn, peer: av_ipc::PeerInfo) {
        let reply = |conn: &mut av_ipc::Conn, r: &Response| {
            // A client that went away cannot be answered; nothing else to do.
            let _ = av_ipc::frame::write_frame(conn, &av_ipc::message::encode_response(r));
        };
        let read_timeout = crate::admission::Admission::read_timeout(&peer);
        let client = match self.inner.verifier.verify(peer.clone()) {
            Ok(c) => c,
            Err(denied) => {
                self.record(
                    Entry::new(
                        Severity::Alarm,
                        "tamper.ipc_client",
                        "ipc",
                        &denied.to_string(),
                    )
                    .field("pid", peer.pid)
                    .field("image", peer.image.display())
                    .field("user", &peer.user),
                );
                reply(
                    &mut conn,
                    &Response::Error {
                        code: "denied".into(),
                        message: "client not allowed".into(),
                    },
                );
                return;
            }
        };
        let body = match av_ipc::frame::read_frame(&mut conn, read_timeout) {
            Ok(b) => b,
            Err(e) => {
                self.record(Entry::new(
                    Severity::Warning,
                    "ipc.bad_request",
                    "ipc",
                    &format!("no complete request from {}: {e}", client.role.name()),
                ));
                return;
            }
        };
        let request = match av_ipc::message::decode_request(&body) {
            Ok(r) => r,
            Err(e) => {
                self.record(Entry::new(
                    Severity::Warning,
                    "ipc.bad_request",
                    "ipc",
                    &format!("malformed request from {}: {e}", client.role.name()),
                ));
                reply(
                    &mut conn,
                    &Response::Error {
                        code: "bad_request".into(),
                        message: e,
                    },
                );
                return;
            }
        };
        if let Err(denied) = authorize(&request, &client) {
            self.record(
                Entry::new(
                    Severity::Alarm,
                    "tamper.ipc_client",
                    "ipc",
                    &denied.to_string(),
                )
                .field("pid", client.peer.pid)
                .field("image", client.peer.image.display())
                .field("user", &client.peer.user),
            );
            reply(
                &mut conn,
                &Response::Error {
                    code: "denied".into(),
                    message: denied.to_string(),
                },
            );
            return;
        }
        let response = self.handle(request, &client);
        reply(&mut conn, &response);
    }

    /// Answers an authorised request.
    pub fn handle(&self, request: Request, client: &ClientIdentity) -> Response {
        match request {
            app @ (Request::Findings { .. }
            | Request::Finding { .. }
            | Request::ReviewFinding { .. }
            | Request::QuarantineFinding { .. }
            | Request::Vault
            | Request::VaultRestore { .. }
            | Request::VaultDelete { .. }
            | Request::TrustFinding { .. }
            | Request::Activity
            | Request::ScanStart { .. }
            | Request::ScanStatus
            | Request::ScanControl { .. }
            | Request::Settings
            | Request::SetSwitch { .. }) => self.handle_app(&app, client),
            machine @ (Request::Posture
            | Request::VerifyLog
            | Request::BootStatus
            | Request::BootBaseline
            | Request::ShadowCopies
            | Request::ScanMemory { .. }) => self.handle_machine(&machine, client),
            Request::Status => Response::Status(self.status()),
            Request::Ping => Response::Pong {
                progress: self.progress(),
                pid: std::process::id(),
            },
            Request::Alarms { since, max } => {
                let max = usize::try_from(max.min(av_ipc::message::MAX_ALARMS)).unwrap_or(256);
                let log = lock(&self.inner.log);
                let head = log.head().0;
                match log.read_current() {
                    Ok(all) => {
                        // Records between `since` and the first one of the current segment were
                        // sealed into an older segment by a rotation (audit M-10 of 8–11).
                        let gap = all
                            .first()
                            .is_some_and(|first| first.seq > since.saturating_add(1));
                        Response::Alarms {
                            records: all
                                .into_iter()
                                .filter(|r| r.seq > since && r.severity >= Severity::Warning)
                                .take(max)
                                .collect(),
                            head,
                            gap,
                        }
                    }
                    Err(t) => Response::Error {
                        code: "failed".into(),
                        message: format!("the event log does not verify: {t}"),
                    },
                }
            }
            Request::CheckIntegrity => Response::Integrity {
                findings: self.check_integrity(),
            },
            // The launch protection is lifted first: while it is on, the service control manager
            // refuses the stop, so an authorisation without the lift would be a false answer
            // (audit I-1, D-450).
            Request::AuthoriseStop { reason } => match self.set_launch_protection(false) {
                Err(e) => Response::Error {
                    code: "failed".into(),
                    message: format!("stop not authorised: {e}"),
                },
                Ok(protection) => {
                    let valid = self
                        .inner
                        .opts
                        .stop_authorisation
                        .unwrap_or(STOP_AUTHORISATION);
                    let until = Instant::now().checked_add(valid);
                    *lock(&self.inner.stop_until) = until;
                    self.record(
                        Entry::new(
                            Severity::Info,
                            "service.stop_authorised",
                            "ipc",
                            "an administrator authorised a stop for the next minute",
                        )
                        .field("user", &client.peer.user)
                        .field("reason", reason),
                    );
                    let mut message = format!("stop authorised for {} seconds", valid.as_secs());
                    if let Some(protection) = protection {
                        message.push_str("; ");
                        message.push_str(&protection);
                        if let Some(until) = until {
                            self.watch_stop_authorisation(until, valid);
                        }
                    }
                    Response::Done { message }
                }
            },
            Request::ApplyUpdate { dir } => match self.apply_update(Path::new(&dir)) {
                Ok(message) => Response::Done { message },
                Err(message) => Response::Error {
                    code: "failed".into(),
                    message,
                },
            },
            Request::SetConfig { text } => match self.set_config(&text, client) {
                Ok(()) => Response::Done {
                    message: "configuration applied".into(),
                },
                Err(e) => Response::Error {
                    code: "invalid".into(),
                    message: e,
                },
            },
            Request::ReportAlarm { kind, detail } => {
                let fresh = {
                    let mut seen = lock(&self.inner.watchdog_seen);
                    let key = (kind.clone(), detail.clone());
                    if seen.contains(&key) {
                        false
                    } else {
                        if seen.len() >= WATCHDOG_SEEN {
                            seen.pop_front();
                        }
                        seen.push_back(key);
                        true
                    }
                };
                if fresh {
                    self.record(Entry::new(Severity::Alarm, &kind, "watchdog", &detail));
                }
                Response::Done {
                    message: if fresh {
                        "recorded"
                    } else {
                        "already recorded"
                    }
                    .into(),
                }
            }
        }
    }

    /// Runs the IPC accept loop until shutdown (binds, retries while the endpoint is squatted
    /// or unavailable).
    pub fn serve_ipc(&self) {
        let mut squat_reported = false;
        let mut unavailable_reported = false;
        let server = loop {
            match Server::bind(&self.inner.opts.endpoint) {
                Ok(s) => break s,
                Err(BindError::Squatted(name)) => {
                    if !squat_reported {
                        self.alarm(
                            "tamper.pipe_squat",
                            &format!(
                                "the IPC endpoint {name} is already served by another process; \
                                 the service does not serve on it"
                            ),
                        );
                        squat_reported = true;
                    }
                }
                Err(BindError::Io(e)) => {
                    if !unavailable_reported {
                        self.record(Entry::new(
                            Severity::Warning,
                            "ipc.unavailable",
                            "ipc",
                            &format!("cannot listen: {e}"),
                        ));
                        unavailable_reported = true;
                    }
                }
            }
            if self.sleep(Duration::from_secs(5)) {
                return;
            }
        };
        if squat_reported || unavailable_reported {
            self.record(Entry::new(
                Severity::Info,
                "ipc.listening",
                "ipc",
                "the IPC endpoint is served again",
            ));
        }
        let waker = server.waker();
        let stopper = {
            let core = self.clone();
            std::thread::Builder::new()
                .name("av-service-ipc-stop".into())
                .spawn(move || {
                    while !core.sleep(Duration::from_secs(3600)) {}
                    waker.wake();
                })
        };
        while !self.is_shutting_down() {
            let conn = match server.accept() {
                Ok(c) => c,
                Err(_) => {
                    if self.sleep(Duration::from_millis(100)) {
                        break;
                    }
                    continue;
                }
            };
            if self.is_shutting_down() {
                break;
            }
            // Who is it? The operating system says (nothing the client sends is needed), so
            // the slots can be given out per kind of client before a thread waits for it.
            let peer = match conn.peer() {
                Ok(p) => p,
                Err(e) => {
                    self.alarm(
                        "tamper.ipc_client",
                        &format!("unidentifiable IPC client: {e}"),
                    );
                    continue;
                }
            };
            let ticket = match self.inner.admission.admit(&peer) {
                Ok(t) => t,
                Err(refused) => {
                    self.record(
                        Entry::new(
                            Severity::Warning,
                            "ipc.busy",
                            "ipc",
                            &format!("{refused}; one was dropped"),
                        )
                        .field("pid", peer.pid)
                        .field("user", &peer.user)
                        .field("admin", peer.admin),
                    );
                    continue;
                }
            };
            let core = self.clone();
            let spawned = std::thread::Builder::new()
                .name("av-service-ipc".into())
                .spawn(move || {
                    // The slot is held exactly as long as the connection is served.
                    let _ticket = ticket;
                    core.serve_connection(conn, peer);
                });
            if let Err(e) = spawned {
                self.record(Entry::new(
                    Severity::Warning,
                    "ipc.busy",
                    "ipc",
                    &format!("cannot start a connection thread: {e}"),
                ));
            }
        }
        match stopper {
            Ok(t) => {
                let _ = t.join();
            }
            Err(e) => self.record(Entry::new(
                Severity::Warning,
                "service.thread_failed",
                "ipc",
                &format!("IPC stop thread: {e}"),
            )),
        }
    }

    /// Scans one file for the real-time pipeline: read through a no-follow handle (at most
    /// the worker limit; a larger file is scanned as a prefix and marked incomplete), scanned
    /// as bytes in a sandboxed worker, and every non-clean result goes through
    /// [`ServiceCore::respond`].
    ///
    /// # Errors
    /// The file cannot be read, no worker runs, or the worker failed (the caller records it as
    /// unscanned; never a silent clean result).
    pub fn scan_file(&self, path: &Path) -> Result<WorkerReport, String> {
        self.scan_file_as(path, av_ipc::app::FoundBy::Realtime)
    }

    /// [`Self::scan_file`] for a given finder (real-time protection, the driver's execution
    /// check); non-clean results become findings (Phase 12 WP E2).
    ///
    /// # Errors
    /// The file cannot be opened or read, or the scan failed.
    pub fn scan_file_as(
        &self,
        path: &Path,
        found_by: av_ipc::app::FoundBy,
    ) -> Result<WorkerReport, String> {
        let read = read_for_scan(path)?;
        self.judge_finding(path, read, found_by).map(|(r, _)| r)
    }

    /// Scans what [`read_for_scan`] read (returning the finding recorded for it), caches complete verdicts for the driver, counts the
    /// result, responds to non-clean results (unless an administrator trusted the content) and
    /// records them as findings.
    ///
    /// # Errors
    /// The scan could not run (counted as not scanned; never as clean).
    pub(crate) fn judge_finding(
        &self,
        path: &Path,
        read: ReadForScan,
        found_by: av_ipc::app::FoundBy,
    ) -> Result<(WorkerReport, Option<u64>), String> {
        let ReadForScan {
            data,
            full_sha256,
            truncated,
            size,
        } = read;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut report = match self.scan_bytes(&name, &data) {
            Ok(r) => r,
            Err(e) => {
                self.inner
                    .app
                    .count(now_unix(), av_core::Verdict::Clean, false);
                return Err(e);
            }
        };
        report.sha256 = full_sha256;
        // Real-time results answer later execute requests for the same file (Phase 9.5 WP C).
        // The key is the hash of exactly the scanned bytes (audit A-1, D-285).
        if report.complete && !truncated {
            self.inner.verdicts.put(
                crate::driver::CacheKey::new(&report.sha256, self.fingerprint()),
                report.verdict,
                report.reputation,
            );
        }
        // The content of a process tree convicted earlier (Phase 13 WP 2) is Malicious whatever
        // the engine says now. The engine's breakdown no longer adds up to that verdict, so it is
        // dropped (D-307); the record says why.
        if !truncated
            && report.verdict != av_core::Verdict::Malicious
            && self.inner.app.is_blocked(&report.sha256)
        {
            self.record(
                Entry::new(
                    Severity::Warning,
                    "detection.block_list",
                    "realtime",
                    "the content of a process tree convicted earlier: Malicious",
                )
                .field("path", path.display())
                .field("sha256", &report.sha256)
                .field("engine_verdict", verdict_name(report.verdict)),
            );
            report.verdict = av_core::Verdict::Malicious;
            report.score = report.score.max(100);
            report.decisive = true;
            report.explanation = None;
        }
        if truncated {
            report.complete = false;
            report.reasons.push(format!(
                "file larger than the worker limit ({} bytes): only a prefix was scanned",
                av_worker::proto::MAX_DATA
            ));
        }
        self.inner.rt.scanned.fetch_add(1, Ordering::Relaxed);
        self.inner
            .app
            .count(now_unix(), report.verdict, report.complete);
        if report.verdict != av_core::Verdict::Clean {
            self.inner.rt.detections.fetch_add(1, Ordering::Relaxed);
            let trusted = self.inner.app.is_trusted(&report.sha256);
            let responded = if trusted {
                self.record(
                    Entry::new(
                        Severity::Info,
                        "detection.trusted",
                        "realtime",
                        "content trusted by an administrator: no response",
                    )
                    .field("path", path.display())
                    .field("sha256", &report.sha256)
                    .field("verdict", verdict_name(report.verdict)),
                );
                Responded {
                    planned: Action::None,
                    taken: "none: trusted by an administrator".into(),
                    softened: Some("trusted".into()),
                    vault_id: None,
                }
            } else {
                self.respond(path, &report)
            };
            let finding = self.record_finding(path, &report, found_by, &responded, size, trusted);
            return Ok((report, finding));
        }
        Ok((report, None))
    }

    /// Puts `sha256` on the block list (Phase 13 WP 2): the driver refuses that content before
    /// it runs and every scan calls it Malicious, until an administrator trusts it. `image` and
    /// `incident` go into the `blocklist.added` record. `Ok(false)`: it was listed already.
    ///
    /// # Errors
    /// A malformed or trusted hash, a full list, or the list cannot be written.
    pub fn block_content(&self, sha256: &str, image: &str, incident: &str) -> Result<bool, String> {
        let added = self.inner.app.block(sha256)?;
        if added {
            self.record(
                Entry::new(
                    Severity::Alarm,
                    "blocklist.added",
                    "guard",
                    &format!(
                        "{image}: the image of a convicted process tree is blocked from running again"
                    ),
                )
                .field("incident", incident)
                .field("image", image)
                .field("sha256", sha256.to_ascii_lowercase()),
            );
        }
        Ok(added)
    }

    /// Scans `data` (named `name`) through the sandboxed worker pool and returns the report,
    /// with no side effect: no response, no record, no real-time counter (Phase 9.5 WP 0; the
    /// judge of the guard and the driver dispatcher use it). At most the worker limit is sent.
    ///
    /// # Errors
    /// No worker could be started or the scan failed.
    pub fn scan_bytes(&self, name: &str, data: &[u8]) -> Result<WorkerReport, String> {
        let data = data.get(..av_worker::proto::MAX_DATA).unwrap_or(data);
        let pool = self.pool_or_restart()?;
        pool.scan(name, data).map_err(|e| e.to_string())
    }

    /// Runs the YARA rules alone over `data` in the memory scanner's own sandboxed worker pool
    /// (Phase 9.5 WP B), with `timeout` as the request's deadline. The pool follows the
    /// definitions of the main pool and is started again (at most every [`WORKER_RETRY`]) when
    /// it is missing.
    ///
    /// # Errors
    /// No worker could be started or the request failed.
    pub fn match_bytes(
        &self,
        label: &str,
        data: &[u8],
        timeout: Duration,
    ) -> Result<av_worker::report::MatchReport, String> {
        let pool = self.memscan_pool()?;
        pool.match_bytes(label, data, timeout)
            .map_err(|e| e.to_string())
    }

    /// Whether `pid` is one of the service's own worker processes (any pool).
    #[must_use]
    pub fn owns_worker(&self, pid: u32) -> bool {
        self.pool().is_some_and(|p| p.owns(pid))
            || lock(&self.inner.memscan_pool)
                .as_ref()
                .is_some_and(|p| p.owns(pid))
            || lock(&self.inner.driver_pool)
                .as_ref()
                .is_some_and(|(p, _)| p.owns(pid))
    }

    /// The driver dispatcher's exec-profile pool (Phase 9.5 WP C): `av-worker serve --profile
    /// exec`, following the main pool's definitions; started again at most every
    /// [`WORKER_RETRY`].
    ///
    /// # Errors
    /// No worker could be started.
    pub fn driver_pool(&self) -> Result<Arc<WorkerPool>, String> {
        let main = self.fingerprint();
        let mut slot = lock(&self.inner.driver_pool);
        if let Some((pool, started_for)) = slot.as_ref()
            && (main == [0; 32] || *started_for == main)
        {
            return Ok(Arc::clone(pool));
        }
        {
            let mut last = lock(&self.inner.driver_retry);
            if last.is_some_and(|t| t.elapsed() < WORKER_RETRY) {
                return Err("no exec worker is running (the next start attempt is pending)".into());
            }
            *last = Some(Instant::now());
        }
        let dir = lock(&self.inner.store)
            .active()
            .ok()
            .flatten()
            .map(|a| a.dir);
        let mut spec = self.worker_spec(dir.as_deref());
        spec.command.args.push("--profile".into());
        spec.command.args.push("exec".into());
        let pool = Arc::new(
            WorkerPool::new(spec).map_err(|e| format!("the exec worker does not start: {e}"))?,
        );
        *slot = Some((Arc::clone(&pool), main));
        Ok(pool)
    }

    fn memscan_pool(&self) -> Result<Arc<WorkerPool>, String> {
        let main = self.fingerprint();
        let mut slot = lock(&self.inner.memscan_pool);
        if let Some(pool) = slot.as_ref()
            && (main == [0; 32] || pool.fingerprint() == main)
        {
            return Ok(Arc::clone(pool));
        }
        {
            let mut last = lock(&self.inner.memscan_retry);
            if last.is_some_and(|t| t.elapsed() < WORKER_RETRY) {
                return Err(
                    "no memory-scanner worker is running (the next start attempt is \
                            pending)"
                        .into(),
                );
            }
            *last = Some(Instant::now());
        }
        let dir = lock(&self.inner.store)
            .active()
            .ok()
            .flatten()
            .map(|a| a.dir);
        let pool = Arc::new(
            WorkerPool::new(self.worker_spec(dir.as_deref()))
                .map_err(|e| format!("the memory-scanner worker does not start: {e}"))?,
        );
        *slot = Some(Arc::clone(&pool));
        Ok(pool)
    }

    pub(crate) fn quarantine_store(
        &self,
    ) -> Result<MutexGuard<'_, Option<av_quarantine::Store>>, String> {
        let mut guard = lock(&self.inner.quarantine);
        if guard.is_none() {
            let store = av_quarantine::Store::open(&self.inner.layout.quarantine_dir())
                .map_err(|e| format!("quarantine store: {e}"))?;
            *guard = Some(store);
        }
        Ok(guard)
    }

    /// Whether one more automatic quarantine fits into the current minute.
    fn admit_quarantine(&self) -> bool {
        let mut w = lock(&self.inner.quarantines);
        let now = Instant::now();
        if now.duration_since(w.0) >= Duration::from_secs(60) {
            *w = (now, 0);
        }
        if w.1 >= QUARANTINES_PER_MINUTE {
            return false;
        }
        w.1 = w.1.saturating_add(1);
        true
    }

    /// Quarantines `path` (reversible); the file must still have the scanned content.
    fn quarantine(&self, path: &Path, report: &WorkerReport) -> (String, Option<String>) {
        let request = av_quarantine::QuarantineRequest {
            expected_sha256: av_update::unhex32(&report.sha256),
            reason: signal_list(report, ", "),
            verdict: Some(verdict_name(report.verdict).to_string()),
            force: false,
        };
        let guard = match self.quarantine_store() {
            Ok(g) => g,
            Err(e) => return (format!("quarantine failed: {e}"), None),
        };
        let Some(store) = guard.as_ref() else {
            return ("quarantine failed: store unavailable".to_string(), None);
        };
        match store.quarantine(path, &request) {
            Ok(out) => {
                let mut taken = format!("quarantine {}", out.id);
                let id = out.id.clone();
                if !out.original_deleted {
                    taken.push_str(&format!(
                        " (original not deleted: {})",
                        out.delete_error.unwrap_or_default()
                    ));
                }
                if let Some(e) = out.audit_error {
                    taken.push_str(&format!(" (quarantine audit log: {e})"));
                }
                (taken, Some(id))
            }
            Err(e) => (format!("quarantine failed: {e}"), None),
        }
    }

    /// Plans the response to a file detection (P-VK-1, [`crate::response`]), takes it and
    /// records a `detection.file` record with `response_planned`, `response_taken` and, when
    /// the action is weaker than the full response, `softened`. Clean results are not
    /// recorded.
    pub fn respond(&self, path: &Path, report: &WorkerReport) -> Responded {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let facts = Facts {
            verdict: Some(report.verdict),
            decisive: report.decisive,
            trusted: report.reputation == av_core::Reputation::Known,
            interpreter: is_interpreter(&name),
            memory_finding: false,
            listed_signer: report.listed_signer,
            hash_mismatch: report.hash_mismatch,
        };
        let plan = plan_file(self.config().response, &facts);
        if !plan.alert {
            return Responded {
                planned: plan.action,
                taken: plan.action.name().to_string(),
                softened: plan.softened.map(str::to_string),
                vault_id: None,
            };
        }
        let (taken, vault_id) = match plan.action {
            Action::Quarantine if !self.admit_quarantine() => (
                "alert only: automatic quarantine limit reached".to_string(),
                None,
            ),
            Action::Quarantine => self.quarantine(path, report),
            other => (other.name().to_string(), None),
        };
        let severity = if report.verdict == av_core::Verdict::Malicious {
            Severity::Alarm
        } else {
            Severity::Warning
        };
        let mut e = Entry::new(
            severity,
            "detection.file",
            "realtime",
            &format!("{} file detected", verdict_name(report.verdict)),
        )
        .field("path", path.display())
        .field("sha256", &report.sha256)
        .field("verdict", verdict_name(report.verdict))
        .field("complete", report.complete)
        .field("signals", signal_list(report, ","))
        .field("response_planned", plan.action.name())
        .field("response_taken", &taken);
        if let Some(s) = plan.softened {
            e = e.field("softened", s);
        }
        self.record(e);
        Responded {
            planned: plan.action,
            taken,
            softened: plan.softened.map(str::to_string),
            vault_id,
        }
    }

    /// The installation key (tests and tools that verify the log).
    #[must_use]
    pub fn key(&self) -> &LogKey {
        &self.inner.key
    }
}

/// A file read for a scan: its bytes (at most the worker limit), the whole file's SHA-256
/// and the handle it was read through.
#[derive(Debug)]
pub(crate) struct ReadForScan {
    /// The bytes sent to the worker.
    pub(crate) data: Vec<u8>,
    /// SHA-256 of the whole file (hex), over the bytes read through the same handle — never
    /// the worker's report (sandbox output, D-258).
    pub(crate) full_sha256: String,
    /// More than the worker limit: only a prefix was scanned.
    pub(crate) truncated: bool,
    /// The file's size in bytes.
    pub(crate) size: u64,
}

/// Opens `path` without following links and reads it for a scan.
///
/// # Errors
/// The file cannot be opened or read.
pub(crate) fn read_for_scan(path: &Path) -> Result<ReadForScan, String> {
    use std::io::Read;
    let file = av_fs::open_file_no_follow(path, false).map_err(|e| e.to_string())?;
    let limit = av_worker::proto::MAX_DATA;
    let mut data = Vec::new();
    let mut handle = file.file();
    (&mut handle)
        .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    let truncated = data.len() > limit;
    let mut size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let full_sha256 = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&data);
        if truncated {
            let rest = std::io::copy(&mut handle, &mut h).map_err(|e| e.to_string())?;
            size = size.saturating_add(rest);
        }
        av_update::hex(&h.finalize())
    };
    data.truncate(limit);
    Ok(ReadForScan {
        data,
        full_sha256,
        truncated,
        size,
    })
}

/// The message of a panic payload.
fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown payload".to_owned())
}

/// The default client images: `av-cli` (CLI), `av-agent`, `av-tray` and `av-desktop` (agent)
/// and `av-service` (watchdog) of the install directory, hashed now.
fn default_clients(install_dir: &Path) -> Vec<AllowedImage> {
    [
        ("av-cli", ClientRole::Cli),
        ("av-agent", ClientRole::Agent),
        ("av-tray", ClientRole::Agent),
        ("av-desktop", ClientRole::Agent),
        ("av-service", ClientRole::Watchdog),
    ]
    .into_iter()
    .filter_map(|(name, role)| {
        let path = program(install_dir, name);
        file_sha256(&path)
            .ok()
            .map(|sha256| AllowedImage { role, path, sha256 })
    })
    .collect()
}

impl ResponseMode {
    /// Name in records and status.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Passive => "passive",
        }
    }
}

/// Validates a staged definition set by starting a worker on it (rules compile, databases,
/// lists and models load, D-166).
struct SetValidator<'a> {
    core: &'a ServiceCore,
}

impl Validator for SetValidator<'_> {
    fn validate(&self, dir: &Path, _manifest: &Manifest) -> Result<(), String> {
        WorkerClient::start(&self.core.worker_spec(Some(dir)))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// What [`ServiceCore::respond`] planned and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Responded {
    /// The planned action.
    pub planned: Action,
    /// What was done (`quarantine <id>`, `alert`, `quarantine failed: …`, …).
    pub taken: String,
    /// Why the action is weaker than the full response, if it is.
    pub softened: Option<String>,
    /// The vault entry the file was moved into.
    pub vault_id: Option<String>,
}

/// The first eight harmful signal ids of a report.
fn signal_list(report: &WorkerReport, sep: &str) -> String {
    report
        .signals
        .iter()
        .map(|s| s.id.as_str())
        .take(8)
        .collect::<Vec<_>>()
        .join(sep)
}

/// The verdict as it appears in records.
fn verdict_name(v: av_core::Verdict) -> &'static str {
    match v {
        av_core::Verdict::Clean => "clean",
        av_core::Verdict::Suspicious => "suspicious",
        av_core::Verdict::Malicious => "malicious",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppressed_counts_are_taken_once_their_window_ended_or_at_shutdown() {
        let mut l = Limiter::default();
        for _ in 0..RATE_LIMIT_PER_MINUTE {
            assert_eq!(l.admit("x"), Some(0));
        }
        assert_eq!(l.admit("x"), None);
        assert_eq!(l.admit("x"), None);
        // The window has not ended: nothing pending unless everything is taken (shutdown).
        assert!(l.take_pending(false).is_empty());
        assert_eq!(l.take_pending(true), vec![("x".to_string(), 2)]);
        assert!(l.take_pending(true).is_empty());
        // An ended window hands its count over without a later record of that kind.
        assert_eq!(l.admit("x"), None);
        if let Some(slot) = l.windows.get_mut("x") {
            slot.0 = Instant::now()
                .checked_sub(Duration::from_secs(61))
                .unwrap_or(slot.0);
        }
        assert_eq!(l.take_pending(false), vec![("x".to_string(), 1)]);
    }

    #[test]
    fn alarms_are_never_rate_limited_and_suppressed_counts_are_written() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let core = ServiceCore::start(CoreOptions {
            data_dir: data.clone(),
            install_dir: tmp.path().join("install"),
            endpoint: Endpoint::default_for(&data),
            clients: Some(Vec::new()),
            root_keyset: None,
            worker_program: Some(tmp.path().join("no-worker")),
            scm_names: None,
            guard_sensor: None,
            driver_port: None,
            protected_pids: None,
            scan_pause_limit: None,
            launch_protector: None,
            stop_authorisation: None,
        })
        .unwrap();
        let n = RATE_LIMIT_PER_MINUTE as usize + 5;
        for i in 0..n {
            core.alarm("test.alarm", &format!("alarm {i}"));
            core.record(Entry::new(
                Severity::Warning,
                "test.warning",
                "service",
                "w",
            ));
        }
        core.flush_suppressed(true);
        let records = lock(&core.inner.log).read_current().unwrap();
        let alarms = records.iter().filter(|r| r.kind == "test.alarm").count();
        assert_eq!(alarms, n, "every alarm is written");
        let warnings = records.iter().filter(|r| r.kind == "test.warning").count();
        assert_eq!(warnings, RATE_LIMIT_PER_MINUTE as usize);
        let flushed: Vec<_> = records
            .iter()
            .filter(|r| r.kind == "log.suppressed")
            .filter(|r| r.fields.get("suppressed_kind").map(String::as_str) == Some("test.warning"))
            .collect();
        assert_eq!(flushed.len(), 1);
        assert_eq!(
            flushed[0].fields.get("count").map(String::as_str),
            Some("5")
        );
    }

    #[test]
    fn a_hung_monitor_check_stops_the_heartbeat_progress() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let core = ServiceCore::start(CoreOptions {
            data_dir: data.clone(),
            install_dir: tmp.path().join("install"),
            endpoint: Endpoint::default_for(&data),
            clients: Some(Vec::new()),
            root_keyset: None,
            // No worker program: the core starts without one (a `worker.unavailable` alarm).
            worker_program: Some(tmp.path().join("no-worker")),
            scm_names: None,
            guard_sensor: None,
            driver_port: None,
            protected_pids: None,
            scan_pause_limit: None,
            launch_protector: None,
            stop_authorisation: None,
        })
        .unwrap();
        let p0 = core.progress();
        core.heartbeat();
        assert_eq!(core.progress(), p0 + 1);
        // A check that started long ago and has not finished: no progress.
        let long_ago = u64::try_from(now_unix()).unwrap() - MONITOR_STALL.as_secs() - 3600;
        core.inner
            .monitor_busy_since
            .store(long_ago, Ordering::Relaxed);
        core.heartbeat();
        assert_eq!(core.progress(), p0 + 1);
        // A check that just started does not stop it.
        let now = u64::try_from(now_unix()).unwrap();
        core.inner.monitor_busy_since.store(now, Ordering::Relaxed);
        core.heartbeat();
        assert_eq!(core.progress(), p0 + 2);
        core.inner.monitor_busy_since.store(0, Ordering::Relaxed);
        core.heartbeat();
        assert_eq!(core.progress(), p0 + 3);
    }
}
