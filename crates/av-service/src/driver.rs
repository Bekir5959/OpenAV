// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The minifilter driver dispatcher inside the service (Phase 9.5 WP C, D-265).
//!
//! The supervised component `driver` connects to the driver's port (`\OpenAvPort`), starts an
//! `av_driver_client::Dispatcher` with [`DriverScan`] as its scan service, registers the
//! processes the driver protects (the service and its watchdog) after every connection and
//! again whenever that set changes while connected (a watchdog started or restarted later,
//! audit A-6, D-290), and reconnects with back-off when the port goes away. Every request is answered below the
//! driver's timeout:
//!
//! * the service itself and its own worker processes are answered `Allow` at once;
//! * the file is opened without following links and must be the file the driver named
//!   (`FileIdInformation`); otherwise `Allow` and a `driver.identity_mismatch` warning (T-263);
//! * the file is read once and a shared verdict cache keyed on the SHA-256 of exactly those
//!   bytes and the definitions fingerprint answers content the real-time scans or earlier
//!   requests already decided. Nothing the file's owner can set (size, times, file id) is
//!   part of the key (audit A-1, D-285); a file larger than the worker limit is never cached;
//! * content an administrator trusted (`trust_finding`) is answered `Allow` with a
//!   `driver.trusted` record, from the cache and after a scan alike (audit A-2, D-286);
//! * otherwise a pre-warmed pool of exec-profile workers decides (hashes, signers, YARA, ML),
//!   never starting a worker on a dispatcher thread (no idle worker → fallback `Allow`); the
//!   full scan of the file follows on the deep-scan thread and goes into `respond` and, for a
//!   finding, to the guard for the requesting process.
//!
//! Enforce mode and blocking suspicious images are off by default (`[driver]`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use av_behavior::ProcessKey;
use av_core::{Direction, Reputation, Signal, Verdict};
use av_driver_client::{
    Answer, Dispatcher, DispatcherConfig, Incident, Port, ScanOutcome, ScanRequest, ScanService,
};
use av_driver_proto::{ExecFlags, Mode, Stats};
use av_ipc::message::DriverStatus;
use av_tlog::{Entry, Severity};
use av_worker::report::WorkerReport;

use crate::components::{Component, State};
use crate::core::ServiceCore;

/// Opens the driver's port.
pub type MakePort = dyn Fn() -> Result<Arc<dyn Port>, String> + Send + Sync;

/// Makes a port for every (re)connect (`CommPort` on Windows; tests pass a `MockPort`).
#[derive(Clone)]
pub struct PortFactory(pub Arc<MakePort>);

impl std::fmt::Debug for PortFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PortFactory")
    }
}

/// The platform's port: the minifilter's communication port on Windows.
///
/// # Errors
/// The port cannot be opened (driver not loaded, another client connected, no Windows).
pub fn platform_port() -> Result<Arc<dyn Port>, String> {
    #[cfg(windows)]
    {
        use av_driver_client::windows::{CommPort, FILTER_SERVICE, load_filter};
        match CommPort::connect(av_driver_proto::PORT_NAME) {
            Ok(p) => Ok(Arc::new(p) as Arc<dyn Port>),
            Err(first) => {
                // The filter is demand-start (D-206): after a restart nothing has loaded it.
                // Load it (the service runs as LocalSystem) and connect again; both errors are
                // reported when that does not help.
                let loaded = av_ransom::recovery::privilege::enable("SeLoadDriverPrivilege")
                    .map_err(|e| format!("SeLoadDriverPrivilege: {e}"))
                    .and_then(|()| {
                        load_filter(FILTER_SERVICE)
                            .map_err(|e| format!("load {FILTER_SERVICE}: {e}"))
                    });
                match (loaded, CommPort::connect(av_driver_proto::PORT_NAME)) {
                    (_, Ok(p)) => Ok(Arc::new(p) as Arc<dyn Port>),
                    (Ok(()), Err(e)) => {
                        Err(format!("{first}; after loading {FILTER_SERVICE}: {e}"))
                    }
                    (Err(l), Err(_)) => Err(format!("{first}; {l}")),
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        Err("the minifilter driver exists only on Windows".to_owned())
    }
}

/// Lists the processes the driver is to protect.
pub type ListPids = dyn Fn() -> Vec<u64> + Send + Sync;

/// Replaces the platform's list of protected processes (`CoreOptions::protected_pids`).
///
/// A test-only seam: off Windows the platform's list is the service's own process alone, so a
/// test could not otherwise change the set while the port stays connected (audit A-6).
#[derive(Clone)]
pub struct PidSource(pub Arc<ListPids>);

impl std::fmt::Debug for PidSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PidSource")
    }
}

/// Longest time between two progress reports of the component.
pub const DRIVER_STALL: Duration = Duration::from_secs(120);
/// Verdicts kept in the shared cache.
pub const CACHE_ENTRIES: usize = 16_384;
/// Deep scans waiting at most (further ones are counted and dropped: the fast verdict stands).
pub const DEEP_QUEUE: usize = 64;
/// Decision latencies kept for the percentiles.
const LATENCIES: usize = 1024;
/// Longest wait before the port is opened again.
const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// A service without heartbeat progress for this long while the driver protects it ends itself
/// (the watchdog cannot terminate a protected process; twice its 15 s window, D-265).
pub const SELF_TERMINATE_AFTER: Duration = Duration::from_secs(30);
/// Exit code of a self-termination.
pub const SELF_TERMINATE_EXIT: i32 = 70;

/// Whether a protected service whose progress last changed `since_change` ago must end itself.
#[must_use]
pub fn must_self_terminate(since_change: Duration, protected: bool) -> bool {
    protected && since_change >= SELF_TERMINATE_AFTER
}

/// Watches the heartbeat while the dispatcher is active: a protected service that makes no
/// progress writes to the platform's fallback log and exits, so the watchdog can start it again.
fn self_watch(core: &ServiceCore, epoch: u64) {
    let mut last = core.progress();
    let mut changed = Instant::now();
    while !core.sleep(Duration::from_secs(1)) && !core.must_stop(epoch) {
        let now = core.progress();
        if now != last {
            last = now;
            changed = Instant::now();
        }
        if must_self_terminate(
            changed.elapsed(),
            core.inner.driver.connected.load(Ordering::Relaxed),
        ) {
            crate::platform::report_alarm(&format!(
                "openav service: no progress for {} s while protected by the driver; ending \
                 the process so that the watchdog starts it again",
                changed.elapsed().as_secs()
            ));
            std::process::exit(SELF_TERMINATE_EXIT);
        }
    }
}

/// The content of a file for the verdict cache: the SHA-256 of all of its bytes and the
/// definitions that judged them. Size, times and the file id are deliberately not part of it:
/// the file's owner sets them (audit A-1, D-285).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    sha256: String,
    fingerprint: [u8; 32],
}

impl CacheKey {
    /// The key of content with the lower-case hex `sha256` under the definitions `fingerprint`.
    pub(crate) fn new(sha256: &str, fingerprint: [u8; 32]) -> Self {
        Self {
            sha256: sha256.to_owned(),
            fingerprint,
        }
    }
}

/// What a complete scan said: the verdict and the reputation (audit M-6, D-442).
type CachedVerdict = (Verdict, Reputation);

/// Verdicts of complete scans, shared by real-time protection and the dispatcher.
#[derive(Debug, Default)]
pub(crate) struct VerdictCache {
    inner: Mutex<(HashMap<CacheKey, CachedVerdict>, VecDeque<CacheKey>)>,
}

impl VerdictCache {
    /// The verdict and the reputation of the complete scan (the elevated-unknown rule needs
    /// both, so a cache hit needs no second scan).
    pub(crate) fn get(&self, key: &CacheKey) -> Option<CachedVerdict> {
        self.inner.lock().ok()?.0.get(key).copied()
    }

    pub(crate) fn put(&self, key: CacheKey, verdict: Verdict, reputation: Reputation) {
        let Ok(mut g) = self.inner.lock() else { return };
        let (map, order) = &mut *g;
        if map.insert(key.clone(), (verdict, reputation)).is_none() {
            order.push_back(key);
            while order.len() > CACHE_ENTRIES {
                if let Some(old) = order.pop_front() {
                    map.remove(&old);
                }
            }
        }
    }
}

/// The dispatcher's state for `status`.
#[derive(Debug, Default)]
pub(crate) struct DriverRuntime {
    connected: AtomicBool,
    enforce: AtomicBool,
    connects: AtomicU64,
    cache_hits: AtomicU64,
    metrics: Mutex<av_driver_client::MetricsSnapshot>,
    latencies: Mutex<VecDeque<u64>>,
    active: AtomicBool,
}

impl DriverRuntime {
    fn latency(&self, d: Duration) {
        if let Ok(mut l) = self.latencies.lock() {
            if l.len() >= LATENCIES {
                l.pop_front();
            }
            l.push_back(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        }
    }

    /// The status (`None` while the dispatcher is off).
    pub(crate) fn status(&self) -> Option<Box<DriverStatus>> {
        if !self.active.load(Ordering::Relaxed) {
            return None;
        }
        let m = self.metrics.lock().map(|m| *m).unwrap_or_default();
        let mut l: Vec<u64> = self
            .latencies
            .lock()
            .map(|l| l.iter().copied().collect())
            .unwrap_or_default();
        l.sort_unstable();
        let pct = |p: usize| -> u64 {
            if l.is_empty() {
                return 0;
            }
            let i = (l.len().saturating_sub(1)).saturating_mul(p) / 100;
            l.get(i).copied().unwrap_or(0)
        };
        Some(Box::new(DriverStatus {
            connected: self.connected.load(Ordering::Relaxed),
            mode: if self.enforce.load(Ordering::Relaxed) {
                "enforce"
            } else {
                "audit"
            }
            .to_owned(),
            received: m.received,
            blocks: m.blocks_sent,
            fallbacks: m
                .fallback_timeout
                .saturating_add(m.fallback_overloaded)
                .saturating_add(m.fallback_error),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            connects: self.connects.load(Ordering::Relaxed),
            p50_ms: pct(50),
            p95_ms: pct(95),
            p99_ms: pct(99),
        }))
    }
}

/// A deep scan to do after the fast verdict.
struct Deep {
    path: PathBuf,
    process: ProcessKey,
}

/// The dispatcher's scan service.
pub struct DriverScan {
    core: ServiceCore,
    deep: SyncSender<Deep>,
    deep_dropped: AtomicU64,
}

impl std::fmt::Debug for DriverScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DriverScan")
    }
}

fn outcome_of(r: &WorkerReport) -> ScanOutcome {
    match r.verdict {
        Verdict::Malicious => ScanOutcome::Malicious,
        Verdict::Suspicious => ScanOutcome::Suspicious,
        Verdict::Clean if r.complete => ScanOutcome::Clean,
        Verdict::Clean => ScanOutcome::Failed,
    }
}

fn outcome_of_verdict(v: Verdict) -> ScanOutcome {
    match v {
        Verdict::Malicious => ScanOutcome::Malicious,
        Verdict::Suspicious => ScanOutcome::Suspicious,
        Verdict::Clean => ScanOutcome::Clean,
    }
}

fn outcome_text(o: ScanOutcome) -> &'static str {
    match o {
        ScanOutcome::Clean => "clean",
        ScanOutcome::Suspicious => "suspicious",
        ScanOutcome::Malicious => "malicious",
        ScanOutcome::Refused => "refused",
        ScanOutcome::Failed => "failed",
    }
}

/// The harmful signals of a report as engine signals (for the guard).
fn signals_of(r: &WorkerReport) -> Vec<Signal> {
    r.signals
        .iter()
        .filter_map(|s| {
            let score = u16::try_from(s.score.max(0)).unwrap_or(u16::MAX);
            let reason = "found in the executed image by the deep scan";
            match s.direction {
                Direction::Malicious => Some(Signal::malicious(
                    s.source,
                    if r.decisive { 95 } else { 70 },
                    score,
                    s.id.clone(),
                    reason,
                )),
                Direction::Suspicious => Some(Signal::suspicious(
                    s.source,
                    60,
                    score,
                    s.id.clone(),
                    reason,
                )),
                Direction::Benign | Direction::Info => None,
            }
        })
        .collect()
}

impl DriverScan {
    fn decide(&self, request: &ScanRequest) -> ScanOutcome {
        let pid = u32::try_from(request.pid).unwrap_or(u32::MAX);
        if pid == std::process::id() || self.core.owns_worker(pid) {
            return ScanOutcome::Clean;
        }
        let nt_path = request.path_lossy();
        let path = av_cli::driver::local_path(&nt_path);
        let Ok(file) = av_fs::open_file_no_follow(&path, false) else {
            return ScanOutcome::Failed;
        };
        // The file opened here must be the file the driver named (T-263).
        if let Some(want) = av_cli::driver::requested_identity(request)
            && av_fs::file_id(file.file()).ok() != Some(want)
        {
            self.core.record(
                Entry::new(
                    Severity::Warning,
                    "driver.identity_mismatch",
                    "driver",
                    &format!("{nt_path} is not the file the driver named; allowed unscanned"),
                )
                .field("pid", request.pid),
            );
            return ScanOutcome::Failed;
        }
        // Read once: exactly these bytes are hashed, looked up and scanned (audit A-1).
        let limit = av_worker::proto::MAX_DATA;
        let mut data = Vec::new();
        {
            use std::io::Read;
            let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
            if file.file().take(cap).read_to_end(&mut data).is_err() {
                return ScanOutcome::Failed;
            }
        }
        // A longer file is scanned as a prefix: its hash is not the file's, so it is neither
        // cached nor matched against the trust list.
        let whole = data.len() <= limit;
        data.truncate(limit);
        let sha256 = {
            use sha2::{Digest, Sha256};
            av_update::hex(&Sha256::digest(&data))
        };
        let key = whole.then(|| CacheKey::new(&sha256, self.core.fingerprint()));
        // The image of a process tree convicted earlier (Phase 13 WP 2): refused without a scan.
        let listed = whole && self.core.inner.app.is_blocked(&sha256);
        let cached = if listed {
            None
        } else {
            key.as_ref().and_then(|k| self.core.inner.verdicts.get(k))
        };
        let scan = || -> (ScanOutcome, Option<Reputation>) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            match self
                .core
                .driver_pool()
                .and_then(|p| p.scan_idle(&name, &data).map_err(|e| e.to_string()))
            {
                Ok(r) => {
                    if r.complete
                        && let Some(k) = &key
                    {
                        self.core
                            .inner
                            .verdicts
                            .put(k.clone(), r.verdict, r.reputation);
                    }
                    (outcome_of(&r), Some(r.reputation))
                }
                Err(_) => (ScanOutcome::Failed, None),
            }
        };
        let (outcome, reputation) = if listed {
            (ScanOutcome::Malicious, None)
        } else if let Some(v) = cached {
            self.core
                .inner
                .driver
                .cache_hits
                .fetch_add(1, Ordering::Relaxed);
            (outcome_of_verdict(v.0), Some(v.1))
        } else {
            scan()
        };
        let harmful = matches!(outcome, ScanOutcome::Malicious | ScanOutcome::Suspicious);
        // The trust list is the administrator's answer to a false positive; the execution
        // path follows it like the file response does (audit A-2, D-286).
        if harmful && whole && self.core.inner.app.is_trusted(&sha256) {
            self.core.record(
                Entry::new(
                    Severity::Info,
                    "driver.trusted",
                    "driver",
                    &format!("{nt_path}: content trusted by an administrator, allowed"),
                )
                .field("pid", request.pid)
                .field("sha256", &sha256)
                .field("verdict", outcome_text(outcome)),
            );
            return ScanOutcome::Clean;
        }
        // An unknown image mapped by an elevated process would run with administrator rights:
        // suspicious is enough to refuse it (Phase 13 WP 3, D-436). The reputation comes with
        // the verdict, also from the cache.
        let elevated_unknown = outcome == ScanOutcome::Suspicious
            && request.flags.contains(ExecFlags::IMAGE)
            && self.core.config().driver.block_elevated_unknown
            && requestor_elevated(pid)
            && reputation == Some(Reputation::Unknown);
        // A cached verdict is one of a complete scan already.
        if cached.is_none() && outcome != ScanOutcome::Malicious {
            let deep = Deep {
                path,
                process: ProcessKey {
                    pid,
                    start_time: request.process_create_time,
                },
            };
            if self.deep.try_send(deep).is_err() {
                self.deep_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        if harmful {
            let blocked = self.core.inner.driver.enforce.load(Ordering::Relaxed)
                && (outcome == ScanOutcome::Malicious
                    || elevated_unknown
                    || self.core.config().driver.block_suspicious);
            self.core.record(
                Entry::new(
                    if outcome == ScanOutcome::Malicious {
                        Severity::Alarm
                    } else {
                        Severity::Warning
                    },
                    "driver.detection",
                    "driver",
                    &format!("{nt_path} is {}", outcome_text(outcome)),
                )
                .field("pid", request.pid)
                .field("verdict", outcome_text(outcome))
                .field("blocked", blocked)
                .field("block_list", listed)
                .field("elevated_unknown", elevated_unknown)
                .field("sha256", &sha256),
            );
        }
        if elevated_unknown {
            ScanOutcome::Refused
        } else {
            outcome
        }
    }
}

/// Whether the process `pid` runs with an elevated token (high or system integrity: an
/// elevated administrator, a service, `SYSTEM`). The requestor of an image section is the
/// process that maps it: for a new process, its creator (the AppInfo service for a UAC
/// elevation), so an elevated requestor means the program would run with administrator rights.
/// `false` when the token cannot be read (fail open) and off Windows.
#[cfg(windows)]
fn requestor_elevated(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: OpenProcess takes no pointers; a null handle is checked below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return false;
    }
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is a valid handle; `token` is a valid out pointer.
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } != 0;
    // SAFETY: `process` was opened above and is closed once.
    unsafe { CloseHandle(process) };
    if !opened {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(0);
    // SAFETY: `token` is a valid token handle; the buffer is a TOKEN_ELEVATION of `size` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size,
            &mut returned,
        )
    } != 0;
    // SAFETY: `token` was opened above and is closed once.
    unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
fn requestor_elevated(_pid: u32) -> bool {
    false
}

impl ScanService for DriverScan {
    fn scan(&self, request: &ScanRequest) -> ScanOutcome {
        let started = Instant::now();
        let outcome = self.decide(request);
        self.core.inner.driver.latency(started.elapsed());
        outcome
    }

    fn late_result(&self, request: &ScanRequest, outcome: ScanOutcome, sent: Answer) {
        self.core.record(
            Entry::new(
                Severity::Warning,
                "driver.late",
                "driver",
                &format!(
                    "the verdict for {} came after the fallback answer",
                    request.path_lossy()
                ),
            )
            .field("pid", request.pid)
            .field("outcome", outcome_text(outcome))
            .field("sent", format!("{:?}", sent.verdict).to_lowercase()),
        );
    }

    fn stats(&self, _stats: &Stats) {}

    fn incident(&self, incident: Incident) {
        match incident {
            // Counted in the dispatcher's metrics (status).
            Incident::Fallback { .. } | Incident::Disconnected => {}
            other => self.core.record(Entry::new(
                Severity::Warning,
                "driver.incident",
                "driver",
                &format!("{other:?}"),
            )),
        }
    }
}

/// Runs the deep scans until shutdown.
fn deep_loop(core: &ServiceCore, rx: &Receiver<Deep>) {
    while !core.is_shutting_down() {
        let job = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(job) => job,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            // The dispatcher's scan service is gone (component restart or stop).
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        // The full engine, with the service's response policy and records.
        let Ok(report) = core.scan_file_as(&job.path, av_ipc::app::FoundBy::Execution) else {
            continue;
        };
        // `judge_finding` cached the verdict under the hash of the bytes it scanned. Trusted
        // content gets no response against the process either (audit A-2).
        if report.verdict != Verdict::Clean
            && job.process.start_time != 0
            && !core.inner.app.is_trusted(&report.sha256)
        {
            core.guard_external(job.process, signals_of(&report), false);
        }
    }
}

/// The processes the driver protects: the service and its watchdog (the driver table is
/// small; agents run per session and are not protected).
fn protected_pids(core: &ServiceCore) -> Vec<u64> {
    if let Some(source) = core.options().protected_pids.as_ref() {
        return (source.0)();
    }
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut pids = vec![u64::from(std::process::id())];
    #[cfg(windows)]
    if let Some((_, watchdog)) = core.options().scm_names.as_ref()
        && let Some(pid) = crate::platform::win::service_pid(watchdog)
    {
        pids.push(u64::from(pid));
    }
    #[cfg(not(windows))]
    let _ = core;
    pids
}

/// The processes the driver protects in the current connection.
#[derive(Default)]
struct Registered {
    /// Registered with the driver and still wanted.
    pids: HashSet<u64>,
    /// Refused by the driver and already recorded (retried, recorded once).
    refused: HashSet<u64>,
}

impl Registered {
    /// Brings the driver's table in line with `want` and returns the processes registered by
    /// this call.
    ///
    /// The driver forgets a process when it exits, so a process that left `want` is forgotten
    /// here too: a watchdog that comes back, even under a reused process id, is registered
    /// again. A refusal is recorded once per process and retried on the next call.
    fn sync(&mut self, core: &ServiceCore, dispatcher: &Dispatcher, want: &[u64]) -> Vec<u64> {
        self.pids.retain(|p| want.contains(p));
        self.refused.retain(|p| want.contains(p));
        let mut added = Vec::new();
        let mut failed = Vec::new();
        for &pid in want {
            if self.pids.contains(&pid) {
                continue;
            }
            match dispatcher.protect_pid(pid) {
                Ok(()) => {
                    self.pids.insert(pid);
                    self.refused.remove(&pid);
                    added.push(pid);
                }
                Err(e) => {
                    if self.refused.insert(pid) {
                        failed.push(format!("{pid}: {e:?}"));
                    }
                }
            }
        }
        if !failed.is_empty() {
            core.record(Entry::new(
                Severity::Warning,
                "driver.protect_failed",
                "driver",
                &format!("the driver did not protect: {}", failed.join(", ")),
            ));
        }
        added
    }
}

/// One run of the `driver` component: connect, dispatch, reconnect, until shutdown.
///
/// # Errors
/// None so far (the signature is the supervisor's).
pub fn run_driver(core: &ServiceCore, component: &Component) -> Result<(), String> {
    let epoch = core.config_epoch();
    if !core.config().driver.enabled {
        component.set(State::Disabled("off in the configuration".into()));
        core.wait_reconfigured(epoch);
        return Ok(());
    }
    let cfg = core.config().driver.clone();
    let rt = &core.inner.driver;
    let (deep_tx, deep_rx) = mpsc::sync_channel::<Deep>(DEEP_QUEUE);
    let deep = {
        let core = core.clone();
        std::thread::Builder::new()
            .name("av-service-driver-deep".into())
            .spawn(move || deep_loop(&core, &deep_rx))
            .map_err(|e| format!("deep-scan thread: {e}"))?
    };
    let watch = {
        let core = core.clone();
        std::thread::Builder::new()
            .name("av-service-self-watch".into())
            .spawn(move || self_watch(&core, epoch))
            .map_err(|e| format!("self-watch thread: {e}"))?
    };
    // Active only once both helper threads run: a failed spawn above returns with the runtime
    // still inactive, and the deep thread ends when its channel's sender is dropped (audit B-12).
    rt.active.store(true, Ordering::Relaxed);
    rt.enforce.store(cfg.enforce, Ordering::Relaxed);
    let service = Arc::new(DriverScan {
        core: core.clone(),
        deep: deep_tx,
        deep_dropped: AtomicU64::new(0),
    });
    let factory = core
        .options()
        .driver_port
        .clone()
        .unwrap_or_else(|| PortFactory(Arc::new(platform_port)));
    let mut backoff = Duration::from_secs(1);
    let mut reported = false;
    while !core.must_stop(epoch) {
        // The exec pool is warm before the driver sends anything.
        if let Err(e) = core
            .driver_pool()
            .and_then(|p| p.warm(cfg.workers.max(1)).map_err(|e| e.to_string()))
        {
            component.set(State::Degraded(format!("exec workers: {e}")));
        }
        let port = match (factory.0)() {
            Ok(p) => p,
            Err(e) => {
                if !reported {
                    reported = true;
                    core.record(Entry::new(
                        Severity::Warning,
                        "driver.unavailable",
                        "driver",
                        &format!("the driver's port cannot be opened: {e}"),
                    ));
                }
                component.set(State::Degraded(format!("driver port: {e}")));
                component.progress();
                if core.sleep(backoff) {
                    break;
                }
                backoff = backoff.saturating_mul(2).min(RECONNECT_MAX);
                continue;
            }
        };
        let config = DispatcherConfig {
            mode: if cfg.enforce {
                Mode::Enforce
            } else {
                Mode::Audit
            },
            block_suspicious: cfg.block_suspicious,
            workers: cfg.workers.max(1),
            ..DispatcherConfig::default()
        };
        let dispatcher = match Dispatcher::start(
            Arc::clone(&port),
            Arc::clone(&service) as Arc<dyn ScanService>,
            config,
        ) {
            Ok(d) => d,
            Err(e) => {
                component.set(State::Degraded(format!("dispatcher: {e:?}")));
                if core.sleep(backoff) {
                    break;
                }
                backoff = backoff.saturating_mul(2).min(RECONNECT_MAX);
                continue;
            }
        };
        // Per connection: a new connection starts with empty driver tables.
        let mut registered = Registered::default();
        registered.sync(core, &dispatcher, &protected_pids(core));
        let mut frozen = Frozen::default();
        frozen.sync(core, &dispatcher, &core.frozen_pids());
        rt.connected.store(true, Ordering::Relaxed);
        rt.connects.fetch_add(1, Ordering::Relaxed);
        reported = false;
        backoff = Duration::from_secs(1);
        component.set(State::Running);
        core.record(
            Entry::new(
                Severity::Info,
                "driver.connected",
                "driver",
                "driver connected",
            )
            .field("mode", if cfg.enforce { "enforce" } else { "audit" })
            // The processes the driver accepted, not the ones asked for.
            .field("protected", registered.pids.len()),
        );
        while !core.must_stop(epoch) && dispatcher.is_receiving() {
            // The set changes while the port stays connected: the watchdog is started after
            // the service, and restarted under a new process id (audit A-6, D-290).
            let added = registered.sync(core, &dispatcher, &protected_pids(core));
            if !added.is_empty() {
                let pids: Vec<String> = added.iter().map(u64::to_string).collect();
                core.record(
                    Entry::new(
                        Severity::Info,
                        "driver.protected",
                        "driver",
                        "the driver protects further processes",
                    )
                    .field("pids", pids.join(","))
                    .field("protected", registered.pids.len()),
                );
            }
            frozen.sync(core, &dispatcher, &core.frozen_pids());
            if let Ok(mut m) = rt.metrics.lock() {
                *m = dispatcher.metrics();
            }
            if let Ok(p) = core.driver_pool() {
                let _ = p.warm(cfg.workers.max(1));
            }
            component.progress();
            if core.sleep(Duration::from_secs(1)) {
                break;
            }
        }
        let last = dispatcher.stop();
        if let Ok(mut m) = rt.metrics.lock() {
            *m = last;
        }
        rt.connected.store(false, Ordering::Relaxed);
        if core.must_stop(epoch) {
            break;
        }
        core.record(Entry::new(
            Severity::Warning,
            "driver.disconnected",
            "driver",
            "the driver's port went away; reconnecting",
        ));
        component.set(State::Degraded("reconnecting".into()));
        if core.sleep(backoff) {
            break;
        }
    }
    drop(service);
    let _ = deep.join();
    let _ = watch.join();
    rt.active.store(false, Ordering::Relaxed);
    Ok(())
}

/// Most processes kept frozen at once: the driver's table size
/// (`av_driver_logic::protected::PROTECTED_SLOTS`).
const MAX_FROZEN: usize = 16;

impl ServiceCore {
    /// Freezes `key` in the driver while it runs (Phase 13 WP 5, D-441): the guard suspended it,
    /// and in enforce mode the driver then also denies its file changes and process creations.
    /// The driver component sends it within a second; it is released when the process exits.
    /// Beyond [`MAX_FROZEN`] running processes the key is not kept and a warning is recorded.
    pub fn freeze_process(&self, key: av_behavior::ProcessKey) {
        let Ok(mut frozen) = self.inner.frozen.lock() else {
            return;
        };
        if frozen.contains(&key) {
            return;
        }
        frozen.retain(|k| av_ransom::process::inspect(*k, &[]).is_ok());
        if frozen.len() < MAX_FROZEN {
            frozen.push(key);
        } else {
            drop(frozen);
            self.record(Entry::new(
                Severity::Warning,
                "driver.freeze_failed",
                "driver",
                &format!(
                    "process {} was not frozen: {MAX_FROZEN} processes are frozen already",
                    key.pid
                ),
            ));
        }
    }

    /// The PIDs of the frozen processes that still run.
    pub fn frozen_pids(&self) -> Vec<u64> {
        let Ok(mut frozen) = self.inner.frozen.lock() else {
            return Vec::new();
        };
        frozen.retain(|k| av_ransom::process::inspect(*k, &[]).is_ok());
        frozen.iter().map(|k| u64::from(k.pid)).collect()
    }
}

/// The processes frozen in the driver over one connection (Phase 13 WP 5).
#[derive(Default)]
struct Frozen {
    /// Frozen in the driver and still wanted.
    pids: HashSet<u64>,
    /// Refused by the driver and already recorded (retried, recorded once).
    refused: HashSet<u64>,
}

impl Frozen {
    /// Brings the driver's frozen table in line with `want`: new processes are frozen (a
    /// `driver.frozen` record), processes that left `want` (they exited; the driver dropped
    /// them already) are forgotten. A refusal is recorded once and retried.
    fn sync(&mut self, core: &ServiceCore, dispatcher: &Dispatcher, want: &[u64]) {
        self.pids.retain(|p| want.contains(p));
        self.refused.retain(|p| want.contains(p));
        for &pid in want {
            if self.pids.contains(&pid) {
                continue;
            }
            match dispatcher.freeze_pid(pid) {
                Ok(()) => {
                    self.pids.insert(pid);
                    self.refused.remove(&pid);
                    core.record(
                        Entry::new(
                            Severity::Info,
                            "driver.frozen",
                            "driver",
                            "the driver denies a convicted process its file changes",
                        )
                        .field("pid", pid)
                        .field("frozen", self.pids.len()),
                    );
                }
                Err(e) => {
                    if self.refused.insert(pid) {
                        core.record(Entry::new(
                            Severity::Warning,
                            "driver.freeze_failed",
                            "driver",
                            &format!("the driver did not freeze {pid}: {e:?}"),
                        ));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_protected_service_ends_itself_after_the_limit() {
        assert!(!must_self_terminate(Duration::from_secs(29), true));
        assert!(must_self_terminate(SELF_TERMINATE_AFTER, true));
        assert!(!must_self_terminate(Duration::from_secs(3600), false));
    }
}
