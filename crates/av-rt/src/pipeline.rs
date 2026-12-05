// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The threaded shell around [`Core`]: sensor threads, the debounce timer, the walker and the
//! worker pool.

use std::fmt;
use std::fs;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use av_core::{ChangeEvent, FileRef, VolumeKind};

use crate::cache::FileStamp;
use crate::config::{Metrics, PipelineConfig, bump};
use crate::core::{Core, Mode, WalkEnd};
use crate::queue::WalkRequest;
use crate::sensor::{EventSender, PipelineStopped, Sensor, StopToken, lock};
use crate::types::{
    NoObserver, NoOriginProbe, Notice, Observer, Origin, OriginProbe, Priority, RescanCause,
    ScanJob, ScanResult, ScanTarget, normalize_path,
};
use crate::walk::walk;

/// Debounced files promoted per lock acquisition.
const PROMOTE_BATCH: usize = 256;

/// What [`Pipeline::shutdown`] does with work that has not been scanned yet.
///
/// In both cases sensors are stopped first and scans that are already running are allowed to
/// finish (a scan cannot be interrupted). Whatever is not scanned is counted in
/// `Metrics::abandoned` / `Metrics::walks_abandoned` — never discarded silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainPolicy {
    /// Promote every debounced file immediately, finish pending walks and scan the backlog
    /// (still rate limited) until everything is done or `timeout` has passed.
    Finish {
        /// Upper bound for the drain.
        timeout: Duration,
    },
    /// Stop now; the backlog is counted as abandoned.
    Abandon,
}

pub(crate) struct Shared {
    core: Mutex<Core>,
    /// Workers, walker and idle waiters.
    cv: Condvar,
    /// The debounce timer.
    cv_timer: Condvar,
    target: Arc<dyn ScanTarget>,
    probe: Arc<dyn OriginProbe>,
    observer: Arc<dyn Observer>,
    /// Sensors started.
    sensors: AtomicUsize,
    /// Sensors that said they are armed ([`EventSender::armed`]).
    armed: AtomicUsize,
}

fn wait<'a>(cv: &Condvar, guard: MutexGuard<'a, Core>) -> MutexGuard<'a, Core> {
    cv.wait(guard).unwrap_or_else(PoisonError::into_inner)
}

fn wait_for<'a>(cv: &Condvar, guard: MutexGuard<'a, Core>, d: Duration) -> MutexGuard<'a, Core> {
    cv.wait_timeout(guard, d)
        .unwrap_or_else(PoisonError::into_inner)
        .0
}

impl Shared {
    pub(crate) fn sensor_armed(&self) {
        self.armed.fetch_add(1, Ordering::AcqRel);
    }

    /// Calls embedder code; a panic there must not take a pipeline thread down.
    fn deliver(&self, notices: &[Notice]) {
        for notice in notices {
            let _ = catch_unwind(AssertUnwindSafe(|| self.observer.on_notice(notice)));
        }
    }

    fn deliver_result(&self, result: &ScanResult) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.observer.on_result(result)));
    }

    fn origin(&self, path: &Path, file: Option<FileRef>) -> Origin {
        catch_unwind(AssertUnwindSafe(|| self.probe.origin(path, file))).unwrap_or_default()
    }

    pub(crate) fn send(&self, event: ChangeEvent) -> Result<(), PipelineStopped> {
        let mut notices = Vec::new();
        let stopped = {
            let mut core = lock(&self.core);
            let due_before = core.next_due();
            let work_before = work_signature(&core.metrics);
            core.on_event(event, Instant::now(), &mut notices);
            if core.next_due() != due_before {
                self.cv_timer.notify_all();
            }
            if work_signature(&core.metrics) != work_before {
                self.cv.notify_all();
            }
            core.mode == Mode::Stopped
        };
        self.deliver(&notices);
        if stopped {
            Err(PipelineStopped)
        } else {
            Ok(())
        }
    }

    pub(crate) fn invalidate_all(&self) -> usize {
        lock(&self.core).invalidate_all()
    }

    fn sensor_failed(&self, message: String) {
        bump(&mut lock(&self.core).metrics.sensor_errors);
        self.deliver(&[Notice::SensorFailed { message }]);
    }

    // --------------------------------------------------------------------------------- timer

    fn timer_loop(&self) {
        let mut core = lock(&self.core);
        loop {
            if core.mode == Mode::Stopped {
                return;
            }
            let now = Instant::now();
            let due = core.take_due(now, PROMOTE_BATCH);
            if !due.is_empty() {
                drop(core);
                let probed: Vec<_> = due
                    .into_iter()
                    .map(|p| {
                        let origin = self.origin(&p.path, p.file);
                        (p, origin)
                    })
                    .collect();
                let mut notices = Vec::new();
                core = lock(&self.core);
                let n = probed.len();
                for (p, origin) in probed {
                    core.enqueue_change(p, origin, &mut notices);
                }
                core.promoted(n);
                self.cv.notify_all();
                if !notices.is_empty() {
                    drop(core);
                    self.deliver(&notices);
                    core = lock(&self.core);
                }
                continue;
            }
            core = match (core.mode, core.next_due()) {
                (Mode::Running, Some(due)) => {
                    wait_for(&self.cv_timer, core, due.saturating_duration_since(now))
                }
                _ => wait(&self.cv_timer, core),
            };
        }
    }

    // -------------------------------------------------------------------------------- walker

    fn walker_loop(&self) {
        loop {
            let walks = {
                let mut core = lock(&self.core);
                loop {
                    if core.mode == Mode::Stopped {
                        return;
                    }
                    let walks = core.next_walks();
                    if !walks.is_empty() {
                        break walks;
                    }
                    core = wait(&self.cv, core);
                }
            };
            for req in walks {
                let end = self.run_walk(&req);
                let mut notices = Vec::new();
                lock(&self.core).walk_finished(&end, &req.root, &mut notices);
                self.cv.notify_all();
                self.deliver(&notices);
            }
        }
    }

    fn run_walk(&self, req: &WalkRequest) -> WalkEnd {
        let (max_entries, max_depth) = {
            let core = lock(&self.core);
            if core.mode == Mode::Stopped {
                return WalkEnd {
                    aborted: true,
                    ..WalkEnd::default()
                };
            }
            (core.config().max_walk_entries, core.config().max_walk_depth)
        };
        let reason = req.job_reason();
        let mut emit = |path: PathBuf| {
            let origin = self.origin(&path, None);
            let job = ScanJob {
                priority: Priority::compute(&path, req.volume, origin, false),
                path,
                file: None,
                reason,
                volume: req.volume,
                origin,
            };
            // Back-pressure instead of dropping: the walk waits for room in the queue.
            let mut core = lock(&self.core);
            loop {
                if core.mode == Mode::Stopped {
                    return false;
                }
                if core.walk_may_push() {
                    core.push_walk_job(job);
                    self.cv.notify_all();
                    return true;
                }
                core = wait(&self.cv, core);
            }
        };
        let should_stop = || lock(&self.core).mode == Mode::Stopped;
        walk(
            &req.root,
            req.recursive,
            max_entries,
            max_depth,
            &should_stop,
            &mut emit,
        )
    }

    // ------------------------------------------------------------------------------- workers

    fn worker_loop(&self) {
        loop {
            let job = {
                let mut core = lock(&self.core);
                loop {
                    if core.mode == Mode::Stopped {
                        return;
                    }
                    if let Some(job) = core.pop_job() {
                        break job;
                    }
                    core = wait(&self.cv, core);
                }
            };
            // The queue has room again (walker back-pressure).
            self.cv.notify_all();
            let key = job.key();
            self.process(job);
            lock(&self.core).job_finished(&key);
            self.cv.notify_all();
        }
    }

    /// The target's definitions identity (D-86), or `None` when asking for it panicked (the
    /// job is then handled without the cache).
    fn definitions(&self) -> Option<[u8; 32]> {
        catch_unwind(AssertUnwindSafe(|| self.target.definitions())).ok()
    }

    fn process(&self, job: ScanJob) {
        // The definitions the outcome will be made with: part of the cache stamp, so an entry
        // made under other rules or lists is never served (D-86).
        let definitions = self.definitions();
        // The path is only a hint: this stat decides nothing but "is there still a regular
        // file to hand to the scan target" and the cache stamp. Links are not followed.
        let stamp = match fs::symlink_metadata(&job.path) {
            Ok(md) if md.is_file() => FileStamp::from_metadata(&md)
                .and_then(|s| definitions.map(|d| s.with_definitions(d))),
            Ok(_) => {
                bump(&mut lock(&self.core).metrics.skipped_non_file);
                return;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                bump(&mut lock(&self.core).metrics.vanished);
                return;
            }
            // Locked or unreadable: let the scan target report it properly.
            Err(_) => None,
        };

        {
            let mut core = lock(&self.core);
            if let Some(stamp) = &stamp
                && let Some(outcome) = core.cache_lookup(&job, stamp, Instant::now())
            {
                drop(core);
                self.deliver_result(&ScanResult {
                    job,
                    outcome,
                    cached: true,
                });
                return;
            }
            // Global rate limit (T-37).
            let mut counted = false;
            loop {
                if core.mode == Mode::Stopped {
                    bump(&mut core.metrics.abandoned);
                    return;
                }
                match core.acquire_scan_slot(Instant::now()) {
                    Ok(()) => break,
                    Err(delay) => {
                        if !counted {
                            bump(&mut core.metrics.rate_limited);
                            counted = true;
                        }
                        core = wait_for(&self.cv, core, delay);
                    }
                }
            }
            bump(&mut core.metrics.scanned);
        }

        let outcome = match catch_unwind(AssertUnwindSafe(|| self.target.scan(&job))) {
            Ok(outcome) => outcome,
            Err(_) => {
                bump(&mut lock(&self.core).metrics.scan_panics);
                self.deliver(&[Notice::ScanPanicked { path: job.path }]);
                return;
            }
        };

        if outcome.status.is_complete()
            && let Some(before) = stamp
        {
            // Cache only if the file did not change while it was being scanned and the
            // definitions were not replaced meanwhile (D-86).
            let after = fs::symlink_metadata(&job.path)
                .ok()
                .filter(fs::Metadata::is_file)
                .and_then(|md| FileStamp::from_metadata(&md))
                .and_then(|s| self.definitions().map(|d| s.with_definitions(d)));
            if after.as_ref() == Some(&before) {
                lock(&self.core).cache_store(&job, before, outcome.clone(), Instant::now());
            }
        }
        self.deliver_result(&ScanResult {
            job,
            outcome,
            cached: false,
        });
    }
}

/// Counters that change exactly when workers or the walker may have something new to do.
fn work_signature(m: &Metrics) -> (u64, u64, u64) {
    (m.enqueued, m.rescans, m.full_rescans)
}

/// Failed to start a pipeline thread.
#[derive(Debug)]
pub struct PipelineError(io::Error);

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot start a real-time pipeline thread: {}", self.0)
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Configures and starts a [`Pipeline`].
pub struct PipelineBuilder {
    config: PipelineConfig,
    target: Arc<dyn ScanTarget>,
    probe: Arc<dyn OriginProbe>,
    observer: Arc<dyn Observer>,
    sensors: Vec<Box<dyn Sensor>>,
}

impl fmt::Debug for PipelineBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineBuilder")
            .field("config", &self.config)
            .field("sensors", &self.sensors.len())
            .finish_non_exhaustive()
    }
}

impl PipelineBuilder {
    /// Replaces the configuration.
    #[must_use]
    pub fn config(mut self, config: PipelineConfig) -> Self {
        self.config = config;
        self
    }

    /// Sets the provenance probe (Mark-of-the-Web reader).
    #[must_use]
    pub fn origin_probe(mut self, probe: Arc<dyn OriginProbe>) -> Self {
        self.probe = probe;
        self
    }

    /// Sets the receiver of results and notices.
    #[must_use]
    pub fn observer(mut self, observer: Arc<dyn Observer>) -> Self {
        self.observer = observer;
        self
    }

    /// Adds a sensor; it starts running when the pipeline starts.
    #[must_use]
    pub fn sensor(mut self, sensor: Box<dyn Sensor>) -> Self {
        self.sensors.push(sensor);
        self
    }

    /// Starts the timer, the walker, the workers and the sensors.
    pub fn start(self) -> Result<Pipeline, PipelineError> {
        let workers = self.config.workers.max(1);
        let shared = Arc::new(Shared {
            core: Mutex::new(Core::new(self.config, Instant::now())),
            cv: Condvar::new(),
            cv_timer: Condvar::new(),
            target: self.target,
            probe: self.probe,
            observer: self.observer,
            sensors: AtomicUsize::new(0),
            armed: AtomicUsize::new(0),
        });
        let mut pipeline = Pipeline {
            shared,
            sensors: Vec::new(),
            threads: Vec::new(),
            sensor_stop: StopToken::new(),
            finished: false,
        };
        pipeline.spawn("av-rt-timer", Shared::timer_loop)?;
        pipeline.spawn("av-rt-walker", Shared::walker_loop)?;
        for _ in 0..workers {
            pipeline.spawn("av-rt-worker", Shared::worker_loop)?;
        }
        for sensor in self.sensors {
            pipeline.add_sensor(sensor)?;
        }
        Ok(pipeline)
    }
}

/// Whether a pipeline's sensors are armed ([`Pipeline::readiness`]).
#[derive(Clone)]
pub struct Readiness {
    shared: Arc<Shared>,
}

impl fmt::Debug for Readiness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (armed, sensors) = self.counts();
        f.debug_struct("Readiness")
            .field("armed", &armed)
            .field("sensors", &sensors)
            .finish()
    }
}

impl Readiness {
    /// Sensors armed and sensors started.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (
            self.shared.armed.load(Ordering::Acquire),
            self.shared.sensors.load(Ordering::Acquire),
        )
    }

    /// Every started sensor said it is armed (a sensor that failed never does).
    #[must_use]
    pub fn all_armed(&self) -> bool {
        let (armed, sensors) = self.counts();
        armed >= sensors
    }
}

/// A running real-time pipeline. See the crate documentation for the data flow.
///
/// Dropping a pipeline without calling [`Pipeline::shutdown`] behaves like
/// `shutdown(DrainPolicy::Abandon)`.
pub struct Pipeline {
    shared: Arc<Shared>,
    sensors: Vec<JoinHandle<()>>,
    threads: Vec<JoinHandle<()>>,
    sensor_stop: StopToken,
    finished: bool,
}

impl fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pipeline")
            .field("sensors", &self.sensors.len())
            .field("threads", &self.threads.len())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Pipeline {
    /// Starts configuring a pipeline that scans with `target`.
    #[must_use]
    pub fn builder(target: Arc<dyn ScanTarget>) -> PipelineBuilder {
        PipelineBuilder {
            config: PipelineConfig::default(),
            target,
            probe: Arc::new(NoOriginProbe),
            observer: Arc::new(NoObserver),
            sensors: Vec::new(),
        }
    }

    fn spawn(&mut self, name: &str, body: fn(&Shared)) -> Result<(), PipelineError> {
        let shared = Arc::clone(&self.shared);
        let handle = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || body(&shared))
            .map_err(PipelineError)?;
        self.threads.push(handle);
        Ok(())
    }

    /// Starts another sensor on its own thread.
    pub fn add_sensor(&mut self, sensor: Box<dyn Sensor>) -> Result<(), PipelineError> {
        let shared = Arc::clone(&self.shared);
        let tx = EventSender {
            shared: Arc::clone(&self.shared),
            armed_once: Some(Arc::new(AtomicBool::new(false))),
        };
        self.shared.sensors.fetch_add(1, Ordering::AcqRel);
        let stop = self.sensor_stop.clone();
        let handle = thread::Builder::new()
            .name("av-rt-sensor".to_owned())
            .spawn(move || {
                let message = match catch_unwind(AssertUnwindSafe(|| sensor.run(tx, stop))) {
                    Ok(Ok(())) => return,
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "sensor panicked".to_owned(),
                };
                shared.sensor_failed(message);
            })
            .map_err(PipelineError)?;
        self.sensors.push(handle);
        Ok(())
    }

    /// A handle for pushing events directly (manual rescans, embedder-owned sensors).
    #[must_use]
    pub fn sender(&self) -> EventSender {
        EventSender {
            shared: Arc::clone(&self.shared),
            armed_once: None,
        }
    }

    /// Whether the sensors are armed, for an embedder that reports "running" only once they
    /// are (a handle that outlives this borrow).
    #[must_use]
    pub fn readiness(&self) -> Readiness {
        Readiness {
            shared: Arc::clone(&self.shared),
        }
    }

    /// The token that tells sensors to stop. Setting it stops the sensors only; call
    /// [`Pipeline::shutdown`] to stop the pipeline.
    #[must_use]
    pub fn stop_token(&self) -> StopToken {
        self.sensor_stop.clone()
    }

    /// A snapshot of the counters.
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        lock(&self.shared.core).snapshot()
    }

    /// Drops the whole verdict cache. Call it when the USN journal id changes (THREAT_MODEL
    /// T-38) and whenever rules, signatures or the decision policy change. Returns the number
    /// of entries removed.
    pub fn invalidate_all(&self) -> usize {
        self.shared.invalidate_all()
    }

    /// Drops the cached outcome of one file.
    pub fn invalidate(&self, file: Option<FileRef>, path: &Path) {
        lock(&self.shared.core).invalidate_file(file, path);
    }

    /// Schedules a bounded walk of `root` (initial scan of a watched directory, manual
    /// rescan). Files found are scanned unless the verdict cache already knows them.
    pub fn request_walk(&self, root: &Path, recursive: bool, volume: VolumeKind) {
        let mut notices = Vec::new();
        lock(&self.shared.core).schedule_walk(
            WalkRequest {
                root: normalize_path(root),
                recursive,
                volume,
                cause: RescanCause::Requested,
            },
            &mut notices,
        );
        self.shared.cv.notify_all();
        self.shared.deliver(&notices);
    }

    /// Waits until nothing is pending (no debounced file, queued job, walk or running scan),
    /// or until `timeout`. Returns whether the pipeline was idle.
    pub fn wait_idle(&self, timeout: Duration) -> bool {
        let start = Instant::now();
        let mut core = lock(&self.shared.core);
        loop {
            if core.is_idle() {
                return true;
            }
            let Some(left) = timeout
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
            else {
                return false;
            };
            core = wait_for(&self.shared.cv, core, left);
        }
    }

    /// Stops sensors, drains or abandons the backlog according to `policy`, joins all threads
    /// and returns the final metrics.
    pub fn shutdown(mut self, policy: DrainPolicy) -> Metrics {
        self.stop_inner(policy)
    }

    fn stop_inner(&mut self, policy: DrainPolicy) -> Metrics {
        if !self.finished {
            self.finished = true;
            self.sensor_stop.stop();
            for handle in self.sensors.drain(..) {
                // Sensor panics are caught inside the thread.
                let _ = handle.join();
            }
            {
                let mut core = lock(&self.shared.core);
                if let DrainPolicy::Finish { timeout } = policy
                    && core.mode == Mode::Running
                {
                    core.mode = Mode::Draining;
                    self.shared.cv_timer.notify_all();
                    self.shared.cv.notify_all();
                    let start = Instant::now();
                    while !core.is_idle() {
                        let Some(left) = timeout
                            .checked_sub(start.elapsed())
                            .filter(|d| !d.is_zero())
                        else {
                            break;
                        };
                        core = wait_for(&self.shared.cv, core, left);
                    }
                }
                core.stop();
            }
            self.shared.cv_timer.notify_all();
            self.shared.cv.notify_all();
            for handle in self.threads.drain(..) {
                let _ = handle.join();
            }
        }
        lock(&self.shared.core).snapshot()
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        self.stop_inner(DrainPolicy::Abandon);
    }
}
