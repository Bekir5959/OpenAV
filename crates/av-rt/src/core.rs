// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The pipeline state machine: every decision about an event or a job is made here, under one
//! lock, with the current time passed in. No threads, no blocking, no file system access — the
//! threaded shell lives in `pipeline.rs`. This is what the fake-clock unit tests drive.

use std::path::{Path, PathBuf};
use std::time::Instant;

use av_core::{ChangeEvent, ChangeReason, FileRef};

use crate::cache::{FileStamp, VerdictCache};
use crate::config::{Metrics, PipelineConfig, add, bump, high_water};
use crate::limiter::RateLimiter;
use crate::queue::{
    Debounce, DebounceTiming, JobQueue, Pending, Scheduled, WalkRequest, WalkTable,
};
use crate::types::{
    FileKey, JobOutcome, JobReason, Notice, Origin, Priority, RescanCause, ScanJob, normalize_path,
};

/// Life-cycle of the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Normal operation.
    Running,
    /// Sensors are stopped; pending files are promoted immediately and the backlog is scanned.
    Draining,
    /// Nothing is started any more.
    Stopped,
}

#[derive(Debug)]
pub(crate) struct Core {
    cfg: PipelineConfig,
    pub(crate) mode: Mode,
    debounce: Debounce,
    queue: JobQueue,
    walks: WalkTable,
    /// The rescan table overflowed: walk all configured roots.
    full_rescan: Option<RescanCause>,
    cache: VerdictCache,
    limiter: Option<RateLimiter>,
    pub(crate) metrics: Metrics,
    /// Jobs handed to a worker and not finished yet.
    in_flight: usize,
    /// Entries taken from the debounce table and not queued yet (origin probe in progress).
    promoting: usize,
    /// Walks handed to the walker and not finished yet.
    walking: usize,
    /// Files being scanned right now (at most one entry per worker). An invalidation that
    /// arrives while a file is being scanned taints its entry, so the outcome — which may
    /// describe old content or old rules — is not cached afterwards (T-38).
    active: Vec<ActiveScan>,
    pops: u32,
}

#[derive(Debug)]
struct ActiveScan {
    key: FileKey,
    path_key: FileKey,
    tainted: bool,
}

impl Core {
    pub(crate) fn new(cfg: PipelineConfig, now: Instant) -> Self {
        let cfg = cfg.sanitized();
        Self {
            limiter: cfg
                .max_jobs_per_sec
                .map(|rate| RateLimiter::new(rate, cfg.rate_burst, now)),
            cache: VerdictCache::new(cfg.cache_capacity, cfg.cache_ttl),
            cfg,
            mode: Mode::Running,
            debounce: Debounce::default(),
            queue: JobQueue::default(),
            walks: WalkTable::default(),
            full_rescan: None,
            metrics: Metrics::default(),
            in_flight: 0,
            promoting: 0,
            walking: 0,
            active: Vec::new(),
            pops: 0,
        }
    }

    pub(crate) fn config(&self) -> &PipelineConfig {
        &self.cfg
    }

    fn timing(&self) -> DebounceTiming {
        DebounceTiming {
            quiet: self.cfg.quiet_period,
            settle: self.cfg.close_settle,
            max: self.cfg.max_debounce,
        }
    }

    // ------------------------------------------------------------------------------- events

    /// Handles one sensor event.
    pub(crate) fn on_event(&mut self, ev: ChangeEvent, now: Instant, notices: &mut Vec<Notice>) {
        bump(&mut self.metrics.events);
        match ev.reason {
            ChangeReason::Overflow => {
                bump(&mut self.metrics.sensor_overflows);
                self.rescan_tree(ev, RescanCause::SensorOverflow, notices);
            }
            ChangeReason::VolumeArrived => {
                bump(&mut self.metrics.volume_arrivals);
                self.rescan_tree(ev, RescanCause::VolumeArrived, notices);
            }
            ChangeReason::Created
            | ChangeReason::Modified
            | ChangeReason::Closed
            | ChangeReason::Renamed
            | ChangeReason::StreamChanged => self.on_change(ev, now, notices),
        }
    }

    /// `Overflow` / `VolumeArrived`: cached outcomes below the path can no longer be trusted
    /// (T-38), and everything below it is walked again.
    fn rescan_tree(&mut self, ev: ChangeEvent, cause: RescanCause, notices: &mut Vec<Notice>) {
        let root = normalize_path(&ev.path);
        if root.as_os_str().is_empty() {
            // The sensor does not know where it lost events: nothing cached is trustworthy.
            self.invalidate_all();
            self.schedule_full_rescan(root, cause, notices);
            return;
        }
        let n = self.cache.invalidate_prefix(&root);
        add(&mut self.metrics.cache_invalidated, n);
        // Scans running right now started before the loss was known: do not cache them.
        self.taint_active(None);
        self.schedule_walk(
            WalkRequest {
                root,
                recursive: true,
                volume: ev.volume,
                cause,
            },
            notices,
        );
    }

    fn on_change(&mut self, ev: ChangeEvent, now: Instant, notices: &mut Vec<Notice>) {
        let path = normalize_path(&ev.path);
        let key = FileKey::new(ev.file, &path);
        self.invalidate_file(ev.file, &path);
        if self.mode == Mode::Stopped {
            bump(&mut self.metrics.abandoned);
            return;
        }
        if !self.debounce.contains(&key)
            && self.debounce.len() >= self.cfg.max_pending
            && let Some(early) = self.debounce.pop_earliest()
        {
            // Table full: scan the most overdue file early rather than lose anything.
            bump(&mut self.metrics.forced_promotions);
            self.enqueue_change(early, Origin::default(), notices);
        }
        let timing = self.timing();
        if self
            .debounce
            .upsert(key, path, ev.file, ev.volume, ev.reason, now, timing)
        {
            bump(&mut self.metrics.coalesced);
        }
        high_water(&mut self.metrics.pending_high_water, self.debounce.len());
    }

    // ------------------------------------------------------------------------------ debounce

    pub(crate) fn next_due(&self) -> Option<Instant> {
        self.debounce.next_due()
    }

    /// Takes the files whose debounce has expired (all of them while draining). The caller
    /// probes their origin outside the lock and hands each back with [`Core::enqueue_change`]
    /// followed by one [`Core::promoted`].
    pub(crate) fn take_due(&mut self, now: Instant, max: usize) -> Vec<Pending> {
        let due = match self.mode {
            Mode::Running => self.debounce.take_due(now, max),
            Mode::Draining => (0..max)
                .map_while(|_| self.debounce.pop_earliest())
                .collect(),
            Mode::Stopped => Vec::new(),
        };
        self.promoting = self.promoting.saturating_add(due.len());
        due
    }

    /// Marks `n` entries returned by [`Core::take_due`] as queued.
    pub(crate) fn promoted(&mut self, n: usize) {
        self.promoting = self.promoting.saturating_sub(n);
    }

    /// Queues the scan of a debounced file.
    pub(crate) fn enqueue_change(&mut self, p: Pending, origin: Origin, notices: &mut Vec<Notice>) {
        let job = ScanJob {
            priority: Priority::compute(&p.path, p.volume, origin, true),
            path: p.path,
            file: p.file,
            reason: JobReason::Change(p.reason),
            volume: p.volume,
            origin,
        };
        if self.mode == Mode::Stopped {
            bump(&mut self.metrics.abandoned);
            return;
        }
        if self.queue.contains(&p.key) {
            self.queue.push(p.key, job);
            bump(&mut self.metrics.coalesced);
            return;
        }
        if self.queue.len() >= self.cfg.queue_capacity {
            // Never silent: one job has to go, and it is counted and its directory is walked
            // later. The victim is the lowest-priority job, so a flood of unimportant files
            // cannot push an executable on a USB stick out of the queue (T-37).
            match self.queue.pop_lowest_below(job.priority) {
                Some(victim) => {
                    bump(&mut self.metrics.evicted);
                    self.drop_job(victim, notices);
                }
                None => {
                    self.drop_job(job, notices);
                    return;
                }
            }
        }
        self.queue.push(p.key, job);
        bump(&mut self.metrics.enqueued);
        high_water(&mut self.metrics.queue_high_water, self.queue.len());
    }

    /// Gives up on a queued (or about to be queued) job because the queue is full: counted,
    /// its cache entry removed and a rescan of its directory scheduled.
    fn drop_job(&mut self, job: ScanJob, notices: &mut Vec<Notice>) {
        bump(&mut self.metrics.dropped);
        self.invalidate_file(job.file, &job.path);
        match job.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            Some(dir) => self.schedule_walk(
                WalkRequest {
                    root: dir.to_path_buf(),
                    recursive: false,
                    volume: job.volume,
                    cause: RescanCause::QueueFull,
                },
                notices,
            ),
            None => self.schedule_full_rescan(job.path, RescanCause::QueueFull, notices),
        }
    }

    // --------------------------------------------------------------------------------- walks

    pub(crate) fn schedule_walk(&mut self, req: WalkRequest, notices: &mut Vec<Notice>) {
        if self.mode == Mode::Stopped {
            bump(&mut self.metrics.walks_abandoned);
            return;
        }
        let (path, recursive, cause) = (req.root.clone(), req.recursive, req.cause);
        match self.walks.schedule(req, self.cfg.max_pending_walks) {
            Scheduled::New => {
                bump(&mut self.metrics.rescans);
                notices.push(Notice::RescanScheduled {
                    path,
                    recursive,
                    cause,
                });
            }
            Scheduled::Coalesced => bump(&mut self.metrics.rescans_coalesced),
            Scheduled::Full => self.schedule_full_rescan(path, cause, notices),
        }
    }

    fn schedule_full_rescan(
        &mut self,
        path: PathBuf,
        cause: RescanCause,
        notices: &mut Vec<Notice>,
    ) {
        if self.cfg.roots.is_empty() {
            bump(&mut self.metrics.rescans_lost);
            notices.push(Notice::RescanLost { path, cause });
        } else if self.full_rescan.is_none() {
            self.full_rescan = Some(cause);
            bump(&mut self.metrics.full_rescans);
            notices.push(Notice::FullRescanScheduled { cause });
        } else {
            bump(&mut self.metrics.rescans_coalesced);
        }
    }

    /// The next walks for the walker thread (one request, or all roots for a full rescan).
    pub(crate) fn next_walks(&mut self) -> Vec<WalkRequest> {
        if self.mode == Mode::Stopped {
            return Vec::new();
        }
        let walks: Vec<WalkRequest> = if let Some(cause) = self.full_rescan.take() {
            self.cfg
                .roots
                .iter()
                .map(|root| WalkRequest {
                    root: normalize_path(root),
                    recursive: true,
                    volume: av_core::VolumeKind::default(),
                    cause,
                })
                .collect()
        } else {
            self.walks.pop().into_iter().collect()
        };
        self.walking = self.walking.saturating_add(walks.len());
        walks
    }

    /// Whether the walker may queue another file (walks leave room for live change jobs).
    pub(crate) fn walk_may_push(&self) -> bool {
        self.queue.len() < self.cfg.walk_queue_limit()
    }

    /// Queues a file found by a walk. The caller checked [`Core::walk_may_push`].
    pub(crate) fn push_walk_job(&mut self, job: ScanJob) {
        if self.queue.push(job.key(), job) {
            bump(&mut self.metrics.coalesced);
        } else {
            bump(&mut self.metrics.enqueued);
            high_water(&mut self.metrics.queue_high_water, self.queue.len());
        }
    }

    /// Records the end of one walk.
    pub(crate) fn walk_finished(&mut self, end: &WalkEnd, root: &Path, notices: &mut Vec<Notice>) {
        self.walking = self.walking.saturating_sub(1);
        self.metrics.walk_errors = self.metrics.walk_errors.saturating_add(end.errors);
        if end.aborted {
            bump(&mut self.metrics.walks_abandoned);
            return;
        }
        bump(&mut self.metrics.walks_completed);
        if let Some(reason) = end.truncated {
            bump(&mut self.metrics.walks_truncated);
            notices.push(Notice::WalkTruncated {
                root: root.to_path_buf(),
                reason: reason.to_owned(),
            });
        }
    }

    // ---------------------------------------------------------------------------------- jobs

    /// Hands the next job to a worker.
    pub(crate) fn pop_job(&mut self) -> Option<ScanJob> {
        if self.mode == Mode::Stopped {
            return None;
        }
        let interval = self.cfg.fairness_interval;
        self.pops = self.pops.wrapping_add(1);
        let oldest = interval > 0 && self.pops.checked_rem(interval) == Some(0);
        let job = self.queue.pop(oldest)?;
        self.in_flight = self.in_flight.saturating_add(1);
        self.active.push(ActiveScan {
            key: job.key(),
            path_key: FileKey::Path(normalize_path(&job.path)),
            tainted: false,
        });
        Some(job)
    }

    /// A worker is done with a job (whatever happened to it).
    pub(crate) fn job_finished(&mut self, key: &FileKey) {
        self.in_flight = self.in_flight.saturating_sub(1);
        // Two workers can hold the same file (it changed again while being scanned) and the
        // entries are not tied to a worker. Remove an *untainted* entry first: a taint can
        // then only outlive its own scan (the next scan of that file is merely not cached),
        // never disappear before it (which would let a stale outcome into the cache).
        let same = |a: &ActiveScan| a.key == *key;
        let i = self
            .active
            .iter()
            .position(|a| same(a) && !a.tainted)
            .or_else(|| self.active.iter().position(same));
        if let Some(i) = i {
            self.active.swap_remove(i);
        }
    }

    /// Marks running scans as stale: all of them, or those of one file.
    fn taint_active(&mut self, file: Option<(&FileKey, &FileKey)>) {
        for a in &mut self.active {
            let hit = match file {
                None => true,
                Some((by_ref, by_path)) => {
                    a.key == *by_ref
                        || a.key == *by_path
                        || a.path_key == *by_ref
                        || a.path_key == *by_path
                }
            };
            if hit {
                a.tainted = true;
            }
        }
    }

    /// Cache lookup for a walk job. Change jobs are never answered from the cache.
    pub(crate) fn cache_lookup(
        &mut self,
        job: &ScanJob,
        stamp: &FileStamp,
        now: Instant,
    ) -> Option<JobOutcome> {
        if job.reason.is_change() {
            return None;
        }
        let hit = self.cache.get(&job.key(), stamp, now)?;
        bump(&mut self.metrics.cache_hits);
        Some(hit)
    }

    pub(crate) fn cache_store(
        &mut self,
        job: &ScanJob,
        stamp: FileStamp,
        outcome: JobOutcome,
        now: Instant,
    ) {
        let key = job.key();
        // A change that arrived while the file was being scanned is still pending or queued:
        // the outcome describes old content, do not cache it.
        if self.debounce.contains(&key) || self.queue.contains(&key) {
            return;
        }
        // The file (or the whole cache) was invalidated while this scan was running.
        if self.active.iter().any(|a| a.key == key && a.tainted) {
            return;
        }
        self.cache
            .insert(key, job.path.clone(), stamp, outcome, now);
    }

    /// Takes a rate-limit token or returns how long to wait.
    pub(crate) fn acquire_scan_slot(&mut self, now: Instant) -> Result<(), std::time::Duration> {
        match &mut self.limiter {
            Some(limiter) => limiter.try_acquire(now),
            None => Ok(()),
        }
    }

    // ---------------------------------------------------------------------------- cache hooks

    /// Removes the cache entries of one file (by identity and by path).
    pub(crate) fn invalidate_file(&mut self, file: Option<FileRef>, path: &Path) {
        let mut n = 0usize;
        if let Some(r) = file {
            n = n.saturating_add(usize::from(self.cache.invalidate(&FileKey::Ref(r))));
        }
        let by_path = FileKey::Path(normalize_path(path));
        n = n.saturating_add(usize::from(self.cache.invalidate(&by_path)));
        add(&mut self.metrics.cache_invalidated, n);
        let by_ref = file.map_or_else(|| by_path.clone(), FileKey::Ref);
        self.taint_active(Some((&by_ref, &by_path)));
    }

    /// Drops the whole verdict cache (T-38 hook).
    pub(crate) fn invalidate_all(&mut self) -> usize {
        let n = self.cache.invalidate_all();
        add(&mut self.metrics.cache_invalidated, n);
        self.taint_active(None);
        n
    }

    // ------------------------------------------------------------------------------ lifecycle

    /// Nothing pending anywhere: no debounced file, no queued job, no walk, nothing in flight.
    pub(crate) fn is_idle(&self) -> bool {
        self.debounce.is_empty()
            && self.queue.is_empty()
            && self.walks.is_empty()
            && self.full_rescan.is_none()
            && self.in_flight == 0
            && self.promoting == 0
            && self.walking == 0
    }

    /// Final stop: whatever is still pending is counted as abandoned.
    pub(crate) fn stop(&mut self) {
        if self.mode == Mode::Stopped {
            return;
        }
        self.mode = Mode::Stopped;
        add(&mut self.metrics.abandoned, self.debounce.len());
        add(&mut self.metrics.abandoned, self.queue.len());
        add(&mut self.metrics.walks_abandoned, self.walks.len());
        if self.full_rescan.is_some() {
            bump(&mut self.metrics.walks_abandoned);
        }
    }

    pub(crate) fn snapshot(&self) -> Metrics {
        let mut m = self.metrics.clone();
        let (pending, queued) = match self.mode {
            // After the stop the leftovers are reported as `abandoned`, not as a backlog.
            Mode::Stopped => (0, 0),
            _ => (self.debounce.len(), self.queue.len()),
        };
        m.pending_len = u64::try_from(pending).unwrap_or(u64::MAX);
        m.queue_len = u64::try_from(queued).unwrap_or(u64::MAX);
        m
    }
}

/// How a walk ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WalkEnd {
    /// Stopped by shutdown.
    pub(crate) aborted: bool,
    /// Which limit cut it short, if any.
    pub(crate) truncated: Option<&'static str>,
    /// Directories that could not be read.
    pub(crate) errors: u64,
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use std::num::NonZeroU32;
    use std::time::Duration;

    use av_core::{ScanStatus, Sensor, Verdict, VolumeKind};

    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn ev(path: &str, reason: ChangeReason) -> ChangeEvent {
        ChangeEvent {
            path: PathBuf::from(path),
            file: None,
            reason,
            sensor: Sensor::Synthetic,
            volume: VolumeKind::default(),
        }
    }

    fn cfg() -> PipelineConfig {
        PipelineConfig {
            max_jobs_per_sec: None,
            fairness_interval: 0,
            ..PipelineConfig::default()
        }
    }

    /// Promotes everything due at `now` (the timer thread's job).
    fn tick(core: &mut Core, now: Instant, notices: &mut Vec<Notice>) -> usize {
        let due = core.take_due(now, usize::MAX);
        let n = due.len();
        for p in due {
            core.enqueue_change(p, Origin::default(), notices);
        }
        core.promoted(n);
        n
    }

    fn clean() -> JobOutcome {
        JobOutcome {
            verdict: Verdict::Clean,
            status: ScanStatus::Complete,
            detail: None,
            reputation: None,
        }
    }

    #[test]
    fn burst_on_one_file_becomes_one_job_after_close() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        core.on_event(ev("/w/a.exe", ChangeReason::Created), t0, &mut n);
        for i in 1..=20 {
            core.on_event(ev("/w/./a.exe", ChangeReason::Modified), t0 + ms(i), &mut n);
        }
        assert_eq!(tick(&mut core, t0 + ms(400), &mut n), 0);
        core.on_event(ev("/w/a.exe", ChangeReason::Closed), t0 + ms(400), &mut n);
        assert_eq!(tick(&mut core, t0 + ms(449), &mut n), 0);
        assert_eq!(tick(&mut core, t0 + ms(450), &mut n), 1);
        let job = core.pop_job().unwrap();
        assert_eq!(job.path, PathBuf::from("/w/a.exe"));
        assert_eq!(job.reason, JobReason::Change(ChangeReason::Closed));
        assert!(core.pop_job().is_none());
        let m = core.snapshot();
        assert_eq!((m.events, m.coalesced, m.enqueued), (22, 21, 1));
        assert!(n.is_empty());
        assert!(!core.is_idle());
        core.job_finished(&job.key());
        assert!(core.is_idle());
    }

    #[test]
    fn without_close_the_quiet_period_decides() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        core.on_event(ev("/w/a", ChangeReason::Modified), t0, &mut n);
        assert_eq!(core.next_due(), Some(t0 + ms(500)));
        assert_eq!(tick(&mut core, t0 + ms(499), &mut n), 0);
        assert_eq!(tick(&mut core, t0 + ms(500), &mut n), 1);
    }

    #[test]
    fn file_ref_coalesces_across_renames() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        let file = Some(FileRef {
            volume: 7,
            index: 42,
        });
        let mut a = ev("/w/download.tmp", ChangeReason::Closed);
        a.file = file;
        let mut b = ev("/w/setup.exe", ChangeReason::Renamed);
        b.file = file;
        core.on_event(a, t0, &mut n);
        core.on_event(b, t0 + ms(5), &mut n);
        assert_eq!(tick(&mut core, t0 + ms(100), &mut n), 1);
        let job = core.pop_job().unwrap();
        assert_eq!(job.path, PathBuf::from("/w/setup.exe"));
        assert_eq!(job.file, file);
        // Priority follows the final name.
        assert_eq!(
            job.priority,
            Priority(Priority::EXECUTABLE_BONUS + Priority::FRESH_BONUS)
        );
    }

    #[test]
    fn jobs_leave_in_priority_order() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        let usb = VolumeKind {
            removable: true,
            ..VolumeKind::default()
        };
        core.on_event(ev("/w/notes.txt", ChangeReason::Closed), t0, &mut n);
        core.on_event(ev("/w/pack.zip", ChangeReason::Closed), t0, &mut n);
        core.on_event(ev("/w/run.ps1", ChangeReason::Closed), t0, &mut n);
        core.on_event(ev("/w/tool.exe", ChangeReason::Closed), t0, &mut n);
        let mut e = ev("/usb/readme.txt", ChangeReason::Closed);
        e.volume = usb;
        core.on_event(e, t0, &mut n);
        // The MotW-tagged document is promoted by hand with a tainted origin.
        core.on_event(ev("/w/invoice.pdf", ChangeReason::Closed), t0, &mut n);
        let due = core.take_due(t0 + ms(100), usize::MAX);
        let count = due.len();
        for p in due {
            let motw = p.path.ends_with("invoice.pdf");
            core.enqueue_change(
                p,
                Origin {
                    mark_of_the_web: motw,
                },
                &mut n,
            );
        }
        core.promoted(count);
        let order: Vec<String> = std::iter::from_fn(|| core.pop_job())
            .map(|j| j.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            order,
            [
                "invoice.pdf", // MotW + container: 30 + 15 + 20
                "readme.txt",  // removable: 40 + 20
                "tool.exe",    // 30 + 20
                "run.ps1",     // 25 + 20
                "pack.zip",    // 15 + 20
                "notes.txt",   // 20
            ]
        );
    }

    #[test]
    fn fairness_lets_an_old_low_priority_job_through() {
        let t0 = Instant::now();
        let mut core = Core::new(
            PipelineConfig {
                fairness_interval: 4,
                ..cfg()
            },
            t0,
        );
        let mut n = Vec::new();
        core.on_event(ev("/w/old.txt", ChangeReason::Closed), t0, &mut n);
        tick(&mut core, t0 + ms(100), &mut n);
        for i in 0..10 {
            core.on_event(
                ev(&format!("/w/f{i}.exe"), ChangeReason::Closed),
                t0 + ms(200),
                &mut n,
            );
        }
        tick(&mut core, t0 + ms(300), &mut n);
        let order: Vec<PathBuf> = std::iter::from_fn(|| core.pop_job())
            .map(|j| j.path)
            .collect();
        let pos = order.iter().position(|p| p.ends_with("old.txt")).unwrap();
        assert_eq!(pos, 3, "the 4th pop takes the oldest job");
    }

    #[test]
    fn full_queue_drops_are_counted_and_rescanned() {
        let t0 = Instant::now();
        let mut core = Core::new(
            PipelineConfig {
                queue_capacity: 2,
                ..cfg()
            },
            t0,
        );
        let mut n = Vec::new();
        for i in 0..5 {
            core.on_event(ev(&format!("/w/d/f{i}"), ChangeReason::Closed), t0, &mut n);
        }
        core.on_event(ev("/w/other/g", ChangeReason::Closed), t0, &mut n);
        assert_eq!(tick(&mut core, t0 + ms(100), &mut n), 6);
        let m = core.snapshot();
        assert_eq!(m.enqueued, 2);
        assert_eq!(m.dropped, 4);
        // Two directories → two rescans; the other drops were merged into them.
        assert_eq!(m.rescans, 2);
        assert_eq!(m.rescans_coalesced, 2);
        assert_eq!(m.queue_high_water, 2);
        assert_eq!(
            n,
            [
                Notice::RescanScheduled {
                    path: PathBuf::from("/w/d"),
                    recursive: false,
                    cause: RescanCause::QueueFull
                },
                Notice::RescanScheduled {
                    path: PathBuf::from("/w/other"),
                    recursive: false,
                    cause: RescanCause::QueueFull
                },
            ]
        );
        // A queued file that changes again is merged, not dropped.
        core.on_event(ev("/w/d/f0", ChangeReason::Closed), t0 + ms(200), &mut n);
        tick(&mut core, t0 + ms(300), &mut n);
        assert_eq!(core.snapshot().dropped, 4);
        // The walker gets the directories.
        let w = core.next_walks();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].root, PathBuf::from("/w/d"));
        assert_eq!(w[0].job_reason(), JobReason::Rescan);
        assert!(!core.is_idle());
    }

    #[test]
    fn full_queue_evicts_the_lowest_priority_job_first() {
        let t0 = Instant::now();
        let mut core = Core::new(
            PipelineConfig {
                queue_capacity: 2,
                ..cfg()
            },
            t0,
        );
        let mut n = Vec::new();
        core.on_event(ev("/w/a/notes.txt", ChangeReason::Closed), t0, &mut n);
        core.on_event(ev("/w/a/more.txt", ChangeReason::Closed), t0, &mut n);
        tick(&mut core, t0 + ms(100), &mut n);
        // The queue is full of low-priority jobs; an executable still gets in.
        core.on_event(
            ev("/w/b/tool.exe", ChangeReason::Closed),
            t0 + ms(200),
            &mut n,
        );
        tick(&mut core, t0 + ms(300), &mut n);
        let m = core.snapshot();
        assert_eq!((m.dropped, m.evicted, m.rescans, m.queue_len), (1, 1, 1, 2));
        // The newest of the equally unimportant jobs was the victim, and it is rescanned.
        assert_eq!(
            n,
            [Notice::RescanScheduled {
                path: PathBuf::from("/w/a"),
                recursive: false,
                cause: RescanCause::QueueFull
            }]
        );
        assert_eq!(core.pop_job().unwrap().path, PathBuf::from("/w/b/tool.exe"));
        assert_eq!(
            core.pop_job().unwrap().path,
            PathBuf::from("/w/a/notes.txt")
        );
    }

    #[test]
    fn invalidation_during_a_scan_keeps_its_outcome_out_of_the_cache() {
        let t0 = Instant::now();
        let stamp = FileStamp::synthetic(1, 1);
        let walk_job = |p: &str| ScanJob {
            path: PathBuf::from(p),
            file: None,
            reason: JobReason::Rescan,
            volume: VolumeKind::default(),
            priority: Priority(0),
            origin: Origin::default(),
        };
        // (what happens while the scan runs, is the outcome cached afterwards?)
        type During = fn(&mut Core, Instant, &mut Vec<Notice>);
        let cases: [(During, bool); 5] = [
            (|_, _, _| {}, true),
            (
                |c, _, _| {
                    c.invalidate_all();
                },
                false,
            ),
            (
                |c, _, _| c.invalidate_file(None, Path::new("/w/./a")),
                false,
            ),
            (
                |c, _, _| c.invalidate_file(None, Path::new("/w/other")),
                true,
            ),
            (
                |c, t, n| c.on_event(ev("/w", ChangeReason::Overflow), t, n),
                false,
            ),
        ];
        for (i, (during, cached)) in cases.into_iter().enumerate() {
            let mut core = Core::new(cfg(), t0);
            let mut n = Vec::new();
            core.push_walk_job(walk_job("/w/a"));
            let job = core.pop_job().unwrap();
            during(&mut core, t0, &mut n);
            core.cache_store(&job, stamp.clone(), clean(), t0);
            core.job_finished(&job.key());
            assert_eq!(
                core.cache_lookup(&walk_job("/w/a"), &stamp, t0).is_some(),
                cached,
                "case {i}"
            );
            // The taint ends with the scan: a later scan of the same file is cached again.
            core.push_walk_job(walk_job("/w/a"));
            let job = core.pop_job().unwrap();
            core.cache_store(&job, stamp.clone(), clean(), t0);
            core.job_finished(&job.key());
            assert!(core.cache_lookup(&walk_job("/w/a"), &stamp, t0).is_some());
        }
    }

    #[test]
    fn full_debounce_table_promotes_early_instead_of_dropping() {
        let t0 = Instant::now();
        let mut core = Core::new(
            PipelineConfig {
                max_pending: 3,
                ..cfg()
            },
            t0,
        );
        let mut n = Vec::new();
        for i in 0..10 {
            core.on_event(
                ev(&format!("/w/f{i}"), ChangeReason::Modified),
                t0 + ms(i),
                &mut n,
            );
        }
        let m = core.snapshot();
        assert_eq!(m.pending_len, 3);
        assert_eq!(m.pending_high_water, 3);
        assert_eq!(m.forced_promotions, 7);
        assert_eq!(m.queue_len, 7);
        assert_eq!(m.dropped, 0);
        // The oldest pending file went first.
        assert_eq!(core.pop_job().unwrap().path, PathBuf::from("/w/f0"));
    }

    #[test]
    fn overflow_schedules_one_recursive_rescan_and_distrusts_the_cache() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        let walk_job = |p: &str| ScanJob {
            path: PathBuf::from(p),
            file: None,
            reason: JobReason::Rescan,
            volume: VolumeKind::default(),
            priority: Priority(0),
            origin: Origin::default(),
        };
        let stamp = FileStamp::synthetic(1, 1);
        core.cache_store(&walk_job("/w/a"), stamp.clone(), clean(), t0);
        core.cache_store(&walk_job("/x/b"), stamp.clone(), clean(), t0);
        assert!(core.cache_lookup(&walk_job("/w/a"), &stamp, t0).is_some());

        for _ in 0..3 {
            core.on_event(ev("/w", ChangeReason::Overflow), t0, &mut n);
        }
        let m = core.snapshot();
        assert_eq!(
            (m.sensor_overflows, m.rescans, m.rescans_coalesced),
            (3, 1, 2)
        );
        assert_eq!(m.cache_invalidated, 1);
        assert_eq!(n.len(), 1);
        assert!(core.cache_lookup(&walk_job("/w/a"), &stamp, t0).is_none());
        assert!(core.cache_lookup(&walk_job("/x/b"), &stamp, t0).is_some());
        let w = core.next_walks();
        assert!(w[0].recursive && w[0].cause == RescanCause::SensorOverflow);
    }

    #[test]
    fn volume_arrival_enqueues_a_walk_with_the_volume_kind() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        let mut e = ev("/media/usb", ChangeReason::VolumeArrived);
        e.volume = VolumeKind {
            removable: true,
            ..VolumeKind::default()
        };
        core.on_event(e.clone(), t0, &mut n);
        core.on_event(e, t0, &mut n);
        let m = core.snapshot();
        assert_eq!(
            (m.volume_arrivals, m.rescans, m.rescans_coalesced),
            (2, 1, 1)
        );
        let w = core.next_walks();
        assert_eq!(w.len(), 1);
        assert!(w[0].recursive && w[0].volume.removable);
        assert_eq!(w[0].job_reason(), JobReason::VolumeWalk);
    }

    #[test]
    fn rescan_table_overflow_falls_back_to_roots_or_is_recorded_as_lost() {
        let t0 = Instant::now();
        let small = PipelineConfig {
            max_pending_walks: 2,
            ..cfg()
        };
        // With roots: one full rescan replaces the entries that did not fit.
        let mut core = Core::new(
            PipelineConfig {
                roots: vec![PathBuf::from("/w")],
                ..small.clone()
            },
            t0,
        );
        let mut n = Vec::new();
        for i in 0..5 {
            core.on_event(ev(&format!("/w/d{i}"), ChangeReason::Overflow), t0, &mut n);
        }
        let m = core.snapshot();
        assert_eq!((m.rescans, m.full_rescans, m.rescans_lost), (2, 1, 0));
        assert_eq!(m.rescans_coalesced, 2);
        assert!(n.contains(&Notice::FullRescanScheduled {
            cause: RescanCause::SensorOverflow
        }));
        let w = core.next_walks();
        assert_eq!(w.len(), 1);
        assert!(w[0].root == Path::new("/w") && w[0].recursive);

        // Without roots: the loss is explicit.
        let mut core = Core::new(small, t0);
        let mut n = Vec::new();
        for i in 0..3 {
            core.on_event(ev(&format!("/w/d{i}"), ChangeReason::Overflow), t0, &mut n);
        }
        assert_eq!(core.snapshot().rescans_lost, 1);
        assert_eq!(
            n.last(),
            Some(&Notice::RescanLost {
                path: PathBuf::from("/w/d2"),
                cause: RescanCause::SensorOverflow
            })
        );
    }

    #[test]
    fn cache_serves_walk_jobs_only_and_events_invalidate() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        let stamp = FileStamp::synthetic(10, 100);
        let job = |reason| ScanJob {
            path: PathBuf::from("/w/a"),
            file: None,
            reason,
            volume: VolumeKind::default(),
            priority: Priority(0),
            origin: Origin::default(),
        };
        core.cache_store(&job(JobReason::Rescan), stamp.clone(), clean(), t0);
        // A change job never hits.
        let change = job(JobReason::Change(ChangeReason::Closed));
        assert!(core.cache_lookup(&change, &stamp, t0).is_none());
        assert!(
            core.cache_lookup(&job(JobReason::Rescan), &stamp, t0)
                .is_some()
        );
        assert_eq!(core.snapshot().cache_hits, 1);
        // TTL.
        let late = t0 + Duration::from_secs(3_600);
        assert!(
            core.cache_lookup(&job(JobReason::Rescan), &stamp, late)
                .is_none()
        );
        // A change event removes the entry even if size and mtime were to stay the same.
        core.cache_store(&job(JobReason::Rescan), stamp.clone(), clean(), t0);
        core.on_event(ev("/w/a", ChangeReason::Modified), t0, &mut n);
        assert!(
            core.cache_lookup(&job(JobReason::Rescan), &stamp, t0)
                .is_none()
        );
        // While that change is pending, an outcome for the old content is not cached.
        core.cache_store(&job(JobReason::Rescan), stamp.clone(), clean(), t0);
        assert!(
            core.cache_lookup(&job(JobReason::Rescan), &stamp, t0)
                .is_none()
        );
        // invalidate_all (journal id change).
        let other = ScanJob {
            path: PathBuf::from("/w/b"),
            ..job(JobReason::Rescan)
        };
        core.cache_store(&other, stamp.clone(), clean(), t0);
        assert_eq!(core.invalidate_all(), 1);
        assert!(core.cache_lookup(&other, &stamp, t0).is_none());
        assert_eq!(core.snapshot().cache_invalidated, 2);
    }

    #[test]
    fn a_tainted_scan_stays_tainted_when_a_later_scan_of_the_same_file_finishes_first() {
        // Review finding M-1: scan A starts, everything is invalidated, scan B of the same
        // file starts and finishes first. A must still not be cached afterwards.
        let t0 = Instant::now();
        let stamp = FileStamp::synthetic(1, 1);
        let walk_job = || ScanJob {
            path: PathBuf::from("/w/a"),
            file: None,
            reason: JobReason::Rescan,
            volume: VolumeKind::default(),
            priority: Priority(0),
            origin: Origin::default(),
        };
        let mut core = Core::new(cfg(), t0);
        core.push_walk_job(walk_job());
        let a = core.pop_job().unwrap();
        core.invalidate_all();
        core.push_walk_job(walk_job());
        let b = core.pop_job().unwrap();
        core.cache_store(&b, stamp.clone(), clean(), t0);
        core.job_finished(&b.key());
        core.cache_store(&a, stamp.clone(), clean(), t0);
        core.job_finished(&a.key());
        assert!(
            core.cache_lookup(&walk_job(), &stamp, t0).is_none(),
            "stale outcome of the tainted scan was cached"
        );
        // Both entries are gone: the next scan is cached normally.
        core.push_walk_job(walk_job());
        let c = core.pop_job().unwrap();
        core.cache_store(&c, stamp.clone(), clean(), t0);
        core.job_finished(&c.key());
        assert!(core.cache_lookup(&walk_job(), &stamp, t0).is_some());
    }

    #[test]
    fn rate_limit_is_global() {
        let t0 = Instant::now();
        let mut core = Core::new(
            PipelineConfig {
                max_jobs_per_sec: NonZeroU32::new(10),
                rate_burst: NonZeroU32::new(2),
                ..cfg()
            },
            t0,
        );
        assert!(core.acquire_scan_slot(t0).is_ok());
        assert!(core.acquire_scan_slot(t0).is_ok());
        assert!(core.acquire_scan_slot(t0).is_err());
        assert!(core.acquire_scan_slot(t0 + ms(100)).is_ok());
    }

    #[test]
    fn draining_promotes_immediately_and_stop_counts_leftovers() {
        let t0 = Instant::now();
        let mut core = Core::new(cfg(), t0);
        let mut n = Vec::new();
        for i in 0..4 {
            core.on_event(ev(&format!("/w/f{i}"), ChangeReason::Modified), t0, &mut n);
        }
        core.mode = Mode::Draining;
        // Not due yet, but draining does not wait for the quiet period.
        assert_eq!(tick(&mut core, t0, &mut n), 4);
        let job = core.pop_job().unwrap();
        core.job_finished(&job.key());
        core.on_event(ev("/w/late", ChangeReason::Modified), t0, &mut n);
        core.on_event(ev("/w", ChangeReason::Overflow), t0, &mut n);
        core.stop();
        core.stop();
        let m = core.snapshot();
        // 3 queued + 1 pending.
        assert_eq!(m.abandoned, 4);
        assert_eq!(m.walks_abandoned, 1);
        assert_eq!((m.queue_len, m.pending_len), (0, 0));
        assert!(core.pop_job().is_none());
        assert!(core.next_walks().is_empty());
        // Events after the stop are still accounted for.
        core.on_event(ev("/w/after", ChangeReason::Closed), t0, &mut n);
        assert_eq!(core.snapshot().abandoned, 5);
    }
}
