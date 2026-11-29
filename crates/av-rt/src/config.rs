// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Pipeline configuration and the serializable metrics snapshot.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Tunables of the real-time pipeline. Every bound is a hard limit on memory or work; zero
/// sizes are raised to 1 when the pipeline starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineConfig {
    /// A file with `Created`/`Modified`/`StreamChanged` events is scanned once it has been
    /// quiet for this long.
    pub quiet_period: Duration,
    /// Delay after `Closed`/`Renamed` before the scan (coalesces close-then-rename and the
    /// Mark-of-the-Web stream written right after the content).
    pub close_settle: Duration,
    /// Upper bound on how long a continuously written file can postpone its scan (counted from
    /// the first pending event). Defeats "keep writing forever" evasion.
    pub max_debounce: Duration,
    /// Maximum number of files waiting in the debounce table. When full, the entry that is due
    /// soonest is promoted to the queue early (nothing is dropped).
    pub max_pending: usize,
    /// Maximum number of jobs waiting for a worker. When full, the lowest-priority job (the
    /// new one unless it outranks a queued one) is dropped, counted in `Metrics::dropped` and
    /// replaced by a deduplicated rescan of its directory.
    pub queue_capacity: usize,
    /// Maximum number of distinct pending walks/rescans. When full, a rescan of all `roots`
    /// replaces the individual entry (or, without roots, the loss is recorded).
    pub max_pending_walks: usize,
    /// Maximum number of directory entries visited by one walk.
    pub max_walk_entries: u64,
    /// Maximum directory depth of one walk.
    pub max_walk_depth: usize,
    /// Worker threads = maximum number of concurrent scans.
    pub workers: usize,
    /// Global scan rate limit (scans started per second). `None` disables the limit.
    pub max_jobs_per_sec: Option<NonZeroU32>,
    /// Token-bucket burst size. `None` means one second's worth (`max_jobs_per_sec`).
    pub rate_burst: Option<NonZeroU32>,
    /// Every n-th job is the oldest queued job regardless of priority, so a flood of
    /// high-priority events cannot starve a low-priority file forever. 0 disables.
    pub fairness_interval: u32,
    /// Maximum number of cached outcomes. 0 disables the verdict cache.
    pub cache_capacity: usize,
    /// Lifetime of a cached outcome.
    pub cache_ttl: Duration,
    /// Watched roots, used as the last-resort rescan target when the rescan table overflows or
    /// a sensor reports an overflow without a path.
    pub roots: Vec<PathBuf>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            quiet_period: Duration::from_millis(500),
            close_settle: Duration::from_millis(50),
            max_debounce: Duration::from_secs(10),
            max_pending: 16_384,
            queue_capacity: 8_192,
            max_pending_walks: 1_024,
            max_walk_entries: 1_000_000,
            max_walk_depth: 64,
            workers: 2,
            max_jobs_per_sec: NonZeroU32::new(200),
            rate_burst: None,
            fairness_interval: 8,
            cache_capacity: 100_000,
            cache_ttl: Duration::from_secs(3_600),
            roots: Vec::new(),
        }
    }
}

impl PipelineConfig {
    /// Raises zero sizes to their minimum so the pipeline can always make progress.
    #[must_use]
    pub(crate) fn sanitized(mut self) -> Self {
        self.max_pending = self.max_pending.max(1);
        self.queue_capacity = self.queue_capacity.max(1);
        self.max_pending_walks = self.max_pending_walks.max(1);
        self.workers = self.workers.max(1);
        self
    }

    /// Walks may fill the queue only up to this length, leaving room for live change jobs.
    pub(crate) fn walk_queue_limit(&self) -> usize {
        (self.queue_capacity / 2).max(1)
    }
}

/// Counters and gauges of a pipeline, serializable for reports.
///
/// Accounting rule: every received event ends up in exactly one of — coalesced into a pending
/// file, scanned, answered from the cache, vanished/skipped, dropped (which always schedules a
/// rescan), or abandoned at shutdown. Nothing disappears without a counter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    /// Events received from sensors.
    pub events: u64,
    /// Events merged into an already pending file (debounce) or an already queued job.
    pub coalesced: u64,
    /// Jobs placed on the queue (change jobs and walk jobs).
    pub enqueued: u64,
    /// Jobs passed to `ScanTarget::scan`.
    pub scanned: u64,
    /// Jobs answered from the verdict cache.
    pub cache_hits: u64,
    /// Verdict-cache entries removed by invalidation (events, overflow, `invalidate_all`).
    pub cache_invalidated: u64,
    /// Jobs dropped because the queue was full. Each one scheduled (or coalesced into) a
    /// rescan of its directory.
    pub dropped: u64,
    /// The part of `dropped` that had already been queued and was pushed out by a
    /// higher-priority job (the rest never entered the queue).
    pub evicted: u64,
    /// `Overflow` events received from sensors.
    pub sensor_overflows: u64,
    /// `VolumeArrived` events received.
    pub volume_arrivals: u64,
    /// Walks scheduled (directory rescans, volume walks, requested walks).
    pub rescans: u64,
    /// Rescan requests merged into an already pending walk.
    pub rescans_coalesced: u64,
    /// Times the rescan table was full and a rescan of all roots was scheduled instead.
    pub full_rescans: u64,
    /// Rescans that could not be scheduled at all (table full, no roots). Unscanned data.
    pub rescans_lost: u64,
    /// Walks finished.
    pub walks_completed: u64,
    /// Walks that hit the entry or depth limit.
    pub walks_truncated: u64,
    /// Directories a walk could not read.
    pub walk_errors: u64,
    /// Jobs whose file no longer existed when a worker got to it (delete noise).
    pub vanished: u64,
    /// Jobs that turned out not to be regular files (directories, symlinks, devices).
    pub skipped_non_file: u64,
    /// Pending files promoted early because the debounce table was full.
    pub forced_promotions: u64,
    /// Times a worker had to wait for the global rate limit.
    pub rate_limited: u64,
    /// `ScanTarget::scan` panics caught.
    pub scan_panics: u64,
    /// Sensors that failed or panicked.
    pub sensor_errors: u64,
    /// Files still pending or queued when the pipeline stopped (never scanned).
    pub abandoned: u64,
    /// Walks still pending or cut short when the pipeline stopped.
    pub walks_abandoned: u64,
    /// Highest number of queued jobs seen.
    pub queue_high_water: u64,
    /// Highest number of debounce entries seen.
    pub pending_high_water: u64,
    /// Jobs queued right now.
    pub queue_len: u64,
    /// Files in the debounce table right now.
    pub pending_len: u64,
}

pub(crate) fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

pub(crate) fn add(counter: &mut u64, n: usize) {
    *counter = counter.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
}

pub(crate) fn high_water(mark: &mut u64, len: usize) {
    *mark = (*mark).max(u64::try_from(len).unwrap_or(u64::MAX));
}
