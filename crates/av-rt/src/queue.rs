// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Debounce table, deduplicating priority queue and the pending-walk table. Pure data
//! structures: time is always passed in, nothing here blocks or touches the file system.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use av_core::{ChangeReason, FileRef, VolumeKind};

use crate::types::{FileKey, JobReason, Priority, RescanCause, ScanJob};

// ---------------------------------------------------------------------------------------------
// Debounce
// ---------------------------------------------------------------------------------------------

/// A file with recent change events, waiting for its writer to finish.
#[derive(Debug, Clone)]
pub(crate) struct Pending {
    pub(crate) key: FileKey,
    pub(crate) path: PathBuf,
    pub(crate) file: Option<FileRef>,
    pub(crate) volume: VolumeKind,
    /// The most recent reason.
    pub(crate) reason: ChangeReason,
    first_seen: Instant,
    due: Instant,
    seq: u64,
}

/// Debounce timing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DebounceTiming {
    pub(crate) quiet: Duration,
    pub(crate) settle: Duration,
    pub(crate) max: Duration,
}

#[derive(Debug, Default)]
pub(crate) struct Debounce {
    map: HashMap<FileKey, Pending>,
    /// (due, seq) → key, for "what is due next".
    index: BTreeMap<(Instant, u64), FileKey>,
    seq: u64,
}

fn after(t: Instant, d: Duration) -> Instant {
    t.checked_add(d).unwrap_or(t)
}

impl Debounce {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(crate) fn contains(&self, key: &FileKey) -> bool {
        self.map.contains_key(key)
    }

    pub(crate) fn next_due(&self) -> Option<Instant> {
        self.index.keys().next().map(|(due, _)| *due)
    }

    /// Records an event. Returns true when it was merged into an existing entry.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn upsert(
        &mut self,
        key: FileKey,
        path: PathBuf,
        file: Option<FileRef>,
        volume: VolumeKind,
        reason: ChangeReason,
        now: Instant,
        timing: DebounceTiming,
    ) -> bool {
        let delay = match reason {
            ChangeReason::Closed | ChangeReason::Renamed => timing.settle,
            _ => timing.quiet,
        };
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some(p) = self.map.get_mut(&key) {
            self.index.remove(&(p.due, p.seq));
            // The writer is (still or again) active: the latest event decides the wait, but
            // never beyond the hard cap counted from the first event.
            p.due = after(now, delay).min(after(p.first_seen, timing.max));
            p.seq = seq;
            p.reason = reason;
            p.path = path;
            p.volume = volume;
            if file.is_some() {
                p.file = file;
            }
            self.index.insert((p.due, seq), key);
            true
        } else {
            let due = after(now, delay.min(timing.max));
            self.index.insert((due, seq), key.clone());
            self.map.insert(
                key.clone(),
                Pending {
                    key,
                    path,
                    file,
                    volume,
                    reason,
                    first_seen: now,
                    due,
                    seq,
                },
            );
            false
        }
    }

    /// Removes and returns the entry that is due soonest.
    pub(crate) fn pop_earliest(&mut self) -> Option<Pending> {
        let (_, key) = self.index.pop_first()?;
        self.map.remove(&key)
    }

    /// Removes and returns at most `max` entries that are due at `now`.
    pub(crate) fn take_due(&mut self, now: Instant, max: usize) -> Vec<Pending> {
        let mut out = Vec::new();
        while out.len() < max && self.next_due().is_some_and(|due| due <= now) {
            match self.pop_earliest() {
                Some(p) => out.push(p),
                None => break,
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Job queue
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Queued {
    job: ScanJob,
    seq: u64,
}

/// Priority queue with one slot per file. Highest priority first, FIFO within a priority;
/// `pop(true)` takes the oldest job regardless of priority (anti-starvation).
#[derive(Debug, Default)]
pub(crate) struct JobQueue {
    map: HashMap<FileKey, Queued>,
    /// (inverted priority, seq) → key.
    by_priority: BTreeMap<(u8, u64), FileKey>,
    /// seq → key.
    by_age: BTreeMap<u64, FileKey>,
    seq: u64,
}

fn rank(job: &ScanJob) -> u8 {
    u8::MAX.saturating_sub(job.priority.0)
}

impl JobQueue {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(crate) fn contains(&self, key: &FileKey) -> bool {
        self.map.contains_key(key)
    }

    /// Inserts a job, or merges it into the job already queued for the same file. Returns
    /// true when merged. The caller enforces the capacity for new keys.
    ///
    /// Merge rule: the higher priority wins; a change job always replaces a walk job's reason
    /// (so the merged job bypasses the verdict cache), never the other way round. The original
    /// queue position (age) is kept.
    pub(crate) fn push(&mut self, key: FileKey, job: ScanJob) -> bool {
        if let Some(q) = self.map.get_mut(&key) {
            let old_rank = rank(&q.job);
            let priority = q.job.priority.max(job.priority);
            if job.reason.is_change() || !q.job.reason.is_change() {
                q.job = job;
            }
            q.job.priority = priority;
            let new_rank = rank(&q.job);
            if new_rank != old_rank {
                self.by_priority.remove(&(old_rank, q.seq));
                self.by_priority.insert((new_rank, q.seq), key);
            }
            return true;
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        self.by_priority.insert((rank(&job), seq), key.clone());
        self.by_age.insert(seq, key.clone());
        self.map.insert(key, Queued { job, seq });
        false
    }

    pub(crate) fn pop(&mut self, oldest: bool) -> Option<ScanJob> {
        let key = if oldest {
            self.by_age.pop_first()?.1
        } else {
            self.by_priority.pop_first()?.1
        };
        let q = self.map.remove(&key)?;
        if oldest {
            self.by_priority.remove(&(rank(&q.job), q.seq));
        } else {
            self.by_age.remove(&q.seq);
        }
        Some(q.job)
    }

    /// Removes and returns the lowest-priority job (the newest one among equals) if its
    /// priority is strictly below `than`.
    pub(crate) fn pop_lowest_below(&mut self, than: Priority) -> Option<ScanJob> {
        let (&(worst_rank, seq), _) = self.by_priority.last_key_value()?;
        if worst_rank <= u8::MAX.saturating_sub(than.0) {
            return None;
        }
        let (_, key) = self.by_priority.pop_last()?;
        self.by_age.remove(&seq);
        self.map.remove(&key).map(|q| q.job)
    }
}

// ---------------------------------------------------------------------------------------------
// Walk table
// ---------------------------------------------------------------------------------------------

/// A directory (or volume root) to enumerate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WalkRequest {
    pub(crate) root: PathBuf,
    pub(crate) recursive: bool,
    pub(crate) volume: VolumeKind,
    pub(crate) cause: RescanCause,
}

impl WalkRequest {
    pub(crate) fn job_reason(&self) -> JobReason {
        match self.cause {
            RescanCause::SensorOverflow | RescanCause::QueueFull => JobReason::Rescan,
            RescanCause::VolumeArrived => JobReason::VolumeWalk,
            RescanCause::Requested => JobReason::Requested,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheduled {
    New,
    Coalesced,
    Full,
}

/// Bounded, deduplicated set of pending walks (FIFO).
#[derive(Debug, Default)]
pub(crate) struct WalkTable {
    map: HashMap<PathBuf, WalkRequest>,
    order: VecDeque<PathBuf>,
}

impl WalkTable {
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn covered_by_ancestor(&self, root: &Path) -> bool {
        root.ancestors()
            .skip(1)
            .any(|a| self.map.get(a).is_some_and(|r| r.recursive))
    }

    pub(crate) fn schedule(&mut self, req: WalkRequest, capacity: usize) -> Scheduled {
        if let Some(existing) = self.map.get_mut(&req.root) {
            if req.recursive && !existing.recursive {
                existing.recursive = true;
                existing.cause = req.cause;
            }
            return Scheduled::Coalesced;
        }
        if self.covered_by_ancestor(&req.root) {
            return Scheduled::Coalesced;
        }
        if self.map.len() >= capacity {
            return Scheduled::Full;
        }
        self.order.push_back(req.root.clone());
        self.map.insert(req.root.clone(), req);
        Scheduled::New
    }

    pub(crate) fn pop(&mut self) -> Option<WalkRequest> {
        while let Some(root) = self.order.pop_front() {
            if let Some(req) = self.map.remove(&root) {
                return Some(req);
            }
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::types::Origin;

    const TIMING: DebounceTiming = DebounceTiming {
        quiet: Duration::from_millis(500),
        settle: Duration::from_millis(50),
        max: Duration::from_secs(10),
    };

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn up(d: &mut Debounce, p: &str, reason: ChangeReason, now: Instant) -> bool {
        let path = PathBuf::from(p);
        d.upsert(
            FileKey::Path(path.clone()),
            path,
            None,
            VolumeKind::default(),
            reason,
            now,
            TIMING,
        )
    }

    #[test]
    fn quiet_period_restarts_on_every_write() {
        let t0 = Instant::now();
        let mut d = Debounce::default();
        assert!(!up(&mut d, "/a", ChangeReason::Created, t0));
        assert!(up(&mut d, "/a", ChangeReason::Modified, t0 + ms(400)));
        assert_eq!(d.len(), 1);
        assert!(d.take_due(t0 + ms(600), 10).is_empty());
        let due = d.take_due(t0 + ms(900), 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].reason, ChangeReason::Modified);
        assert!(d.is_empty() && d.next_due().is_none());
    }

    #[test]
    fn close_shortens_the_wait_and_reopen_extends_it() {
        let t0 = Instant::now();
        let mut d = Debounce::default();
        up(&mut d, "/a", ChangeReason::Modified, t0);
        up(&mut d, "/a", ChangeReason::Closed, t0 + ms(10));
        assert_eq!(d.next_due(), Some(t0 + ms(60)));
        // Written again after the close: back to the quiet period.
        up(&mut d, "/a", ChangeReason::Modified, t0 + ms(20));
        assert_eq!(d.next_due(), Some(t0 + ms(520)));
        up(&mut d, "/a", ChangeReason::Closed, t0 + ms(30));
        assert_eq!(d.take_due(t0 + ms(80), 10).len(), 1);
    }

    #[test]
    fn endless_writer_is_capped() {
        let t0 = Instant::now();
        let mut d = Debounce::default();
        let mut t = t0;
        while t < t0 + Duration::from_secs(12) {
            up(&mut d, "/a", ChangeReason::Modified, t);
            if !d.take_due(t, 10).is_empty() {
                break;
            }
            t += ms(100);
        }
        // Scanned at the 10 s cap although it never went quiet.
        assert_eq!(t, t0 + Duration::from_secs(10));
    }

    #[test]
    fn earliest_first_and_bounded_take() {
        let t0 = Instant::now();
        let mut d = Debounce::default();
        up(&mut d, "/slow", ChangeReason::Modified, t0);
        up(&mut d, "/fast", ChangeReason::Closed, t0);
        up(&mut d, "/fast2", ChangeReason::Renamed, t0 + ms(1));
        assert_eq!(d.pop_earliest().unwrap().path, PathBuf::from("/fast"));
        assert_eq!(d.take_due(t0 + Duration::from_secs(5), 1).len(), 1);
        assert_eq!(d.len(), 1);
    }

    fn job(p: &str, prio: u8, reason: JobReason) -> (FileKey, ScanJob) {
        let path = PathBuf::from(p);
        (
            FileKey::Path(path.clone()),
            ScanJob {
                path,
                file: None,
                reason,
                volume: VolumeKind::default(),
                priority: Priority(prio),
                origin: Origin::default(),
            },
        )
    }

    const CHANGE: JobReason = JobReason::Change(ChangeReason::Closed);

    #[test]
    fn priority_then_fifo() {
        let mut q = JobQueue::default();
        for (p, prio) in [("/low1", 1), ("/high1", 9), ("/low2", 1), ("/high2", 9)] {
            let (k, j) = job(p, prio, CHANGE);
            assert!(!q.push(k, j));
        }
        let order: Vec<_> = std::iter::from_fn(|| q.pop(false))
            .map(|j| j.path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(order, ["/high1", "/high2", "/low1", "/low2"]);
        assert!(q.is_empty() && q.by_age.is_empty() && q.by_priority.is_empty());
    }

    #[test]
    fn oldest_pop_ignores_priority() {
        let mut q = JobQueue::default();
        for (p, prio) in [("/low", 1), ("/high", 9)] {
            let (k, j) = job(p, prio, CHANGE);
            q.push(k, j);
        }
        assert_eq!(q.pop(true).unwrap().path, PathBuf::from("/low"));
        assert_eq!(q.pop(false).unwrap().path, PathBuf::from("/high"));
        assert!(q.pop(true).is_none() && q.by_priority.is_empty());
    }

    #[test]
    fn duplicate_key_merges() {
        let mut q = JobQueue::default();
        let (k, j) = job("/a", 1, JobReason::Rescan);
        q.push(k, j);
        let (k, j) = job("/b", 5, CHANGE);
        q.push(k, j);
        // Same file again, as a change with a higher priority: one slot, raised, reason upgraded.
        let (k, j) = job("/a", 9, CHANGE);
        assert!(q.push(k.clone(), j));
        assert_eq!(q.len(), 2);
        assert!(q.contains(&k));
        // A later walk job must not downgrade the reason or the priority.
        let (k, j) = job("/a", 0, JobReason::Rescan);
        assert!(q.push(k, j));
        let first = q.pop(false).unwrap();
        assert_eq!(first.path, PathBuf::from("/a"));
        assert_eq!(first.priority, Priority(9));
        assert_eq!(first.reason, CHANGE);
    }

    fn req(p: &str, recursive: bool) -> WalkRequest {
        WalkRequest {
            root: PathBuf::from(p),
            recursive,
            volume: VolumeKind::default(),
            cause: RescanCause::QueueFull,
        }
    }

    #[test]
    fn walks_are_deduplicated_and_bounded() {
        let mut w = WalkTable::default();
        assert_eq!(w.schedule(req("/d/x", false), 2), Scheduled::New);
        assert_eq!(w.schedule(req("/d/x", false), 2), Scheduled::Coalesced);
        // Upgrade to recursive in place.
        assert_eq!(w.schedule(req("/d/x", true), 2), Scheduled::Coalesced);
        // Covered by the recursive ancestor.
        assert_eq!(w.schedule(req("/d/x/y/z", true), 2), Scheduled::Coalesced);
        assert_eq!(w.schedule(req("/e", false), 2), Scheduled::New);
        // A non-recursive walk does not cover children.
        assert_eq!(w.schedule(req("/e/sub", false), 2), Scheduled::Full);
        assert_eq!(w.len(), 2);
        let first = w.pop().unwrap();
        assert!(first.recursive && first.root == Path::new("/d/x"));
        assert_eq!(w.pop().unwrap().root, PathBuf::from("/e"));
        assert!(w.pop().is_none() && w.is_empty());
    }
}
