// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Verdict cache: (file key, size, mtime[, inode + ctime], definitions) → last outcome.
//!
//! Rules (THREAT_MODEL T-38, cache poisoning):
//!
//! * Jobs caused by a live change event are **never** answered from the cache; the event also
//!   removes the file's entry. Only walk/rescan jobs consult it.
//! * A sensor `Overflow` or `VolumeArrived` removes every entry under the affected path before
//!   the rescan, because changes were (or may have been) missed.
//! * `invalidate_all` is the hook for a changed USN journal id, a signature/rule update or a
//!   policy change.
//! * Entries expire after a TTL, are only stored for `Complete` scans and only when the file's
//!   stamp was identical before and after the scan.
//! * The stamp includes the scan target's definitions identity (`ScanTarget::definitions`,
//!   D-86): rule pack, hash databases, signer list, fuzzy family list, icon reference set and
//!   policy. An entry stored under other definitions is a miss and is removed, so an outcome
//!   made with stages skipped by the allow-only early exit (H-1) is rescanned after any list
//!   or rule update, without relying on the embedder calling `invalidate_all`; a scan that ran
//!   across an update is not stored (its before and after stamps differ).

use std::collections::{HashMap, VecDeque};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::types::{FileKey, JobOutcome};

/// What the cache compares to decide that a file is unchanged and that its outcome was made
/// with the current definitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileStamp {
    size: u64,
    modified: SystemTime,
    /// Unix: (device, inode, ctime seconds, ctime nanoseconds). ctime cannot be set by an
    /// unprivileged process, unlike mtime.
    inode: Option<(u64, u64, i64, i64)>,
    /// The scan target's definitions identity (`ScanTarget::definitions`, D-86).
    definitions: [u8; 32],
}

impl FileStamp {
    /// Returns `None` when the platform cannot report a modification time (then the file is
    /// simply not cached).
    pub(crate) fn from_metadata(md: &Metadata) -> Option<Self> {
        Some(Self {
            size: md.len(),
            modified: md.modified().ok()?,
            inode: inode_stamp(md),
            definitions: [0; 32],
        })
    }

    /// The same stamp under the definitions identity `definitions`.
    pub(crate) fn with_definitions(self, definitions: [u8; 32]) -> Self {
        Self {
            definitions,
            ..self
        }
    }

    #[cfg(test)]
    pub(crate) fn synthetic(size: u64, mtime_secs: u64) -> Self {
        Self {
            size,
            modified: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(mtime_secs))
                .unwrap_or(SystemTime::UNIX_EPOCH),
            inode: None,
            definitions: [0; 32],
        }
    }
}

#[cfg(unix)]
fn inode_stamp(md: &Metadata) -> Option<(u64, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    Some((md.dev(), md.ino(), md.ctime(), md.ctime_nsec()))
}

#[cfg(not(unix))]
fn inode_stamp(_md: &Metadata) -> Option<(u64, u64, i64, i64)> {
    None
}

#[derive(Debug)]
struct Entry {
    stamp: FileStamp,
    outcome: JobOutcome,
    path: PathBuf,
    stored: Instant,
    seq: u64,
}

#[derive(Debug)]
pub(crate) struct VerdictCache {
    capacity: usize,
    ttl: Duration,
    map: HashMap<FileKey, Entry>,
    /// Insertion order for eviction; entries whose `seq` no longer matches are stale.
    order: VecDeque<(FileKey, u64)>,
    seq: u64,
}

impl VerdictCache {
    pub(crate) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity,
            ttl,
            map: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns the cached outcome if the entry is fresh and the stamp matches; a stale or
    /// mismatching entry is removed.
    pub(crate) fn get(
        &mut self,
        key: &FileKey,
        stamp: &FileStamp,
        now: Instant,
    ) -> Option<JobOutcome> {
        let entry = self.map.get(key)?;
        let fresh = now.saturating_duration_since(entry.stored) < self.ttl;
        if fresh && entry.stamp == *stamp {
            return Some(entry.outcome.clone());
        }
        self.map.remove(key);
        None
    }

    pub(crate) fn insert(
        &mut self,
        key: FileKey,
        path: PathBuf,
        stamp: FileStamp,
        outcome: JobOutcome,
        now: Instant,
    ) {
        if self.capacity == 0 {
            return;
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        self.map.insert(
            key.clone(),
            Entry {
                stamp,
                outcome,
                path,
                stored: now,
                seq,
            },
        );
        self.order.push_back((key, seq));
        while self.map.len() > self.capacity {
            let Some((old, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|e| e.seq == old_seq) {
                self.map.remove(&old);
            }
        }
        // Re-inserted and invalidated keys leave stale order entries behind; bound them.
        if self.order.len() > self.capacity.saturating_mul(2).saturating_add(16) {
            let map = &self.map;
            self.order
                .retain(|(k, s)| map.get(k).is_some_and(|e| e.seq == *s));
        }
    }

    /// Removes one entry; returns whether it existed.
    pub(crate) fn invalidate(&mut self, key: &FileKey) -> bool {
        self.map.remove(key).is_some()
    }

    /// Removes every entry whose path is `prefix` or lies below it; returns how many.
    pub(crate) fn invalidate_prefix(&mut self, prefix: &Path) -> usize {
        let before = self.map.len();
        self.map.retain(|_, e| !e.path.starts_with(prefix));
        before.saturating_sub(self.map.len())
    }

    /// Removes everything; returns how many entries were dropped.
    pub(crate) fn invalidate_all(&mut self) -> usize {
        let n = self.map.len();
        self.map.clear();
        self.order.clear();
        n
    }
}

#[cfg(test)]
mod tests {
    use av_core::{ScanStatus, Verdict};

    use super::*;

    fn outcome() -> JobOutcome {
        JobOutcome {
            verdict: Verdict::Clean,
            status: ScanStatus::Complete,
            detail: None,
            reputation: None,
        }
    }

    fn key(p: &str) -> FileKey {
        FileKey::Path(PathBuf::from(p))
    }

    fn put(c: &mut VerdictCache, p: &str, now: Instant) {
        c.insert(
            key(p),
            PathBuf::from(p),
            FileStamp::synthetic(1, 1),
            outcome(),
            now,
        );
    }

    /// D-64: the reputation is part of the cached outcome and comes back with it; it is
    /// optional in serialized outcomes (older embedders).
    #[test]
    fn reputation_is_cached_with_the_outcome() {
        let now = Instant::now();
        let mut c = VerdictCache::new(8, Duration::from_secs(60));
        let known = JobOutcome {
            reputation: Some(av_core::Reputation::Known),
            ..outcome()
        };
        c.insert(
            key("/k"),
            PathBuf::from("/k"),
            FileStamp::synthetic(1, 1),
            known.clone(),
            now,
        );
        let hit = c.get(&key("/k"), &FileStamp::synthetic(1, 1), now);
        assert_eq!(
            hit.map(|o| o.reputation),
            Some(Some(av_core::Reputation::Known))
        );
        let json = r#"{"verdict":"clean","status":{"state":"complete"},"detail":null}"#;
        let old: JobOutcome = serde_json::from_str(json).unwrap();
        assert_eq!(old, outcome());
        let roundtrip: JobOutcome =
            serde_json::from_str(&serde_json::to_string(&known).unwrap()).unwrap();
        assert_eq!(roundtrip, known);
    }

    #[test]
    fn hit_requires_same_stamp() {
        let now = Instant::now();
        let mut c = VerdictCache::new(8, Duration::from_secs(60));
        put(&mut c, "/a", now);
        assert!(
            c.get(&key("/a"), &FileStamp::synthetic(1, 1), now)
                .is_some()
        );
        // Different size or mtime: miss, and the stale entry is gone.
        assert!(
            c.get(&key("/a"), &FileStamp::synthetic(2, 1), now)
                .is_none()
        );
        assert!(
            c.get(&key("/a"), &FileStamp::synthetic(1, 1), now)
                .is_none()
        );
        put(&mut c, "/a", now);
        assert!(
            c.get(&key("/a"), &FileStamp::synthetic(1, 2), now)
                .is_none()
        );
    }

    /// D-86: an entry stored under one definitions identity is a miss under any other, and the
    /// stale entry is removed (it can never be served again, not even after switching back).
    #[test]
    fn hit_requires_same_definitions() {
        let now = Instant::now();
        let mut c = VerdictCache::new(8, Duration::from_secs(60));
        let under = |d: u8| FileStamp::synthetic(1, 1).with_definitions([d; 32]);
        c.insert(key("/a"), PathBuf::from("/a"), under(1), outcome(), now);
        assert!(c.get(&key("/a"), &under(1), now).is_some());
        assert!(c.get(&key("/a"), &under(2), now).is_none());
        assert_eq!(c.len(), 0, "the stale entry is gone");
        assert!(c.get(&key("/a"), &under(1), now).is_none());
        // The default identity (a target that never changes) is just another value.
        c.insert(key("/a"), PathBuf::from("/a"), under(0), outcome(), now);
        assert!(
            c.get(&key("/a"), &FileStamp::synthetic(1, 1), now)
                .is_some()
        );
    }

    #[test]
    fn ttl_expires() {
        let now = Instant::now();
        let mut c = VerdictCache::new(8, Duration::from_secs(60));
        put(&mut c, "/a", now);
        let s = FileStamp::synthetic(1, 1);
        assert!(
            c.get(&key("/a"), &s, now + Duration::from_secs(59))
                .is_some()
        );
        assert!(
            c.get(&key("/a"), &s, now + Duration::from_secs(60))
                .is_none()
        );
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn invalidation() {
        let now = Instant::now();
        let mut c = VerdictCache::new(8, Duration::from_secs(60));
        for p in ["/d/a", "/d/sub/b", "/dd/c", "/e"] {
            put(&mut c, p, now);
        }
        assert!(c.invalidate(&key("/e")));
        assert!(!c.invalidate(&key("/e")));
        // Component-wise prefix: "/d" does not match "/dd".
        assert_eq!(c.invalidate_prefix(Path::new("/d")), 2);
        assert_eq!(c.len(), 1);
        assert_eq!(c.invalidate_all(), 1);
        assert_eq!(c.len(), 0);
    }

    #[test]
    fn capacity_is_bounded_and_evicts_oldest() {
        let now = Instant::now();
        let mut c = VerdictCache::new(3, Duration::from_secs(60));
        for i in 0..100 {
            put(&mut c, &format!("/f{i}"), now);
            // Re-insert the same key repeatedly: must not grow the order queue unboundedly.
            put(&mut c, "/same", now);
        }
        assert_eq!(c.len(), 3);
        assert!(c.order.len() <= 3 * 2 + 16 + 1);
        let s = FileStamp::synthetic(1, 1);
        assert!(c.get(&key("/same"), &s, now).is_some());
        assert!(c.get(&key("/f99"), &s, now).is_some());
        assert!(c.get(&key("/f0"), &s, now).is_none());

        let mut off = VerdictCache::new(0, Duration::from_secs(60));
        put(&mut off, "/a", now);
        assert_eq!(off.len(), 0);
    }
}
