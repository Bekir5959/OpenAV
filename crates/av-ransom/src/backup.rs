// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The backup cache (Phase 8 WP B, P-2, D-142).
//!
//! User mode cannot copy a file *before* a write: ETW reports the I/O after it started and
//! delivers it seconds later. The cache therefore combines
//!
//! 1. a **baseline**: when the guard starts, every file under the protected folders is copied
//!    (within the quota), and
//! 2. **capture on first sight**: a file the guard has no version of is copied when the first
//!    event about it arrives (best effort; usually too late for a fast encryptor, which is why
//!    the baseline exists).
//!
//! Each version records the time **after its content was read** ([`Version::captured`]). A
//! version is a valid pre-attack copy for a process only if that process's first write to the
//! file was logged later than `captured` plus [`CAPTURE_MARGIN`] (the ETW clock and the system
//! clock agree within milliseconds; the margin is generous). A version taken after the attack
//! started is never offered as "pre-attack".
//!
//! Storage reuses `av-quarantine` (encrypted, integrity-checked items, owner-only directory,
//! hash-chained audit log; no second crypto design): [`av_quarantine::Store::copy_in`] stores a
//! copy and leaves the original in place. Every eviction and every refused copy is journaled
//! or counted, never silent.
//!
//! **Quota (D-227).** Bytes per file, versions per file (oldest evicted first) and total
//! bytes. The total quota must not let an attacker push pre-attack copies out of the cache by
//! making the guard copy other files: a copy taken *on first sight* is taken after the event
//! that changed the file ([`Version::late`]) — it can serve a later writer, but it is worth
//! less than a baseline copy. When the total quota is full, late versions go first (oldest
//! first), then versions that are not their file's last baseline copy; **the last baseline
//! copy of a file is never evicted for another file**. When the new copy cannot be made to fit
//! it is refused ([`CaptureError::Quota`], counted) and **nothing is evicted for it** (the
//! evictions are planned first and carried out only when they make room; D-237).

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

use av_quarantine::{QuarantineOutcome, QuarantineRequest, Store};
use serde::Serialize;

use crate::detect::FileIdentity;
use crate::journal::{Journal, Record};
use crate::sample::ContentState;

/// Margin between the end of a copy and a later write for the copy to count as pre-write
/// (FILETIME ticks: 250 ms).
pub const CAPTURE_MARGIN: u64 = 2_500_000;
/// Name of the store directory inside the state directory.
pub const STORE_DIR: &str = "backup";

/// Quota of the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupConfig {
    /// Total bytes of all versions.
    pub max_total_bytes: u64,
    /// Larger files are not copied (counted).
    pub max_file_bytes: u64,
    /// Versions kept per file (oldest evicted first).
    pub max_versions_per_file: usize,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            max_total_bytes: 1024 * 1024 * 1024,
            max_file_bytes: 64 * 1024 * 1024,
            max_versions_per_file: 4,
        }
    }
}

/// One stored version.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Version {
    /// Store item id.
    pub id: String,
    /// File identity.
    pub file: FileIdentity,
    /// Path at capture time.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 (hex).
    pub sha256: String,
    /// FILETIME ticks taken after the content was read.
    pub captured: u64,
    /// Content sample at capture time.
    pub state: Option<ContentState>,
    /// Taken on first sight, after an event that changed the file (not a baseline copy).
    pub late: bool,
}

/// Cache counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct BackupStats {
    /// Versions stored.
    pub captured: u64,
    /// Files skipped because they exceed `max_file_bytes`.
    pub skipped_large: u64,
    /// Copies that failed (locked, protected location, changed during the read, I/O).
    pub failed: u64,
    /// Copies refused because the total quota is full of copies that must be kept.
    pub skipped_quota: u64,
    /// Evictions whose journal record could not be written (the journal then still lists the
    /// version; its item is gone from the store).
    pub journal_failed: u64,
    /// Versions evicted by the quota.
    pub evicted: u64,
    /// Bytes evicted.
    pub evicted_bytes: u64,
    /// Bytes currently held.
    pub bytes: u64,
}

/// Why a capture did not store a version.
#[derive(Debug)]
pub enum CaptureError {
    /// Larger than the per-file limit.
    TooLarge(u64),
    /// The total quota is full and no version may be evicted for this copy.
    Quota(u64),
    /// The store refused or failed.
    Store(av_quarantine::Error),
    /// The journal could not be written (the version was stored).
    Journal(io::Error),
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "file of {n} bytes exceeds the backup per-file limit"),
            Self::Quota(n) => write!(
                f,
                "no room for {n} bytes: the backup quota is full of pre-change copies that are \
                 kept"
            ),
            Self::Store(e) => write!(f, "backup copy failed: {e}"),
            Self::Journal(e) => write!(f, "backup stored but not journaled: {e}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// The backup cache of one state directory.
#[derive(Debug)]
pub struct BackupCache {
    store: Store,
    journal: Journal,
    cfg: BackupConfig,
    versions: BTreeMap<FileIdentity, Vec<Version>>,
    order: VecDeque<(String, FileIdentity, u64)>,
    stats: BackupStats,
}

impl BackupCache {
    /// Opens the cache in `state_dir` (store in `state_dir/backup`, journal
    /// `state_dir/journal.jsonl`) and reloads the versions recorded in the journal.
    ///
    /// # Errors
    /// Store or journal errors (an unsafe or foreign state directory is refused by the store
    /// and by `av-fs`).
    pub fn open(state_dir: &Path, cfg: BackupConfig) -> io::Result<(Self, crate::journal::Parsed)> {
        let dir =
            av_fs::open_dir_no_follow(state_dir).map_err(|e| io::Error::other(e.to_string()))?;
        dir.verify_private()?;
        let store = Store::open(&state_dir.join(STORE_DIR)).map_err(io::Error::other)?;
        let mut journal = Journal::new(dir);
        let mut parsed = journal.read()?;
        // A journal that outgrew its limit is rewritten with what was kept of it (D-228).
        // A journal that cannot be rewritten now (in use) was still read; the caller reports
        // why it stays large.
        if let Err(e) = journal.compact(&mut parsed) {
            parsed.compact_error = Some(e.to_string());
        }
        let mut cache = Self {
            store,
            journal,
            cfg,
            versions: BTreeMap::new(),
            order: VecDeque::new(),
            stats: BackupStats::default(),
        };
        for r in &parsed.records {
            match r {
                Record::Backup {
                    id,
                    file,
                    path,
                    size,
                    sha256,
                    captured,
                    state,
                    late,
                } => cache.insert(Version {
                    id: id.clone(),
                    file: *file,
                    path: path.clone(),
                    size: *size,
                    sha256: sha256.clone(),
                    captured: *captured,
                    state: *state,
                    late: *late,
                }),
                Record::Evict { id, file, .. } => cache.forget(id, file),
                _ => {}
            }
        }
        Ok((cache, parsed))
    }

    fn insert(&mut self, v: Version) {
        self.stats.bytes = self.stats.bytes.saturating_add(v.size);
        self.order.push_back((v.id.clone(), v.file, v.size));
        self.versions.entry(v.file).or_default().push(v);
    }

    fn forget(&mut self, id: &str, file: &FileIdentity) {
        if let Some(list) = self.versions.get_mut(file)
            && let Some(pos) = list.iter().position(|v| v.id == id)
        {
            let v = list.remove(pos);
            self.stats.bytes = self.stats.bytes.saturating_sub(v.size);
            if list.is_empty() {
                self.versions.remove(file);
            }
        }
        self.order.retain(|(i, _, _)| i != id);
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> BackupStats {
        self.stats
    }

    /// The journal (activities and rollback steps are appended through it).
    pub fn journal(&mut self) -> &mut Journal {
        &mut self.journal
    }

    /// The store root (excluded from detection: the guard's own writes).
    #[must_use]
    pub fn store_root(&self) -> &Path {
        self.store.root()
    }

    /// Whether any version of `file` exists.
    #[must_use]
    pub fn has(&self, file: &FileIdentity) -> bool {
        self.versions.contains_key(file)
    }

    /// All versions of `file`, oldest first.
    #[must_use]
    pub fn versions(&self, file: &FileIdentity) -> &[Version] {
        self.versions.get(file).map_or(&[], Vec::as_slice)
    }

    /// The newest version of `file` whose copy ended before `first_write` (minus
    /// [`CAPTURE_MARGIN`]): the pre-attack content.
    #[must_use]
    pub fn pre_write_version(&self, file: &FileIdentity, first_write: u64) -> Option<&Version> {
        self.versions(file)
            .iter()
            .filter(|v| v.captured.saturating_add(CAPTURE_MARGIN) < first_write)
            .max_by_key(|v| v.captured)
    }

    /// Copies `path` into the cache as a new **baseline** version of `file` (taken before any
    /// change the guard saw). `now` must return the current FILETIME; it is called after the
    /// content has been read.
    ///
    /// # Errors
    /// [`CaptureError`]; failures are also counted.
    pub fn capture(
        &mut self,
        path: &Path,
        file: FileIdentity,
        state: Option<ContentState>,
        now: impl Fn() -> u64,
    ) -> Result<Version, CaptureError> {
        self.capture_as(path, file, state, now, false)
    }

    /// [`BackupCache::capture`] for a copy taken on first sight, after the event that changed
    /// the file ([`Version::late`]): it never pushes a baseline copy out of the cache.
    ///
    /// # Errors
    /// [`CaptureError`]; failures are also counted.
    pub fn capture_late(
        &mut self,
        path: &Path,
        file: FileIdentity,
        state: Option<ContentState>,
        now: impl Fn() -> u64,
    ) -> Result<Version, CaptureError> {
        self.capture_as(path, file, state, now, true)
    }

    fn capture_as(
        &mut self,
        path: &Path,
        file: FileIdentity,
        state: Option<ContentState>,
        now: impl Fn() -> u64,
        late: bool,
    ) -> Result<Version, CaptureError> {
        let size = std::fs::symlink_metadata(path)
            .map(|m| m.len())
            .unwrap_or(0);
        if size > self.cfg.max_file_bytes {
            self.stats.skipped_large = self.stats.skipped_large.saturating_add(1);
            return Err(CaptureError::TooLarge(size));
        }
        if !self.make_room(size, &file) {
            self.stats.skipped_quota = self.stats.skipped_quota.saturating_add(1);
            return Err(CaptureError::Quota(size));
        }
        let request = QuarantineRequest {
            reason: "OpenAV pre-write backup".to_owned(),
            verdict: None,
            ..QuarantineRequest::default()
        };
        let out = match self.store.copy_in(path, &request) {
            Ok(o) => o,
            Err(e) => {
                self.stats.failed = self.stats.failed.saturating_add(1);
                return Err(CaptureError::Store(e));
            }
        };
        let captured = now();
        let v = Version {
            id: out.id.clone(),
            file,
            path: path.to_string_lossy().into_owned(),
            size: out.metadata.size,
            sha256: out.metadata.sha256.clone(),
            captured,
            state,
            late,
        };
        self.stats.captured = self.stats.captured.saturating_add(1);
        self.insert(v.clone());
        self.journal
            .append(&Record::Backup {
                id: v.id.clone(),
                file,
                path: v.path.clone(),
                size: v.size,
                sha256: v.sha256.clone(),
                captured,
                state,
                late,
            })
            .map_err(CaptureError::Journal)?;
        Ok(v)
    }

    /// Makes room for `incoming` bytes of a new version of `file`: the per-file version limit
    /// evicts that file's oldest versions; the total quota evicts by [`Self::evictable`].
    /// Returns `false` when the total quota is full of versions that must be kept — and then
    /// **nothing was evicted**: a copy that is refused costs no other copy.
    fn make_room(&mut self, incoming: u64, file: &FileIdentity) -> bool {
        let Some(plan) = self.room_plan(incoming, file) else {
            return false;
        };
        for (id, f, reason) in plan {
            self.evict(&id, f, reason);
        }
        true
    }

    /// The evictions (in order, with their reason) after which `incoming` bytes of a new
    /// version of `file` fit; `None` when they cannot be made to fit.
    fn room_plan(
        &self,
        incoming: u64,
        file: &FileIdentity,
    ) -> Option<Vec<(String, FileIdentity, &'static str)>> {
        let mut gone: HashSet<&str> = HashSet::new();
        let mut plan = Vec::new();
        let mut bytes = self.stats.bytes;
        let own = self.versions(file);
        let excess = own
            .len()
            .saturating_add(1)
            .saturating_sub(self.cfg.max_versions_per_file.max(1));
        for v in own.iter().take(excess) {
            gone.insert(&v.id);
            bytes = bytes.saturating_sub(v.size);
            plan.push((v.id.clone(), *file, "per-file version limit"));
        }
        while bytes.saturating_add(incoming) > self.cfg.max_total_bytes {
            let (id, f, size) = self.evictable(&gone)?;
            gone.insert(id);
            bytes = bytes.saturating_sub(size);
            plan.push((id.to_owned(), f, "total size quota"));
        }
        Some(plan)
    }

    /// The next version the total quota may evict (module documentation) when the versions
    /// in `gone` are already evicted: the oldest late version, else the oldest version that
    /// is not its file's last baseline copy. With its size.
    fn evictable(&self, gone: &HashSet<&str>) -> Option<(&str, FileIdentity, u64)> {
        let version = |id: &str, f: &FileIdentity| self.versions(f).iter().find(|v| v.id == id);
        let left = || {
            self.order
                .iter()
                .filter(|(id, _, _)| !gone.contains(id.as_str()))
        };
        let oldest_late = left().find(|(id, f, _)| version(id, f).is_some_and(|v| v.late));
        let redundant = || {
            left().find(|(id, f, _)| {
                self.versions(f)
                    .iter()
                    .any(|v| !v.late && v.id != *id && !gone.contains(v.id.as_str()))
            })
        };
        oldest_late
            .or_else(redundant)
            .map(|(id, f, size)| (id.as_str(), *f, *size))
    }

    fn evict(&mut self, id: &str, file: FileIdentity, reason: &str) {
        let size = self
            .versions(&file)
            .iter()
            .find(|v| v.id == id)
            .map_or(0, |v| v.size);
        let purge = self.store.purge(id);
        self.forget(id, &file);
        self.stats.evicted = self.stats.evicted.saturating_add(1);
        self.stats.evicted_bytes = self.stats.evicted_bytes.saturating_add(size);
        let reason = match purge {
            Ok(()) => reason.to_owned(),
            Err(e) => format!("{reason}; purge failed: {e}"),
        };
        // An eviction that cannot be journaled is counted on its own: never silent.
        if self
            .journal
            .append(&Record::Evict {
                id: id.to_owned(),
                file,
                reason,
            })
            .is_err()
        {
            self.stats.journal_failed = self.stats.journal_failed.saturating_add(1);
        }
    }

    /// Restores version `id` to `dest` (create-new; never overwrites, never follows a link).
    ///
    /// # Errors
    /// Store errors, e.g. `DestinationExists`.
    pub fn restore_to(&self, id: &str, dest: &Path) -> Result<PathBuf, av_quarantine::Error> {
        self.store.restore(id, Some(dest))
    }

    /// Moves the file at `path` into the store (the attacker's version or a file the attacker
    /// created): reversible, the file can be restored from the store later.
    ///
    /// # Errors
    /// Store errors.
    pub fn quarantine(
        &self,
        path: &Path,
        reason: &str,
    ) -> Result<QuarantineOutcome, av_quarantine::Error> {
        self.store.quarantine(
            path,
            &QuarantineRequest {
                reason: reason.to_owned(),
                verdict: Some("ransomware rollback".to_owned()),
                ..QuarantineRequest::default()
            },
        )
    }

    /// [`BackupCache::quarantine`] for content that was checked first: the store refuses the
    /// file when its content is not `sha256` any more (swapped after the check).
    ///
    /// # Errors
    /// Store errors, e.g. a hash mismatch.
    pub fn quarantine_exact(
        &self,
        path: &Path,
        reason: &str,
        sha256: [u8; 32],
    ) -> Result<QuarantineOutcome, av_quarantine::Error> {
        self.store.quarantine(
            path,
            &QuarantineRequest {
                expected_sha256: Some(sha256),
                reason: reason.to_owned(),
                verdict: Some("ransomware rollback".to_owned()),
                ..QuarantineRequest::default()
            },
        )
    }

    /// The underlying store (image quarantine, listings).
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.store
    }
}

/// Walks `roots` (no links followed, bounded depth and count) and returns the regular files.
/// Entries that cannot be read are returned in the second list, never skipped silently.
#[must_use]
pub fn walk_files(
    roots: &[PathBuf],
    max_files: usize,
    exclude: &[PathBuf],
) -> (Vec<PathBuf>, Vec<(PathBuf, String)>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut stack: Vec<(PathBuf, u32)> = roots.iter().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        if exclude.iter().any(|e| dir.starts_with(e)) {
            continue;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                errors.push((dir, e.to_string()));
                continue;
            }
        };
        for entry in rd {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    errors.push((dir.clone(), e.to_string()));
                    continue;
                }
            };
            let path = entry.path();
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() => {}
                Ok(m) if m.is_dir() => {
                    if depth < 32 {
                        stack.push((path, depth.saturating_add(1)));
                    } else {
                        errors.push((path, "directory nesting deeper than 32".to_owned()));
                    }
                }
                Ok(m) if m.is_file() => {
                    if files.len() >= max_files {
                        errors.push((path, format!("more than {max_files} files")));
                        return (files, errors);
                    }
                    files.push(path);
                }
                Ok(_) => {}
                Err(e) => errors.push((path, e.to_string())),
            }
        }
    }
    files.sort();
    (files, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_dir(base: &Path, name: &str) -> PathBuf {
        let p = base.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&p).unwrap();
        p
    }

    #[test]
    fn capture_restore_quota_and_reload() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();
        let cfg = BackupConfig {
            max_total_bytes: 3000,
            max_file_bytes: 2000,
            max_versions_per_file: 2,
        };
        let (mut cache, parsed) = BackupCache::open(&state, cfg).unwrap();
        assert!(parsed.records.is_empty());
        let a = work.join("a.txt");
        std::fs::write(&a, vec![b'a'; 1000]).unwrap();
        let fa = FileIdentity::path(&a.to_string_lossy());
        let v1 = cache.capture(&a, fa, None, || 100).unwrap();
        assert_eq!(
            cache.pre_write_version(&fa, 100 + CAPTURE_MARGIN + 1),
            Some(&v1)
        );
        assert_eq!(
            cache.pre_write_version(&fa, 100),
            None,
            "a write before the copy ended"
        );

        // Too large: skipped and counted.
        let big = work.join("big.bin");
        std::fs::write(&big, vec![0u8; 2001]).unwrap();
        assert!(matches!(
            cache.capture(&big, FileIdentity::path("big"), None, || 1),
            Err(CaptureError::TooLarge(2001))
        ));
        // Third version of `a` evicts the oldest (per-file limit 2).
        std::fs::write(&a, vec![b'b'; 1000]).unwrap();
        let v2 = cache.capture(&a, fa, None, || 200).unwrap();
        std::fs::write(&a, vec![b'c'; 1000]).unwrap();
        let v3 = cache.capture(&a, fa, None, || 300).unwrap();
        assert_eq!(cache.versions(&fa).len(), 2);
        assert_eq!(cache.stats().evicted, 1);
        // Total quota: another 1500-byte file pushes out the oldest remaining version.
        let b = work.join("b.txt");
        std::fs::write(&b, vec![b'x'; 1500]).unwrap();
        cache
            .capture(&b, FileIdentity::path("b"), None, || 400)
            .unwrap();
        assert!(cache.stats().bytes <= 3000);
        assert_eq!(cache.stats().evicted, 2);
        assert_eq!(cache.stats().skipped_large, 1);

        // Restore the newest pre-write version byte-identically, never over an existing file.
        let v = cache
            .pre_write_version(&fa, 10_000_000_000)
            .unwrap()
            .clone();
        assert_eq!(v.id, v3.id);
        let dest = work.join("restored.txt");
        cache.restore_to(&v.id, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), vec![b'c'; 1000]);
        assert!(cache.restore_to(&v.id, &dest).is_err());
        drop(cache);

        // Reloaded from the journal: same versions, evictions applied.
        let (cache, parsed) = BackupCache::open(&state, cfg).unwrap();
        assert!(parsed.bad_lines.is_empty());
        assert_eq!(
            cache
                .versions(&fa)
                .iter()
                .map(|v| v.id.clone())
                .collect::<Vec<_>>(),
            vec![v3.id]
        );
        assert!(
            !cache
                .versions(&fa)
                .iter()
                .any(|x| x.id == v1.id || x.id == v2.id)
        );
    }

    /// D-227: a total quota smaller than the attacked set. The baseline holds pre-attack
    /// copies of the documents; an attacker then makes the guard copy many other files on
    /// first sight (late copies). No baseline copy is pushed out: late copies replace each
    /// other, a baseline copy that does not fit is refused, and every document still has its
    /// pre-attack version — also after the journal is read back.
    #[test]
    fn late_copies_never_evict_the_last_baseline_copy_of_a_file() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();
        let cfg = BackupConfig {
            max_total_bytes: 5000,
            max_file_bytes: 2000,
            max_versions_per_file: 4,
        };
        let (mut cache, _) = BackupCache::open(&state, cfg).unwrap();
        let file = |name: &str, fill: u8| {
            let p = work.join(name);
            std::fs::write(&p, vec![fill; 1000]).unwrap();
            let id = FileIdentity::path(&p.to_string_lossy());
            (p, id)
        };
        // Baseline: four documents, 4000 of 5000 bytes.
        let docs: Vec<_> = (0..4u8).map(|i| file(&format!("doc{i}.txt"), i)).collect();
        for (p, id) in &docs {
            cache.capture(p, *id, None, || 100).unwrap();
        }
        // The attack: ten other files touched first, each copied on first sight.
        let mut late_ok = 0;
        let mut last_decoy = None;
        for i in 0..10u8 {
            let (p, id) = file(&format!("decoy{i}.bin"), 0x80 + i);
            match cache.capture_late(&p, id, None, || 200 + u64::from(i)) {
                Ok(v) => {
                    assert!(v.late);
                    late_ok += 1;
                    last_decoy = Some(id);
                }
                Err(e) => panic!("a late copy replaces an older late copy: {e}"),
            }
        }
        assert_eq!(late_ok, 10);
        let stats = cache.stats();
        assert!(stats.bytes <= 5000, "{stats:?}");
        assert_eq!(stats.evicted, 9, "only late copies were evicted: {stats:?}");
        for (_, id) in &docs {
            assert!(
                cache.pre_write_version(id, 10_000_000_000).is_some(),
                "the pre-attack copy is still there"
            );
        }
        // A late copy that would need a baseline copy's place is refused, and counted.
        let big = work.join("big.bin");
        std::fs::write(&big, vec![7u8; 2000]).unwrap();
        let big_id = FileIdentity::path("big");
        // A refused copy costs no other copy (D-237): evicting the one late copy left would
        // not make room (4000 + 2000 still exceeds 5000), so it stays.
        let last_decoy = last_decoy.unwrap();
        let before = cache.stats();
        assert!(matches!(
            cache.capture_late(&big, big_id, None, || 300),
            Err(CaptureError::Quota(2000))
        ));
        assert_eq!(cache.stats().skipped_quota, 1);
        assert_eq!(cache.versions(&last_decoy).len(), 1, "the late copy stays");
        assert_eq!(cache.stats().evicted, before.evicted);
        assert_eq!(cache.stats().bytes, before.bytes);
        // The same holds for a baseline copy of yet another file: it does not evict the only
        // copy of a different file.
        assert!(matches!(
            cache.capture(&big, big_id, None, || 301),
            Err(CaptureError::Quota(2000))
        ));
        for (_, id) in &docs {
            assert_eq!(cache.versions(id).len(), 1);
        }
        assert_eq!(cache.versions(&last_decoy).len(), 1, "the late copy stays");
        assert_eq!(cache.stats().evicted, 9);
        // A second baseline version of a document makes the older one redundant: that one
        // may go, the newest stays.
        let (p0, id0) = &docs[0];
        std::fs::write(p0, vec![9u8; 1000]).unwrap();
        let newer = cache.capture(p0, *id0, None, || 400).unwrap();
        assert_eq!(cache.versions(id0).len(), 2);
        let (p1, id1) = &docs[1];
        std::fs::write(p1, vec![8u8; 1000]).unwrap();
        cache.capture(p1, *id1, None, || 500).unwrap();
        assert_eq!(
            cache
                .versions(id0)
                .iter()
                .map(|v| v.id.clone())
                .collect::<Vec<_>>(),
            vec![newer.id.clone()],
            "the redundant older version was evicted, not a file's only copy"
        );
        assert_eq!(cache.stats().journal_failed, 0);
        drop(cache);

        // Read back: the late flag and the evictions survive.
        let (cache, parsed) = BackupCache::open(&state, cfg).unwrap();
        assert!(parsed.bad_lines.is_empty(), "{:?}", parsed.bad_lines);
        for (_, id) in &docs {
            assert!(cache.has(id));
            assert!(cache.versions(id).iter().all(|v| !v.late));
        }
        assert!(cache.stats().bytes <= 5000);
    }

    #[test]
    fn walk_is_bounded_and_skips_links() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("r");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a"), b"1").unwrap();
        std::fs::write(root.join("sub/b"), b"2").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", root.join("link")).unwrap();
        let (files, errors) = walk_files(std::slice::from_ref(&root), 100, &[]);
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(errors.is_empty());
        let (files, errors) = walk_files(std::slice::from_ref(&root), 1, &[]);
        assert_eq!(files.len(), 1);
        assert_eq!(errors.len(), 1);
        let (files, _) = walk_files(std::slice::from_ref(&root), 100, &[root.join("sub")]);
        assert_eq!(files.len(), 1);
    }
}
