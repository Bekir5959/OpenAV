// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Findings, activity counters and scan history for the desktop app (Phase 12 WP E2, D-307).
//!
//! A finding is every non-clean file result of real-time protection, an on-demand scan or the
//! driver's execution check, with the engine's explanation. One JSON file per finding in
//! `<data>/findings/` (the data directory is private to the service); the newest
//! [`MAX_FINDINGS`] are kept. The tamper-evident event log stays the record of what happened
//! (`detection.file`); this store is the app's view of it and may be pruned.
//!
//! Activity is counted per UTC hour for the last [`av_ipc::app::MAX_HOURS`] hours (the app sums
//! the hours of the user's local day) and the last [`av_ipc::app::MAX_SCANS`] scans are kept;
//! both are written at most every [`FLUSH_EVERY`] and when a scan ends.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use av_core::Verdict;
use av_ipc::app::{
    Bounded, FindingRecord, FindingSummary, HourCounts, MAX_FINDINGS_PAGE, MAX_HOURS, MAX_SCANS,
    ScanSummary,
};
use serde::{Deserialize, Serialize};

use crate::core::lock;

/// Findings kept.
pub const MAX_FINDINGS: usize = 2000;
/// Trusted SHA-256 values kept.
pub const MAX_TRUSTED: usize = 10_000;
/// Blocked SHA-256 values kept (images of convicted process trees, Phase 13 WP 2).
pub const MAX_BLOCKED: usize = 10_000;
/// Largest finding file read back.
const MAX_FILE: u64 = 512 * 1024;
/// Largest trusted or block list read back: [`MAX_TRUSTED`] / [`MAX_BLOCKED`] entries of 64 hex
/// digits with quotes and a comma are about 670 KiB, more than [`MAX_FILE`] (audit M-1, D-442).
const MAX_LIST_FILE: u64 = 1024 * 1024;
/// Largest activity file read back.
const MAX_ACTIVITY_FILE: u64 = 256 * 1024;
/// Activity is written at most this often (and when a scan ends).
pub const FLUSH_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivityFile {
    hours: Vec<HourCounts>,
    scans: Vec<ScanSummary>,
}

#[derive(Debug)]
struct State {
    next_id: u64,
    index: BTreeMap<u64, FindingSummary>,
    trusted: BTreeSet<String>,
    blocked: BTreeSet<String>,
    hours: VecDeque<HourCounts>,
    scans: VecDeque<ScanSummary>,
    dirty: bool,
    flushed: Instant,
}

/// The store.
#[derive(Debug)]
pub struct Findings {
    dir: PathBuf,
    state: Mutex<State>,
    /// Lists that exist but could not be loaded at [`Findings::open`].
    load_warnings: Vec<String>,
}

/// Reads a SHA-256 list file. A missing file is an empty list; a file that exists but cannot
/// be loaded (unreadable, larger than [`MAX_LIST_FILE`], not a JSON list of strings) is an
/// empty list too, and `warnings` says so: the next change of the list overwrites the file.
fn load_list(path: &Path, warnings: &mut Vec<String>) -> Vec<String> {
    if std::fs::symlink_metadata(path).is_err() {
        return Vec::new();
    }
    read_bounded(path, MAX_LIST_FILE)
        .and_then(|d| serde_json::from_slice::<Vec<String>>(&d).ok())
        .unwrap_or_else(|| {
            warnings.push(format!(
                "{}: the list could not be loaded (unreadable, larger than {MAX_LIST_FILE} \
                 bytes or not a list of hashes); it starts empty",
                path.display()
            ));
            Vec::new()
        })
}

fn read_bounded(path: &Path, max: u64) -> Option<Vec<u8>> {
    let file = av_fs::open_file_no_follow(path, false).ok()?;
    let mut data = Vec::new();
    file.file()
        .take(max.saturating_add(1))
        .read_to_end(&mut data)
        .ok()?;
    (u64::try_from(data.len()).unwrap_or(u64::MAX) <= max).then_some(data)
}

/// Writes `data` to `path` through a temporary file and a rename (never a partial file).
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

fn file_of(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("{id:016}.json"))
}

/// The start of the UTC hour containing `unix`.
#[must_use]
pub fn hour_of(unix: i64) -> i64 {
    unix.div_euclid(3600).saturating_mul(3600)
}

impl Findings {
    /// Opens (creating) the store in `dir` and reads what it holds; unreadable or oversized
    /// files are skipped (the event log keeps the detections).
    ///
    /// # Errors
    /// The directory cannot be created.
    pub fn open(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("findings: {e}"))?;
        let mut index = BTreeMap::new();
        let mut names: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)
            .map_err(|e| format!("findings: {e}"))?
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let id = name.strip_suffix(".json")?.parse::<u64>().ok()?;
                Some((id, e.path()))
            })
            .collect();
        names.sort_unstable_by_key(|(id, _)| *id);
        let excess = names.len().saturating_sub(MAX_FINDINGS);
        for (_, path) in names.drain(..excess) {
            let _ = std::fs::remove_file(path);
        }
        for (id, path) in names {
            let Some(data) = read_bounded(&path, MAX_FILE) else {
                continue;
            };
            let Ok(record) = serde_json::from_slice::<FindingRecord>(&data) else {
                continue;
            };
            if record.summary.id == id && record.check().is_ok() {
                index.insert(id, record.summary);
            }
        }
        let mut load_warnings = Vec::new();
        let trusted: BTreeSet<String> = load_list(&dir.join("trusted.json"), &mut load_warnings)
            .into_iter()
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .take(MAX_TRUSTED)
            .collect();
        let blocked: BTreeSet<String> = load_list(&dir.join("blocked.json"), &mut load_warnings)
            .into_iter()
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|h| h.to_ascii_lowercase())
            .take(MAX_BLOCKED)
            .collect();
        let activity: ActivityFile = read_bounded(&dir.join("activity.json"), MAX_ACTIVITY_FILE)
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default();
        let mut hours: VecDeque<HourCounts> = activity.hours.into_iter().collect();
        while hours.len() > MAX_HOURS {
            hours.pop_front();
        }
        let mut scans: VecDeque<ScanSummary> = activity
            .scans
            .into_iter()
            .filter(|s| s.check().is_ok())
            .collect();
        while scans.len() > MAX_SCANS {
            scans.pop_back();
        }
        let next_id = index.keys().next_back().map_or(1, |l| l.saturating_add(1));
        let next_id = scans
            .iter()
            .map(|s| s.id.saturating_add(1))
            .max()
            .map_or(next_id, |n| n.max(next_id));
        Ok(Self {
            load_warnings,
            dir: dir.to_path_buf(),
            state: Mutex::new(State {
                next_id,
                index,
                trusted,
                blocked,
                hours,
                scans,
                dirty: false,
                flushed: Instant::now(),
            }),
        })
    }

    /// Records a finding (its `summary.id` is assigned here) and returns its identifier.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn add(&self, mut record: FindingRecord) -> Result<u64, String> {
        let mut st = lock(&self.state);
        let id = st.next_id;
        st.next_id = id.saturating_add(1);
        record.summary.id = id;
        record.check()?;
        let data = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        write_atomic(&file_of(&self.dir, id), &data).map_err(|e| format!("finding: {e}"))?;
        st.index.insert(id, record.summary);
        while st.index.len() > MAX_FINDINGS {
            if let Some((old, _)) = st.index.pop_first() {
                let _ = std::fs::remove_file(file_of(&self.dir, old));
            }
        }
        Ok(id)
    }

    /// One finding.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<FindingRecord> {
        let st = lock(&self.state);
        if !st.index.contains_key(&id) {
            return None;
        }
        let data = read_bounded(&file_of(&self.dir, id), MAX_FILE)?;
        serde_json::from_slice::<FindingRecord>(&data)
            .ok()
            .filter(|r| r.summary.id == id)
    }

    /// Changes a finding and writes it back.
    ///
    /// # Errors
    /// No such finding, or it cannot be read or written.
    pub fn update(&self, id: u64, change: impl FnOnce(&mut FindingRecord)) -> Result<(), String> {
        let mut st = lock(&self.state);
        if !st.index.contains_key(&id) {
            return Err(format!("no finding {id}"));
        }
        let data = read_bounded(&file_of(&self.dir, id), MAX_FILE)
            .ok_or_else(|| format!("finding {id} cannot be read"))?;
        let mut record: FindingRecord =
            serde_json::from_slice(&data).map_err(|e| format!("finding {id}: {e}"))?;
        change(&mut record);
        record.summary.id = id;
        record.check()?;
        let data = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        write_atomic(&file_of(&self.dir, id), &data).map_err(|e| format!("finding: {e}"))?;
        st.index.insert(id, record.summary);
        Ok(())
    }

    /// A page of summaries, newest first, with `id < before`; and whether older ones exist.
    #[must_use]
    pub fn page(&self, before: Option<u64>, max: u32) -> (Vec<FindingSummary>, bool) {
        let st = lock(&self.state);
        let max = usize::try_from(max.clamp(1, MAX_FINDINGS_PAGE)).unwrap_or(1);
        let upper = before.unwrap_or(u64::MAX);
        let mut it = st.index.range(..upper).rev().map(|(_, s)| s.clone());
        let items: Vec<FindingSummary> = it.by_ref().take(max).collect();
        let more = it.next().is_some();
        (items, more)
    }

    /// Findings nobody looked at (trusted ones excluded).
    #[must_use]
    pub fn unreviewed(&self) -> u64 {
        let st = lock(&self.state);
        u64::try_from(
            st.index
                .values()
                .filter(|s| !s.reviewed && !s.trusted)
                .count(),
        )
        .unwrap_or(u64::MAX)
    }

    /// `sha256` was trusted by an administrator.
    #[must_use]
    pub fn is_trusted(&self, sha256: &str) -> bool {
        lock(&self.state).trusted.contains(sha256)
    }

    /// Lists that exist but could not be loaded when the store was opened (they started empty).
    #[must_use]
    pub fn load_warnings(&self) -> &[String] {
        &self.load_warnings
    }

    /// Trusts `sha256` (bounded: the oldest entries are not evicted; a full list refuses).
    ///
    /// # Errors
    /// A malformed hash, a full list, or the list cannot be written.
    pub fn trust(&self, sha256: &str) -> Result<(), String> {
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("not a SHA-256".into());
        }
        let mut st = lock(&self.state);
        if !st.trusted.contains(sha256) && st.trusted.len() >= MAX_TRUSTED {
            return Err(format!("the trusted list is full ({MAX_TRUSTED})"));
        }
        st.trusted.insert(sha256.to_ascii_lowercase());
        let list: Vec<&String> = st.trusted.iter().collect();
        let data = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
        write_atomic(&self.dir.join("trusted.json"), &data).map_err(|e| format!("trusted: {e}"))
    }

    /// `sha256` is the content of a convicted process tree's image and not trusted since
    /// (Phase 13 WP 2): the driver refuses it before it runs and every scan calls it Malicious.
    #[must_use]
    pub fn is_blocked(&self, sha256: &str) -> bool {
        let st = lock(&self.state);
        st.blocked.contains(sha256) && !st.trusted.contains(sha256)
    }

    /// Blocks `sha256`; `Ok(true)` when it was not blocked before. A trusted hash is not
    /// blocked (the administrator's answer stands), a full list refuses.
    ///
    /// # Errors
    /// A malformed hash, a trusted hash, a full list, or the list cannot be written.
    pub fn block(&self, sha256: &str) -> Result<bool, String> {
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("not a SHA-256".into());
        }
        let sha256 = sha256.to_ascii_lowercase();
        let mut st = lock(&self.state);
        if st.trusted.contains(&sha256) {
            return Err("the content is trusted by an administrator".into());
        }
        if st.blocked.contains(&sha256) {
            return Ok(false);
        }
        if st.blocked.len() >= MAX_BLOCKED {
            return Err(format!("the block list is full ({MAX_BLOCKED})"));
        }
        st.blocked.insert(sha256);
        let list: Vec<&String> = st.blocked.iter().collect();
        let data = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
        write_atomic(&self.dir.join("blocked.json"), &data)
            .map(|()| true)
            .map_err(|e| format!("blocked: {e}"))
    }

    /// Counts one file result in the current hour.
    pub fn count(&self, now_unix: i64, verdict: Verdict, complete: bool) {
        let mut st = lock(&self.state);
        let hour = hour_of(now_unix);
        if st.hours.back().is_none_or(|h| h.hour != hour) {
            st.hours.push_back(HourCounts {
                hour,
                ..HourCounts::default()
            });
            while st.hours.len() > MAX_HOURS {
                st.hours.pop_front();
            }
        }
        if let Some(h) = st.hours.back_mut() {
            h.scanned = h.scanned.saturating_add(1);
            match verdict {
                Verdict::Malicious => h.malicious = h.malicious.saturating_add(1),
                Verdict::Suspicious => h.suspicious = h.suspicious.saturating_add(1),
                Verdict::Clean => {}
            }
            if !complete {
                h.not_scanned = h.not_scanned.saturating_add(1);
            }
        }
        st.dirty = true;
        if st.flushed.elapsed() >= FLUSH_EVERY {
            self.flush_locked(&mut st);
        }
    }

    /// A new scan identifier.
    pub fn next_scan_id(&self) -> u64 {
        let mut st = lock(&self.state);
        let id = st.next_id;
        st.next_id = id.saturating_add(1);
        id
    }

    /// Records a finished scan and writes the activity file.
    pub fn scan_finished(&self, summary: ScanSummary) {
        let mut st = lock(&self.state);
        st.scans.push_front(summary);
        while st.scans.len() > MAX_SCANS {
            st.scans.pop_back();
        }
        st.dirty = true;
        self.flush_locked(&mut st);
    }

    /// Hourly counters (oldest first) and past scans (newest first).
    #[must_use]
    pub fn activity(&self) -> (Vec<HourCounts>, Vec<ScanSummary>) {
        let st = lock(&self.state);
        (
            st.hours.iter().copied().collect(),
            st.scans.iter().cloned().collect(),
        )
    }

    /// Writes the activity file now if anything changed.
    pub fn flush(&self) {
        let mut st = lock(&self.state);
        self.flush_locked(&mut st);
    }

    fn flush_locked(&self, st: &mut State) {
        if !st.dirty {
            return;
        }
        let file = ActivityFile {
            hours: st.hours.iter().copied().collect(),
            scans: st.scans.iter().cloned().collect(),
        };
        if let Ok(data) = serde_json::to_vec(&file)
            && write_atomic(&self.dir.join("activity.json"), &data).is_ok()
        {
            st.dirty = false;
            st.flushed = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_ipc::app::{FoundBy, ScanKind};

    fn record(path: &str) -> FindingRecord {
        FindingRecord {
            summary: FindingSummary {
                id: 0,
                at: 1_796_000_000,
                found_by: FoundBy::Realtime,
                path: path.into(),
                verdict: Verdict::Suspicious,
                score: 75,
                complete: true,
                reviewed: false,
                trusted: false,
                in_vault: false,
                signals: vec!["NAME-DOUBLE-EXT".into()],
            },
            sha256: "ab".repeat(32),
            size: Some(10),
            zone: Some(3),
            reasons: Vec::new(),
            explanation: None,
            response_planned: "alert".into(),
            response_taken: "alert".into(),
            softened: None,
            vault_id: None,
            full_path: None,
        }
    }

    #[test]
    fn findings_persist_page_and_evict() {
        let d = tempfile::tempdir().unwrap();
        let s = Findings::open(d.path()).unwrap();
        let a = s.add(record("/a")).unwrap();
        let b = s.add(record("/b")).unwrap();
        assert!(b > a);
        assert_eq!(s.unreviewed(), 2);
        s.update(a, |r| r.summary.reviewed = true).unwrap();
        assert_eq!(s.unreviewed(), 1);
        assert!(s.update(999, |_| {}).is_err());
        let (page, more) = s.page(None, 1);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, b, "newest first");
        assert!(more);
        let (page, more) = s.page(Some(b), 10);
        assert_eq!(page[0].id, a);
        assert!(!more);
        drop(s);
        // Reopened: the same findings, the identifiers keep growing.
        let s = Findings::open(d.path()).unwrap();
        assert_eq!(s.get(a).unwrap().summary.path, "/a");
        assert!(s.get(a).unwrap().summary.reviewed);
        assert!(s.add(record("/c")).unwrap() > b);
        // A damaged file is skipped, not fatal.
        std::fs::write(file_of(d.path(), b), b"{").unwrap();
        let s = Findings::open(d.path()).unwrap();
        assert!(s.get(b).is_none());
        assert!(s.get(a).is_some());
        // Audit B-8: the exact path of a long-path finding is kept by the store.
        let mut long = record("/l");
        long.full_path = Some(format!("/{}", "d/".repeat(av_ipc::app::MAX_PATH)));
        let l = s.add(long.clone()).unwrap();
        assert_eq!(s.get(l).unwrap().full_path, long.full_path);
        let mut too_long = record("/t");
        too_long.full_path = Some("x".repeat(av_ipc::app::MAX_FULL_PATH + 1));
        assert!(s.add(too_long).is_err());
        // An oversized record is refused before anything is written.
        let mut big = record("/x");
        big.summary.path = "x".repeat(av_ipc::app::MAX_PATH + 1);
        assert!(s.add(big).is_err());
    }

    #[test]
    fn the_store_is_bounded() {
        let d = tempfile::tempdir().unwrap();
        let s = Findings::open(d.path()).unwrap();
        for i in 0..(MAX_FINDINGS + 5) {
            s.add(record(&format!("/f{i}"))).unwrap();
        }
        let files = std::fs::read_dir(d.path()).unwrap().count();
        assert_eq!(files, MAX_FINDINGS);
        let (page, _) = s.page(None, MAX_FINDINGS_PAGE);
        assert_eq!(page.len(), usize::try_from(MAX_FINDINGS_PAGE).unwrap());
        assert_eq!(page[0].path, format!("/f{}", MAX_FINDINGS + 4));
    }

    /// Audit M-1 (D-442): a trusted or block list at its maximum size is read back whole (it
    /// is larger than a finding file may be), and a list that cannot be loaded is reported.
    #[test]
    fn full_lists_reload_and_unreadable_lists_warn() {
        let d = tempfile::tempdir().unwrap();
        // The two lists never share a hash.
        let hashes = |from: usize, n: usize| -> Vec<String> {
            (from..from + n).map(|i| format!("{i:064x}")).collect()
        };
        let far = 1_000_000;
        for (file, from, max) in [
            ("trusted.json", 0, MAX_TRUSTED),
            ("blocked.json", far, MAX_BLOCKED),
        ] {
            let data = serde_json::to_vec(&hashes(from, max)).unwrap();
            assert!(data.len() as u64 > MAX_FILE && data.len() as u64 <= MAX_LIST_FILE);
            std::fs::write(d.path().join(file), data).unwrap();
        }
        let s = Findings::open(d.path()).unwrap();
        assert!(s.load_warnings().is_empty(), "{:?}", s.load_warnings());
        let last = format!("{:064x}", MAX_TRUSTED - 1);
        let last_blocked = format!("{:064x}", far + MAX_BLOCKED - 1);
        assert!(s.is_trusted(&format!("{:064x}", 0)) && s.is_trusted(&last));
        assert!(s.is_blocked(&format!("{far:064x}")) && s.is_blocked(&last_blocked));
        // Every entry came back: both lists are full.
        let extra = "f".repeat(64);
        assert!(s.trust(&extra).unwrap_err().contains("full"));
        assert!(s.block(&extra).unwrap_err().contains("full"));
        drop(s);
        // Too large, and not a list: reported, not silently empty.
        let big = serde_json::to_vec(&hashes(far, MAX_BLOCKED * 2)).unwrap();
        assert!(big.len() as u64 > MAX_LIST_FILE);
        std::fs::write(d.path().join("blocked.json"), big).unwrap();
        std::fs::write(d.path().join("trusted.json"), b"{not a list").unwrap();
        let s = Findings::open(d.path()).unwrap();
        assert!(!s.is_blocked(&last_blocked) && !s.is_trusted(&last));
        let w = s.load_warnings();
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w.iter().any(|m| m.contains("blocked.json")));
        assert!(w.iter().any(|m| m.contains("trusted.json")));
        // A missing list is not a warning.
        let empty = tempfile::tempdir().unwrap();
        assert!(
            Findings::open(empty.path())
                .unwrap()
                .load_warnings()
                .is_empty()
        );
    }

    #[test]
    fn trust_and_activity() {
        let d = tempfile::tempdir().unwrap();
        let s = Findings::open(d.path()).unwrap();
        assert!(s.trust("zz").is_err());
        let h = "AB".repeat(32);
        s.trust(&h).unwrap();
        assert!(s.is_trusted(&h.to_ascii_lowercase()));
        let t = 1_796_000_000;
        s.count(t, Verdict::Clean, true);
        s.count(t + 10, Verdict::Suspicious, true);
        s.count(t + 20, Verdict::Clean, false);
        s.count(t + 3600, Verdict::Malicious, true);
        let id = s.next_scan_id();
        s.scan_finished(ScanSummary {
            id,
            kind: ScanKind::Quick,
            scope: "/home/u/Downloads".into(),
            started: t,
            ended: t + 60,
            files: 3,
            suspicious: 1,
            malicious: 0,
            not_scanned: 1,
            stopped: false,
        });
        // The block list: new once, persisted, never over a trusted hash.
        let b = "CD".repeat(32);
        assert!(s.block("zz").is_err());
        assert!(s.block(&b).unwrap());
        assert!(!s.block(&b).unwrap());
        assert!(s.is_blocked(&b.to_ascii_lowercase()));
        assert!(s.block(&h).is_err(), "a trusted hash is never blocked");
        assert!(!s.is_blocked(&h.to_ascii_lowercase()));
        drop(s);
        let s = Findings::open(d.path()).unwrap();
        assert!(s.is_trusted(&h.to_ascii_lowercase()), "persisted");
        assert!(
            s.is_blocked(&b.to_ascii_lowercase()),
            "block list persisted"
        );
        // Trusting a blocked hash later lifts the block.
        s.trust(&b).unwrap();
        assert!(!s.is_blocked(&b.to_ascii_lowercase()));
        let (hours, scans) = s.activity();
        assert_eq!(hours.len(), 2);
        assert_eq!(
            (
                hours[0].scanned,
                hours[0].suspicious,
                hours[0].not_scanned,
                hours[0].hour
            ),
            (3, 1, 1, hour_of(t))
        );
        assert_eq!(hours[1].malicious, 1);
        assert_eq!(scans.len(), 1);
        assert!(s.next_scan_id() > id, "identifiers never repeat");
    }
}
