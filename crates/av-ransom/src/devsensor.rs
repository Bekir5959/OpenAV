// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Polling development sensor for Unix (D-139): turns changes under a few directories into
//! behaviour [`Event`]s so the guard pipeline (enrichment, backup, detection, response,
//! rollback) runs on a development machine and in Linux CI.
//!
//! **Attribution is the caller's**: a poll cannot see which process changed a file, so every
//! event carries the [`ProcessKey`] the caller passes ([`DirPoller::poll`]), or
//! `ProcessKey::NONE` when it passes none. The acceptance test names the simulator it started;
//! `av-cli guard` on Linux passes none (machine-wide detection only, nothing to stop). The real
//! sensor with per-process attribution is the Windows ETW sensor.
//!
//! Identity is (device, inode): a new inode is a created file, the same inode under a new name a
//! rename, a changed size or modification time a write, a vanished inode a delete. Links are
//! never followed; walking is bounded like the backup baseline.

#![cfg(unix)]

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use av_behavior::{Event, EventKind, EventSource, ProcessKey};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    path: PathBuf,
    size: u64,
    mtime: (i64, i64),
}

/// A polling sensor over fixed roots.
#[derive(Debug)]
pub struct DirPoller {
    roots: Vec<PathBuf>,
    exclude: Vec<PathBuf>,
    max_files: usize,
    state: HashMap<(u64, u64), Entry>,
    /// Entries that could not be read during the last poll (reported, never hidden).
    pub errors: u64,
}

impl DirPoller {
    /// A poller over `roots` (a first [`DirPoller::poll`] records the current state without
    /// events).
    #[must_use]
    pub fn new(roots: Vec<PathBuf>, exclude: Vec<PathBuf>, max_files: usize) -> Self {
        let mut p = Self {
            roots,
            exclude,
            max_files,
            state: HashMap::new(),
            errors: 0,
        };
        p.state = p.scan();
        p
    }

    fn scan(&mut self) -> HashMap<(u64, u64), Entry> {
        let (files, errors) = crate::backup::walk_files(&self.roots, self.max_files, &self.exclude);
        self.errors = u64::try_from(errors.len()).unwrap_or(u64::MAX);
        let mut out = HashMap::new();
        for path in files {
            if let Ok(m) = std::fs::symlink_metadata(&path) {
                out.insert(
                    (m.dev(), m.ino()),
                    Entry {
                        path,
                        size: m.len(),
                        mtime: (m.mtime(), m.mtime_nsec()),
                    },
                );
            }
        }
        out
    }

    /// Polls once; returns the changes since the previous poll as events of `process` at `time`
    /// (FILETIME ticks).
    pub fn poll(&mut self, process: ProcessKey, time: u64) -> Vec<Event> {
        let now = self.scan();
        let mut events = Vec::new();
        let ev = |kind: EventKind| Event {
            time,
            process,
            thread_id: None,
            kind,
            source: EventSource::Synthetic,
        };
        let mut keys: Vec<&(u64, u64)> = now.keys().collect();
        keys.sort_by_key(|k| now.get(*k).map(|e| e.path.clone()));
        for key in keys {
            let Some(cur) = now.get(key) else { continue };
            let path = cur.path.to_string_lossy().into_owned();
            match self.state.get(key) {
                None => {
                    events.push(ev(EventKind::FileCreate { path: path.clone() }));
                    events.push(ev(EventKind::FileWrite { path }));
                }
                Some(old) => {
                    if old.path != cur.path {
                        events.push(ev(EventKind::FileRename {
                            from: old.path.to_string_lossy().into_owned(),
                            to: path.clone(),
                        }));
                    }
                    if old.size != cur.size || old.mtime != cur.mtime {
                        events.push(ev(EventKind::FileWrite { path }));
                    }
                }
            }
        }
        let mut gone: Vec<&Entry> = self
            .state
            .iter()
            .filter(|(k, _)| !now.contains_key(*k))
            .map(|(_, e)| e)
            .collect();
        gone.sort_by(|a, b| a.path.cmp(&b.path));
        for e in gone {
            events.push(ev(EventKind::FileDelete {
                path: e.path.to_string_lossy().into_owned(),
            }));
        }
        self.state = now;
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_write_rename_delete() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().to_path_buf();
        std::fs::write(d.join("a.txt"), b"1").unwrap();
        let mut p = DirPoller::new(vec![d.clone()], vec![], 1000);
        let k = ProcessKey {
            pid: 5,
            start_time: 6,
        };
        assert!(p.poll(k, 1).is_empty());
        std::fs::write(d.join("a.txt"), b"12").unwrap();
        std::fs::rename(d.join("a.txt"), d.join("a.txt.locked")).unwrap();
        std::fs::write(d.join("b.txt"), b"new").unwrap();
        let ev = p.poll(k, 2);
        let kinds: Vec<&str> = ev.iter().map(|e| e.kind.name()).collect();
        assert!(kinds.contains(&"file_rename"), "{kinds:?}");
        assert!(kinds.contains(&"file_create"), "{kinds:?}");
        assert!(ev.iter().all(|e| e.process == k && e.time == 2));
        std::fs::remove_file(d.join("b.txt")).unwrap();
        let ev = p.poll(ProcessKey::NONE, 3);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind.name(), "file_delete");
    }
}
