// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Shared test doubles: a recording scan target and observer.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use av_core::{ChangeEvent, ChangeReason, ScanStatus, Sensor, Verdict, VolumeKind};
use av_rt::{JobOutcome, Notice, Observer, ScanJob, ScanResult, ScanTarget};

/// Records every scan; never touches the file.
#[derive(Default)]
pub struct RecordingTarget {
    pub jobs: Mutex<Vec<ScanJob>>,
    pub delay: Duration,
    running: AtomicUsize,
    pub max_running: AtomicUsize,
    /// While true, `scan` blocks (used to build up a backlog deterministically).
    gate: Mutex<bool>,
    gate_cv: Condvar,
    pub entered: AtomicUsize,
    /// Reported as the definitions identity (D-86); change it to simulate a rule or list
    /// update.
    pub definitions: AtomicU64,
}

impl RecordingTarget {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn slow(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            delay,
            ..Self::default()
        })
    }

    pub fn close_gate(&self) {
        *self.gate.lock().unwrap() = true;
    }

    pub fn open_gate(&self) {
        *self.gate.lock().unwrap() = false;
        self.gate_cv.notify_all();
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        self.jobs
            .lock()
            .unwrap()
            .iter()
            .map(|j| j.path.clone())
            .collect()
    }

    pub fn path_set(&self) -> BTreeSet<PathBuf> {
        self.paths().into_iter().collect()
    }

    pub fn count(&self) -> usize {
        self.jobs.lock().unwrap().len()
    }

    pub fn scans_of(&self, path: &Path) -> usize {
        self.jobs
            .lock()
            .unwrap()
            .iter()
            .filter(|j| j.path == path)
            .count()
    }

    pub fn counts(&self) -> HashMap<PathBuf, usize> {
        let mut m = HashMap::new();
        for j in self.jobs.lock().unwrap().iter() {
            *m.entry(j.path.clone()).or_insert(0) += 1;
        }
        m
    }
}

impl ScanTarget for RecordingTarget {
    fn scan(&self, job: &ScanJob) -> JobOutcome {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_running.fetch_max(now, Ordering::SeqCst);
        {
            let mut closed = self.gate.lock().unwrap();
            while *closed {
                closed = self.gate_cv.wait(closed).unwrap();
            }
        }
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        self.jobs.lock().unwrap().push(job.clone());
        self.running.fetch_sub(1, Ordering::SeqCst);
        if job.path.to_string_lossy().contains("panic-me") {
            panic!("scan target panic (test)");
        }
        JobOutcome {
            verdict: Verdict::Clean,
            status: ScanStatus::Complete,
            detail: None,
            reputation: None,
        }
    }

    fn definitions(&self) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&self.definitions.load(Ordering::SeqCst).to_le_bytes());
        id
    }
}

#[derive(Default)]
pub struct RecordingObserver {
    pub results: Mutex<Vec<ScanResult>>,
    pub notices: Mutex<Vec<Notice>>,
}

impl RecordingObserver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cached_paths(&self) -> BTreeSet<PathBuf> {
        self.results
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.cached)
            .map(|r| r.job.path.clone())
            .collect()
    }

    pub fn notices(&self) -> Vec<Notice> {
        self.notices.lock().unwrap().clone()
    }
}

impl Observer for RecordingObserver {
    fn on_result(&self, result: &ScanResult) {
        self.results.lock().unwrap().push(result.clone());
    }

    fn on_notice(&self, notice: &Notice) {
        self.notices.lock().unwrap().push(notice.clone());
    }
}

pub fn event(path: &Path, reason: ChangeReason) -> ChangeEvent {
    ChangeEvent {
        path: path.to_path_buf(),
        file: None,
        reason,
        sensor: Sensor::Synthetic,
        volume: VolumeKind::default(),
    }
}

/// Polls `cond` until it holds or `timeout` passes.
pub fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    loop {
        if cond() {
            return true;
        }
        if start.elapsed() > timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A temporary directory whose [`TestDir::path`] is spelled the way the pipeline reports paths
/// ([`av_rt::normalize_path`]: unchanged on Unix, the verbatim `\\?\` form on Windows), so the
/// tests can compare job paths with the paths they created exactly.
pub struct TestDir {
    _tmp: tempfile::TempDir,
    path: PathBuf,
}

impl TestDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn tempdir() -> TestDir {
    let tmp = tempfile::tempdir().unwrap();
    let path = av_rt::normalize_path(tmp.path());
    TestDir { _tmp: tmp, path }
}
