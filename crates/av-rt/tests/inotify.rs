// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Linux integration tests: the real inotify sensor feeding the real pipeline on a temp dir.
//!
//! No malware is involved: the scan target is a recorder and files contain filler bytes.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use av_core::ChangeReason;
use av_rt::{DrainPolicy, InotifyConfig, InotifySensor, JobReason, Pipeline, PipelineConfig};
use common::{RecordingObserver, RecordingTarget, wait_until};

const LONG: Duration = Duration::from_secs(60);

fn fast() -> PipelineConfig {
    PipelineConfig {
        quiet_period: Duration::from_millis(150),
        close_settle: Duration::from_millis(20),
        max_jobs_per_sec: None,
        ..PipelineConfig::default()
    }
}

fn watch(root: &Path, cfg: PipelineConfig, target: Arc<RecordingTarget>) -> Pipeline {
    let sensor = InotifySensor::new([root.to_path_buf()], InotifyConfig::default()).unwrap();
    Pipeline::builder(target)
        .config(PipelineConfig {
            roots: vec![root.to_path_buf()],
            ..cfg
        })
        .sensor(Box::new(sensor))
        .start()
        .unwrap()
}

/// Waits until the pipeline is idle and stays idle (the sensor may still be reading).
fn settle(pipeline: &Pipeline) {
    assert!(wait_until(LONG, || {
        let before = pipeline.metrics().events;
        pipeline.wait_idle(LONG) && {
            std::thread::sleep(Duration::from_millis(250));
            pipeline.metrics().events == before && pipeline.wait_idle(Duration::ZERO)
        }
    }));
}

#[test]
fn written_file_produces_exactly_one_scan_after_close() {
    let tmp = tempfile::tempdir().unwrap();
    let target = RecordingTarget::new();
    let pipeline = watch(tmp.path(), fast(), target.clone());
    let path = tmp.path().join("download.exe");
    {
        // Several write calls with pauses shorter than the quiet period: one burst.
        let mut f = File::create(&path).unwrap();
        for _ in 0..10 {
            f.write_all(&[0x41; 4096]).unwrap();
            f.flush().unwrap();
            std::thread::sleep(Duration::from_millis(10));
            assert_eq!(
                target.count(),
                0,
                "scanned before the writer closed the file"
            );
        }
    }
    let closed = Instant::now();
    assert!(wait_until(LONG, || target.count() == 1));
    // "Caught within seconds" (acceptance criterion): well under 2 s after the close.
    assert!(closed.elapsed() < Duration::from_secs(2));
    settle(&pipeline);
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!(target.count(), 1);
    let job = target.jobs.lock().unwrap()[0].clone();
    assert_eq!(job.path, path);
    assert_eq!(job.reason, JobReason::Change(ChangeReason::Closed));
    assert_eq!(m.scanned, 1);
    assert!(
        m.coalesced >= 2,
        "create + writes + close must coalesce: {m:?}"
    );
    assert_eq!((m.dropped, m.sensor_overflows, m.abandoned), (0, 0, 0));
}

#[test]
fn renamed_in_file_and_deletions() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir_in(tmp.path().parent().unwrap()).unwrap();
    let target = RecordingTarget::new();
    let pipeline = watch(tmp.path(), fast(), target.clone());
    // Written elsewhere (same file system), then moved into the watched tree.
    let staged = outside.path().join("staged.bin");
    fs::write(&staged, b"filler").unwrap();
    let dest = tmp.path().join("moved.dll");
    fs::rename(&staged, &dest).unwrap();
    assert!(wait_until(LONG, || target.scans_of(&dest) == 1));
    assert_eq!(
        target.jobs.lock().unwrap()[0].reason,
        JobReason::Change(ChangeReason::Renamed)
    );
    // Created and deleted before the debounce expires: noise, not a scan and not an error.
    let gone = tmp.path().join("temp.tmp");
    fs::write(&gone, b"filler").unwrap();
    fs::remove_file(&gone).unwrap();
    assert!(wait_until(LONG, || pipeline.metrics().vanished == 1));
    settle(&pipeline);
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!(target.count(), 1);
    assert_eq!((m.scanned, m.vanished), (1, 1));
}

#[test]
fn new_subdirectories_are_watched() {
    let tmp = tempfile::tempdir().unwrap();
    let target = RecordingTarget::new();
    let pipeline = watch(tmp.path(), fast(), target.clone());

    // A file written immediately after mkdir (possibly before the watch exists).
    let sub = tmp.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let early = sub.join("early.exe");
    fs::write(&early, b"filler").unwrap();
    assert!(wait_until(LONG, || target.scans_of(&early) >= 1));

    // A file written once the new directory is certainly watched.
    settle(&pipeline);
    let late = sub.join("late.exe");
    fs::write(&late, b"filler").unwrap();
    assert!(wait_until(LONG, || target.scans_of(&late) == 1));

    // A whole tree created at once, and a tree moved in from outside.
    let deep = tmp.path().join("x/y/z");
    fs::create_dir_all(&deep).unwrap();
    let deep_file = deep.join("deep.ps1");
    fs::write(&deep_file, b"filler").unwrap();
    assert!(wait_until(LONG, || target.scans_of(&deep_file) >= 1));

    let outside = tempfile::tempdir_in(tmp.path().parent().unwrap()).unwrap();
    fs::create_dir_all(outside.path().join("pkg/bin")).unwrap();
    fs::write(outside.path().join("pkg/bin/tool.exe"), b"filler").unwrap();
    fs::rename(outside.path().join("pkg"), tmp.path().join("pkg")).unwrap();
    let moved = tmp.path().join("pkg/bin/tool.exe");
    assert!(wait_until(LONG, || target.scans_of(&moved) >= 1));
    // ... and the moved-in tree is live.
    settle(&pipeline);
    let after = tmp.path().join("pkg/bin/after.exe");
    fs::write(&after, b"filler").unwrap();
    assert!(wait_until(LONG, || target.scans_of(&after) == 1));

    settle(&pipeline);
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.dropped, m.sensor_overflows, m.sensor_errors), (0, 0, 0));
}

#[test]
fn ten_thousand_rapid_writes_bounded_and_fully_accounted() {
    const N: usize = 10_000;
    const QUEUE: usize = 256;
    const PENDING: usize = 512;
    let tmp = tempfile::tempdir().unwrap();
    let target = RecordingTarget::new();
    let observer = RecordingObserver::new();
    let sensor = InotifySensor::new([tmp.path().to_path_buf()], InotifyConfig::default()).unwrap();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            queue_capacity: QUEUE,
            max_pending: PENDING,
            workers: 4,
            roots: vec![tmp.path().to_path_buf()],
            ..fast()
        })
        .observer(observer.clone())
        .sensor(Box::new(sensor))
        .start()
        .unwrap();

    let mut all = BTreeSet::new();
    for i in 0..N {
        let p = tmp.path().join(format!("burst{i:05}.bin"));
        fs::write(&p, format!("filler {i}")).unwrap();
        all.insert(p);
    }

    // Every file is scanned at least once (directly, or through a counted rescan).
    assert!(
        wait_until(LONG, || target.path_set().is_superset(&all)),
        "scanned {} of {N}; metrics: {:?}",
        target.path_set().len(),
        pipeline.metrics()
    );
    settle(&pipeline);
    let m = pipeline.shutdown(DrainPolicy::Finish { timeout: LONG });
    eprintln!("10k burst metrics: {m:?}");

    // Bounded memory: neither table ever exceeded its configured size.
    assert!(m.queue_high_water <= QUEUE as u64, "{m:?}");
    assert!(m.pending_high_water <= PENDING as u64, "{m:?}");
    // Nothing was lost or left behind.
    assert_eq!(
        (m.rescans_lost, m.abandoned, m.walks_abandoned),
        (0, 0, 0),
        "{m:?}"
    );
    assert_eq!(
        (m.scan_panics, m.sensor_errors, m.walks_truncated),
        (0, 0, 0),
        "{m:?}"
    );
    // Every drop and every kernel overflow is visible and led to a rescan.
    if m.dropped > 0 || m.sensor_overflows > 0 {
        assert!(m.rescans + m.full_rescans >= 1, "{m:?}");
        assert!(m.walks_completed >= 1, "{m:?}");
    }
    assert!(
        m.rescans + m.rescans_coalesced + m.full_rescans >= m.dropped.min(1),
        "{m:?}"
    );
    // Every queue slot ended as a scan, a cache hit or a counted eviction.
    assert_eq!(
        m.enqueued,
        m.scanned + m.cache_hits + m.vanished + m.evicted,
        "{m:?}"
    );
    assert!(m.evicted <= m.dropped, "{m:?}");
    assert_eq!(m.scanned, target.count() as u64);
    assert!(target.path_set().is_superset(&all));
}

#[test]
fn kernel_queue_overflow_triggers_a_counted_rescan() {
    let limit: usize = fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(16_384);
    if limit > 100_000 {
        eprintln!("skipped: max_queued_events = {limit} is too large to overflow in a test");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // The watch exists (and the kernel queues events) before anybody reads them.
    let sensor = InotifySensor::new([tmp.path().to_path_buf()], InotifyConfig::default()).unwrap();
    let files = limit / 2 + 64; // 3 events per file (create, modify, close) > limit
    let mut all = BTreeSet::new();
    for i in 0..files {
        let p = tmp.path().join(format!("flood{i:06}.bin"));
        fs::write(&p, b"filler").unwrap();
        all.insert(p);
    }

    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .sensor(Box::new(sensor))
        .start()
        .unwrap();
    assert!(
        wait_until(LONG, || target.path_set().is_superset(&all)),
        "scanned {} of {files}; metrics: {:?}",
        target.path_set().len(),
        pipeline.metrics()
    );
    settle(&pipeline);
    let m = pipeline.shutdown(DrainPolicy::Finish { timeout: LONG });
    assert!(
        m.sensor_overflows >= 1,
        "IN_Q_OVERFLOW must be reported: {m:?}"
    );
    assert!(m.rescans >= 1 && m.walks_completed >= 1, "{m:?}");
    // The files whose events were lost were found by the rescan.
    assert!(
        target
            .jobs
            .lock()
            .unwrap()
            .iter()
            .any(|j| j.reason == JobReason::Rescan)
    );
    assert_eq!((m.rescans_lost, m.abandoned), (0, 0));
}

#[test]
fn shutdown_is_prompt_while_the_sensor_is_idle() {
    let tmp = tempfile::tempdir().unwrap();
    let target = RecordingTarget::new();
    let pipeline = watch(tmp.path(), fast(), target.clone());
    let start = Instant::now();
    let m = pipeline.shutdown(DrainPolicy::Finish { timeout: LONG });
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!((m.events, m.abandoned), (0, 0));
    assert_eq!(target.entered.load(Ordering::SeqCst), 0);
}
