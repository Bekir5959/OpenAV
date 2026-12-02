// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Threaded pipeline tests with synthetic events (run on every platform): debounce, priority,
//! overflow accounting, verdict cache, rate limiting, concurrency cap, failure isolation and
//! shutdown. Deterministic timing rules are covered by the fake-clock unit tests in `core.rs`;
//! here the intervals are short and the assertions are about outcomes.
//!
//! No malware is involved: the scan target is a recorder and files contain filler bytes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use av_core::{ChangeReason, FileRef, VolumeKind};
use av_rt::{
    DrainPolicy, FnSensor, JobReason, Notice, Origin, OriginProbe, Pipeline, PipelineConfig,
    Priority, RescanCause, SensorError, SyntheticSensor,
};
use common::{RecordingObserver, RecordingTarget, event, wait_until};

const LONG: Duration = Duration::from_secs(30);

fn fast() -> PipelineConfig {
    PipelineConfig {
        quiet_period: Duration::from_millis(60),
        close_settle: Duration::from_millis(10),
        max_jobs_per_sec: None,
        fairness_interval: 0,
        ..PipelineConfig::default()
    }
}

fn make_files(dir: &Path, n: usize, ext: &str) -> Vec<PathBuf> {
    (0..n)
        .map(|i| {
            let p = dir.join(format!("f{i:05}.{ext}"));
            fs::write(&p, format!("filler {i}")).unwrap();
            p
        })
        .collect()
}

#[test]
fn burst_from_a_sensor_is_scanned_exactly_once() {
    let tmp = common::tempdir();
    let file = tmp.path().join("download.exe");
    fs::write(&file, b"filler").unwrap();
    let mut events = vec![event(&file, ChangeReason::Created)];
    events.extend((0..50).map(|_| event(&file, ChangeReason::Modified)));
    events.push(event(&file, ChangeReason::Closed));

    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .sensor(Box::new(SyntheticSensor::new(events)))
        .start()
        .unwrap();
    assert!(wait_until(LONG, || target.count() == 1));
    assert!(pipeline.wait_idle(LONG));
    // Nothing else shows up later.
    std::thread::sleep(Duration::from_millis(150));
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!(target.count(), 1);
    let job = target.jobs.lock().unwrap()[0].clone();
    assert_eq!(job.path, file);
    assert_eq!(job.reason, JobReason::Change(ChangeReason::Closed));
    assert_eq!(
        (m.events, m.coalesced, m.enqueued, m.scanned),
        (52, 51, 1, 1)
    );
    assert_eq!((m.dropped, m.abandoned), (0, 0));
}

#[test]
fn quiet_period_triggers_without_close() {
    let tmp = common::tempdir();
    let file = tmp.path().join("log.txt");
    fs::write(&file, b"filler").unwrap();
    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            quiet_period: Duration::from_millis(300),
            ..fast()
        })
        .start()
        .unwrap();
    let tx = pipeline.sender();
    let start = Instant::now();
    // Keep writing for ~200 ms at 20 ms intervals: no scan while the writer is active.
    while start.elapsed() < Duration::from_millis(200) {
        tx.send(event(&file, ChangeReason::Modified)).unwrap();
        assert_eq!(target.count(), 0);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(wait_until(LONG, || target.count() == 1));
    assert!(start.elapsed() >= Duration::from_millis(200));
    pipeline.shutdown(DrainPolicy::Abandon);
}

#[test]
fn vanished_files_and_directories_are_noise_not_scans() {
    let tmp = common::tempdir();
    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .start()
        .unwrap();
    let tx = pipeline.sender();
    tx.send(event(&tmp.path().join("deleted.tmp"), ChangeReason::Closed))
        .unwrap();
    tx.send(event(tmp.path(), ChangeReason::Created)).unwrap();
    assert!(wait_until(LONG, || {
        let m = pipeline.metrics();
        m.vanished == 1 && m.skipped_non_file == 1
    }));
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.scanned, target.count()), (0, 0));
}

#[test]
fn jobs_are_scanned_in_priority_order() {
    let tmp = common::tempdir();
    let names = [
        "block.txt",
        "notes.txt",
        "tool.exe",
        "pack.zip",
        "usb.txt",
        "web.txt",
    ];
    for n in names {
        fs::write(tmp.path().join(n), b"filler").unwrap();
    }
    struct Probe;
    impl OriginProbe for Probe {
        fn origin(&self, path: &Path, _file: Option<FileRef>) -> Origin {
            Origin {
                mark_of_the_web: path.ends_with("web.txt"),
            }
        }
    }
    let target = RecordingTarget::new();
    target.close_gate();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            workers: 1,
            ..fast()
        })
        .origin_probe(Arc::new(Probe))
        .start()
        .unwrap();
    let tx = pipeline.sender();
    // Occupy the only worker, then let the others pile up in the queue.
    tx.send(event(&tmp.path().join("block.txt"), ChangeReason::Closed))
        .unwrap();
    assert!(wait_until(LONG, || target.entered.load(Ordering::SeqCst) == 1));
    for n in &names[1..] {
        let mut e = event(&tmp.path().join(n), ChangeReason::Closed);
        e.volume.removable = *n == "usb.txt";
        tx.send(e).unwrap();
    }
    assert!(wait_until(LONG, || pipeline.metrics().queue_len == 5));
    target.open_gate();
    assert!(pipeline.wait_idle(LONG));
    pipeline.shutdown(DrainPolicy::Abandon);
    let jobs = target.jobs.lock().unwrap().clone();
    let order: Vec<_> = jobs
        .iter()
        .map(|j| j.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        order,
        [
            "block.txt",
            "usb.txt",
            "tool.exe",
            "web.txt",
            "pack.zip",
            "notes.txt"
        ]
    );
    let web = jobs.iter().find(|j| j.path.ends_with("web.txt")).unwrap();
    assert!(web.origin.mark_of_the_web);
    assert_eq!(
        web.priority,
        Priority(Priority::MOTW_BONUS + Priority::FRESH_BONUS)
    );
    assert!(
        jobs.iter()
            .find(|j| j.path.ends_with("usb.txt"))
            .unwrap()
            .volume
            .removable
    );
}

#[test]
fn full_queue_is_counted_and_rescanned_never_silent() {
    let tmp = common::tempdir();
    let files = make_files(tmp.path(), 300, "bin");
    let target = RecordingTarget::slow(Duration::from_millis(1));
    let observer = RecordingObserver::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            queue_capacity: 8,
            workers: 1,
            close_settle: Duration::ZERO,
            ..fast()
        })
        .observer(observer.clone())
        .start()
        .unwrap();
    let tx = pipeline.sender();
    for f in &files {
        tx.send(event(f, ChangeReason::Closed)).unwrap();
    }
    let all: BTreeSet<PathBuf> = files.iter().cloned().collect();
    assert!(
        wait_until(LONG, || pipeline.wait_idle(LONG)
            && target.path_set() == all),
        "every file must be scanned: {} of {}",
        target.path_set().len(),
        all.len()
    );
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert!(m.dropped > 0, "the queue of 8 must have overflowed: {m:?}");
    assert!(m.rescans >= 1 && m.walks_completed >= 1);
    assert!(m.queue_high_water <= 8);
    assert_eq!((m.rescans_lost, m.abandoned), (0, 0));
    // Each drop either scheduled the rescan or was merged into the pending one.
    assert!(m.rescans + m.rescans_coalesced >= m.dropped);
    assert!(observer.notices().contains(&Notice::RescanScheduled {
        path: tmp.path().to_path_buf(),
        recursive: false,
        cause: RescanCause::QueueFull,
    }));
    // Accounting: every queue slot ended as a scan, a cache hit or a counted eviction.
    assert_eq!(m.events, 300);
    assert_eq!(m.enqueued, target.count() as u64 + m.cache_hits + m.evicted);
    assert_eq!(m.scanned, target.count() as u64);
}

#[test]
fn verdict_cache_hits_and_invalidation() {
    let tmp = common::tempdir();
    fs::create_dir(tmp.path().join("sub")).unwrap();
    let mut files = make_files(tmp.path(), 5, "dat");
    files.extend(make_files(&tmp.path().join("sub"), 3, "dat"));
    let target = RecordingTarget::new();
    let observer = RecordingObserver::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .observer(observer.clone())
        .start()
        .unwrap();
    let walk = || {
        pipeline.request_walk(tmp.path(), true, VolumeKind::default());
        assert!(pipeline.wait_idle(LONG));
    };

    // First walk scans everything, second walk is answered from the cache.
    walk();
    assert_eq!(target.count(), 8);
    assert!(
        target
            .jobs
            .lock()
            .unwrap()
            .iter()
            .all(|j| j.reason == JobReason::Requested)
    );
    walk();
    assert_eq!(target.count(), 8);
    assert_eq!(pipeline.metrics().cache_hits, 8);
    assert_eq!(observer.cached_paths().len(), 8);

    // A changed file (different size) is a miss even without an event.
    fs::write(&files[0], b"different length content").unwrap();
    walk();
    assert_eq!(target.count(), 9);
    assert_eq!(target.scans_of(&files[0]), 2);

    // A change event always scans, even though size and mtime are unchanged.
    pipeline
        .sender()
        .send(event(&files[1], ChangeReason::Closed))
        .unwrap();
    assert!(wait_until(LONG, || target.scans_of(&files[1]) == 2));
    assert!(pipeline.wait_idle(LONG));

    // Explicit invalidation of one file.
    pipeline.invalidate(None, &files[2]);
    walk();
    assert_eq!(target.scans_of(&files[2]), 2);
    assert_eq!(target.count(), 11);

    // Overflow distrusts everything below its path and rescans it.
    pipeline
        .sender()
        .send(event(&tmp.path().join("sub"), ChangeReason::Overflow))
        .unwrap();
    assert!(wait_until(LONG, || pipeline.wait_idle(LONG) && target.count() == 14));
    assert!(
        target.jobs.lock().unwrap()[11..]
            .iter()
            .all(|j| j.reason == JobReason::Rescan && j.path.starts_with(tmp.path().join("sub")))
    );

    // T-38 hook: journal id change / rule update drops the whole cache.
    assert_eq!(pipeline.invalidate_all(), 8);
    walk();
    assert_eq!(target.count(), 22);
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!(m.scanned, 22);
    assert!(m.cache_invalidated >= 12, "{m:?}");
}

/// D-86 (H-1): the target's definitions identity is part of the cache comparison. An entry made
/// under one identity (e.g. with stages skipped by an allow list) is never served after the
/// rules, a hash database, the clean list, the signer list, the family list or the icon set
/// changed — each change is a new identity — and is rescanned without `invalidate_all`.
#[test]
fn definitions_change_rescans_cached_outcomes() {
    let tmp = common::tempdir();
    make_files(tmp.path(), 4, "dat");
    let target = RecordingTarget::new();
    let observer = RecordingObserver::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .observer(observer.clone())
        .start()
        .unwrap();
    let walk = || {
        pipeline.request_walk(tmp.path(), false, VolumeKind::default());
        assert!(pipeline.wait_idle(LONG));
    };
    walk();
    walk();
    assert_eq!(
        target.count(),
        4,
        "unchanged definitions: answered from the cache"
    );
    assert_eq!(pipeline.metrics().cache_hits, 4);
    // One update per kind of definitions (rule pack, malicious DB, clean DB, signer list,
    // family list, icon set): each one rescans every file once, then the cache serves again.
    for (update, identity) in (1..=6u64).enumerate() {
        target.definitions.store(identity, Ordering::SeqCst);
        walk();
        assert_eq!(
            target.count(),
            4 * (update + 2),
            "update {identity} rescans"
        );
        walk();
        assert_eq!(
            target.count(),
            4 * (update + 2),
            "cached again after {identity}"
        );
    }
    // Going back to an earlier identity does not resurrect its old entries either: they were
    // replaced when the files were rescanned.
    target.definitions.store(1, Ordering::SeqCst);
    walk();
    assert_eq!(target.count(), 4 * 8);
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.scanned, m.cache_hits), (32, 4 * 7));
}

#[test]
fn cache_ttl_expires() {
    let tmp = common::tempdir();
    make_files(tmp.path(), 2, "dat");
    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            cache_ttl: Duration::from_millis(80),
            ..fast()
        })
        .start()
        .unwrap();
    pipeline.request_walk(tmp.path(), false, VolumeKind::default());
    assert!(pipeline.wait_idle(LONG));
    std::thread::sleep(Duration::from_millis(120));
    pipeline.request_walk(tmp.path(), false, VolumeKind::default());
    assert!(pipeline.wait_idle(LONG));
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.scanned, m.cache_hits), (4, 0));
}

#[test]
fn volume_arrival_walks_the_volume() {
    let tmp = common::tempdir();
    fs::create_dir_all(tmp.path().join("a").join("b")).unwrap();
    fs::write(tmp.path().join("autorun.inf"), b"filler").unwrap();
    fs::write(
        tmp.path().join("a").join("b").join("payload.exe"),
        b"filler",
    )
    .unwrap();
    let target = RecordingTarget::new();
    let observer = RecordingObserver::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .observer(observer.clone())
        .start()
        .unwrap();
    let mut e = event(tmp.path(), ChangeReason::VolumeArrived);
    e.volume.removable = true;
    pipeline.sender().send(e).unwrap();
    assert!(wait_until(LONG, || pipeline.wait_idle(LONG) && target.count() == 2));
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.volume_arrivals, m.rescans, m.walks_completed), (1, 1, 1));
    for job in target.jobs.lock().unwrap().iter() {
        assert_eq!(job.reason, JobReason::VolumeWalk);
        assert!(job.volume.removable);
        assert!(job.priority >= Priority(Priority::VOLUME_BONUS));
    }
    assert_eq!(
        observer.notices(),
        [Notice::RescanScheduled {
            path: tmp.path().to_path_buf(),
            recursive: true,
            cause: RescanCause::VolumeArrived,
        }]
    );
}

#[test]
fn walk_limits_are_reported() {
    let tmp = common::tempdir();
    make_files(tmp.path(), 20, "dat");
    let target = RecordingTarget::new();
    let observer = RecordingObserver::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            max_walk_entries: 5,
            ..fast()
        })
        .observer(observer.clone())
        .start()
        .unwrap();
    pipeline.request_walk(tmp.path(), true, VolumeKind::default());
    assert!(pipeline.wait_idle(LONG));
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.walks_truncated, m.scanned), (1, 5));
    assert!(
        observer
            .notices()
            .iter()
            .any(|n| matches!(n, Notice::WalkTruncated { .. }))
    );
}

#[test]
fn rate_limit_caps_scans_per_second() {
    let tmp = common::tempdir();
    let files = make_files(tmp.path(), 10, "dat");
    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            max_jobs_per_sec: NonZeroU32::new(20),
            rate_burst: NonZeroU32::new(1),
            workers: 4,
            ..fast()
        })
        .start()
        .unwrap();
    let start = Instant::now();
    let tx = pipeline.sender();
    for f in &files {
        tx.send(event(f, ChangeReason::Closed)).unwrap();
    }
    assert!(wait_until(LONG, || target.count() == 10));
    // 1 burst token + 9 tokens at 50 ms each.
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(400),
        "too fast: {elapsed:?}"
    );
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert!(m.rate_limited >= 1);
    assert_eq!(m.scanned, 10);
}

#[test]
fn concurrency_is_capped_by_workers() {
    let tmp = common::tempdir();
    let files = make_files(tmp.path(), 12, "dat");
    let target = RecordingTarget::slow(Duration::from_millis(15));
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            workers: 2,
            ..fast()
        })
        .start()
        .unwrap();
    let tx = pipeline.sender();
    for f in &files {
        tx.send(event(f, ChangeReason::Closed)).unwrap();
    }
    assert!(wait_until(LONG, || target.count() == 12));
    pipeline.shutdown(DrainPolicy::Abandon);
    let max = target.max_running.load(Ordering::SeqCst);
    assert!((1..=2).contains(&max), "max concurrent scans: {max}");
}

#[test]
fn failing_sensor_and_panicking_target_are_isolated_and_reported() {
    let tmp = common::tempdir();
    let bad = tmp.path().join("panic-me.bin");
    let good = tmp.path().join("fine.bin");
    fs::write(&bad, b"filler").unwrap();
    fs::write(&good, b"filler").unwrap();
    let target = RecordingTarget::new();
    let observer = RecordingObserver::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            workers: 1,
            ..fast()
        })
        .observer(observer.clone())
        .sensor(Box::new(FnSensor(|_tx, _stop| {
            Err(SensorError::new("journal unavailable"))
        })))
        .sensor(Box::new(FnSensor(
            |_tx, _stop| -> Result<(), SensorError> { panic!("sensor panic (test)") },
        )))
        .start()
        .unwrap();
    let tx = pipeline.sender();
    tx.send(event(&bad, ChangeReason::Closed)).unwrap();
    assert!(wait_until(LONG, || pipeline.metrics().scan_panics == 1));
    // The single worker survived the panic.
    tx.send(event(&good, ChangeReason::Closed)).unwrap();
    assert!(wait_until(LONG, || target.scans_of(&good) == 1));
    assert!(wait_until(LONG, || pipeline.metrics().sensor_errors == 2));
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    assert_eq!((m.scan_panics, m.sensor_errors), (1, 2));
    let notices = observer.notices();
    assert!(notices.contains(&Notice::ScanPanicked { path: bad }));
    assert!(notices.contains(&Notice::SensorFailed {
        message: "journal unavailable".into()
    }));
    assert!(notices.contains(&Notice::SensorFailed {
        message: "sensor panicked".into()
    }));
}

#[test]
fn shutdown_finish_drains_the_backlog() {
    let tmp = common::tempdir();
    let files = make_files(tmp.path(), 40, "dat");
    let target = RecordingTarget::slow(Duration::from_millis(2));
    let pipeline = Pipeline::builder(target.clone())
        .config(PipelineConfig {
            // Far longer than the test: only the drain can promote these files.
            quiet_period: Duration::from_secs(600),
            max_debounce: Duration::from_secs(600),
            ..fast()
        })
        .start()
        .unwrap();
    let tx = pipeline.sender();
    for f in &files {
        tx.send(event(f, ChangeReason::Modified)).unwrap();
    }
    assert_eq!(pipeline.metrics().pending_len, 40);
    let token = pipeline.stop_token();
    let m = pipeline.shutdown(DrainPolicy::Finish { timeout: LONG });
    assert!(token.is_stopped());
    assert_eq!(
        (m.scanned, m.abandoned, m.queue_len, m.pending_len),
        (40, 0, 0, 0)
    );
    assert_eq!(target.count(), 40);
    // The pipeline is closed for new events, and says so.
    assert!(tx.send(event(&files[0], ChangeReason::Closed)).is_err());
}

#[test]
fn shutdown_abandon_and_drain_timeout_count_what_was_not_scanned() {
    for policy in [
        DrainPolicy::Abandon,
        DrainPolicy::Finish {
            timeout: Duration::from_millis(30),
        },
    ] {
        let tmp = common::tempdir();
        let files = make_files(tmp.path(), 200, "dat");
        let target = RecordingTarget::slow(Duration::from_millis(5));
        let pipeline = Pipeline::builder(target.clone())
            .config(PipelineConfig {
                workers: 1,
                ..fast()
            })
            .start()
            .unwrap();
        let tx = pipeline.sender();
        for f in &files {
            tx.send(event(f, ChangeReason::Closed)).unwrap();
        }
        let start = Instant::now();
        let m = pipeline.shutdown(policy);
        // In-flight scans finish, nothing new starts: the stop is prompt.
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(m.abandoned > 0, "{policy:?}: {m:?}");
        assert_eq!(m.scanned + m.abandoned, 200, "{policy:?}: {m:?}");
        assert_eq!(m.scanned, target.count() as u64);
    }
}

#[test]
fn dropping_the_pipeline_stops_all_threads() {
    let target = RecordingTarget::new();
    let stopped = {
        let pipeline = Pipeline::builder(target)
            .sensor(Box::new(SyntheticSensor::new(Vec::new())))
            .start()
            .unwrap();
        pipeline.stop_token()
    };
    assert!(stopped.is_stopped());
}

#[test]
fn metrics_serialize_for_reports() {
    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target).config(fast()).start().unwrap();
    let m = pipeline.shutdown(DrainPolicy::Abandon);
    let json = serde_json::to_value(&m).unwrap();
    for key in [
        "events",
        "coalesced",
        "scanned",
        "cache_hits",
        "dropped",
        "evicted",
        "rescans",
        "queue_high_water",
        "abandoned",
    ] {
        assert!(json.get(key).is_some(), "missing {key}");
    }
    assert_eq!(serde_json::from_value::<av_rt::Metrics>(json).unwrap(), m);
}

/// T-68 (Windows): names that only a verbatim path can express (`evil.exe.`, `name `) are walked
/// and reported with paths that open exactly those files, never their dot-less neighbour —
/// whether the walk root or the event path is spelled the ordinary way.
#[cfg(windows)]
#[test]
fn names_ending_in_a_dot_or_space_are_walked_and_opened_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    let base = av_rt::normalize_path(tmp.path());
    assert!(base.as_os_str().to_string_lossy().starts_with(r"\\?\"));
    let mut expected = vec![
        (base.join("evil.exe"), "plain"),
        (base.join("evil.exe."), "dot"),
        (base.join("name "), "space"),
    ];
    for (path, content) in &expected {
        fs::write(path, content).unwrap();
    }
    let target = RecordingTarget::new();
    let pipeline = Pipeline::builder(target.clone())
        .config(fast())
        .start()
        .unwrap();
    // The walk root as a user configures it (ordinary spelling).
    pipeline.request_walk(tmp.path(), true, VolumeKind::default());
    assert!(wait_until(LONG, || pipeline.wait_idle(LONG) && target.count() == 3));
    // An event whose ordinary absolute path ends in the exact listed name.
    let late = base.join("late.txt.");
    fs::write(&late, "late").unwrap();
    expected.push((late, "late"));
    pipeline
        .sender()
        .send(event(&tmp.path().join("late.txt."), ChangeReason::Created))
        .unwrap();
    assert!(wait_until(LONG, || pipeline.wait_idle(LONG) && target.count() == 4));
    pipeline.shutdown(DrainPolicy::Abandon);

    let mut seen: Vec<(std::ffi::OsString, String)> = target
        .paths()
        .into_iter()
        .map(|p| {
            let content = fs::read_to_string(&p).unwrap();
            (p.into_os_string(), content)
        })
        .collect();
    seen.sort();
    let mut want: Vec<(std::ffi::OsString, String)> = expected
        .into_iter()
        .map(|(p, c)| (p.into_os_string(), c.to_string()))
        .collect();
    want.sort();
    // Exact spelling (`OsString`, not a component-wise `Path` comparison) and exact content.
    assert_eq!(seen, want);
    fs::remove_dir_all(&base).unwrap();
}

/// Phase 9.5 WP 1: a pipeline is armed once every started sensor said so; a sensor that never
/// does keeps it not armed, and an embedder's sender cannot arm anything.
#[test]
fn readiness_counts_armed_sensors() {
    let armed_one = Pipeline::builder(RecordingTarget::new())
        .sensor(Box::new(SyntheticSensor::new(Vec::new())))
        .start()
        .unwrap();
    let r = armed_one.readiness();
    assert!(wait_until(LONG, || r.all_armed()));
    assert_eq!(r.counts(), (1, 1));
    armed_one.shutdown(DrainPolicy::Abandon);

    let silent = Pipeline::builder(RecordingTarget::new())
        .sensor(Box::new(FnSensor(|_tx, stop: av_rt::StopToken| {
            stop.wait(Duration::from_secs(30));
            Ok(())
        })))
        .start()
        .unwrap();
    silent.sender().armed();
    std::thread::sleep(Duration::from_millis(100));
    let r = silent.readiness();
    assert_eq!(r.counts(), (0, 1));
    assert!(!r.all_armed());
    silent.shutdown(DrainPolicy::Abandon);
}
