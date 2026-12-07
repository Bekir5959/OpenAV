// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Real-time protection in the service (Phase 9 WP I): EICAR written into a watched directory
//! is scanned by the sandboxed worker, quarantined by the default policy and logged; a rule
//! delivered by a signed update reaches the real-time path; the service never scans its own
//! data directory.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use av_service::host;
use av_service::{Config, ServiceCore};
use av_tlog::Record;
use av_update::ArtefactKind;
use common::{Install, records, test_rule, wait_until};

fn configure(inst: &Install, roots: &[&Path]) {
    let mut c = Config::default();
    c.realtime.roots = roots.iter().map(|r| r.to_path_buf()).collect();
    c.realtime.workers = 1;
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        c.render().unwrap(),
    )
    .unwrap();
}

/// The detection record of `path` (the sensor may report another spelling of the same path,
/// e.g. the verbatim form on Windows: compare the last two components).
fn detection_for(recs: &[Record], path: &Path) -> Option<Record> {
    let tail = |p: &Path| {
        (
            p.file_name().map(|n| n.to_os_string()),
            p.parent()
                .and_then(Path::file_name)
                .map(|n| n.to_os_string()),
        )
    };
    recs.iter()
        .find(|r| {
            r.kind == "detection.file"
                && r.fields
                    .get("path")
                    .is_some_and(|p| tail(Path::new(p)) == tail(path))
        })
        .cloned()
}

fn scanned(core: &ServiceCore) -> u64 {
    core.status().realtime.map_or(0, |r| r.scanned)
}

/// The real-time, worker and other warning/alarm records so far, for a timeout message.
fn realtime_records(core: &ServiceCore) -> String {
    records(core)
        .iter()
        .filter(|r| {
            r.kind.starts_with("realtime.")
                || r.kind.starts_with("detection.")
                || r.kind.starts_with("worker.")
                || r.kind.starts_with("definitions.")
                || r.severity >= av_tlog::Severity::Warning
        })
        .map(|r| format!("{} {} {:?}\n", r.kind, r.detail, r.fields))
        .collect()
}

/// Waits until `f` holds; the timeout message lists the real-time records.
fn wait_rt(core: &ServiceCore, timeout: Duration, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; real-time records:\n{}",
            realtime_records(core)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Starts the service's loops and waits until real-time protection is armed: the directory
/// readers start on their own threads (on Windows `ReadDirectoryChangesW` is issued after the
/// pipeline reports its start), so a probe file is rewritten in `dir` until a scan arrives.
/// Returns the running loops and the scan count after the probe.
fn start_armed(core: &ServiceCore, dir: &Path) -> (host::Running, u64) {
    let running = host::run(core);
    wait_rt(core, Duration::from_secs(30), "real-time start", || {
        records(core).iter().any(|r| r.kind == "realtime.started")
    });
    // "Started" is written once every sensor is armed (audit M-42, Phase 9.5 WP 1).
    let started = records(core)
        .into_iter()
        .find(|r| r.kind == "realtime.started")
        .unwrap();
    assert_ne!(started.fields["sensors"], "0", "{started:?}");
    let status = core.status();
    let rt = status
        .components
        .iter()
        .find(|c| c.name == "realtime")
        .expect("the realtime component");
    assert_eq!(rt.state, "running", "{rt:?}");
    let probe = dir.join("armed-probe.txt");
    let mut n = 0u32;
    let mut next_write = Instant::now();
    wait_rt(core, Duration::from_secs(60), "the probe scan", || {
        if Instant::now() >= next_write {
            n += 1;
            std::fs::write(&probe, format!("probe {n}")).unwrap();
            next_write = Instant::now() + Duration::from_secs(1);
        }
        scanned(core) >= 1
    });
    // Let the last probe write settle (debounce) so it is not counted later.
    std::thread::sleep(Duration::from_secs(2));
    (running, scanned(core))
}

#[test]
fn eicar_in_a_watched_directory_is_quarantined_and_logged() {
    let inst = Install::new();
    // The root contains the service's own data directory: the event log is written there all
    // the time and must not be scanned (no feedback loop, no records about it).
    let root = inst.tmp.path().to_path_buf();
    let watched = root.join("watched");
    std::fs::create_dir(&watched).unwrap();
    configure(&inst, &[&root]);
    let core = inst.start();
    let (running, base) = start_armed(&core, &watched);
    let eicar = watched.join("eicar.com");
    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    wait_rt(
        &core,
        Duration::from_secs(60),
        "the detection record",
        || detection_for(&records(&core), &eicar).is_some(),
    );
    let r = detection_for(&records(&core), &eicar).unwrap();
    assert_eq!(r.fields["verdict"], "malicious");
    assert_eq!(r.fields["response_planned"], "quarantine");
    assert!(
        r.fields["response_taken"].starts_with("quarantine ")
            && !r.fields["response_taken"].contains("failed"),
        "{r:?}"
    );
    wait_until(Duration::from_secs(10), "the original to be gone", || {
        !eicar.exists()
    });
    let status = core.status();
    let rt = status.realtime.expect("real-time status");
    assert!(rt.scanned > base && rt.detections == 1, "{rt:?}");
    let after_eicar = rt.scanned;

    // A clean file is scanned but not recorded.
    let clean = watched.join("notes.txt");
    std::fs::write(&clean, b"nothing to see").unwrap();
    wait_rt(&core, Duration::from_secs(60), "the clean scan", || {
        scanned(&core) > after_eicar
    });
    running.stop();
    let recs = records(&core);
    assert!(recs.iter().all(|r| {
        r.fields
            .get("path")
            .is_none_or(|p| !p.contains(&*inst.data.display().to_string()))
    }));
    assert!(detection_for(&recs, &clean).is_none());
    assert!(recs.iter().any(|r| r.kind == "realtime.stopped"));
}

#[test]
fn a_rule_from_a_signed_update_reaches_the_realtime_path() {
    let inst = Install::new();
    let watched = inst.tmp.path().join("watched");
    std::fs::create_dir(&watched).unwrap();
    configure(&inst, &[&watched]);
    let core = inst.start();
    let (running, base) = start_armed(&core, &watched);
    let marker = "openav-realtime-update-marker";
    let file = watched.join("doc.txt");
    std::fs::write(&file, format!("before the update: {marker}")).unwrap();
    wait_rt(&core, Duration::from_secs(60), "the first scan", || {
        scanned(&core) > base
    });
    assert!(detection_for(&records(&core), &file).is_none());

    let rule = test_rule(marker);
    core.apply_update(&inst.update("u1", 1, &[(ArtefactKind::Yara, "rt.yar", &rule)]))
        .unwrap();
    std::fs::write(&file, format!("after the update: {marker}")).unwrap();
    wait_rt(
        &core,
        Duration::from_secs(60),
        "the detection with the new rule",
        || detection_for(&records(&core), &file).is_some(),
    );
    let r = detection_for(&records(&core), &file).unwrap();
    assert_eq!(r.fields["verdict"], "suspicious");
    assert_eq!(r.fields["response_taken"], "alert");
    assert!(r.fields["signals"].contains("OPENAV_UPDATE_TEST_RULE"));
    assert!(file.exists(), "a suspicious file is only reported");
    running.stop();
}
