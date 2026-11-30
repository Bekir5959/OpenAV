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
use std::time::Duration;

use av_service::Config;
use av_service::host;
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
    let running = host::run(&core);
    wait_until(Duration::from_secs(30), "real-time start", || {
        records(&core).iter().any(|r| r.kind == "realtime.started")
    });
    let eicar = watched.join("eicar.com");
    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    wait_until(Duration::from_secs(60), "the detection record", || {
        detection_for(&records(&core), &eicar).is_some()
    });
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
    assert!(rt.scanned >= 1 && rt.detections == 1, "{rt:?}");

    // A clean file is scanned but not recorded.
    let clean = watched.join("notes.txt");
    std::fs::write(&clean, b"nothing to see").unwrap();
    wait_until(Duration::from_secs(60), "the clean scan", || {
        core.status().realtime.unwrap().scanned >= 2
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
    let running = host::run(&core);
    wait_until(Duration::from_secs(30), "real-time start", || {
        records(&core).iter().any(|r| r.kind == "realtime.started")
    });
    let marker = "openav-realtime-update-marker";
    let file = watched.join("doc.txt");
    std::fs::write(&file, format!("before the update: {marker}")).unwrap();
    wait_until(Duration::from_secs(60), "the first scan", || {
        core.status().realtime.unwrap().scanned >= 1
    });
    assert!(detection_for(&records(&core), &file).is_none());

    let rule = test_rule(marker);
    core.apply_update(&inst.update("u1", 1, &[(ArtefactKind::Yara, "rt.yar", &rule)]))
        .unwrap();
    std::fs::write(&file, format!("after the update: {marker}")).unwrap();
    wait_until(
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
