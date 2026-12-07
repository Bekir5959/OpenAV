// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The memory-scanner feed (Phase 9.5 WP B) on Linux: a child process holding the EICAR test
//! string in its memory (an environment variable, assembled at run time) is made suspicious by
//! a scripted result; the service scans its memory through the `Match` worker, raises
//! `memscan.finding` and the guard's next response carries `memory_finding`. Over the budget a
//! request is skipped and counted; a failing worker makes the scan incomplete (never clean); a
//! wrong creation time is skipped.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use av_behavior::ProcessKey;
use av_core::{Signal, SignalSource};
use av_service::Config;
use av_service::config::ResponseMode;
use av_service::guard::{GuardSensor, HubMsg, SensorEnd, SensorFactory};
use av_tlog::{Record, Severity};
use common::{Install, records, wait_until};

/// A sensor that delivers nothing (the tests drive the guard through external results).
struct Idle;

impl GuardSensor for Idle {
    fn run(
        &mut self,
        _sink: &mut dyn FnMut(HubMsg) -> bool,
        stop: &AtomicBool,
    ) -> Result<SensorEnd, String> {
        while !stop.load(std::sync::atomic::Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(SensorEnd::Stopped)
    }
}

fn install(per_minute: u32) -> Install {
    let mut inst = Install::new();
    let docs = inst.tmp.path().join("docs");
    std::fs::create_dir(&docs).unwrap();
    let mut c = Config {
        response: ResponseMode::Passive,
        ..Config::default()
    };
    c.realtime.enabled = false;
    c.guard.enabled = true;
    c.guard.protect = vec![docs];
    c.guard.memory_scans_per_minute = per_minute;
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        c.render().unwrap(),
    )
    .unwrap();
    inst.guard_sensor = Some(SensorFactory(Arc::new(|_, _| {
        Box::new(Idle) as Box<dyn GuardSensor>
    })));
    inst
}

/// A child with the EICAR test string in its environment (the string is assembled now).
fn payload_child() -> Child {
    Command::new("sleep")
        .arg("60")
        .env(
            "OPENAV_TEST_PAYLOAD",
            String::from_utf8(av_testkit::eicar()).unwrap(),
        )
        .spawn()
        .unwrap()
}

fn plain_child() -> Child {
    Command::new("sleep").arg("60").spawn().unwrap()
}

fn suspicious() -> Vec<Signal> {
    vec![Signal::suspicious(
        SignalSource::Ransom,
        60,
        50,
        "RANSOM-NOTE",
        "a note (scripted)",
    )]
}

fn of(core: &av_service::ServiceCore, kind: &str) -> Vec<Record> {
    records(core)
        .into_iter()
        .filter(|r| r.kind == kind)
        .collect()
}

fn subject_text(k: ProcessKey) -> String {
    format!("{}:{}", k.pid, k.start_time)
}

/// Starts the loops and waits for the guard and the memory feed.
fn running(core: &av_service::ServiceCore) -> av_service::host::Running {
    let r = av_service::host::run(core);
    wait_until(Duration::from_secs(60), "the guard and the feed", || {
        let s = core.status();
        ["guard", "memscan"].iter().all(|n| {
            s.components
                .iter()
                .any(|c| c.name == *n && c.state == "running")
        })
    });
    r
}

#[test]
fn a_suspicious_process_with_a_payload_in_memory_is_a_finding_for_the_guard() {
    let inst = install(6);
    let core = inst.start();
    let loops = running(&core);
    let mut child = payload_child();
    let key = av_ransom::process::key_of(child.id()).unwrap();
    assert!(core.guard_external(key, suspicious(), false));
    wait_until(Duration::from_secs(120), "memscan.finding", || {
        of(&core, "memscan.finding")
            .iter()
            .any(|r| r.fields["subject"] == subject_text(key))
    });
    let finding = of(&core, "memscan.finding").pop().unwrap();
    assert_eq!(finding.severity, Severity::Alarm);
    assert!(
        finding.fields["signals"].contains("EICAR_EMBEDDED"),
        "{finding:?}"
    );
    wait_until(Duration::from_secs(30), "the finding in the guard", || {
        of(&core, "guard.external").iter().any(|r| {
            r.fields["subject"] == subject_text(key) && r.fields["memory_finding"] == "true"
        })
    });
    // The next response for the process knows about the memory finding.
    let decisive = vec![Signal::malicious(
        SignalSource::Yara,
        95,
        100,
        "TEST_DECISIVE",
        "a decisive result (scripted)",
    )];
    assert!(core.guard_external(key, decisive, false));
    wait_until(Duration::from_secs(30), "guard.response", || {
        !of(&core, "guard.response").is_empty()
    });
    let response = of(&core, "guard.response").pop().unwrap();
    assert_eq!(response.fields["memory_finding"], "true", "{response:?}");
    loops.stop();
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn requests_over_the_budget_are_skipped_and_counted() {
    let inst = install(1);
    let core = inst.start();
    let loops = running(&core);
    let (mut a, mut b) = (plain_child(), plain_child());
    let ka = av_ransom::process::key_of(a.id()).unwrap();
    let kb = av_ransom::process::key_of(b.id()).unwrap();
    assert!(core.guard_external(ka, suspicious(), false));
    wait_until(Duration::from_secs(120), "the first scan", || {
        of(&core, "memscan.clean")
            .iter()
            .any(|r| r.fields["subject"] == subject_text(ka))
    });
    assert!(core.guard_external(kb, suspicious(), false));
    wait_until(
        Duration::from_secs(30),
        "memscan.skipped with a count",
        || {
            of(&core, "memscan.skipped")
                .iter()
                .any(|r| r.severity == Severity::Warning && r.fields["count"] == "1")
        },
    );
    assert!(
        !of(&core, "memscan.clean")
            .iter()
            .any(|r| r.fields["subject"] == subject_text(kb)),
        "the second process was not scanned"
    );
    loops.stop();
    for c in [&mut a, &mut b] {
        c.kill().unwrap();
        c.wait().unwrap();
    }
}

#[test]
fn a_failing_worker_makes_the_scan_incomplete_never_clean() {
    let inst = install(6);
    // The worker program is replaced by one that exits at once.
    std::fs::write(&inst.worker, "#!/bin/sh\nexit 3\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&inst.worker, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let core = av_service::ServiceCore::start(inst.options()).unwrap();
    let loops = running(&core);
    let mut child = payload_child();
    let key = av_ransom::process::key_of(child.id()).unwrap();
    assert!(core.guard_external(key, suspicious(), false));
    wait_until(Duration::from_secs(120), "memscan.incomplete", || {
        of(&core, "memscan.incomplete")
            .iter()
            .any(|r| r.fields["subject"] == subject_text(key))
    });
    let incomplete = of(&core, "memscan.incomplete").pop().unwrap();
    assert_eq!(incomplete.severity, Severity::Warning);
    assert!(
        incomplete.detail.contains("memory worker"),
        "{incomplete:?}"
    );
    let recs = records(&core);
    assert!(
        !recs
            .iter()
            .any(|r| r.kind == "memscan.clean" && r.fields["subject"] == subject_text(key)),
        "an incomplete scan is never reported clean"
    );
    loops.stop();
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_wrong_creation_time_is_skipped() {
    let inst = install(6);
    let core = inst.start();
    let loops = running(&core);
    let mut child = payload_child();
    let real = av_ransom::process::key_of(child.id()).unwrap();
    let wrong = ProcessKey {
        pid: real.pid,
        start_time: real.start_time + 1,
    };
    assert!(core.guard_external(wrong, suspicious(), false));
    wait_until(Duration::from_secs(60), "memscan.skipped", || {
        of(&core, "memscan.skipped")
            .iter()
            .any(|r| r.fields.get("subject") == Some(&subject_text(wrong)))
    });
    let skipped = of(&core, "memscan.skipped")
        .into_iter()
        .find(|r| r.fields.get("subject") == Some(&subject_text(wrong)))
        .unwrap();
    assert!(skipped.detail.contains("another instance"), "{skipped:?}");
    assert!(of(&core, "memscan.finding").is_empty(), "nothing was read");
    loops.stop();
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Phase 12 WP F2 (D-319): the app asks for a memory scan of one process; the same feed scans
/// it and records the finding, and the request itself is recorded with the client.
#[test]
fn an_app_request_scans_one_process_memory() {
    use av_ipc::policy::{ClientIdentity, ClientRole, authorize};
    use av_ipc::{PeerInfo, Request, Response};
    let inst = install(6);
    let core = inst.start();
    let loops = running(&core);
    let mut child = payload_child();
    let key = av_ransom::process::key_of(child.id()).unwrap();
    let agent = ClientIdentity {
        peer: PeerInfo {
            pid: std::process::id(),
            image: std::env::current_exe().unwrap(),
            user: "test".into(),
            admin: false,
            session: None,
        },
        role: ClientRole::Agent,
    };
    let r = Request::ScanMemory { pid: child.id() };
    authorize(&r, &agent).unwrap();
    match core.handle(r, &agent) {
        Response::Done { message } => assert!(message.contains("queued"), "{message}"),
        other => panic!("{other:?}"),
    }
    wait_until(Duration::from_secs(120), "memscan.finding", || {
        of(&core, "memscan.finding")
            .iter()
            .any(|r| r.fields["subject"] == subject_text(key))
    });
    let asked = of(&core, "memscan.requested").pop().unwrap();
    assert_eq!(asked.fields["subject"], child.id().to_string());
    assert_eq!(asked.fields["user"], "test");
    // A process that does not exist is refused with the reason.
    match core.handle(Request::ScanMemory { pid: u32::MAX - 1 }, &agent) {
        Response::Error { code, .. } => assert_eq!(code, "failed"),
        other => panic!("{other:?}"),
    }
    loops.stop();
    child.kill().unwrap();
    child.wait().unwrap();
}
