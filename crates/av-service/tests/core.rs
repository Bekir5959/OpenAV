// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The service core in console mode (Phase 9 WP E): start and restart, IPC verbs, signed
//! updates through the sandboxed worker, fallback to the last known good set.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::time::Duration;

use av_ipc::{Request, Response};
use av_service::host;
use av_tlog::Severity;
use av_update::ArtefactKind;
use common::{Install, alarms_of, call, records, test_rule};

#[test]
fn start_records_and_a_restart_continues_the_intact_log() {
    let inst = Install::new();
    let core = inst.start();
    let kinds: Vec<String> = records(&core).into_iter().map(|r| r.kind).collect();
    assert!(kinds.iter().any(|k| k == "service.starting"), "{kinds:?}");
    assert!(kinds.iter().any(|k| k == "service.started"), "{kinds:?}");
    assert!(core.layout().config_file().is_file());
    let status = core.status();
    assert_eq!(status.pid, std::process::id());
    assert_eq!(status.response_mode, "policy");
    assert!(status.log.intact);
    assert_eq!(status.definitions.active, None);
    assert_ne!(status.definitions.fingerprint, "0".repeat(64));
    let head = status.log.head_seq;
    drop(core);

    let core = inst.start();
    let recs = records(&core);
    assert!(recs.iter().all(|r| r.kind != "log.tampered"), "{recs:?}");
    assert!(core.status().log.head_seq > head);
    assert!(core.check_integrity().is_empty());
}

#[test]
fn ipc_status_ping_and_alarms() {
    let inst = Install::new();
    let core = inst.start();
    let running = host::run(&core);
    common::wait_until(Duration::from_secs(10), "the endpoint", || {
        av_ipc::call(&inst.endpoint, None, &Request::Ping).is_ok()
    });
    match call(&inst.endpoint, &Request::Status) {
        Response::Status(s) => assert_eq!(s.pid, std::process::id()),
        other => panic!("{other:?}"),
    }
    let first = match call(&inst.endpoint, &Request::Ping) {
        Response::Pong { progress, .. } => progress,
        other => panic!("{other:?}"),
    };
    // The heartbeat makes progress on its own (a ping does not count as progress).
    common::wait_until(
        Duration::from_secs(10),
        "progress",
        || matches!(call(&inst.endpoint, &Request::Ping), Response::Pong { progress, .. } if progress > first),
    );
    // The watchdog resends an alarm whose answer timed out: recorded once (D-259).
    let resent = Request::ReportAlarm {
        kind: "service.restarted".into(),
        detail: "the service (pid 1) did not answer; restarted".into(),
    };
    let watchdog = av_ipc::policy::ClientIdentity {
        peer: av_ipc::PeerInfo {
            pid: std::process::id(),
            image: std::env::current_exe().unwrap(),
            user: String::new(),
            admin: true,
            session: None,
        },
        role: av_ipc::policy::ClientRole::Watchdog,
    };
    for _ in 0..2 {
        assert!(matches!(
            core.handle(resent.clone(), &watchdog),
            Response::Done { .. }
        ));
    }
    assert_eq!(
        records(&core)
            .iter()
            .filter(|r| r.kind == "service.restarted" && r.source == "watchdog")
            .count(),
        1
    );
    // The resend can also reach the next service instance, which knows the alarm from the log
    // (D-274): still recorded once.
    running.stop();
    drop(core);
    let core = inst.start();
    let running = host::run(&core);
    common::wait_until(Duration::from_secs(10), "the endpoint", || {
        av_ipc::call(&inst.endpoint, None, &Request::Ping).is_ok()
    });
    assert!(matches!(
        core.handle(resent.clone(), &watchdog),
        Response::Done { .. }
    ));
    assert_eq!(
        records(&core)
            .iter()
            .filter(|r| r.kind == "service.restarted" && r.source == "watchdog")
            .count(),
        1
    );
    core.alarm("test.alarm", "an alarm for the alarms verb");
    match call(&inst.endpoint, &Request::Alarms { since: 0, max: 256 }) {
        Response::Alarms { records, head, gap } => {
            assert!(head > 0);
            assert!(!gap, "one segment: nothing was rotated out");
            assert!(records.iter().any(|r| r.kind == "test.alarm"));
            assert!(records.iter().all(|r| r.severity >= Severity::Warning));
        }
        other => panic!("{other:?}"),
    }
    running.stop();
    assert!(records(&core).iter().any(|r| r.kind == "service.stopped"));
}

#[test]
fn signed_update_is_applied_through_the_worker_and_bad_ones_are_rejected() {
    let inst = Install::new();
    let core = inst.start();
    let before = core.fingerprint();
    let marker = "openav-service-update-marker";
    let rule = test_rule(marker);
    let good = inst.update("u1", 1, &[(ArtefactKind::Yara, "extra.yar", &rule)]);
    core.apply_update(&good).unwrap();
    let status = core.status();
    assert_eq!(status.definitions.active, Some(1));
    assert_ne!(
        core.fingerprint(),
        before,
        "workers restarted on the new set"
    );
    assert!(
        records(&core).iter().any(|r| r.kind == "update.applied"
            && r.fields.get("counter").map(String::as_str) == Some("1"))
    );

    // Unsigned by a trusted key: refused, the active set stays.
    let stranger = av_update::release::generate_signing_key().unwrap();
    let now = av_service::core::now_unix();
    let bad = inst.update_with(
        "u2",
        2,
        now - 60,
        now + 86_400,
        &[(ArtefactKind::Yara, "extra.yar", &rule)],
        &[&stranger],
    );
    assert!(core.apply_update(&bad).is_err());
    assert_eq!(core.status().definitions.active, Some(1));
    assert!(records(&core).iter().any(|r| r.kind == "update.rejected"));

    // A validly signed set whose rule does not compile never becomes active (D-166).
    let broken = inst.update("u3", 3, &[(ArtefactKind::Yara, "bad.yar", b"rule {")]);
    let e = core.apply_update(&broken).unwrap_err();
    assert!(e.contains("do not load"), "{e}");
    assert_eq!(core.status().definitions.active, Some(1));
    assert!(core.check_integrity().is_empty());
    let _ = alarms_of(&core, "update.rejected");
}

#[test]
fn a_set_that_no_longer_loads_falls_back_to_the_last_known_good_one() {
    let inst = Install::new();
    let core = inst.start();
    let r1 = test_rule("marker-one");
    let r2 = test_rule("marker-two");
    core.apply_update(&inst.update("u1", 1, &[(ArtefactKind::Yara, "a.yar", &r1)]))
        .unwrap();
    core.apply_update(&inst.update("u2", 2, &[(ArtefactKind::Yara, "a.yar", &r2)]))
        .unwrap();
    drop(core);
    // Replace the worker by a program that cannot load set 2: here, make the active set's
    // rule fail to compile behind the store's back (the start-up check also reports it).
    let set2 = inst
        .data
        .join("definitions")
        .join("sets")
        .join("2")
        .join("a.yar");
    std::fs::write(&set2, b"rule {").unwrap();
    let core = inst.start();
    let recs = records(&core);
    assert!(
        recs.iter().any(|r| r.kind == "definitions.load_failed"),
        "{recs:?}"
    );
    assert!(recs.iter().any(|r| r.kind == "definitions.fallback"));
    assert_eq!(core.status().definitions.active, Some(1));
    assert_ne!(core.fingerprint(), [0; 32]);
}

#[test]
fn a_worker_that_failed_to_start_is_started_again_when_needed() {
    let inst = Install::new();
    let late = inst
        .install
        .join(format!("av-worker-late{}", std::env::consts::EXE_SUFFIX));
    let mut opts = inst.options();
    opts.worker_program = Some(late.clone());
    // The program is not there yet: the service starts without a worker (an alarm).
    let core = av_service::ServiceCore::start(opts).unwrap();
    assert_eq!(core.fingerprint(), [0; 32]);
    assert!(!alarms_of(&core, "worker.unavailable").is_empty());
    // Once it can start, the next scan starts it instead of failing forever. A hard link, not a
    // copy: a child forked by a parallel test could still hold the copy's write handle when the
    // program starts (`ETXTBSY`, "Text file busy" on Linux).
    std::fs::hard_link(&inst.worker, &late).unwrap();
    let file = inst.tmp.path().join("eicar.com");
    std::fs::write(&file, av_testkit::eicar()).unwrap();
    let report = core.scan_file(&file).unwrap();
    assert_eq!(report.verdict, av_core::Verdict::Malicious);
    assert_ne!(core.fingerprint(), [0; 32]);
    assert!(records(&core).iter().any(|r| r.kind == "worker.restarted"));
}

/// The judge path (Phase 9.5 WP 0): a scan of bytes in memory gives the worker's verdict and
/// leaves no trace: no record, no alarm, no file, no quarantine.
#[test]
fn scan_bytes_judges_without_side_effects() {
    let inst = Install::new();
    let core = inst.start();
    let before = core.status();
    let report = core.scan_bytes("eicar.com", &av_testkit::eicar()).unwrap();
    assert_eq!(report.verdict, av_core::Verdict::Malicious);
    let clean = core.scan_bytes("plain.txt", b"just some text").unwrap();
    assert_eq!(clean.verdict, av_core::Verdict::Clean);
    let after = core.status();
    assert_eq!(after.log.head_seq, before.log.head_seq);
    assert_eq!(after.alarms, before.alarms);
    let entries = std::fs::read_dir(core.layout().quarantine_dir())
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(entries, 0, "nothing was quarantined");
}

/// Phase 9.5 WP 1: a supervised component that stops making progress stops the heartbeat's,
/// shows degraded and raises an alarm; once it progresses again, so does the heartbeat.
#[test]
fn a_stalled_component_stops_the_heartbeat_and_shows_degraded() {
    let inst = Install::new();
    let core = inst.start();
    let c = core
        .components()
        .register("test-stall", Some(Duration::from_millis(200)));
    c.set(av_service::components::State::Running);
    let p0 = core.progress();
    core.heartbeat();
    assert_eq!(core.progress(), p0 + 1);
    std::thread::sleep(Duration::from_millis(300));
    core.heartbeat();
    core.heartbeat();
    assert_eq!(
        core.progress(),
        p0 + 1,
        "no progress while the component stalls"
    );
    let status = core.status();
    let comp = status
        .components
        .iter()
        .find(|c| c.name == "test-stall")
        .unwrap();
    assert_eq!(comp.state, "degraded");
    assert_eq!(alarms_of(&core, "component.stalled").len(), 1);
    c.progress();
    core.heartbeat();
    assert_eq!(core.progress(), p0 + 2);
    let status = core.status();
    let comp = status
        .components
        .iter()
        .find(|c| c.name == "test-stall")
        .unwrap();
    assert_eq!(comp.state, "running");
    assert!(status.components.iter().any(|c| c.name == "monitor"));
}

/// Phase 9.5 WP 1: a component that panics or fails is restarted with a doubling back-off and
/// a `component.restarted` record each time; a clean return ends it.
#[test]
fn a_failing_component_is_restarted_with_back_off() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let inst = Install::new();
    let core = inst.start();
    let runs = std::sync::Arc::new(AtomicU32::new(0));
    let counted = std::sync::Arc::clone(&runs);
    let started = std::time::Instant::now();
    let t = core
        .supervise("test-crash", None, move |_core, component| {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            component.set(av_service::components::State::Running);
            match n {
                0 => panic!("first run panics"),
                1 => Err("second run fails".to_owned()),
                _ => Ok(()),
            }
        })
        .unwrap();
    t.join().unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 3);
    // Back-off: 1 s after the panic, 2 s after the failure.
    assert!(started.elapsed() >= Duration::from_secs(3));
    let restarted: Vec<_> = records(&core)
        .into_iter()
        .filter(|r| r.kind == "component.restarted")
        .collect();
    assert_eq!(restarted.len(), 2, "{restarted:?}");
    assert!(restarted[0].detail.contains("first run panics"));
    assert_eq!(restarted[0].fields["backoff_secs"], "1");
    assert!(restarted[1].detail.contains("second run fails"));
    assert_eq!(restarted[1].fields["backoff_secs"], "2");
    let status = core.status();
    let comp = status
        .components
        .iter()
        .find(|c| c.name == "test-crash")
        .unwrap();
    assert_eq!((comp.state.as_str(), comp.restarts), ("disabled", 2));
}

fn admin_cli() -> av_ipc::policy::ClientIdentity {
    av_ipc::policy::ClientIdentity {
        peer: av_ipc::PeerInfo {
            pid: std::process::id(),
            image: std::env::current_exe().unwrap(),
            user: "test".into(),
            admin: true,
            session: None,
        },
        role: av_ipc::policy::ClientRole::Cli,
    }
}

/// Phase 9.5 WP D: `set_config` validates, writes, re-baselines the configuration item (no
/// tamper.config for the authorised change, while a manual edit still raises it), records
/// `config.changed` and restarts the affected component with the new values.
#[test]
fn set_config_applies_and_restarts_the_component_without_a_tamper_alarm() {
    let inst = Install::new();
    let core = inst.start();
    let running = host::run(&core);
    let state_of = |core: &av_service::ServiceCore, name: &str| {
        core.status()
            .components
            .into_iter()
            .find(|c| c.name == name)
            .map(|c| c.state)
    };
    common::wait_until(Duration::from_secs(30), "the guard component", || {
        state_of(&core, "guard").as_deref() == Some("disabled")
    });
    let bad = core.handle(
        Request::SetConfig {
            text: "monitor_interval_secs = 0\n".into(),
        },
        &admin_cli(),
    );
    assert!(
        matches!(bad, Response::Error { ref code, .. } if code == "invalid"),
        "{bad:?}"
    );
    assert!(records(&core).iter().all(|r| r.kind != "config.changed"));
    let docs = inst.tmp.path().join("docs");
    std::fs::create_dir(&docs).unwrap();
    let mut c = (*core.config()).clone();
    c.guard.enabled = true;
    c.guard.protect = vec![docs];
    let text = c.render().unwrap();
    let ok = core.handle(Request::SetConfig { text: text.clone() }, &admin_cli());
    assert!(matches!(ok, Response::Done { .. }), "{ok:?}");
    assert!(core.config().guard.enabled);
    assert_eq!(
        std::fs::read_to_string(core.layout().config_file()).unwrap(),
        text
    );
    common::wait_until(Duration::from_secs(60), "the guard to run", || {
        state_of(&core, "guard").as_deref() == Some("running")
    });
    let recs = records(&core);
    let changed = recs.iter().find(|r| r.kind == "config.changed").unwrap();
    assert_eq!(changed.fields["user"], "test");
    assert!(
        recs.iter()
            .any(|r| r.kind == "component.reconfigured" && r.fields["component"] == "guard"),
        "{recs:?}"
    );
    assert!(
        core.check_integrity()
            .iter()
            .all(|f| !f.starts_with("tamper.config")),
        "an authorised change is no tampering"
    );
    // A manual edit is still tampering.
    let mut edited = text;
    edited.push_str("# edited by hand\n");
    std::fs::write(core.layout().config_file(), edited).unwrap();
    assert!(
        core.check_integrity()
            .iter()
            .any(|f| f.starts_with("tamper.config")),
        "a manual edit raises tamper.config"
    );
    running.stop();
}

/// Phase 9.5 WP D: `set_config` is for administrators of the CLI only.
#[test]
fn set_config_is_refused_to_others() {
    use av_ipc::policy::{ClientRole, authorize};
    let request = Request::SetConfig {
        text: "response = \"passive\"\n".into(),
    };
    let mut client = admin_cli();
    assert!(authorize(&request, &client).is_ok());
    client.peer.admin = false;
    assert!(authorize(&request, &client).is_err());
    client.peer.admin = true;
    for role in [ClientRole::Agent, ClientRole::Watchdog] {
        client.role = role;
        assert!(authorize(&request, &client).is_err(), "{role:?}");
    }
}

/// Phase 9.5 WP D (audit M-10 of 8–11): records sealed into an older segment since the last poll
/// are announced as a gap instead of being skipped silently.
#[test]
fn alarms_announce_records_sealed_by_a_rotation() {
    let inst = Install::new();
    let core = inst.start();
    let since = core.status().log.head_seq;
    for i in 0..3 {
        core.alarm("test.before_rotation", &format!("alarm {i}"));
    }
    // An edit of the log seals it; a new segment starts.
    let log = core.layout().log_dir().join(av_tlog::LOG_FILE);
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("alarm 1", "alarm X", 1)).unwrap();
    assert!(
        core.check_integrity()
            .iter()
            .any(|f| f.starts_with("tamper.log: "))
    );
    match core.handle(Request::Alarms { since, max: 256 }, &admin_cli()) {
        Response::Alarms { records, gap, .. } => {
            assert!(gap, "the three alarms are in the sealed segment");
            assert!(records.iter().all(|r| r.kind != "test.before_rotation"));
        }
        other => panic!("{other:?}"),
    }
    // A client that is up to date sees no gap.
    let head = core.status().log.head_seq;
    match core.handle(
        Request::Alarms {
            since: head,
            max: 256,
        },
        &admin_cli(),
    ) {
        Response::Alarms { gap, .. } => assert!(!gap),
        other => panic!("{other:?}"),
    }
}
