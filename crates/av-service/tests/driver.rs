// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The driver dispatcher in the service (Phase 9.5 WP C) against a `MockPort`: EICAR is
//! answered `Block` (enforce: the driver denies it; audit: the driver only records), with a
//! record either way; a file that is not the one the driver named is allowed with a warning;
//! the service's own worker is allowed at once; 100 requests against a fresh pool are all
//! answered in time; a reconnect registers the protected pids again; a process that joins the
//! protected set while the port stays connected is registered too (audit A-6); a decided file
//! is answered from the shared verdict cache.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use av_driver_client::Port;
use av_driver_client::mock::MockPort;
use av_driver_proto::{Control, ExecFlags, ExecRequest, Mode, Verdict as Wire, WidePath};
use av_service::Config;
use av_service::driver::PortFactory;
use av_tlog::Severity;
use common::{Install, records, wait_until};

/// Hands out the given ports one by one (the last one again when they run out).
fn factory(ports: Vec<Arc<MockPort>>) -> PortFactory {
    let ports = Arc::new(Mutex::new(ports));
    PortFactory(Arc::new(move || {
        let mut p = ports.lock().unwrap();
        let port = if p.len() > 1 {
            p.remove(0)
        } else {
            Arc::clone(&p[0])
        };
        Ok(port as Arc<dyn Port>)
    }))
}

fn install(enforce: bool, workers: usize, ports: Vec<Arc<MockPort>>) -> Install {
    let mut inst = Install::new();
    let mut c = Config::default();
    c.realtime.enabled = false;
    c.driver.enabled = true;
    c.driver.enforce = enforce;
    c.driver.workers = workers;
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        c.render().unwrap(),
    )
    .unwrap();
    inst.driver_port = Some(factory(ports));
    inst
}

fn identity_of(path: &Path) -> (u64, [u8; 16]) {
    std::fs::File::open(path)
        .and_then(|f| av_fs::file_id(&f))
        .map_or((0, [0; 16]), av_fs::FileId::to_file_id_info)
}

fn request(port: &MockPort, id: u64, pid: u64, path: &Path, identity: (u64, [u8; 16])) {
    let units: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
    port.push_exec_request(&ExecRequest {
        request_id: id,
        pid,
        process_create_time: 1,
        volume_serial: identity.0,
        file_id: identity.1,
        flags: ExecFlags::IMAGE,
        path: WidePath::Units(&units),
    })
    .unwrap();
}

fn verdict_of(port: &MockPort, id: u64) -> Option<(Wire, bool)> {
    port.replies()
        .into_iter()
        .find(|r| r.verdict.request_id == id)
        .map(|r| (r.verdict.verdict, r.in_time))
}

/// Starts the loops and waits for the dispatcher to connect.
fn connected(core: &av_service::ServiceCore, port: &MockPort) -> av_service::host::Running {
    let running = av_service::host::run(core);
    wait_until(
        Duration::from_secs(120),
        "the dispatcher to connect",
        || {
            port.controls()
                .iter()
                .any(|c| matches!(c, Control::SetMode(_)))
                && core.status().driver.is_some_and(|d| d.connected)
        },
    );
    running
}

fn eicar_case(enforce: bool) {
    let port = Arc::new(MockPort::new());
    let inst = install(enforce, 2, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let want = if enforce { Mode::Enforce } else { Mode::Audit };
    assert!(port.controls().contains(&Control::SetMode(want)));
    assert!(
        port.controls()
            .contains(&Control::ProtectPid(u64::from(std::process::id()))),
        "the service protects itself"
    );
    let file = inst.tmp.path().join("eicar.com");
    std::fs::write(&file, av_testkit::eicar()).unwrap();
    request(&port, 1, 4321, &file, identity_of(&file));
    wait_until(Duration::from_secs(30), "the verdict", || {
        verdict_of(&port, 1).is_some()
    });
    assert_eq!(verdict_of(&port, 1), Some((Wire::Block, true)));
    wait_until(Duration::from_secs(30), "the detection record", || {
        records(&core).iter().any(|r| r.kind == "driver.detection")
    });
    let rec = records(&core)
        .into_iter()
        .find(|r| r.kind == "driver.detection")
        .unwrap();
    assert_eq!(rec.severity, Severity::Alarm);
    assert_eq!(rec.fields["verdict"], "malicious");
    assert_eq!(rec.fields["blocked"], enforce.to_string(), "{rec:?}");
    running.stop();
}

#[test]
fn eicar_is_blocked_in_enforce_mode_with_a_record() {
    eicar_case(true);
}

#[test]
fn eicar_is_only_recorded_in_audit_mode() {
    eicar_case(false);
}

#[test]
fn another_file_than_the_named_one_is_allowed_with_a_warning() {
    let port = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let eicar = inst.tmp.path().join("eicar.com");
    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    let other = inst.tmp.path().join("other.txt");
    std::fs::write(&other, b"another file").unwrap();
    // The driver named a different file object than the one now at the path.
    request(&port, 7, 4321, &eicar, identity_of(&other));
    wait_until(Duration::from_secs(30), "the verdict", || {
        verdict_of(&port, 7).is_some()
    });
    assert_eq!(verdict_of(&port, 7), Some((Wire::Allow, true)));
    wait_until(Duration::from_secs(30), "the warning", || {
        records(&core)
            .iter()
            .any(|r| r.kind == "driver.identity_mismatch" && r.severity == Severity::Warning)
    });
    assert!(!records(&core).iter().any(|r| r.kind == "driver.detection"));
    running.stop();
}

#[test]
fn the_services_own_worker_is_allowed_at_once() {
    let port = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let worker = core.driver_pool().unwrap().pids()[0];
    // Even a malicious file: the request comes from the service's own worker.
    let file = inst.tmp.path().join("eicar.com");
    std::fs::write(&file, av_testkit::eicar()).unwrap();
    request(&port, 9, u64::from(worker), &file, identity_of(&file));
    wait_until(Duration::from_secs(10), "the verdict", || {
        verdict_of(&port, 9).is_some()
    });
    assert_eq!(verdict_of(&port, 9), Some((Wire::Allow, true)));
    assert!(!records(&core).iter().any(|r| r.kind == "driver.detection"));
    running.stop();
}

#[test]
fn a_hundred_requests_against_a_fresh_pool_are_all_answered_in_time() {
    let port = Arc::new(MockPort::new());
    let inst = install(false, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let mut files = Vec::new();
    for i in 0..10 {
        let f = inst.tmp.path().join(format!("clean-{i}.txt"));
        std::fs::write(&f, format!("clean file {i}")).unwrap();
        files.push(f);
    }
    for id in 0..100u64 {
        let f = &files[usize::try_from(id % 10).unwrap()];
        request(&port, 100 + id, 4321, f, identity_of(f));
    }
    let replies = port.wait_replies(100, Duration::from_secs(60));
    assert_eq!(replies.len(), 100);
    assert!(
        replies.iter().all(|r| r.in_time),
        "every answer before the deadline"
    );
    assert!(replies.iter().all(|r| r.verdict.verdict == Wire::Allow));
    running.stop();
}

#[test]
fn a_reconnect_registers_the_protected_pids_again() {
    let first = Arc::new(MockPort::new());
    let second = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&first), Arc::clone(&second)]);
    let core = inst.start();
    let running = connected(&core, &first);
    first.disconnect();
    wait_until(Duration::from_secs(60), "the reconnect", || {
        second
            .controls()
            .contains(&Control::ProtectPid(u64::from(std::process::id())))
            && second.controls().contains(&Control::SetMode(Mode::Enforce))
    });
    wait_until(Duration::from_secs(30), "two connections", || {
        core.status()
            .driver
            .is_some_and(|d| d.connects == 2 && d.connected)
    });
    assert!(
        records(&core)
            .iter()
            .any(|r| r.kind == "driver.disconnected")
    );
    running.stop();
}

/// Audit A-6 (D-290): the watchdog is started after the service and restarted under a new
/// process id while the port stays connected; each new process is registered without a
/// reconnect, and the records count the processes the driver accepted.
#[test]
fn a_process_that_joins_the_protected_set_while_connected_is_registered() {
    let me = u64::from(std::process::id());
    let (first_watchdog, second_watchdog) = (4_000_001_u64, 4_000_002_u64);
    let port = Arc::new(MockPort::new());
    let mut inst = install(true, 1, vec![Arc::clone(&port)]);
    let set = Arc::new(Mutex::new(vec![me]));
    inst.protected_pids = Some({
        let set = Arc::clone(&set);
        av_service::driver::PidSource(Arc::new(move || set.lock().unwrap().clone()))
    });
    let core = inst.start();
    let running = connected(&core, &port);
    wait_until(Duration::from_secs(30), "the connected record", || {
        records(&core).iter().any(|r| r.kind == "driver.connected")
    });
    let rec = records(&core)
        .into_iter()
        .find(|r| r.kind == "driver.connected")
        .unwrap();
    assert_eq!(rec.fields["protected"], "1", "{rec:?}");
    let count = |pid: u64| {
        port.controls()
            .iter()
            .filter(|c| **c == Control::ProtectPid(pid))
            .count()
    };
    assert_eq!(count(first_watchdog), 0);

    // The watchdog starts after the connection.
    set.lock().unwrap().push(first_watchdog);
    wait_until(Duration::from_secs(30), "the watchdog's ProtectPid", || {
        count(first_watchdog) == 1
    });
    // It is restarted under another process id.
    *set.lock().unwrap() = vec![me, second_watchdog];
    wait_until(
        Duration::from_secs(30),
        "the new watchdog's ProtectPid",
        || count(second_watchdog) == 1,
    );
    wait_until(Duration::from_secs(30), "two protected records", || {
        records(&core)
            .iter()
            .filter(|r| r.kind == "driver.protected")
            .count()
            == 2
    });
    let added: Vec<_> = records(&core)
        .into_iter()
        .filter(|r| r.kind == "driver.protected")
        .collect();
    assert_eq!(added[0].fields["pids"], first_watchdog.to_string());
    assert_eq!(added[0].fields["protected"], "2");
    assert_eq!(added[1].fields["pids"], second_watchdog.to_string());
    assert_eq!(added[1].fields["protected"], "2");
    // All of it on the one connection, and nothing is sent twice.
    let status = core.status().driver.unwrap();
    assert!(status.connected);
    assert_eq!(status.connects, 1);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(count(me), 1, "an unchanged process is registered once");
    assert_eq!(count(first_watchdog), 1);
    assert_eq!(count(second_watchdog), 1);
    assert!(
        !records(&core)
            .iter()
            .any(|r| r.kind == "driver.protect_failed")
    );
    running.stop();
}

#[test]
fn a_decided_file_is_answered_from_the_shared_cache() {
    let port = Arc::new(MockPort::new());
    let inst = install(false, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let f = inst.tmp.path().join("program.txt");
    std::fs::write(&f, b"an ordinary file").unwrap();
    // Real-time protection decided it already.
    core.scan_file(&f).unwrap();
    request(&port, 11, 4321, &f, identity_of(&f));
    wait_until(Duration::from_secs(30), "the verdict", || {
        verdict_of(&port, 11).is_some()
    });
    assert_eq!(verdict_of(&port, 11), Some((Wire::Allow, true)));
    assert_eq!(core.status().driver.unwrap().cache_hits, 1);
    running.stop();
}

/// Audit A-1 (D-285): size, write time and file id are in the owner's hands, so a verdict must
/// not be served for other content behind the same values.
#[test]
fn changed_content_with_the_same_size_and_write_time_is_not_answered_from_the_cache() {
    let port = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let eicar = av_testkit::eicar();
    let f = inst.tmp.path().join("tool.com");
    std::fs::write(&f, vec![b'a'; eicar.len()]).unwrap();
    let id = identity_of(&f);
    let written = std::fs::metadata(&f).unwrap().modified().unwrap();
    // Real-time protection decided the harmless content.
    assert_eq!(core.scan_file(&f).unwrap().verdict, av_core::Verdict::Clean);
    // Overwritten in place (same file id) with the same size, write time put back.
    {
        use std::io::Write;
        let mut h = std::fs::OpenOptions::new().write(true).open(&f).unwrap();
        h.write_all(&eicar).unwrap();
        h.set_modified(written).unwrap();
    }
    let meta = std::fs::metadata(&f).unwrap();
    assert_eq!(identity_of(&f), id);
    assert_eq!(meta.modified().unwrap(), written);
    assert_eq!(meta.len(), u64::try_from(eicar.len()).unwrap());
    request(&port, 21, 4321, &f, id);
    wait_until(Duration::from_secs(30), "the verdict", || {
        verdict_of(&port, 21).is_some()
    });
    assert_eq!(verdict_of(&port, 21), Some((Wire::Block, true)));
    assert_eq!(core.status().driver.unwrap().cache_hits, 0);
    running.stop();
}

/// Audit A-2 (D-286): content an administrator trusted is not blocked by the driver.
#[test]
fn trusted_content_is_allowed_on_the_execution_path() {
    use av_ipc::policy::{ClientIdentity, ClientRole};
    use av_ipc::{PeerInfo, Request, Response};
    let port = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    let f = inst.tmp.path().join("tool.com");
    std::fs::write(&f, av_testkit::eicar()).unwrap();
    request(&port, 31, 4321, &f, identity_of(&f));
    wait_until(Duration::from_secs(30), "the first verdict", || {
        verdict_of(&port, 31).is_some()
    });
    assert_eq!(verdict_of(&port, 31), Some((Wire::Block, true)));
    // The same content becomes a finding and an administrator trusts it.
    core.scan_file(&f).unwrap();
    let admin = ClientIdentity {
        peer: PeerInfo {
            pid: std::process::id(),
            image: std::env::current_exe().unwrap(),
            user: "test".into(),
            admin: true,
            session: None,
        },
        role: ClientRole::Cli,
    };
    let id = match core.handle(
        Request::Findings {
            before: None,
            max: 50,
        },
        &admin,
    ) {
        Response::Findings { items, .. } => items[0].id,
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        core.handle(Request::TrustFinding { id }, &admin),
        Response::Done { .. }
    ));
    let g = inst.tmp.path().join("again.com");
    std::fs::write(&g, av_testkit::eicar()).unwrap();
    request(&port, 32, 4321, &g, identity_of(&g));
    wait_until(Duration::from_secs(30), "the second verdict", || {
        verdict_of(&port, 32).is_some()
    });
    assert_eq!(verdict_of(&port, 32), Some((Wire::Allow, true)));
    let rec = records(&core)
        .into_iter()
        .find(|r| r.kind == "driver.trusted")
        .expect("a driver.trusted record");
    assert_eq!(rec.fields["verdict"], "malicious");
    running.stop();
}

/// Phase 13 WP 2: the image of a convicted process tree is on the block list, so the driver
/// refuses the same content at its next start, before any scan, in any file name; trusting it
/// later lifts the block.
#[test]
fn convicted_content_is_refused_at_its_next_start() {
    use sha2::{Digest, Sha256};
    let port = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&port)]);
    let core = inst.start();
    let running = connected(&core, &port);
    // Harmless bytes the engine calls clean: only the block list makes them malicious.
    let content = b"OpenAV block-list test program: harmless bytes".repeat(64);
    let first = inst.tmp.path().join("first.exe");
    std::fs::write(&first, &content).unwrap();
    request(&port, 41, 4321, &first, identity_of(&first));
    wait_until(Duration::from_secs(30), "the first verdict", || {
        verdict_of(&port, 41).is_some()
    });
    assert_eq!(
        verdict_of(&port, 41),
        Some((Wire::Allow, true)),
        "clean before the conviction"
    );
    let sha = av_update::hex(&Sha256::digest(&content));
    assert!(
        core.block_content(&sha, &first.display().to_string(), "test-incident")
            .unwrap()
    );
    assert!(
        !core.block_content(&sha, "again", "test-incident").unwrap(),
        "listed once"
    );
    let added = records(&core)
        .into_iter()
        .find(|r| r.kind == "blocklist.added")
        .expect("a blocklist.added record");
    assert_eq!(added.fields["sha256"], sha);
    // The same content under another name: refused, from the list, not from the cache.
    let copy = inst.tmp.path().join("renamed-copy.exe");
    std::fs::write(&copy, &content).unwrap();
    request(&port, 42, 4321, &copy, identity_of(&copy));
    wait_until(Duration::from_secs(30), "the second verdict", || {
        verdict_of(&port, 42).is_some()
    });
    assert_eq!(verdict_of(&port, 42), Some((Wire::Block, true)));
    let rec = records(&core)
        .into_iter()
        .find(|r| r.kind == "driver.detection")
        .expect("a driver.detection record");
    assert_eq!(rec.fields["verdict"], "malicious");
    assert_eq!(rec.fields["block_list"], "true", "{rec:?}");
    assert_eq!(rec.fields["blocked"], "true", "{rec:?}");
    assert_eq!(rec.fields["sha256"], sha);
    // A file scan of the listed content is Malicious too.
    let report = core.scan_file(&copy).unwrap();
    assert_eq!(report.verdict, av_core::Verdict::Malicious);
    assert!(
        records(&core)
            .iter()
            .any(|r| r.kind == "detection.block_list")
    );
    running.stop();
}

/// Phase 13 WP 5 (D-441): a process the guard suspended is frozen in the driver while it runs,
/// once, with a `driver.frozen` record; it is frozen again after a reconnect.
#[test]
fn a_suspended_process_is_frozen_in_the_driver() {
    let first = Arc::new(MockPort::new());
    let second = Arc::new(MockPort::new());
    let inst = install(true, 1, vec![Arc::clone(&first), Arc::clone(&second)]);
    let core = inst.start();
    let running = connected(&core, &first);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--list")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Creation time unknown: the key cannot be verified, so it is kept as running.
    let key = av_behavior::ProcessKey {
        pid: child.id(),
        start_time: 0,
    };
    core.freeze_process(key);
    core.freeze_process(key);
    let freeze = Control::FreezePid(u64::from(child.id()));
    wait_until(Duration::from_secs(30), "the freeze", || {
        first.controls().contains(&freeze)
    });
    wait_until(Duration::from_secs(30), "the driver.frozen record", || {
        records(&core).iter().any(|r| {
            r.kind == "driver.frozen"
                && r.fields.get("pid").map(String::as_str) == Some(child.id().to_string().as_str())
        })
    });
    // Sent once, although asked for twice and synced every second.
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(first.controls().iter().filter(|c| **c == freeze).count(), 1);
    assert_eq!(core.frozen_pids(), vec![u64::from(child.id())]);

    // A new connection starts with an empty driver table: the process is frozen again.
    first.disconnect();
    wait_until(
        Duration::from_secs(60),
        "the second connection's freeze",
        || second.controls().contains(&freeze),
    );
    let _ = child.kill();
    let _ = child.wait();
    running.stop();
}
