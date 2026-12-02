// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 8 remediation acceptance (P-6, `docs/PHASE8_PLAN.md` §2): `av-sim remediation-sim`
//! adds an autorun entry, a scheduled task, (on Windows) a service entry, a hosts line, creates
//! files and modifies existing ones; the persistence baseline restores every point item by item
//! and the journal rollback of the simulator's process removes the created files and restores
//! the modified ones byte-identically.
//!
//! Linux: the points are files inside the test directory (`remediation-sim` default) and the
//! polling development sensor attributes the file changes to the simulator. Windows (`--system`,
//! real HKCU Run value, scheduled task, service and hosts file; live ETW attribution): needs an
//! elevated administrator and changes system state for seconds, so it is `#[ignore]` and run by
//! the blocking CI step "Ransomware guard acceptance (ETW)"; only changes that name the
//! simulator are restored (a CI runner changes other points on its own).
// The harness helpers outside `#[test]` functions fail the test the same way.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use av_behavior::builtin::builtin_rules;
use av_behavior::{DeviceMap, Event, ProcessKey};
use av_ransom::guard::{Guard, GuardOptions, NoTrust};
use av_ransom::persist::{self, Roots};
use av_sim::remediation::{self, NAME};

const SIM: &str = env!("CARGO_BIN_EXE_av-sim");

fn sim_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(SIM)
        .args(["remediation-sim", "--i-am-in-a-vm", "--dir"])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "remediation-sim {args:?}: {text}");
    text
}

fn start_sim(dir: &Path, system: bool) -> (Child, u32, BufReader<ChildStdout>) {
    let mut cmd = Command::new(SIM);
    cmd.args(["remediation-sim", "--i-am-in-a-vm", "--dir"])
        .arg(dir)
        .arg("--wait-stdin");
    if system {
        cmd.arg("--system");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The reader stays open until the simulator ends (it prints its report last).
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let pid = line
        .trim()
        .strip_prefix("ready pid=")
        .unwrap()
        .parse()
        .unwrap();
    (child, pid, out)
}

/// Runs the whole remediation flow; `next` yields sensor events (attributed to `attr` where the
/// sensor cannot attribute), `key_of` names the simulator's process from its pid.
fn remediate(
    dir: &Path,
    state: &Path,
    roots: &Roots,
    system: bool,
    devices: DeviceMap,
    next: &mut dyn FnMut(ProcessKey) -> Vec<Event>,
    key_of: &dyn Fn(u32) -> Option<ProcessKey>,
) {
    sim_ok(dir, &["--prepare"]);
    let base = persist::collect(roots);
    let opts = GuardOptions {
        protect: vec![remediation::files_dir(dir)],
        state_dir: state.to_path_buf(),
        ..GuardOptions::default()
    };
    let (mut guard, _) =
        Guard::start(opts, builtin_rules().unwrap(), devices, Box::new(NoTrust)).unwrap();
    for ev in next(ProcessKey::NONE) {
        guard.on_event(&ev);
    }
    std::thread::sleep(Duration::from_millis(500));
    let (mut child, pid, _out) = start_sim(dir, system);
    let attr = key_of(pid).unwrap_or(ProcessKey::NONE);
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "the simulator made its changes");
    // Late events of the finished simulator.
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(4) {
        std::thread::sleep(Duration::from_millis(100));
        for ev in next(attr) {
            guard.on_event(&ev);
        }
    }
    let (_, summary) = guard.finish();
    assert_eq!(
        summary.malicious, 0,
        "a dropper's traces are not ransomware"
    );
    assert!(!remediation::leftovers(dir, system).is_empty());

    // Persistence points: every change that names the simulator (or the hosts file), one by one.
    let changes = persist::diff(&base, &persist::collect(roots));
    let ours: Vec<_> = changes
        .iter()
        .filter(|c| {
            c.item().is_some_and(|i| {
                i.category == persist::Category::Hosts
                    || i.name.contains(NAME)
                    || i.location.contains(NAME)
                    || i.name.contains("avsim-remediation")
            })
        })
        .collect();
    let want = if system { 4 } else { 3 };
    assert!(ours.len() >= want, "{changes:#?}");
    let store_dir = state.join("remediation-store");
    std::fs::create_dir(&store_dir).unwrap();
    av_fs::make_new_dir_private(&store_dir).unwrap();
    let store = av_quarantine::Store::open(&store_dir).unwrap();
    for c in &ours {
        let r = persist::restore(c, &store);
        assert!(r.is_ok(), "{c:?}: {r:?}");
    }
    // Files: the journal rollback of the simulator's process.
    let subject = key_of(pid).unwrap_or(attr);
    let (steps, results, bad, dropped) = Guard::offline_rollback(
        state,
        av_ransom::backup::BackupConfig::default(),
        if system {
            find_subject(state, pid)
        } else {
            subject
        },
        &[],
        true,
    )
    .unwrap();
    assert_eq!(bad, 0);
    assert_eq!(dropped, 0, "no journal record was dropped");
    assert_eq!(
        steps.len(),
        remediation::CREATED + remediation::EXISTING,
        "{steps:#?}"
    );
    assert!(results.iter().all(|r| r.ok), "{results:#?}");
    let left = remediation::leftovers(dir, system);
    assert!(left.is_empty(), "not restored: {left:#?}");
    sim_ok(dir, &["--undo"]);
}

/// The simulator's key as the ETW sensor recorded it in the journal (Windows: its start time is
/// the sensor's, read back from the journal by pid).
fn find_subject(state: &Path, pid: u32) -> ProcessKey {
    let dir = av_fs::open_dir_no_follow(state).unwrap();
    let parsed = av_ransom::journal::Journal::new(dir).read().unwrap();
    parsed
        .records
        .iter()
        .find_map(|r| match r {
            av_ransom::journal::Record::Activity { process, .. } if process.pid == pid => {
                Some(ProcessKey::from(*process))
            }
            _ => None,
        })
        .expect("the simulator's activities are in the journal")
}

#[cfg(unix)]
#[test]
fn remediation_sim_is_undone_item_by_item() {
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let dir = root.join("test");
    std::fs::create_dir(&dir).unwrap();
    let state = root.join("state");
    let (hosts, startup, tasks) = remediation::local_points(&dir);
    let roots = Roots {
        hosts: Some(hosts),
        startup: vec![startup],
        tasks: vec![tasks],
        registry: false,
    };
    let files: std::path::PathBuf = remediation::files_dir(&dir);
    std::fs::create_dir_all(&files).unwrap();
    let mut poller = av_ransom::devsensor::DirPoller::new(vec![files], vec![], 10_000);
    remediate(
        &dir,
        &state,
        &roots,
        false,
        DeviceMap::new(),
        &mut |attr| poller.poll(attr, av_ransom::guard::filetime_now()),
        &|pid| av_ransom::process::key_of(pid).ok(),
    );
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert!(left.is_empty(), "the test directory is clean again");
}

#[cfg(windows)]
#[test]
#[ignore = "needs an elevated administrator, the live ETW sensor and changes system persistence points for seconds; run by the dedicated CI step"]
fn remediation_sim_is_undone_item_by_item_with_etw() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use av_behavior::EtwConfig;
    use av_behavior::win::{device_map, run_etw_sensor};

    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    let dir = root.join("test");
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir_all(remediation::files_dir(&dir)).unwrap();
    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Event>();
    let cfg = EtwConfig {
        session_name: "av-sim-remediation".to_owned(),
        max_duration: Some(Duration::from_secs(600)),
        ..EtwConfig::default()
    };
    std::thread::scope(|s| {
        let sensor = s.spawn(|| run_etw_sensor(&cfg, &mut |e| tx.send(e).is_ok(), &stop));
        let t0 = Instant::now();
        let mut first = Vec::new();
        while first.is_empty() {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "sensor produced no events"
            );
            first.extend(rx.recv_timeout(Duration::from_millis(200)));
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            remediate(
                &dir,
                &root.join("state"),
                &Roots::platform(),
                true,
                device_map(),
                &mut |_| rx.try_iter().collect(),
                &|_| None,
            );
        }));
        stop.store(true, Ordering::SeqCst);
        let _ = sensor.join();
        if outcome.is_err() {
            // Never leave the runner's persistence points changed.
            let _ = Command::new(SIM)
                .args(["remediation-sim", "--i-am-in-a-vm", "--dir"])
                .arg(&dir)
                .args(["--undo", "--system"])
                .status();
            panic!("remediation acceptance failed (system changes undone)");
        }
    });
}
