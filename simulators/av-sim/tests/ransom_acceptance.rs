// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 8 acceptance (brief §8, `docs/PHASE8_PLAN.md` §2): the fake ransomware `av-sim
//! ransom-sim` encrypts its own generated test files with a random key, renames them and drops a
//! note; the ransomware guard detects it, stops it (opt-in response: suspend + terminate),
//! quarantines its image (a copy of `av-sim` outside the test directory, V-9) and rolls back
//! every file byte-identically (`ransom-sim --verify`); a file next to the test directory is
//! never touched.
//!
//! Linux: the polling development sensor attributes every change in the test directory to the
//! simulator (the test started it, D-139) until the rollback has run, so these tests run on any
//! development machine and in Linux CI. Windows: the same flow with the live ETW sensor and its
//! real process attribution, also with two child processes; it needs an elevated administrator,
//! so it is `#[ignore]` and run by the blocking CI step "Ransomware guard acceptance (ETW)".
// The harness helpers outside `#[test]` functions fail the test the same way.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use av_behavior::builtin::builtin_rules;
use av_behavior::{DeviceMap, Event, ProcessKey};
use av_core::{ResponseMode, StopAction, Verdict};
use av_ransom::guard::{Guard, GuardOptions, GuardRecord, NoTrust};

const SIM: &str = env!("CARGO_BIN_EXE_av-sim");
const DEADLINE: Duration = Duration::from_secs(120);

/// Directories of one case: `<root>/test` (the simulator's), `<root>/state` (the guard's),
/// `<root>/bin` (the simulator copy that may be quarantined) and a sentinel file.
struct Layout {
    _tmp: tempfile::TempDir,
    test: PathBuf,
    state: PathBuf,
    sim: PathBuf,
    sentinel: PathBuf,
}

const SENTINEL: &[u8] = b"next to the test directory: must never change";

fn layout() -> Layout {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let test = root.join("test");
    let bin = root.join("bin");
    std::fs::create_dir(&test).unwrap();
    std::fs::create_dir(&bin).unwrap();
    let sim = bin.join(Path::new(SIM).file_name().unwrap());
    std::fs::copy(SIM, &sim).unwrap();
    let sentinel = root.join("outside.txt");
    std::fs::write(&sentinel, SENTINEL).unwrap();
    Layout {
        _tmp: tmp,
        test,
        state: root.join("state"),
        sim,
        sentinel,
    }
}

fn sim_ok(exe: &Path, dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(exe)
        .args(["ransom-sim", "--i-am-in-a-vm", "--dir"])
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

/// Starts the simulator copy with `--wait-stdin`; returns the child and its pid once it is
/// ready (nothing is encrypted before the test releases it).
fn start_sim(l: &Layout, args: &[&str]) -> (Child, u32, BufReader<ChildStdout>) {
    let mut child = Command::new(&l.sim)
        .args(["ransom-sim", "--i-am-in-a-vm", "--dir"])
        .arg(&l.test)
        .arg("--wait-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The reader stays open until the simulator ends (it prints its report last).
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let pid: u32 = line
        .trim()
        .strip_prefix("ready pid=")
        .unwrap_or_else(|| panic!("unexpected simulator output {line:?}"))
        .parse()
        .unwrap();
    (child, pid, out)
}

fn full_response() -> ResponseMode {
    ResponseMode {
        allow_suspend: true,
        allow_terminate: true,
        allow_quarantine: true,
        allow_rollback: true,
    }
}

fn start_guard(l: &Layout, devices: DeviceMap) -> Guard {
    let opts = GuardOptions {
        protect: vec![l.test.clone()],
        state_dir: l.state.clone(),
        mode: full_response(),
        canaries: true,
        drain: Duration::from_secs(2),
        ..GuardOptions::default()
    };
    let (guard, records) =
        Guard::start(opts, builtin_rules().unwrap(), devices, Box::new(NoTrust)).unwrap();
    for r in &records {
        eprintln!("{}", serde_json::to_string(r).unwrap());
    }
    guard
}

/// Drives the guard with `next` (events since the last call, attributed to the simulator until
/// the rollback ran, and the time up to which a polling sensor has delivered everything) until a
/// rollback record arrived and the simulator has exited.
fn drive(
    mut guard: Guard,
    child: &mut Child,
    sim_key: ProcessKey,
    next: &mut dyn FnMut(ProcessKey) -> (Vec<Event>, Option<u64>),
) -> Vec<GuardRecord> {
    let mut records = Vec::new();
    let t0 = Instant::now();
    let mut rolled_back = false;
    let mut quiet_since = Instant::now();
    while t0.elapsed() < DEADLINE {
        std::thread::sleep(Duration::from_millis(50));
        let attr = if rolled_back {
            ProcessKey::NONE
        } else {
            sim_key
        };
        let before = records.len();
        let (events, delivered) = next(attr);
        for ev in events {
            records.extend(guard.on_event(&ev));
        }
        if let Some(t) = delivered {
            guard.advance(t);
        }
        records.extend(guard.tick());
        if records.len() > before {
            quiet_since = Instant::now();
        }
        rolled_back |= records
            .iter()
            .any(|r| matches!(r, GuardRecord::Rollback { .. }));
        // Done when the simulator (and its children) are gone, every planned rollback ran and
        // nothing new happened for two seconds (late sensor events of the stopped tree).
        if rolled_back
            && guard.pending() == 0
            && child.try_wait().unwrap().is_some()
            && quiet_since.elapsed() > Duration::from_secs(2)
        {
            break;
        }
    }
    let (last, summary) = guard.finish();
    records.extend(last);
    for r in &records {
        eprintln!("{}", serde_json::to_string(r).unwrap());
    }
    eprintln!("summary: {}", serde_json::to_string(&summary).unwrap());
    records
}

/// What a case must show about the response.
#[derive(Debug, Clone, Copy)]
enum Expect {
    /// The tree was running at detection: suspended and terminated (and, when `quarantine`,
    /// its image copy quarantined); it never finished.
    Stopped { quarantine: bool },
    /// The tree had finished before detection: nothing to stop, which the response records
    /// honestly (`not-running` / `already-stopped`, every action ok, no suspend); the
    /// simulator ended on its own.
    Finished,
}

/// Waits (bounded) until the simulator has finished on its own, keeping its handle.
fn wait_until_finished(child: &mut Child) {
    let t0 = Instant::now();
    while child.try_wait().unwrap().is_none() {
        assert!(t0.elapsed() < DEADLINE, "the simulator did not finish");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The acceptance assertions shared by every case.
fn assert_accepted(l: &Layout, records: &[GuardRecord], child: &mut Child, expect: Expect) {
    // The rollback waited for the sensor to deliver every event up to the stop (it was never
    // forced by the deadline).
    let forced: Vec<_> = records
        .iter()
        .filter(|r| matches!(r, GuardRecord::Warning { message } if message.contains("before the sensor delivered")))
        .collect();
    assert!(forced.is_empty(), "{forced:?}");
    let response = records
        .iter()
        .find_map(|r| match r {
            GuardRecord::Response {
                decision,
                taken,
                actions,
                ..
            } => Some((decision, taken, actions)),
            _ => None,
        })
        .expect("no response record: the simulator was not convicted");
    let (decision, taken, actions) = response;
    assert_eq!(decision.verdict, Verdict::Malicious);
    let ids: Vec<&str> = decision.reasons.iter().map(String::as_str).collect();
    assert!(
        ids.iter().filter(|r| r.contains("RANSOM-")).count() >= 2,
        "two independent indicators convicted it: {ids:?}"
    );
    assert_eq!(taken.stop, StopAction::Terminate);
    let ok = |a: &str| actions.iter().any(|x| x.action == a && x.ok);
    let status = child.wait().unwrap();
    match expect {
        Expect::Stopped { quarantine } => {
            assert!(ok("suspend") && ok("terminate"), "{actions:?}");
            if quarantine {
                assert!(
                    ok("quarantine-image"),
                    "the simulator copy is quarantined: {actions:?}"
                );
                assert!(!l.sim.exists(), "the image left its folder for the store");
            }
            assert!(
                !status.success(),
                "the simulator was stopped before finishing"
            );
        }
        Expect::Finished => {
            assert!(actions.iter().all(|a| a.ok), "{actions:?}");
            assert!(
                !actions.iter().any(|a| a.action == "suspend"),
                "{actions:?}"
            );
            assert!(
                ok("not-running") || ok("already-stopped"),
                "the finished tree is recorded as stopped: {actions:?}"
            );
            assert!(status.success(), "the simulator finished on its own");
        }
    }
    let steps: Vec<_> = records
        .iter()
        .filter_map(|r| match r {
            GuardRecord::Rollback { steps, .. } => Some(steps),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(!steps.is_empty());
    assert!(
        steps.iter().all(|s| s.ok),
        "every rollback step completed: {steps:#?}"
    );
    // Byte-identical: the simulator's own verifier (manifest SHA-256 values, no encrypted file
    // or note left); nothing outside the test directory changed.
    let verdict = sim_ok(Path::new(SIM), &l.test, &["--verify"]);
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(std::fs::read(&l.sentinel).unwrap(), SENTINEL);
    // The test directory holds exactly the generated files and the manifest again (canaries
    // were removed at the end of the run).
    sim_ok(Path::new(SIM), &l.test, &["--undo"]).unwrap();
    let left: Vec<_> = walk(&l.test);
    assert!(left.is_empty(), "left behind: {left:?}");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[cfg(unix)]
fn linux_case(prepare: &[&str], run: &[&str], expect: Expect) {
    let l = layout();
    let mut args = vec!["--prepare"];
    args.extend_from_slice(prepare);
    sim_ok(Path::new(SIM), &l.test, &args).unwrap();
    let guard = start_guard(&l, DeviceMap::new());
    let mut poller = av_ransom::devsensor::DirPoller::new(vec![l.test.clone()], vec![], 100_000);
    // The baseline copies must end before the first write by more than the capture margin.
    std::thread::sleep(Duration::from_millis(500));
    let (mut child, pid, _out) = start_sim(&l, run);
    let key = av_ransom::process::key_of(pid).unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    if matches!(expect, Expect::Finished) {
        wait_until_finished(&mut child);
    }
    let records = drive(guard, &mut child, key, &mut |attr| {
        // A complete scan: everything up to its start time is delivered.
        let t = av_ransom::guard::filetime_now();
        (poller.poll(attr, t), Some(t))
    });
    assert_accepted(&l, &records, &mut child, expect);
}

#[cfg(unix)]
#[test]
fn ransom_sim_is_detected_stopped_and_rolled_back() {
    linux_case(
        &[],
        &["--pace-ms", "100"],
        Expect::Stopped { quarantine: true },
    );
}

/// The whole run is over before the sensor delivers anything: nothing to stop, every file is
/// still rolled back byte-identically.
#[cfg(unix)]
#[test]
fn ransom_sim_that_finished_before_detection_is_rolled_back() {
    linux_case(&[], &["--pace-ms", "10"], Expect::Finished);
}

/// V-7/V-8: slow (one file per second, no burst ever), Base64-armoured output, random
/// extensions and files under an application-data folder.
#[cfg(unix)]
#[test]
fn slow_armoured_random_extension_appdata_variant_is_caught() {
    linux_case(
        &["--appdata"],
        &[
            "--slow-secs",
            "1",
            "--base64",
            "--random-ext",
            "--limit",
            "12",
        ],
        Expect::Stopped { quarantine: true },
    );
}

/// The ETW cases share one session name; the test harness runs tests in parallel, and a new
/// session stops an existing one of the same name. One case at a time.
#[cfg(windows)]
static ETW_SESSION: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(windows)]
fn windows_case(prepare: &[&str], run: &[&str], expect: Expect) {
    // A panic in another case poisons the lock; the session is still free to use.
    let _session = ETW_SESSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use av_behavior::EtwConfig;
    use av_behavior::win::{device_map, run_etw_sensor};

    let l = layout();
    let mut args = vec!["--prepare"];
    args.extend_from_slice(prepare);
    sim_ok(Path::new(SIM), &l.test, &args).unwrap();
    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Event>();
    let cfg = EtwConfig {
        session_name: "av-sim-ransom".to_owned(),
        max_duration: Some(Duration::from_secs(600)),
        ..EtwConfig::default()
    };
    std::thread::scope(|s| {
        let sensor = s.spawn(|| run_etw_sensor(&cfg, &mut |e| tx.send(e).is_ok(), &stop));
        // Wait until the sensor delivers events.
        let t0 = Instant::now();
        let mut early = Vec::new();
        while early.is_empty() {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "sensor produced no events"
            );
            early.extend(rx.recv_timeout(Duration::from_millis(200)));
        }
        let guard = start_guard(&l, device_map());
        std::thread::sleep(Duration::from_millis(500));
        let (mut child, _pid, _out) = start_sim(&l, run);
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        if matches!(expect, Expect::Finished) {
            // The events wait in the channel; the guard sees them only after the end.
            wait_until_finished(&mut child);
        }
        let records = drive(guard, &mut child, ProcessKey::NONE, &mut |_| {
            (rx.try_iter().collect(), None)
        });
        stop.store(true, Ordering::SeqCst);
        let stats = sensor.join().unwrap();
        eprintln!("sensor: {stats:?}");
        assert_accepted(&l, &records, &mut child, expect);
    });
}

#[cfg(windows)]
#[test]
#[ignore = "needs an elevated administrator and the live ETW sensor; run by the dedicated CI step"]
fn ransom_sim_is_detected_stopped_and_rolled_back_with_etw() {
    // 200 files at 100 ms keep the simulator running past the ETW delivery delay (holdback
    // 3 s + flush), so it is stopped mid-run.
    windows_case(
        &["--files", "200"],
        &["--pace-ms", "100"],
        Expect::Stopped { quarantine: true },
    );
}

#[cfg(windows)]
#[test]
#[ignore = "needs an elevated administrator and the live ETW sensor; run by the dedicated CI step"]
fn ransom_sim_children_are_stopped_and_rolled_back_with_etw() {
    // A child convicted alone leaves its sibling running the same image, so the image
    // quarantine may be refused (file in use); stopping and the rollback are required. 400
    // files (200 per child at 100 ms each) keep the tree alive past the ETW delivery delay.
    windows_case(
        &["--files", "400"],
        &["--pace-ms", "100", "--children", "2"],
        Expect::Stopped { quarantine: false },
    );
}

#[cfg(windows)]
#[test]
#[ignore = "needs an elevated administrator and the live ETW sensor; run by the dedicated CI step"]
fn ransom_sim_that_finished_before_detection_is_rolled_back_with_etw() {
    windows_case(&[], &["--pace-ms", "100"], Expect::Finished);
}
