// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 8 WP 0 acceptance: every behaviour rule pack 2 simulator (B-0007 … B-0012) is detected by
//! the live ETW sensor with the built-in rule pack (P-VK-12, `docs/PHASE8_PLAN.md` §1).
//!
//! Same harness as the Phase 4 acceptance test (`acceptance.rs`): the real sensor runs in-process,
//! each `av-sim` rule-pack-2 subcommand runs once in a fresh test directory, and the exact rule id
//! is required for the expected process image. Each simulator removes its scratch disk, service
//! key or share itself; `--undo` runs afterwards as a second clean-up. These simulators change
//! system state for seconds (D-71: CI runner / VM only), so the test is `#[ignore]` and run by
//! the dedicated blocking Windows CI step with `-- --ignored`.
#![cfg(windows)]

use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use av_behavior::builtin::builtin_rules;
use av_behavior::win::{device_map, run_etw_sensor};
use av_behavior::{Engine, EngineConfig, EtwConfig, EventKind};

/// (subcommand, expected rule, image basename the alert's subject must have)
const CASES: [(&str, &str, &str); 6] = [
    ("raw-disk", "B-0007", "av-sim.exe"),
    ("driver-service", "B-0008", "av-sim.exe"),
    ("usb-autorun", "B-0009", "av-sim.exe"),
    ("smb-fanout", "B-0010", "av-sim.exe"),
    ("remote-service-dryrun", "B-0011", "sc.exe"),
    ("hidden-share-write", "B-0012", "av-sim.exe"),
];

const WAIT: Duration = Duration::from_secs(30);
const SENSOR_MAX: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone)]
struct Seen {
    rule: String,
    image: String,
}

struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn basename_is(image: &str, name: &str) -> bool {
    image
        .rsplit(['\\', '/'])
        .next()
        .is_some_and(|b| b.eq_ignore_ascii_case(name))
}

fn sim(dir: &Path, cmd: &str, undo: bool) -> Result<(), String> {
    let mut c = Command::new(env!("CARGO_BIN_EXE_av-sim"));
    c.args([cmd, "--i-am-in-a-vm", "--dir"]).arg(dir);
    if undo {
        c.arg("--undo");
    }
    let out = c
        .output()
        .map_err(|e| format!("{cmd}: cannot start av-sim: {e}"))?;
    eprintln!(
        "av-sim {cmd}{}: {}{}",
        if undo { " --undo" } else { "" },
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("av-sim {cmd} (undo={undo}) failed: {}", out.status))
    }
}

/// Events that belong to the simulators, kept for failure diagnostics.
fn is_relevant(kind: &EventKind) -> bool {
    let has = |s: &str| {
        let l = s.to_ascii_lowercase();
        l.contains("avsim")
            || l.contains("harddisk")
            || l.contains("physicaldrive")
            || l.contains("autorun")
    };
    match kind {
        EventKind::ProcessStart { image, .. } => {
            basename_is(image, "sc.exe") || basename_is(image, "diskpart.exe")
        }
        EventKind::FileCreate { path } | EventKind::FileWrite { path } => has(path),
        EventKind::RegistrySetValue { key, .. } => has(key),
        EventKind::NetworkConnect { remote, .. } => remote.port() == 135,
        _ => false,
    }
}

#[test]
#[ignore = "needs administrator + ETW and changes system state for seconds; run by the dedicated CI step"]
fn rule_pack_2_simulators_are_detected() {
    let dir = std::env::temp_dir().join(format!("av-sim-pack2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let alerts: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
    let events = AtomicU64::new(0);
    let trace: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    let cfg = EtwConfig {
        session_name: "av-sim-pack2".to_owned(),
        max_duration: Some(SENSOR_MAX),
        ..EtwConfig::default()
    };
    let mut failures: Vec<String> = Vec::new();

    let stats = std::thread::scope(|s| {
        let _stop_on_drop = StopOnDrop(&stop);
        let sensor = s.spawn(|| {
            let mut engine = Engine::new(
                builtin_rules().unwrap(),
                EngineConfig::default(),
                device_map(),
            )
            .unwrap();
            let result = run_etw_sensor(
                &cfg,
                &mut |event| {
                    events.fetch_add(1, Ordering::SeqCst);
                    if is_relevant(&event.kind) {
                        let mut t = trace.lock().unwrap();
                        if t.len() < 4000 {
                            t.push(format!("{:?} {:?}", event.process, event.kind));
                        }
                    }
                    for a in engine.process(&event) {
                        eprintln!(
                            "alert {} subject {:?} ({:?})",
                            a.rule_id, a.subject_image, a.decision.verdict
                        );
                        alerts.lock().unwrap().push(Seen {
                            rule: a.rule_id.clone(),
                            image: a.subject_image.clone().unwrap_or_default(),
                        });
                    }
                    true
                },
                &stop,
            );
            (result, engine.metrics())
        });

        let t0 = Instant::now();
        while events.load(Ordering::SeqCst) == 0 && !sensor.is_finished() {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "sensor produced no events"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        if sensor.is_finished() {
            let (result, _) = sensor.join().unwrap();
            panic!("sensor ended early: {result:?}");
        }

        for (cmd, rule, image) in CASES {
            let mark = alerts.lock().unwrap().len();
            if let Err(e) = sim(&dir, cmd, false) {
                failures.push(e);
                continue;
            }
            let found = || {
                alerts
                    .lock()
                    .unwrap()
                    .iter()
                    .skip(mark)
                    .any(|a| a.rule == rule && basename_is(&a.image, image))
            };
            let t = Instant::now();
            while !found() && t.elapsed() < WAIT {
                std::thread::sleep(Duration::from_millis(200));
            }
            if !found() {
                let seen: Vec<Seen> = alerts.lock().unwrap().iter().skip(mark).cloned().collect();
                failures.push(format!("{cmd}: expected {rule} for {image}, saw {seen:?}"));
            }
        }
        for (cmd, _, _) in CASES {
            if let Err(e) = sim(&dir, cmd, true) {
                failures.push(e);
            }
        }
        stop.store(true, Ordering::SeqCst);
        let (result, metrics) = sensor.join().unwrap();
        eprintln!("engine metrics: {metrics:?}");
        result
    });
    eprintln!("sensor stats: {stats:?}");
    if !failures.is_empty() {
        for line in trace.lock().unwrap().iter() {
            eprintln!("trace: {line}");
        }
    }
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
        .unwrap_or_default();
    let _ = std::fs::remove_dir(&dir);
    let stats = stats.unwrap();
    assert!(stats.records > 0, "no ETW records: {stats:?}");
    assert!(
        leftovers.is_empty(),
        "simulators left files behind: {leftovers:?}"
    );
    assert!(
        failures.is_empty(),
        "acceptance failures:\n{}",
        failures.join("\n")
    );
}
