// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 4 acceptance test: "all simulators are detected" (`docs/PHASE4_PLAN.md` §4).
//!
//! Starts the real ETW sensor (`av_behavior::win::run_etw_sensor`) with the built-in rule pack
//! in-process, runs every `av-sim` subcommand in a fresh test directory, and requires the exact
//! rule id for each positive case — raised for the expected process image — and no B-0002 alert
//! for `shadow-list`. Every change is undone afterwards. Needs an elevated administrator (GitHub
//! Windows runners are); run by the dedicated blocking CI step with `-- --ignored`.
#![cfg(windows)]

use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use av_behavior::builtin::builtin_rules;
use av_behavior::win::{device_map, run_etw_sensor, run_etw_sensor_ticking};
use av_behavior::{Engine, EngineConfig, EtwConfig, EventKind};

#[derive(Debug, Clone)]
struct Seen {
    rule: String,
    image: String,
}

/// (subcommand, expected rule, image basename the alert's subject must have)
const CASES: [(&str, Option<&str>, &str); 7] = [
    ("office-child", Some("B-0001"), "cmd.exe"),
    ("shadow-list", None, "vssadmin.exe"),
    ("shadow-delete-dryrun", Some("B-0002"), "vssadmin.exe"),
    ("run-key", Some("B-0003"), "reg.exe"),
    ("encoded-ps", Some("B-0004"), "powershell.exe"),
    ("rename-burst", Some("B-0005"), "av-sim.exe"),
    ("certutil-dryrun", Some("B-0006"), "certutil.exe"),
];

/// Holdback (3 s) + ETW flush (1 s) + margin.
const WAIT: Duration = Duration::from_secs(30);
const NEGATIVE_WAIT: Duration = Duration::from_secs(12);
/// Backstop: the sensor stops by itself even if the test never sets `stop` (all cases with
/// their waits and undos take a few minutes).
const SENSOR_MAX: Duration = Duration::from_secs(15 * 60);

/// Sets the stop flag when dropped — also while a panic unwinds inside `thread::scope`, so the
/// sensor thread ends (and its ETW sessions are stopped) instead of the scope join hanging.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A `vssadmin.exe` start whose (non-empty) command line contains `list`: proof that the sensor
/// saw the `shadow-list` negative case, with its command line, before "no B-0002" is asserted.
fn is_shadow_list_start(kind: &EventKind) -> bool {
    match kind {
        EventKind::ProcessStart {
            image,
            command_line,
            ..
        } => {
            basename_is(image, "vssadmin.exe")
                && !command_line.is_empty()
                && command_line.to_ascii_lowercase().contains("list")
        }
        _ => false,
    }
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

/// Whether an event belongs to one of the simulator cases (for failure diagnostics).
fn is_relevant(kind: &EventKind) -> bool {
    match kind {
        EventKind::ProcessStart { image, .. } => {
            CASES.iter().any(|(_, _, img)| basename_is(image, img))
                || basename_is(image, "WINWORD.EXE")
        }
        EventKind::FileRename { from, to } => from.contains("avsim") || to.contains("avsim"),
        EventKind::RegistrySetValue { value, .. } => value == "AvSimTest",
        _ => false,
    }
}

fn basename_is(image: &str, name: &str) -> bool {
    image
        .rsplit(['\\', '/'])
        .next()
        .is_some_and(|b| b.eq_ignore_ascii_case(name))
}

#[test]
#[ignore = "needs administrator + ETW; run by the dedicated CI step"]
fn all_simulators_are_detected() {
    let dir = std::env::temp_dir().join(format!("av-sim-acceptance-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let alerts: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
    let events = AtomicU64::new(0);
    // Events that belong to the simulators, printed when a case fails (CI diagnostics).
    let trace: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let shadow_list_seen = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let cfg = EtwConfig {
        session_name: "av-sim-acceptance".to_owned(),
        max_duration: Some(SENSOR_MAX),
        ..EtwConfig::default()
    };
    let mut failures: Vec<String> = Vec::new();

    let stats = std::thread::scope(|s| {
        // Declared before the sensor thread is spawned, so it drops (sets `stop`) before the
        // scope joins the thread on any panic below.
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
                    if let EventKind::Lost { .. } = &event.kind {
                        eprintln!("sensor: {:?}", event.kind);
                    }
                    if is_shadow_list_start(&event.kind) {
                        shadow_list_seen.fetch_add(1, Ordering::SeqCst);
                    }
                    if is_relevant(&event.kind) {
                        let mut t = trace.lock().unwrap();
                        if t.len() < 2000 {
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

        // Ready when the start-up snapshot has arrived (sessions are running by then).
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

        for (cmd, expected, image) in CASES {
            let mark = alerts.lock().unwrap().len();
            let seen_mark = shadow_list_seen.load(Ordering::SeqCst);
            if let Err(e) = sim(&dir, cmd, false) {
                failures.push(e);
                continue;
            }
            let found = |rule: &str| {
                alerts
                    .lock()
                    .unwrap()
                    .iter()
                    .skip(mark)
                    .any(|a| a.rule == rule && basename_is(&a.image, image))
            };
            match expected {
                Some(rule) => {
                    let t = Instant::now();
                    while !found(rule) && t.elapsed() < WAIT {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    if !found(rule) {
                        let seen: Vec<Seen> =
                            alerts.lock().unwrap().iter().skip(mark).cloned().collect();
                        failures.push(format!("{cmd}: expected {rule} for {image}, saw {seen:?}"));
                    }
                }
                None => {
                    std::thread::sleep(NEGATIVE_WAIT);
                    // The absence of B-0002 only counts if the sensor really saw the start.
                    let t = Instant::now();
                    while shadow_list_seen.load(Ordering::SeqCst) == seen_mark && t.elapsed() < WAIT
                    {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    if shadow_list_seen.load(Ordering::SeqCst) == seen_mark {
                        failures.push(format!(
                            "{cmd}: the sensor never reported a vssadmin.exe start with a \
                             `list` command line; the negative case proves nothing"
                        ));
                    }
                    let wrong: Vec<Seen> = alerts
                        .lock()
                        .unwrap()
                        .iter()
                        .skip(mark)
                        .filter(|a| a.rule == "B-0002")
                        .cloned()
                        .collect();
                    if !wrong.is_empty() {
                        failures.push(format!("{cmd}: unexpected B-0002 alert(s) {wrong:?}"));
                    }
                }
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
    let _ = std::fs::remove_dir(&dir);
    let stats = stats.unwrap();
    assert!(stats.records > 0, "no ETW records: {stats:?}");
    assert!(
        stats.normalizer.starts_merged > 0,
        "no process start had both parts (command line + full image): {stats:?}"
    );
    assert!(
        failures.is_empty(),
        "acceptance failures:\n{}",
        failures.join("\n")
    );
}

/// Phase 9.5 WP 0: the ETW pump calls its tick about once a second whether or not events
/// arrive, so time-driven work (deferred rollbacks, progress counters) never waits for an event.
#[test]
#[ignore = "needs administrator + ETW; run by the dedicated CI step"]
fn the_etw_sensor_ticks_about_once_a_second() {
    let ticks = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let cfg = EtwConfig {
        session_name: "av-sim-acceptance-tick".to_owned(),
        max_duration: Some(Duration::from_secs(5)),
        ..EtwConfig::default()
    };
    let started = Instant::now();
    run_etw_sensor_ticking(
        &cfg,
        &mut |_| true,
        &mut || {
            ticks.fetch_add(1, Ordering::Relaxed);
        },
        &stop,
    )
    .unwrap();
    let n = ticks.load(Ordering::Relaxed);
    let secs = started.elapsed().as_secs();
    assert!(n >= 3 && n <= secs + 1, "{n} ticks in {secs} s");
}
