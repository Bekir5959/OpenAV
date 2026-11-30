// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The development watchdog against the real service program (Phase 9 WP F; acceptance row
//! "service kill / freeze → `service.restarted`"): `av-service watchdog --supervise` starts
//! `av-service run`; the test kills the service, then freezes it (SIGSTOP, the EDR-Freeze
//! situation), and each time a new service process must appear and the watchdog's
//! `service.restarted` alarm must land in the service's tamper-evident log.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use av_tlog::{LogKey, Record, Severity};
use rustix::process::{Pid, Signal, kill_process};

/// The watchdog process, the data directory of its service and the watchdog's stderr lines.
struct Watchdog(Child, PathBuf, Arc<Mutex<Vec<String>>>);

impl Watchdog {
    /// Waits until the watchdog has seen service process `pid` answer.
    fn wait_answered(&self, pid: u32) {
        let line = format!("openav watchdog: the service answers (pid {pid})");
        common::wait_until(Duration::from_secs(120), &line, || {
            self.2.lock().unwrap().contains(&line)
        });
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        // SIGKILL does not let the watchdog end its child: end the current service as well.
        let _ = self.0.kill();
        let _ = self.0.wait();
        if let Some(pid) = service_pid(&self.1).and_then(|p| Pid::from_raw(p as i32)) {
            let _ = kill_process(pid, Signal::KILL);
        }
    }
}

fn service_pid(data: &Path) -> Option<u32> {
    std::fs::read_to_string(data.join("run").join("service.pid"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn records(data: &Path) -> Vec<Record> {
    let Ok(key) = LogKey::load(&data.join("keys").join("install.key")) else {
        return Vec::new();
    };
    let Ok(bytes) = std::fs::read(data.join("log").join(av_tlog::LOG_FILE)) else {
        return Vec::new();
    };
    // The service may be writing right now: an incomplete last line is not a verdict.
    av_tlog::verify(&bytes, &key)
        .map(|v| v.records)
        .unwrap_or_default()
}

fn restarted_alarms(data: &Path) -> Vec<Record> {
    records(data)
        .into_iter()
        .filter(|r| {
            r.kind == "service.restarted" && r.severity == Severity::Alarm && r.source == "watchdog"
        })
        .collect()
}

fn signal(pid: u32, sig: Signal) {
    kill_process(Pid::from_raw(pid as i32).unwrap(), sig).unwrap();
}

#[test]
fn killed_and_frozen_services_are_restarted_with_an_alarm() {
    common::worker_built();
    let tmp = tempfile::tempdir().unwrap();
    let data: PathBuf = tmp.path().join("data");
    let mut child = Command::new(env!("CARGO_BIN_EXE_av-service"))
        .args([
            "watchdog",
            "--supervise",
            "--interval",
            "1",
            "--misses",
            "3",
        ])
        .arg("--data-dir")
        .arg(&data)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    {
        let lines = Arc::clone(&lines);
        let stderr = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                eprintln!("{line}");
                lines.lock().unwrap().push(line);
            }
        });
    }
    let watchdog = Watchdog(child, data.clone(), lines);
    let started = |data: &Path| {
        records(data)
            .iter()
            .filter(|r| r.kind == "service.started")
            .count()
    };
    common::wait_until(Duration::from_secs(120), "the first service", || {
        started(&data) >= 1 && service_pid(&data).is_some()
    });
    let first = service_pid(&data).unwrap();
    // The watchdog judges a service that never answered by the start grace: kill it only
    // after the watchdog has seen it answer.
    watchdog.wait_answered(first);

    // Kill.
    signal(first, Signal::KILL);
    common::wait_until(Duration::from_secs(120), "a restart after the kill", || {
        service_pid(&data).is_some_and(|p| p != first) && restarted_alarms(&data).len() == 1
    });
    let alarm = &restarted_alarms(&data)[0];
    assert!(alarm.detail.contains("did not answer"), "{alarm:?}");
    let second = service_pid(&data).unwrap();
    watchdog.wait_answered(second);

    // Freeze: the process exists but answers nothing.
    signal(second, Signal::STOP);
    common::wait_until(
        Duration::from_secs(120),
        "a restart after the freeze",
        || service_pid(&data).is_some_and(|p| p != second) && restarted_alarms(&data).len() == 2,
    );
    // The frozen instance was terminated, not left behind.
    common::wait_until(
        Duration::from_secs(10),
        "the frozen instance to be gone",
        || {
            std::fs::read_to_string(format!("/proc/{second}/stat")).map_or(true, |s| {
                s.rsplit(')')
                    .next()
                    .unwrap_or("")
                    .trim_start()
                    .starts_with('Z')
            })
        },
    );
    // The log stayed one intact chain across all three service processes.
    let recs = records(&data);
    assert!(recs.iter().all(|r| r.kind != "log.tampered"), "{recs:?}");
    assert!(started(&data) >= 3);
    drop(watchdog);
}
