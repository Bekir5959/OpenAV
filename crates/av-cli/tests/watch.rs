// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! End-to-end test of `av-cli watch` (Phase 3 acceptance criterion: a newly written EICAR is
//! caught within seconds). Linux only: uses the inotify development sensor.
#![cfg(target_os = "linux")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

struct Watch {
    child: Child,
    lines: mpsc::Receiver<Value>,
}

impl Watch {
    fn start(dir: &Path, secs: u64, extra: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_av-cli"))
            .args([
                "watch",
                "--format",
                "jsonl",
                "--for-secs",
                &secs.to_string(),
            ])
            .args(extra)
            .arg(dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn av-cli");
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Ok(v) = serde_json::from_str::<Value>(&line)
                    && tx.send(v).is_err()
                {
                    break;
                }
            }
        });
        // Wait for the start-up marker (built-in rules compile first, which takes a variable
        // time when several test processes start at once), then give the sensor threads time to
        // arm their watches (the Windows directory readers arm asynchronously).
        let (ready_tx, ready_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut ready = Some(ready_tx);
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if line.starts_with("ready: ")
                    && let Some(tx) = ready.take()
                {
                    let _ = tx.send(());
                }
            }
        });
        ready_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("av-cli watch did not report ready");
        std::thread::sleep(Duration::from_millis(1500));
        Self { child, lines: rx }
    }

    /// Waits for a file record whose path ends with `suffix`.
    fn record_for(&self, suffix: &str, timeout: Duration) -> Option<Value> {
        let deadline = Instant::now() + timeout;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(v)
                    if v["type"] == "file"
                        && v["path"].as_str().is_some_and(|p| p.ends_with(suffix)) =>
                {
                    return Some(v);
                }
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// Collects every remaining record until the process exits; returns (records, exit code).
    fn finish(mut self) -> (Vec<Value>, i32) {
        let status = self.child.wait().expect("wait");
        let rest = self.lines.iter().collect();
        (rest, status.code().unwrap_or(-1))
    }
}

#[test]
fn new_eicar_is_detected_within_two_seconds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = Watch::start(dir.path(), 5, &[]);
    let written = Instant::now();
    std::fs::write(dir.path().join("download.com"), av_testkit::eicar()).expect("write");
    let rec = w
        .record_for("download.com", Duration::from_secs(4))
        .expect("no record for the EICAR file");
    assert!(
        written.elapsed() < Duration::from_secs(2),
        "took {:?}",
        written.elapsed()
    );
    assert_eq!(rec["report"]["verdict"], "malicious");
    let (rest, code) = w.finish();
    assert_eq!(code, 2, "malicious run must exit 2");
    let summary = rest
        .iter()
        .find(|v| v["type"] == "watch_summary")
        .expect("summary");
    assert_eq!(summary["summary"]["malicious"], 1);
}

#[test]
fn eicar_inside_a_new_zip_in_a_new_subdirectory_is_detected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = Watch::start(dir.path(), 5, &[]);
    let sub = dir.path().join("new").join("deeper");
    std::fs::create_dir_all(&sub).expect("mkdir");
    let eicar = av_testkit::eicar();
    std::fs::write(
        sub.join("a.zip"),
        av_testkit::zip(&[("inner/x.txt", &eicar)]),
    )
    .expect("write");
    let rec = w
        .record_for("a.zip", Duration::from_secs(4))
        .expect("no record for the zip");
    assert_eq!(rec["report"]["verdict"], "malicious");
    let _ = w.finish();
}

#[test]
fn a_populated_directory_moved_into_the_root_is_scanned() {
    // Review finding H-1: the files inside a moved-in directory produce no events of their own.
    let outside = tempfile::tempdir().expect("tempdir");
    let staged = outside.path().join("staged");
    std::fs::create_dir_all(staged.join("inner")).expect("mkdir");
    std::fs::write(
        staged.join("inner").join("payload.com"),
        av_testkit::eicar(),
    )
    .expect("write");
    // Same file system, so the move is a rename (no per-file events).
    let dir = tempfile::tempdir_in(outside.path()).expect("tempdir");
    let w = Watch::start(dir.path(), 5, &[]);
    std::fs::rename(&staged, dir.path().join("moved")).expect("rename");
    let rec = w
        .record_for("payload.com", Duration::from_secs(4))
        .expect("file inside the moved-in directory was not scanned");
    assert_eq!(rec["report"]["verdict"], "malicious");
    let _ = w.finish();
}

#[test]
fn symlink_to_an_outside_eicar_is_not_followed() {
    let outside = tempfile::tempdir().expect("tempdir");
    let target = outside.path().join("payload.com");
    std::fs::write(&target, av_testkit::eicar()).expect("write");
    let dir = tempfile::tempdir().expect("tempdir");
    let w = Watch::start(dir.path(), 3, &[]);
    std::os::unix::fs::symlink(&target, dir.path().join("link.com")).expect("symlink");
    std::fs::write(dir.path().join("clean.txt"), b"hello").expect("write");
    let (rest, code) = w.finish();
    assert!(
        rest.iter().all(|v| v["report"]["verdict"] != "malicious"),
        "a link must not be followed: {rest:?}"
    );
    assert!(
        rest.iter()
            .any(|v| v["path"].as_str().is_some_and(|p| p.ends_with("clean.txt")))
    );
    assert_eq!(code, 0);
}

#[test]
fn initial_scan_finds_existing_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("old.com"), av_testkit::eicar()).expect("write");
    let w = Watch::start(dir.path(), 3, &["--initial-scan"]);
    let (rest, code) = w.finish();
    assert!(
        rest.iter().any(|v| v["report"]["verdict"] == "malicious"),
        "existing EICAR not found: {rest:?}"
    );
    assert_eq!(code, 2);
}

#[test]
fn a_linked_root_is_refused() {
    let real = tempfile::tempdir().expect("tempdir");
    let holder = tempfile::tempdir().expect("tempdir");
    let link = holder.path().join("root-link");
    std::os::unix::fs::symlink(real.path(), &link).expect("symlink");
    let out = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(["watch", "--for-secs", "1"])
        .arg(&link)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(3));
}
