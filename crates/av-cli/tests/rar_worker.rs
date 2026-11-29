// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! End-to-end: `av-cli scan` reads RAR through the separate `av-rar-worker` program next to its
//! executable (D-80). With the worker, EICAR inside a RAR5 is detected; without it (or with
//! something else in its place) the container is reported as not scanned — never as clean and
//! complete — and the exit code is 3. EICAR is assembled at run time; nothing is executed but
//! the two programs.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use av_testkit as tk;
use serde_json::Value;

/// Runs `cli scan --format jsonl dir`; returns the exit code, the file records and the summary.
fn scan(cli: &Path, dir: &Path) -> (Option<i32>, Vec<Value>, Value) {
    let out = Command::new(cli)
        .args(["scan", "--format", "jsonl"])
        .arg(dir)
        .output()
        .expect("run av-cli");
    let mut records = Vec::new();
    let mut summary = Value::Null;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let v: Value = serde_json::from_str(line).expect("JSON line");
        match v["type"].as_str() {
            Some("summary") => summary = v,
            _ => records.push(v),
        }
    }
    (out.status.code(), records, summary)
}

fn rar_dir(name: &str, entry: &str, payload: &[u8]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rar-worker-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("scan")).unwrap();
    std::fs::write(
        dir.join("scan").join("a.rar"),
        tk::rar5_stored(entry, payload),
    )
    .unwrap();
    dir
}

/// A second "installation" of av-cli in `dir` (a hard link, or a copy across file systems).
fn install_cli(dir: &Path, name: &str) -> PathBuf {
    let target = dir.join(name);
    let cli = Path::new(env!("CARGO_BIN_EXE_av-cli"));
    if std::fs::hard_link(cli, &target).is_err() {
        std::fs::copy(cli, &target).unwrap();
    }
    target
}

#[test]
fn eicar_in_rar_is_detected_through_the_worker() {
    // The worker must have been built next to av-cli (`cargo test --workspace` builds it); a
    // missing worker fails here instead of being skipped.
    let worker = tk::rar_worker_program();
    let cli = Path::new(env!("CARGO_BIN_EXE_av-cli"));
    assert_eq!(
        worker.parent(),
        cli.parent(),
        "the worker sits next to av-cli"
    );
    let dir = rar_dir("present", "eicar.com", &tk::eicar());
    let (code, records, summary) = scan(cli, &dir.join("scan"));
    assert_eq!(code, Some(2), "malicious: {records:#?}");
    assert_eq!(records.len(), 1);
    let report = &records[0]["report"];
    assert_eq!(report["verdict"], "malicious", "{report:#}");
    assert_eq!(report["status"]["state"], "complete", "{report:#}");
    let child = &report["children"][0];
    assert_eq!(child["name"], "eicar.com");
    assert!(
        child["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "EICAR_TEST_FILE"),
        "{child:#}"
    );
    assert_eq!(summary["malicious"], 1);
    assert_eq!(summary["incomplete"], 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rar_without_a_worker_is_never_clean_and_complete() {
    // A harmless payload: a stored RAR carries EICAR in plain bytes, which the container's own
    // scan would report (Suspicious, exit code 1) and hide the exit code under test.
    let dir = rar_dir(
        "absent",
        "notes.txt",
        b"harmless content that only the worker could read",
    );
    let cli = install_cli(&dir, &format!("av-cli{}", std::env::consts::EXE_SUFFIX));
    let (code, records, summary) = scan(&cli, &dir.join("scan"));
    assert_eq!(code, Some(3), "incomplete scan: {records:#?}");
    let report = &records[0]["report"];
    assert_ne!(report["status"]["state"], "complete", "{report:#}");
    assert!(
        report
            .to_string()
            .contains("RAR worker unavailable: cannot start"),
        "{report:#}"
    );
    assert_eq!(summary["malicious"], 0);
    assert_eq!(summary["incomplete"], 1);

    // Something that is not a worker in its place (here: av-cli itself) fails the handshake.
    install_cli(
        &dir,
        &format!("av-rar-worker{}", std::env::consts::EXE_SUFFIX),
    );
    let (code, records, summary) = scan(&cli, &dir.join("scan"));
    assert_eq!(code, Some(3), "incomplete scan: {records:#?}");
    let report = &records[0]["report"];
    assert_ne!(report["status"]["state"], "complete", "{report:#}");
    assert!(
        report
            .to_string()
            .contains("RAR worker unavailable: handshake failed"),
        "{report:#}"
    );
    assert_eq!(summary["incomplete"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}
