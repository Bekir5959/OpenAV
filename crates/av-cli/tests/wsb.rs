// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `detonate --sandbox windows`, `consent … local-sandbox` and `wsb-record` through the real
//! `av-cli` binary (`docs/WSB_PLAN.md`). CI runners cannot run Windows Sandbox, so these cover
//! argument handling, consent records, refusals and that the recorder never runs outside the
//! sandbox; the end-to-end run is the manual acceptance (WSB_PLAN §6). The sample is EICAR,
//! assembled at run time.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    dir: tempfile::TempDir,
    config: PathBuf,
    sample: PathBuf,
}

fn env(extra: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("wsb.toml");
    std::fs::write(
        &config,
        format!("[log]\npath = \"analysis.jsonl\"\n{extra}"),
    )
    .unwrap();
    let sample = dir.path().join("eicar.com");
    std::fs::write(&sample, av_testkit::eicar()).unwrap();
    Env {
        dir,
        config,
        sample,
    }
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(args)
        .env_remove("USERNAME")
        .output()
        .unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn records(env: &Env) -> Vec<serde_json::Value> {
    let path = env.dir.path().join("analysis.jsonl");
    if !path.exists() {
        return Vec::new();
    }
    av_remote::log::verify(&std::fs::read(path).unwrap())
        .expect("analysis log verifies")
        .iter()
        .map(|r| serde_json::to_value(r).unwrap())
        .collect()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn consent_for_local_sandbox_has_two_endpoints() {
    let e = env("");
    let c = s(&e.config);
    let o = cli(&["consent", "--config", c, "grant", "local-sandbox"]);
    assert_eq!(
        o.status.code(),
        Some(3),
        "nothing recorded without --accept"
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("EXECUTE"));
    assert!(records(&e).is_empty());
    let o = cli(&[
        "consent",
        "--config",
        c,
        "grant",
        "local-sandbox",
        "--accept",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let o = cli(&["consent", "--config", c, "status"]);
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        text.lines().any(|l| l.contains("local-sandbox")
            && l.contains("granted")
            && !l.contains("not")
            && l.ends_with("windows-sandbox:offline")),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("not granted") && l.ends_with("windows-sandbox:networked")),
        "{text}"
    );
    let o = cli(&[
        "consent",
        "--config",
        c,
        "grant",
        "llm",
        "--networking",
        "--accept",
    ]);
    assert_eq!(o.status.code(), Some(3));
    let o = cli(&[
        "consent",
        "--config",
        c,
        "grant",
        "local-sandbox",
        "--networking",
        "--accept",
    ]);
    assert_eq!(o.status.code(), Some(0));
    let r = records(&e);
    assert_eq!(r.len(), 2);
    assert_eq!(r[1]["endpoint"], "windows-sandbox:networked");
    assert_eq!(r[1]["scope"], "local-sandbox");
}

#[test]
fn detonate_windows_argument_checks() {
    let e = env("");
    let (c, f) = (s(&e.config), s(&e.sample));
    for args in [
        vec![
            "detonate",
            "--sandbox",
            "windows",
            "--config",
            c,
            f,
            "--lookup-only",
        ],
        vec!["detonate", "--config", c, f, "--run-secs", "30"],
        vec!["detonate", "--config", c, f, "--networking"],
        vec![
            "detonate",
            "--sandbox",
            "windows",
            "--config",
            c,
            f,
            "--run-secs",
            "5",
        ],
    ] {
        let o = cli(&args);
        assert_eq!(o.status.code(), Some(3), "{args:?}");
    }
    assert!(records(&e).is_empty(), "usage errors write nothing");
    let bad = env("[wsb]\nunknown_key = 1\n");
    let o = cli(&[
        "detonate",
        "--sandbox",
        "windows",
        "--config",
        s(&bad.config),
        s(&bad.sample),
    ]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("invalid configuration"));
}

#[cfg(not(windows))]
#[test]
fn detonate_windows_is_refused_and_logged_off_windows() {
    let e = env("[wsb]\nrun_secs = 30\n");
    let o = cli(&[
        "detonate",
        "--sandbox",
        "windows",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--consent-once",
        "--format",
        "jsonl",
    ]);
    assert_eq!(o.status.code(), Some(3));
    let line = String::from_utf8_lossy(&o.stdout).into_owned();
    let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(v["backend"], "windows-sandbox");
    assert!(
        v["sandbox_error"]
            .as_str()
            .unwrap()
            .contains("only on Windows")
    );
    assert_eq!(v["combined"]["verdict"], "clean");
    let r = records(&e);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["kind"], "detonation_failure");
    assert_eq!(r[0]["outcome"], "refused");
    assert!(!e.dir.path().join("wsb").exists(), "no run directory");
}

#[test]
fn wsb_record_refuses_outside_the_sandbox() {
    for args in [
        vec![
            "wsb-record",
            "--job",
            r"C:\OpenAV\in\job.json",
            "--out",
            r"C:\OpenAV\out",
        ],
        vec![
            "wsb-record",
            "--inside-windows-sandbox",
            "--job",
            r"C:\OpenAV\in\job.json",
            "--out",
            r"C:\OpenAV\out",
        ],
    ] {
        let o = cli(&args);
        assert_eq!(o.status.code(), Some(3), "{args:?}");
        assert!(stderr(&o).contains("wsb-record"), "{}", stderr(&o));
    }
    // Hidden from the help text.
    let o = cli(&["--help"]);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("wsb-record"));
}

#[test]
fn preflight_reports_without_running() {
    let e =
        env("[cape]\nendpoint = \"http://192.168.250.2:8000/apiv2\"\nallow_insecure_http = true\n");
    let c = s(&e.config);
    let o = cli(&[
        "detonate",
        "--config",
        c,
        "--preflight",
        "--format",
        "jsonl",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["backend"], "cape");
    assert_eq!(v["ready"], true);
    let states: Vec<(String, String)> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_string(),
                c["state"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(states.contains(&("transport".into(), "attention".into())));
    let o = cli(&[
        "detonate",
        "--sandbox",
        "windows",
        "--config",
        c,
        "--preflight",
        "--format",
        "jsonl",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["backend"], "windows-sandbox");
    #[cfg(not(windows))]
    {
        assert_eq!(o.status.code(), Some(3));
        assert_eq!(v["ready"], false);
        assert_eq!(v["checks"][0]["id"], "platform");
        assert_eq!(v["checks"][0]["state"], "blocking");
    }
    assert!(records(&e).is_empty(), "a preflight writes nothing");
    assert!(!e.dir.path().join("wsb").exists());
}

#[cfg(not(windows))]
#[test]
fn configured_default_backend_is_used() {
    let e = env("[detonation]\nbackend = \"windows-sandbox\"\n");
    let o = cli(&[
        "detonate",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--consent-once",
        "--format",
        "jsonl",
    ]);
    assert_eq!(o.status.code(), Some(3));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["backend"], "windows-sandbox");
    let bad = env("[detonation]\nbackend = \"vmware\"\n");
    let o = cli(&["detonate", "--config", s(&bad.config), s(&bad.sample)]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stderr(&o).contains("invalid configuration"));
    // A missing file argument is a usage error unless --preflight is given.
    let o = cli(&["detonate", "--config", s(&e.config)]);
    assert_ne!(o.status.code(), Some(0));
}
