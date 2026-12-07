// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The session agent against a service core running in this test process (Phase 9 WP J,
//! D-179). The tests live in the package that owns the `av-agent` program, so Cargo builds it
//! for them (`CARGO_BIN_EXE_av-agent`); the service helpers are shared with the `av-service`
//! integration tests. The service allows exactly this agent program (by path and SHA-256), and
//! the agent verifies that the endpoint is served by this test binary (`--server`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

#[path = "../../av-service/tests/common/mod.rs"]
mod common;

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use av_ipc::policy::{AllowedImage, ClientRole, file_sha256};
use av_service::{ServiceCore, host};
use common::{Install, alarms_of, wait_until};

fn agent() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_av-agent"))
}

fn me() -> PathBuf {
    std::env::current_exe().unwrap()
}

/// Starts the service allowing the agent (and this test binary as the watchdog, only so that it
/// can wait for the endpoint with a ping).
fn start(inst: &Install) -> (ServiceCore, host::Running) {
    let mut opts = inst.options();
    opts.clients = Some(vec![
        AllowedImage {
            role: ClientRole::Agent,
            path: agent(),
            sha256: file_sha256(&agent()).unwrap(),
        },
        AllowedImage {
            role: ClientRole::Watchdog,
            path: me(),
            sha256: file_sha256(&me()).unwrap(),
        },
    ]);
    let core = ServiceCore::start(opts).unwrap();
    let running = host::run(&core);
    wait_until(Duration::from_secs(10), "the endpoint", || {
        av_ipc::call(&inst.endpoint, None, &av_ipc::Request::Ping).is_ok()
    });
    (core, running)
}

fn json_lines(o: &Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

/// No request reached the service: no verb or image was refused and nothing was decoded. (An
/// agent that disconnects right after checking the server leaves at most a "no complete
/// request" warning, or an "unidentifiable IPC client" alarm when it exited before the service
/// could identify it.)
fn assert_no_request_received(records: &[av_tlog::Record]) {
    for r in records {
        assert!(
            !(r.kind == "tamper.ipc_client" && r.detail.contains("not allowed")),
            "{r:?}"
        );
        assert!(
            !(r.kind == "ipc.bad_request" && r.detail.contains("malformed")),
            "{r:?}"
        );
    }
}

/// Runs `av-agent` in the background with JSON lines on stdout.
fn spawn_agent(inst: &Install, server: &Path, secs: u64) -> std::process::Child {
    Command::new(agent())
        .args(["--endpoint", &inst.endpoint.0, "--server"])
        .arg(server)
        .args([
            "--interval-secs",
            "1",
            "--for-secs",
            &secs.to_string(),
            "--format",
            "jsonl",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn agent_relays_new_alarms_to_its_session() {
    let inst = Install::new();
    let (core, running) = start(&inst);
    core.alarm("test.before", "written before the agent connected");
    let mut child = spawn_agent(&inst, &me(), 8);
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<serde_json::Value>();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let line = line.unwrap();
            tx.send(serde_json::from_str(&line).unwrap()).unwrap();
        }
    });
    let first = rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(first["type"], "agent_connected", "{first}");
    core.alarm("test.after", "written after the agent connected");
    let mut seen = Vec::new();
    while let Ok(v) = rx.recv_timeout(Duration::from_secs(20)) {
        seen.push(v);
    }
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    let kinds: Vec<&str> = seen
        .iter()
        .filter(|v| v["type"] == "agent_record")
        .map(|v| v["record"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["test.after"], "{seen:?}");
    // The agent only reads: no alarm about it on the service side.
    assert!(alarms_of(&core, "tamper.ipc_client").is_empty());
    running.stop();
}

#[test]
fn agent_reports_an_untrusted_server_and_sends_nothing() {
    let inst = Install::new();
    let (core, running) = start(&inst);
    let child = spawn_agent(&inst, &inst.worker, 3);
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success());
    let v = json_lines(&o);
    let untrusted: Vec<_> = v
        .iter()
        .filter(|x| x["type"] == "agent_untrusted_server")
        .collect();
    assert_eq!(untrusted.len(), 1, "reported once: {v:?}");
    assert!(v.iter().all(|x| x["type"] != "agent_connected"));
    assert_no_request_received(&common::records(&core));
    running.stop();
}

/// The tray's status poll (Phase 12, `fetch_status`) against the real service, and the model it
/// feeds: a verified status, an impostor endpoint reported as untrusted.
#[test]
fn tray_status_poll_reads_the_verified_service() {
    use av_agent::ui::{Health, Model, StatusError};
    let inst = Install::new();
    let (core, running) = start(&inst);
    let target = av_agent::Target {
        endpoint: inst.endpoint.clone(),
        server: me(),
    };
    let status = av_agent::fetch_status(&target).unwrap();
    assert_eq!(status.pid, std::process::id());
    let mut model = Model::new();
    let now = std::time::Instant::now();
    assert!(model.on_status(Ok(status), now).is_none());
    assert!(
        matches!(model.health(), Health::Protected | Health::Degraded(_)),
        "{:?}",
        model.health()
    );

    let impostor = av_agent::Target {
        endpoint: inst.endpoint.clone(),
        server: inst.worker.clone(),
    };
    let e = av_agent::fetch_status(&impostor).unwrap_err();
    assert!(matches!(e, StatusError::Untrusted(_)), "{e:?}");
    assert!(model.on_status(Err(e), now).is_some());
    assert!(matches!(model.health(), Health::Untrusted(_)));
    assert_no_request_received(&common::records(&core));
    running.stop();
}
