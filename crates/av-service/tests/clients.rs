// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The clients of the service (Phase 9 WP J, D-178, D-179): the real `av-cli service …`,
//! `av-cli tlog verify` and `av-agent` programs against a service core running in this test
//! process. The service allows exactly the client program under test (by path and SHA-256), and
//! the clients verify that the endpoint is served by this test binary (`--server`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod common;

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use av_ipc::policy::{AllowedImage, ClientRole, file_sha256};
use av_service::{ServiceCore, host};
use av_update::ArtefactKind;
use common::{Install, alarms_of, test_rule, wait_until};

/// A program Cargo built next to the test binaries (`cargo test --workspace` builds them).
fn built(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().and_then(Path::parent).unwrap();
    let path = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "{} is missing: build it with `cargo build -p {name}` (`cargo test --workspace` does)",
        path.display()
    );
    path
}

/// Starts the service allowing `program` in `role` (and this test binary as the watchdog, only
/// so that it can wait for the endpoint with a ping).
fn start_for(inst: &Install, program: &Path, role: ClientRole) -> (ServiceCore, host::Running) {
    let mut opts = inst.options();
    opts.clients = Some(vec![
        AllowedImage {
            role,
            path: program.to_path_buf(),
            sha256: file_sha256(program).unwrap(),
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

fn me() -> PathBuf {
    std::env::current_exe().unwrap()
}

/// `av-cli service --endpoint … --server <this test> <args>`.
fn cli(inst: &Install, args: &[&str]) -> Output {
    Command::new(built("av-cli"))
        .arg("service")
        .arg("--endpoint")
        .arg(&inst.endpoint.0)
        .arg("--server")
        .arg(me())
        .args(args)
        .output()
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn json_lines(o: &Output) -> Vec<serde_json::Value> {
    text(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

#[test]
fn cli_service_status_alarms_check_stop_and_update() {
    let inst = Install::new();
    let (core, running) = start_for(&inst, &built("av-cli"), ClientRole::Cli);

    let o = cli(&inst, &["--format", "jsonl", "status"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let v = json_lines(&o);
    assert_eq!(v[0]["type"], "service_status");
    assert_eq!(v[0]["status"]["pid"], std::process::id());
    assert_eq!(v[0]["status"]["response_mode"], "policy");
    let o = cli(&inst, &["status"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).contains("response mode: policy"));

    // Alarms: service text is escaped in human output and intact in JSON.
    core.alarm("test.cli", "evil\u{1b}[2Jname\u{202E}txt.exe");
    let o = cli(&inst, &["alarms", "--since", "0"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    let line = out.lines().find(|l| l.contains("test.cli")).unwrap();
    assert!(line.contains("ALARM") && line.contains("\\u{001B}") && line.contains("\\u{202E}"));
    assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
    let o = cli(
        &inst,
        &[
            "--format", "jsonl", "alarms", "--since", "0", "--max", "256",
        ],
    );
    let v = json_lines(&o);
    let rec = v
        .iter()
        .find(|x| x["type"] == "service_alarm" && x["record"]["kind"] == "test.cli")
        .unwrap();
    assert_eq!(rec["record"]["detail"], "evil\u{1b}[2Jname\u{202E}txt.exe");
    let summary = v.last().unwrap();
    assert_eq!(summary["type"], "service_alarms_summary");
    let next = summary["next_since"].as_u64().unwrap();
    let o = cli(
        &inst,
        &["--format", "jsonl", "alarms", "--since", &next.to_string()],
    );
    assert_eq!(json_lines(&o).len(), 1, "nothing after next_since");

    // Check: intact (0), then a finding (1).
    let o = cli(&inst, &["check"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stdout));
    assert!(text(&o.stdout).contains("integrity: intact"));
    std::fs::write(core.layout().config_file(), "monitor_interval_secs = 7\n").unwrap();
    let o = cli(&inst, &["--format", "jsonl", "check"]);
    assert_eq!(o.status.code(), Some(1));
    let v = json_lines(&o);
    assert_eq!(v[0]["intact"], false);
    assert!(
        v[0]["findings"][0]
            .as_str()
            .unwrap()
            .starts_with("tamper.config: ")
    );
    let o = cli(&inst, &["status"]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "integrity findings make status exit 1"
    );

    // Authorise one stop.
    assert!(!core.request_stop());
    let o = cli(&inst, &["authorise-stop", "--reason", "client test"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(core.request_stop());
    let auth = common::records(&core)
        .into_iter()
        .find(|r| r.kind == "service.stop_authorised")
        .unwrap();
    assert_eq!(
        auth.fields.get("reason").map(String::as_str),
        Some("client test")
    );

    // Apply a signed update (relative path made absolute by the client), then a bad one.
    let good = inst.update(
        "u1",
        1,
        &[(ArtefactKind::Yara, "a.yar", &test_rule("cli-marker"))],
    );
    let o = Command::new(built("av-cli"))
        .current_dir(good.parent().unwrap())
        .args(["service", "--endpoint", &inst.endpoint.0, "--server"])
        .arg(me())
        .args(["update-apply", "u1"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("definition set 1 is active"));
    assert_eq!(core.status().definitions.active, Some(1));
    let replay = inst.update(
        "u0",
        1,
        &[(ArtefactKind::Yara, "a.yar", &test_rule("other"))],
    );
    let o = cli(
        &inst,
        &[
            "--format",
            "jsonl",
            "update-apply",
            replay.to_str().unwrap(),
        ],
    );
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(json_lines(&o)[0]["type"], "service_error");
    let o = cli(&inst, &["update-apply", "/nonexistent/openav-update"]);
    assert_eq!(o.status.code(), Some(3));
    running.stop();
}

/// No request reached the service: no verb or image was refused and nothing was decoded. (A
/// client that disconnects right after checking the server leaves at most a "no complete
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

#[test]
fn cli_refuses_an_unexpected_server() {
    let inst = Install::new();
    let (core, running) = start_for(&inst, &built("av-cli"), ClientRole::Cli);
    let before = common::records(&core).len();
    // The endpoint is served by this test binary, but the client expects av-service.
    let o = Command::new(built("av-cli"))
        .args(["service", "--endpoint", &inst.endpoint.0, "--server"])
        .arg(&inst.worker)
        .arg("status")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(
        text(&o.stderr).contains("unexpected server"),
        "{}",
        text(&o.stderr)
    );
    // Nothing was sent: the service saw a connection without a request at most.
    assert_no_request_received(&common::records(&core)[before..]);
    running.stop();
}

#[test]
fn cli_privileged_verbs_need_the_cli_role() {
    let inst = Install::new();
    // The service allows av-cli only as an agent: administrative verbs are refused and alarmed.
    let (core, running) = start_for(&inst, &built("av-cli"), ClientRole::Agent);
    let o = cli(&inst, &["check"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(text(&o.stderr).contains("denied"), "{}", text(&o.stderr));
    assert_eq!(alarms_of(&core, "tamper.ipc_client").len(), 1);
    running.stop();
}

#[test]
fn tlog_verify_reports_intact_tampered_and_sealed_segments() {
    let inst = Install::new();
    let core = inst.start();
    for i in 0..5 {
        core.alarm("test.verify", &format!("record {i}"));
    }
    let log = core.layout().log_dir();
    let verify = |format: &str| {
        Command::new(built("av-cli"))
            .args(["tlog", "verify", "--format", format])
            .arg(&log)
            .output()
            .unwrap()
    };
    let o = verify("human");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}{}",
        text(&o.stdout),
        text(&o.stderr)
    );
    assert!(text(&o.stdout).contains("result: intact"));

    // Edit one record: tampered (exit 1), named in the output.
    let file = log.join(av_tlog::LOG_FILE);
    let original = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, original.replace("record 2", "record X")).unwrap();
    let o = verify("jsonl");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stdout));
    let v = json_lines(&o);
    assert_eq!(v[0]["segment"]["role"], "current");
    assert_eq!(v[0]["segment"]["intact"], false);
    assert_eq!(v.last().unwrap()["intact"], false);

    // The service seals it: the new segment verifies, the sealed one is listed.
    assert!(!core.check_integrity().is_empty());
    let o = verify("human");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stdout));
    let out = text(&o.stdout);
    assert!(out.contains("sealed segment events."), "{out}");
    assert!(out.contains("1 sealed after earlier tampering"), "{out}");

    // A wrong key: nothing verifies.
    let wrong = inst.tmp.path().join("wrong.key");
    std::fs::write(&wrong, [1u8; av_tlog::KEY_LEN]).unwrap();
    let o = Command::new(built("av-cli"))
        .args(["tlog", "verify", "--key"])
        .arg(&wrong)
        .arg(&log)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stdout));
}

/// Runs `av-agent` in the background and collects its JSON lines.
fn spawn_agent(inst: &Install, server: &Path, secs: u64) -> std::process::Child {
    Command::new(built("av-agent"))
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
    let (core, running) = start_for(&inst, &built("av-agent"), ClientRole::Agent);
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
    let (core, running) = start_for(&inst, &built("av-agent"), ClientRole::Agent);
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
