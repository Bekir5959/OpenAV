// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 11 acceptance (`docs/PHASE11_PLAN.md` §5): **reports and votes are logged.**
//!
//! The real `av-cli` binary against a loopback mock CAPE and a mock LLM provider (no real
//! sandbox, model or sample: the EICAR test file from `av_testkit`). The analysis log must hold
//! every consent decision, lookup, submission, report, LLM request (with the evidence sent) and
//! vote — and every failure (timeout, refusal) — in a valid hash chain, and nothing may be sent
//! without consent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use av_testkit::mock_http::{MockResponse, MockServer, RecordedRequest};

const REPORT: &str = r#"{"malscore": 9.0, "detections": [{"family": "TestFamily"}],
  "signatures": [{"name": "persistence_autorun", "description": "Run key", "severity": 4, "confidence": 90}],
  "ttps": [{"signature": "persistence_autorun", "ttps": ["T1547.001"]}],
  "network": {"domains": [{"domain": "c2.example.net"}]}}"#;

fn mock_cape(statuses: &'static [&'static str]) -> MockServer {
    let polls = Arc::new(AtomicUsize::new(0));
    MockServer::start(move |r: &RecordedRequest| {
        if r.path.contains("/tasks/search/sha256/") {
            MockResponse::json(200, r#"{"data": [], "error": false}"#)
        } else if r.path.ends_with("/tasks/create/file/") {
            MockResponse::json(200, r#"{"data": {"task_ids": [5]}, "errors": []}"#)
        } else if r.path.contains("/tasks/status/") {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            let s = statuses[n.min(statuses.len() - 1)];
            MockResponse::json(200, format!(r#"{{"error": false, "data": "{s}"}}"#))
        } else if r.path.contains("/tasks/get/report/") {
            MockResponse::json(200, REPORT)
        } else {
            MockResponse::body(404, "")
        }
    })
}

fn mock_llm(answer: &'static str, stop: &'static str) -> MockServer {
    MockServer::start(move |_| {
        MockResponse::json(
            200,
            serde_json::json!({"type": "message", "role": "assistant", "content": [{"type": "text", "text": answer}], "stop_reason": stop}).to_string(),
        )
    })
}

const VOTE: &str = r#"{"verdict":"malicious","confidence":80,"rationale":"Test signature and persistence.","techniques":["T1547.001"]}"#;

struct Env {
    dir: tempfile::TempDir,
    config: PathBuf,
    sample: PathBuf,
}

fn env(cape: &MockServer, llm: &MockServer, extra_cape: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("llm.key"), "sk-acceptance-key\n").unwrap();
    std::fs::write(dir.path().join("cape.token"), "cape-token\n").unwrap();
    // Secret files must be private to their owner (D-258).
    #[cfg(unix)]
    for f in ["llm.key", "cape.token"] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path().join(f), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let config = dir.path().join("phase11.toml");
    let key = dir.path().join("llm.key");
    let token = dir.path().join("cape.token");
    std::fs::write(
        &config,
        format!(
            "[log]\npath = \"analysis.jsonl\"\n\n[cape]\nendpoint = \"{}/apiv2\"\ntoken_file = {:?}\npoll_initial_secs = 1\npoll_max_secs = 1\n{extra_cape}\n\n[llm]\nprovider = \"anthropic\"\nendpoint = \"{}\"\nkey_file = {:?}\ntimeout_secs = 10\n",
            cape.url(),
            token.to_string_lossy(),
            llm.url(),
            key.to_string_lossy()
        ),
    )
    .unwrap();
    let sample = dir.path().join("sample.com");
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
        .output()
        .unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn log_kinds(env: &Env) -> Vec<(String, String)> {
    let bytes = std::fs::read(env.dir.path().join("analysis.jsonl")).unwrap();
    let records = av_remote::log::verify(&bytes).expect("analysis log hash chain verifies");
    records
        .iter()
        .map(|r| {
            let v = serde_json::to_value(r).unwrap();
            (
                v["kind"].as_str().unwrap().to_string(),
                v["outcome"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn has(kinds: &[(String, String)], kind: &str, outcome: &str) -> bool {
    kinds.iter().any(|(k, o)| k == kind && o == outcome)
}

#[test]
fn reports_and_votes_are_logged() {
    let cape = mock_cape(&["running", "reported"]);
    let llm = mock_llm(VOTE, "end_turn");
    let e = env(&cape, &llm, "");

    // Without --accept nothing is recorded.
    let o = cli(&["consent", "--config", s(&e.config), "grant", "cape-upload"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stdout).contains("complete content"));
    assert!(!e.dir.path().join("analysis.jsonl").exists());

    for scope in ["cape-upload", "llm"] {
        let o = cli(&[
            "consent",
            "--config",
            s(&e.config),
            "grant",
            scope,
            "--accept",
        ]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    let status = cli(&["consent", "--config", s(&e.config), "status"]);
    let status = String::from_utf8_lossy(&status.stdout);
    assert!(
        status
            .lines()
            .any(|l| l.starts_with("cape-upload") && l.contains("granted"))
    );

    let o = cli(&[
        "analyze",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--detonate",
        "--format",
        "jsonl",
    ]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "EICAR is malicious; stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let rec: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rec["detonation"]["task_id"], 5);
    assert_eq!(rec["llm"]["signal"]["id"], "LLM-VOTE-MALICIOUS");
    assert_eq!(rec["combined"]["verdict"], "malicious");
    let evidence = rec["evidence"].to_string();
    assert!(
        !evidence.contains("sample.com"),
        "the file name is never sent: {evidence}"
    );
    assert!(evidence.contains("DETONATE-FAMILY") || evidence.contains("TestFamily"));

    // What was sent: the upload carries the neutral name; the LLM request carries the evidence.
    let upload = cape
        .requests()
        .into_iter()
        .find(|r| r.method == "POST")
        .unwrap();
    assert!(String::from_utf8_lossy(&upload.body).contains("filename=\"sample.com\""));
    assert_eq!(upload.header("authorization"), Some("Token cape-token"));
    let llm_req = &llm.requests()[0];
    assert!(!String::from_utf8_lossy(&llm_req.body).contains(e.dir.path().to_str().unwrap()));

    let kinds = log_kinds(&e);
    for (kind, outcome) in [
        ("consent_granted", "ok"),
        ("detonation_lookup", "ok"),
        ("detonation_submission", "ok"),
        ("detonation_report", "ok"),
        ("llm_request", "ok"),
        ("llm_vote", "ok"),
    ] {
        assert!(
            has(&kinds, kind, outcome),
            "{kind}/{outcome} missing in {kinds:?}"
        );
    }
    let log_text = std::fs::read_to_string(e.dir.path().join("analysis.jsonl")).unwrap();
    assert!(
        !log_text.contains("sk-acceptance-key") && !log_text.contains("cape-token"),
        "secrets are never logged"
    );

    let v = cli(&[
        "analysis-log",
        "verify",
        "--config",
        s(&e.config),
        "--format",
        "jsonl",
    ]);
    assert_eq!(v.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&v.stdout).unwrap();
    assert_eq!(v["valid"], true);
    assert_eq!(v["kinds"]["llm_vote"], 1);
    assert_eq!(v["kinds"]["detonation_report"], 1);

    // Tampering is detected.
    let path = e.dir.path().join("analysis.jsonl");
    std::fs::write(&path, log_text.replacen("\"malicious\"", "\"benign\"", 1)).unwrap();
    let v = cli(&["analysis-log", "verify", "--log", s(&path)]);
    assert_eq!(v.status.code(), Some(3));
}

#[test]
fn failures_are_logged_too() {
    // The sandbox never finishes within the 1 s deadline; the model refuses.
    let cape = mock_cape(&["running"]);
    let llm = mock_llm("", "refusal");
    let e = env(&cape, &llm, "deadline_secs = 1");
    let o = cli(&[
        "analyze",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--detonate",
        "--consent-once",
        "--consent-once-upload",
        "--consent-once-llm",
        "--format",
        "jsonl",
    ]);
    // Still malicious (static YARA), the failures are reported, logged and on stderr.
    assert_eq!(o.status.code(), Some(2));
    let rec: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(
        rec["detonation_error"]
            .as_str()
            .unwrap()
            .contains("deadline")
    );
    assert!(rec["llm_error"].as_str().unwrap().contains("refusal"));
    let kinds = log_kinds(&e);
    assert!(has(&kinds, "consent_once", "ok"));
    assert!(has(&kinds, "detonation_failure", "timeout"), "{kinds:?}");
    assert!(has(&kinds, "llm_request", "ok"));
    assert!(has(&kinds, "llm_failure", "failed"), "{kinds:?}");
}

#[test]
fn without_consent_nothing_leaves_the_machine() {
    let cape = mock_cape(&["reported"]);
    let llm = mock_llm(VOTE, "end_turn");
    let e = env(&cape, &llm, "");
    let o = cli(&[
        "detonate",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--format",
        "jsonl",
    ]);
    assert_eq!(o.status.code(), Some(3));
    let o = cli(&[
        "analyze",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--format",
        "jsonl",
    ]);
    assert_eq!(o.status.code(), Some(2), "static verdict still reported");
    assert!(cape.requests().is_empty() && llm.requests().is_empty());
    let kinds = log_kinds(&e);
    assert_eq!(
        kinds
            .iter()
            .filter(|(k, o)| k == "consent_missing" && o == "refused")
            .count(),
        2
    );

    // A dry run shows the evidence and sends nothing.
    let o = cli(&[
        "analyze",
        "--config",
        s(&e.config),
        s(&e.sample),
        "--dry-run",
    ]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        text.contains("dry run, nothing sent") && text.contains("EICAR"),
        "{text}"
    );
    assert!(llm.requests().is_empty());
}

#[test]
fn bad_configurations_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.toml");
    for body in [
        "[log]\npath = \"a.jsonl\"\n[llm]\nprovider = \"anthropic\"\nendpoint = \"http://198.51.100.1\"\nkey_env = \"X\"\n",
        "[log]\npath = \"a.jsonl\"\n[llm]\nprovider = \"anthropic\"\nendpoint = \"https://user:pw@api.example\"\nkey_env = \"X\"\n",
        "[log]\npath = \"a.jsonl\"\nunknown = 1\n",
        "[log]\npath = \"a.jsonl\"\n[llm]\nprovider = \"anthropic\"\nendpoint = \"https://api.example\"\napi_key = \"sk-in-config\"\n",
    ] {
        std::fs::write(&cfg, body).unwrap();
        let o = cli(&["consent", "--config", s(&cfg), "grant", "llm", "--accept"]);
        assert_eq!(o.status.code(), Some(3), "{body}");
    }
    assert!(!dir.path().join("a.jsonl").exists());
}
