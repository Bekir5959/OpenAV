// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The default response policy taken by the service (Phase 9 WP H, P-VK-1): reversible
//! quarantine on decisive evidence, trust softens only the irreversible part, passive mode
//! alerts only, every detection recorded with `response_planned` / `response_taken`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::{Path, PathBuf};

use av_core::{Direction, Reputation, SignalSource, Verdict};
use av_service::response::Action;
use av_tlog::{Record, Severity};
use av_worker::report::{SignalSummary, WorkerReport};
use common::{Install, records};

fn eicar_file(dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, av_testkit::eicar()).unwrap();
    p
}

/// What the worker reports for EICAR (decisive YARA hit), with the file's real SHA-256.
fn report_for(path: &Path, verdict: Verdict, decisive: bool) -> WorkerReport {
    let sha = av_ipc::policy::file_sha256(path).unwrap();
    WorkerReport {
        verdict,
        score: 100,
        complete: true,
        reasons: Vec::new(),
        reputation: Reputation::Unknown,
        decisive,
        listed_signer: false,
        hash_mismatch: false,
        signals: vec![SignalSummary {
            source: SignalSource::Yara,
            id: "EICAR_TEST_FILE".into(),
            direction: Direction::Malicious,
            score: 100,
            path: String::new(),
        }],
        sha256: av_update::hex(&sha),
        objects: 1,
        explanation: None,
    }
}

fn detection(core: &av_service::ServiceCore, path: &Path) -> Record {
    records(core)
        .into_iter()
        .rev()
        .find(|r| {
            r.kind == "detection.file"
                && r.fields.get("path").map(String::as_str) == Some(&*path.display().to_string())
        })
        .unwrap_or_else(|| panic!("no detection record for {}", path.display()))
}

fn field<'a>(r: &'a Record, k: &str) -> &'a str {
    r.fields.get(k).map_or("", String::as_str)
}

#[test]
fn decisive_malicious_file_is_quarantined_and_recorded() {
    let inst = Install::new();
    let core = inst.start();
    let p = eicar_file(&inst.tmp.path().join("w"), "eicar.com");
    let out = core.respond(&p, &report_for(&p, Verdict::Malicious, true));
    assert_eq!(out.planned, Action::Quarantine);
    assert!(out.taken.starts_with("quarantine "), "{}", out.taken);
    assert!(!out.taken.contains("failed"), "{}", out.taken);
    assert!(!p.exists(), "the original is removed");
    let r = detection(&core, &p);
    assert_eq!(r.severity, Severity::Alarm);
    assert_eq!(field(&r, "verdict"), "malicious");
    assert_eq!(field(&r, "response_planned"), "quarantine");
    assert_eq!(field(&r, "response_taken"), out.taken);
    assert_eq!(field(&r, "signals"), "EICAR_TEST_FILE");
    assert!(!r.fields.contains_key("softened"));
}

#[test]
fn trust_softens_only_the_irreversible_part_never_for_interpreters() {
    let inst = Install::new();
    let core = inst.start();
    let dir = inst.tmp.path().join("w");
    let trusted = eicar_file(&dir, "tool.exe");
    let mut rep = report_for(&trusted, Verdict::Malicious, true);
    rep.reputation = Reputation::Known;
    let out = core.respond(&trusted, &rep);
    assert_eq!(out.planned, Action::AlertAndAsk);
    assert!(
        trusted.exists(),
        "trusted file is not quarantined automatically"
    );
    let r = detection(&core, &trusted);
    assert_eq!(r.severity, Severity::Alarm, "the alert stays");
    assert!(field(&r, "softened").contains("trusted"));

    // The same trust on a script host does not soften (the image is trusted, the code is not).
    let host = eicar_file(&dir, "PowerShell.exe");
    let mut rep = report_for(&host, Verdict::Malicious, true);
    rep.reputation = Reputation::Known;
    assert_eq!(core.respond(&host, &rep).planned, Action::Quarantine);
    assert!(!host.exists());

    // A listed signer or a signature hash mismatch cancels the trust as well.
    for (name, listed, mismatch) in [("a.exe", true, false), ("b.exe", false, true)] {
        let f = eicar_file(&dir, name);
        let mut rep = report_for(&f, Verdict::Malicious, true);
        rep.reputation = Reputation::Known;
        rep.listed_signer = listed;
        rep.hash_mismatch = mismatch;
        assert_eq!(core.respond(&f, &rep).planned, Action::Quarantine, "{name}");
        assert!(!f.exists(), "{name}");
    }
}

#[test]
fn non_decisive_and_suspicious_results_alert_only() {
    let inst = Install::new();
    let core = inst.start();
    let dir = inst.tmp.path().join("w");
    let score_only = eicar_file(&dir, "score.bin");
    let out = core.respond(
        &score_only,
        &report_for(&score_only, Verdict::Malicious, false),
    );
    assert_eq!(out.planned, Action::AlertAndAsk);
    assert!(score_only.exists());
    assert!(field(&detection(&core, &score_only), "softened").contains("decisive"));

    let sus = eicar_file(&dir, "sus.bin");
    let out = core.respond(&sus, &report_for(&sus, Verdict::Suspicious, false));
    assert_eq!(out.planned, Action::Alert);
    let r = detection(&core, &sus);
    assert_eq!(r.severity, Severity::Warning);
    assert_eq!(field(&r, "response_taken"), "alert");

    let clean = eicar_file(&dir, "clean.bin");
    let out = core.respond(&clean, &report_for(&clean, Verdict::Clean, false));
    assert_eq!(out.planned, Action::None);
    assert!(
        records(&core).iter().all(
            |r| r.fields.get("path").map(String::as_str) != Some(&*clean.display().to_string())
        ),
        "clean results are not recorded"
    );
}

#[test]
fn a_file_changed_after_the_scan_is_not_quarantined() {
    let inst = Install::new();
    let core = inst.start();
    let p = eicar_file(&inst.tmp.path().join("w"), "swap.com");
    let rep = report_for(&p, Verdict::Malicious, true);
    std::fs::write(&p, b"replaced after the scan").unwrap();
    let out = core.respond(&p, &rep);
    assert_eq!(out.planned, Action::Quarantine);
    assert!(out.taken.starts_with("quarantine failed"), "{}", out.taken);
    assert_eq!(std::fs::read(&p).unwrap(), b"replaced after the scan");
    assert_eq!(field(&detection(&core, &p), "response_taken"), out.taken);
}

#[test]
fn passive_mode_alerts_without_quarantine() {
    let inst = Install::new();
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        "response = \"passive\"\n",
    )
    .unwrap();
    let core = inst.start();
    assert_eq!(core.status().response_mode, "passive");
    let p = eicar_file(&inst.tmp.path().join("w"), "eicar.com");
    let out = core.respond(&p, &report_for(&p, Verdict::Malicious, true));
    assert_eq!(out.planned, Action::Alert);
    assert!(p.exists());
    let r = detection(&core, &p);
    assert_eq!(r.severity, Severity::Alarm);
    assert_eq!(field(&r, "softened"), "passive mode");
}
