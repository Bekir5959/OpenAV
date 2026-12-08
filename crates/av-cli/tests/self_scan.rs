// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli` carries every built-in rule set (YARA, capa, behaviour and the rest): a rule text in
//! the clear inside the program makes the program match its own rules, and the installed
//! service then refuses its own client in enforce mode (D-438, D-447). The program scanned with
//! itself is clean and no rule or model flags it. (A debug build is larger than the scan limit; its prefix, which holds the
//! read-only data, is what is scanned then.)
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::process::Command;

use serde_json::Value;

#[test]
fn av_cli_does_not_match_its_own_rules() {
    let cli = env!("CARGO_BIN_EXE_av-cli");
    let out = Command::new(cli)
        .args(["scan", "--format", "jsonl", cli])
        .output()
        .expect("run av-cli");
    let records: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &Value| v["type"] == "file")
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    let report = &records[0]["report"];
    assert_eq!(report["verdict"], "clean", "{report}");
    // No rule or model flags the program: every Suspicious or Malicious signal must come from
    // the structural PE or signature checks of an unsigned build (for example `SIG-UNSIGNED`,
    // `PE-TLS-CALLBACKS` on Windows), which are not rule text; YARA, capa, hash, fuzzy, ML or
    // name hits are not allowed (audit M-5 of the Phase 13 end-of-work audit).
    let hits: Vec<&Value> = report["signals"].as_array().map_or(Vec::new(), |s| {
        s.iter()
            .filter(|s| matches!(s["direction"].as_str(), Some("malicious" | "suspicious")))
            .filter(|s| !matches!(s["source"].as_str(), Some("pe" | "signature")))
            .collect()
    });
    assert!(hits.is_empty(), "{hits:?}\n{report}");
}
