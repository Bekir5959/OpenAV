// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows Sandbox result → signals of source `Detonation` (D-425).
//!
//! | Signal | Direction / score |
//! |---|---|
//! | `DETONATE-WSB-<RULE>` per behaviour rule that fired on the sample's tree | the rule's score, at most 40; its ATT&CK ids |
//! | `DETONATE-WSB-OTHER-ALERTS` | Info: rules that fired on processes outside the sample's tree (sandbox background activity or injection) |
//! | `DETONATE-WSB-REPORT` | Info: counts of processes, file, registry and network events, alerts |
//! | `DETONATE-WSB-NETWORK` | Info: network attempts by the sample's tree |
//! | `DETONATE-WSB-INCOMPLETE` | Info: the sample did not start, the sensor failed or lost events, or lists were cut |
//!
//! The same rules as the CAPE mapping (D-185): the `Detonation` source is capped at 60 and never
//! decisive, so a run alone is `Suspicious` at most; no signal is `Benign` (an evasive sample's
//! empty run must never clear another layer's finding).

use std::collections::BTreeMap;

use av_core::{Signal, SignalSource};

use crate::wsb::result::{AlertRecord, NetworkOp, WsbResult};

/// Highest score of one rule signal.
pub const MAX_RULE_SCORE: u16 = 40;

/// The signal id for a behaviour rule id: `DETONATE-WSB-` + upper-case `[A-Z0-9_-]`.
#[must_use]
pub fn rule_signal_id(rule_id: &str) -> String {
    let body: String = rule_id
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("DETONATE-WSB-{body}")
}

/// The signals of one run.
#[must_use]
pub fn signals(r: &WsbResult) -> Vec<Signal> {
    let mut out = vec![Signal::info(
        SignalSource::Detonation,
        "DETONATE-WSB-REPORT",
        format!(
            "Windows Sandbox run of {} s: {} processes, {} file, {} registry and {} network events, {} behaviour alerts",
            r.run_secs,
            r.processes_total,
            r.files_total,
            r.registry_total,
            r.network_total,
            r.alerts_total
        ),
    )];
    // One signal per rule (decide() dedups by id anyway): the highest score, all ATT&CK ids.
    let mut rules: BTreeMap<&str, Vec<&AlertRecord>> = BTreeMap::new();
    let mut other: Vec<&str> = Vec::new();
    for a in &r.alerts {
        if a.in_tree {
            rules.entry(a.rule_id.as_str()).or_default().push(a);
        } else if !other.contains(&a.rule_id.as_str()) {
            other.push(a.rule_id.as_str());
        }
    }
    for (rule, hits) in rules {
        let score = hits
            .iter()
            .map(|a| a.score)
            .max()
            .unwrap_or(0)
            .min(MAX_RULE_SCORE);
        let mut attack: Vec<String> = Vec::new();
        for a in &hits {
            for t in &a.attack {
                if !attack.contains(t) {
                    attack.push(t.clone());
                }
            }
        }
        let name = hits.first().map_or("", |a| a.rule_name.as_str());
        let reason = format!(
            "behaviour rule {rule} ({name}) fired {} time(s) in Windows Sandbox",
            hits.len()
        );
        let id = rule_signal_id(rule);
        let sig = if score == 0 {
            Signal::info(SignalSource::Detonation, id, reason)
        } else {
            Signal::suspicious(SignalSource::Detonation, 80, score, id, reason)
        };
        out.push(sig.with_attack(attack));
    }
    if !other.is_empty() {
        out.push(Signal::info(
            SignalSource::Detonation,
            "DETONATE-WSB-OTHER-ALERTS",
            format!(
                "behaviour rules fired outside the sample's process tree in Windows Sandbox (not scored): {}",
                other.join(", ")
            ),
        ));
    }
    if r.network_total > 0 {
        let connects = r
            .network
            .iter()
            .filter(|n| n.op == NetworkOp::Connect)
            .count();
        let dns = r.network.iter().filter(|n| n.op == NetworkOp::Dns).count();
        out.push(Signal::info(
            SignalSource::Detonation,
            "DETONATE-WSB-NETWORK",
            format!(
                "network attempts in Windows Sandbox: {connects} connections, {dns} DNS queries kept of {}",
                r.network_total
            ),
        ));
    }
    let mut why = Vec::new();
    if let Some(e) = &r.start_error {
        why.push(format!("the sample did not start: {e}"));
    }
    if let Some(e) = &r.sensor_error {
        why.push(format!("sensor error: {e}"));
    }
    if r.sensor.lost > 0 || r.sensor.incomplete {
        why.push(format!("sensor lost {} events", r.sensor.lost));
    }
    if r.incomplete() && why.is_empty() {
        why.push("lists were cut".to_string());
    }
    if !why.is_empty() {
        out.push(Signal::info(
            SignalSource::Detonation,
            "DETONATE-WSB-INCOMPLETE",
            format!("incomplete Windows Sandbox run: {}", why.join("; ")),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use av_core::{Direction, Policy, Verdict, decide};

    use super::*;
    use crate::wsb::result::tests::{H, sample};
    use crate::wsb::result::{AlertVerdict, WsbResult};

    fn alert(rule: &str, score: u16, attack: &[&str]) -> AlertRecord {
        AlertRecord {
            rule_id: rule.into(),
            rule_name: "r".into(),
            pid: 1,
            image: None,
            in_tree: true,
            score,
            verdict: AlertVerdict::Malicious,
            attack: attack.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn sample_maps_rule_with_attack_ids() {
        let sigs = signals(&sample());
        let ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "DETONATE-WSB-REPORT",
                "DETONATE-WSB-B-0003",
                "DETONATE-WSB-NETWORK"
            ]
        );
        let rule = &sigs[1];
        assert_eq!(rule.score, 30);
        assert_eq!(rule.direction, Direction::Suspicious);
        assert_eq!(rule.attack, ["T1547.001"]);
        let d = decide(&sigs, &Policy::default());
        assert_eq!((d.verdict, d.score), (Verdict::Clean, 30));
    }

    #[test]
    fn alone_it_is_suspicious_at_most_and_never_benign() {
        let mut r = sample();
        r.alerts = (0..20)
            .map(|i| alert(&format!("B-{i:04}"), 1000, &["T1059"]))
            .collect();
        r.alerts_total = 20;
        let sigs = signals(&r);
        assert!(sigs.iter().all(|s| s.source == SignalSource::Detonation));
        assert!(
            sigs.iter()
                .all(|s| s.direction != Direction::Benign && s.direction != Direction::Malicious)
        );
        assert!(sigs.iter().all(|s| s.score <= i32::from(MAX_RULE_SCORE)));
        let d = decide(&sigs, &Policy::default());
        assert_eq!((d.verdict, d.score), (Verdict::Suspicious, 60));
    }

    #[test]
    fn repeated_rule_is_one_signal_with_merged_attack_ids() {
        let mut r = sample();
        r.alerts = vec![
            alert("B-0007", 10, &["T1490"]),
            alert("B-0007", 35, &["T1490", "T1486"]),
            alert("B-0008", 0, &[]),
        ];
        r.alerts_total = 3;
        let sigs = signals(&r);
        let b7: Vec<_> = sigs
            .iter()
            .filter(|s| s.id == "DETONATE-WSB-B-0007")
            .collect();
        assert_eq!(b7.len(), 1);
        assert_eq!(b7[0].score, 35);
        assert_eq!(b7[0].attack, ["T1490", "T1486"]);
        let b8 = sigs.iter().find(|s| s.id == "DETONATE-WSB-B-0008").unwrap();
        assert_eq!(b8.direction, Direction::Info);
    }

    #[test]
    fn empty_or_failed_runs_change_nothing_but_say_so() {
        let empty = WsbResult {
            start_error: Some("not a valid Win32 application".into()),
            ..WsbResult::empty(H, 60)
        };
        let sigs = signals(&empty);
        let d = decide(&sigs, &Policy::default());
        assert_eq!((d.verdict, d.score), (Verdict::Clean, 0));
        let inc = sigs
            .iter()
            .find(|s| s.id == "DETONATE-WSB-INCOMPLETE")
            .unwrap();
        assert!(inc.reason.contains("did not start"));
        let mut cut = sample();
        cut.files_total = 99_999;
        assert!(
            signals(&cut)
                .iter()
                .any(|s| s.id == "DETONATE-WSB-INCOMPLETE" && s.reason.contains("cut"))
        );
        assert!(
            !signals(&sample())
                .iter()
                .any(|s| s.id == "DETONATE-WSB-INCOMPLETE")
        );
    }

    #[test]
    fn alerts_outside_the_tree_are_not_scored() {
        let mut r = sample();
        r.alerts[0].in_tree = false;
        r.alerts.push(AlertRecord {
            in_tree: false,
            ..alert("B-0004", 40, &["T1059.001"])
        });
        r.alerts_total = 2;
        let sigs = signals(&r);
        assert!(!sigs.iter().any(|s| s.id.starts_with("DETONATE-WSB-B-")));
        let other = sigs
            .iter()
            .find(|s| s.id == "DETONATE-WSB-OTHER-ALERTS")
            .unwrap();
        assert_eq!(other.direction, Direction::Info);
        assert!(other.reason.ends_with("B-0003, B-0004"));
        assert_eq!(decide(&sigs, &Policy::default()).score, 0);
    }

    #[test]
    fn rule_ids_are_sanitized() {
        assert_eq!(rule_signal_id("b-0001"), "DETONATE-WSB-B-0001");
        assert_eq!(rule_signal_id("a_b"), "DETONATE-WSB-A_B");
        assert_eq!(rule_signal_id("a.b"), "DETONATE-WSB-A_B");
    }
}
