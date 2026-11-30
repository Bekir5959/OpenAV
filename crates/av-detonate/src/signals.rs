// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Detonation facts → signals of source `Detonation` (D-185).
//!
//! | Signal | Direction / score |
//! |---|---|
//! | `DETONATE-MALSCORE-HIGH` | malscore ≥ 7.0: Suspicious 40 |
//! | `DETONATE-MALSCORE-MEDIUM` | malscore ≥ 4.0: Suspicious 15 |
//! | `DETONATE-FAMILY` | a CAPE family detection: Suspicious 40 |
//! | `DETONATE-SIG-<NAME>` | severity ≥ 4: 20, 3: 10, 2: 5, else Info |
//! | `DETONATE-REPORT`, `DETONATE-NETWORK`, `DETONATE-DROPPED` | Info |
//!
//! The `Detonation` source is capped at 60 and never decisive (`av_core::Policy`), so a sandbox
//! report alone can make an object `Suspicious` but never `Malicious`; static evidence of
//! another source has to corroborate it. Detonation never emits `Benign` signals: an empty report
//! (sandbox-aware samples) can never clear another layer's finding.

use av_core::{Signal, SignalSource};

use crate::report::DetonationFacts;

/// Score of `DETONATE-MALSCORE-HIGH` and `DETONATE-FAMILY`.
pub const HIGH_SCORE: u16 = 40;
/// Malscore threshold of `DETONATE-MALSCORE-HIGH`.
pub const MALSCORE_HIGH: f64 = 7.0;
/// Malscore threshold of `DETONATE-MALSCORE-MEDIUM`.
pub const MALSCORE_MEDIUM: f64 = 4.0;

/// The signal id for a CAPE signature name: `DETONATE-SIG-` + upper-case `[A-Z0-9_]`, at most 48
/// characters of the name (other characters become `_`).
#[must_use]
pub fn signature_id(name: &str) -> String {
    let body: String = name
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("DETONATE-SIG-{body}")
}

const fn severity_score(severity: u8) -> u16 {
    match severity {
        0 | 1 => 0,
        2 => 5,
        3 => 10,
        _ => 20,
    }
}

/// The signals for one report of task `task_id`.
#[must_use]
pub fn signals(task_id: u64, facts: &DetonationFacts) -> Vec<Signal> {
    let mut out = Vec::new();
    let score_text = facts
        .malscore
        .map_or_else(|| "none".to_string(), |m| format!("{m:.1}"));
    out.push(Signal::info(
        SignalSource::Detonation,
        "DETONATE-REPORT",
        format!(
            "CAPE task {task_id}: malscore {score_text}, {} of {} signatures kept{}",
            facts.signatures.len(),
            facts.signatures_total,
            if facts.truncated {
                " (report lists were capped)"
            } else {
                ""
            }
        ),
    ));
    if let Some(m) = facts.malscore {
        if m >= MALSCORE_HIGH {
            out.push(
                Signal::suspicious(
                    SignalSource::Detonation,
                    80,
                    HIGH_SCORE,
                    "DETONATE-MALSCORE-HIGH",
                    format!("sandbox malscore {m:.1} of 10 (threshold {MALSCORE_HIGH:.1})"),
                )
                .with_attack(facts.attack.iter().cloned()),
            );
        } else if m >= MALSCORE_MEDIUM {
            out.push(Signal::suspicious(
                SignalSource::Detonation,
                60,
                15,
                "DETONATE-MALSCORE-MEDIUM",
                format!("sandbox malscore {m:.1} of 10 (threshold {MALSCORE_MEDIUM:.1})"),
            ));
        }
    }
    if !facts.families.is_empty() {
        out.push(Signal::suspicious(
            SignalSource::Detonation,
            80,
            HIGH_SCORE,
            "DETONATE-FAMILY",
            format!("sandbox family detection: {}", facts.families.join(", ")),
        ));
    }
    for s in &facts.signatures {
        let id = signature_id(&s.name);
        let reason = if s.description.is_empty() {
            format!("sandbox signature {} (severity {})", s.name, s.severity)
        } else {
            format!(
                "sandbox signature {}: {} (severity {})",
                s.name, s.description, s.severity
            )
        };
        let score = severity_score(s.severity);
        let sig = if score == 0 {
            Signal::info(SignalSource::Detonation, id, reason)
        } else {
            Signal::suspicious(SignalSource::Detonation, s.confidence, score, id, reason)
        };
        out.push(sig.with_attack(s.attack.iter().cloned()));
    }
    let net = &facts.network;
    if net.total > 0 {
        out.push(Signal::info(
            SignalSource::Detonation,
            "DETONATE-NETWORK",
            format!(
                "sandbox network activity: {} hosts, {} domains, {} HTTP requests, {} DNS queries kept of {} entries",
                net.hosts.len(),
                net.domains.len(),
                net.http.len(),
                net.dns.len(),
                net.total
            ),
        ));
    }
    if !facts.dropped.is_empty() {
        out.push(Signal::info(
            SignalSource::Detonation,
            "DETONATE-DROPPED",
            format!(
                "sandbox: {} dropped files or extracted payloads (hashes in the report)",
                facts.dropped.len()
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use av_core::{Direction, Policy, Verdict, decide};

    use super::*;
    use crate::report::{SignatureFact, parse_report};

    fn sig(name: &str, severity: u8) -> SignatureFact {
        SignatureFact {
            name: name.into(),
            description: String::new(),
            severity,
            confidence: 90,
            attack: vec![],
        }
    }

    #[test]
    fn ids_are_sanitized() {
        assert_eq!(signature_id("injection_rwx"), "DETONATE-SIG-INJECTION_RWX");
        assert_eq!(signature_id("a b/../\u{202e}x"), "DETONATE-SIG-A_B_____X");
        assert_eq!(
            signature_id(&"z".repeat(500)).len(),
            "DETONATE-SIG-".len() + 48
        );
    }

    #[test]
    fn detonation_alone_is_suspicious_at_most() {
        let facts = DetonationFacts {
            malscore: Some(10.0),
            families: vec!["X".into()],
            signatures: (0..20).map(|i| sig(&format!("s{i}"), 5)).collect(),
            signatures_total: 20,
            ..DetonationFacts::default()
        };
        let sigs = signals(1, &facts);
        assert!(sigs.iter().all(|s| s.source == SignalSource::Detonation));
        assert!(
            sigs.iter()
                .all(|s| s.direction != Direction::Benign && s.direction != Direction::Malicious)
        );
        let d = decide(&sigs, &Policy::default());
        assert_eq!(d.verdict, Verdict::Suspicious);
        assert_eq!(d.score, 60);
    }

    #[test]
    fn empty_or_low_reports_change_nothing() {
        let d = decide(&signals(1, &DetonationFacts::default()), &Policy::default());
        assert_eq!((d.verdict, d.score), (Verdict::Clean, 0));
        let low = DetonationFacts {
            malscore: Some(2.0),
            signatures: vec![sig("a", 1)],
            ..DetonationFacts::default()
        };
        assert_eq!(decide(&signals(1, &low), &Policy::default()).score, 0);
        let medium = DetonationFacts {
            malscore: Some(5.0),
            ..DetonationFacts::default()
        };
        let d = decide(&signals(1, &medium), &Policy::default());
        assert_eq!((d.verdict, d.score), (Verdict::Clean, 15));
    }

    #[test]
    fn sample_report_maps_to_signals_with_attack_ids() {
        let facts = parse_report(crate::report::tests::SAMPLE.as_bytes(), 1 << 20).unwrap();
        let sigs = signals(42, &facts);
        let ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
        for want in [
            "DETONATE-REPORT",
            "DETONATE-MALSCORE-HIGH",
            "DETONATE-FAMILY",
            "DETONATE-SIG-PERSISTENCE_AUTORUN",
            "DETONATE-NETWORK",
            "DETONATE-DROPPED",
        ] {
            assert!(ids.contains(&want), "{want} missing in {ids:?}");
        }
        let autorun = sigs
            .iter()
            .find(|s| s.id == "DETONATE-SIG-PERSISTENCE_AUTORUN")
            .unwrap();
        assert_eq!(autorun.score, 20);
        assert_eq!(autorun.attack, ["T1547.001", "T1112"]);
        let antivm = sigs
            .iter()
            .find(|s| s.id == "DETONATE-SIG-ANTIVM_CHECKS")
            .unwrap();
        assert_eq!(antivm.direction, Direction::Info);
    }
}
