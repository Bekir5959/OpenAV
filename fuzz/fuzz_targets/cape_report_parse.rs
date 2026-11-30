// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the CAPE report subset parser of `av-detonate` (Phase 11, D-184) must never
//! panic on arbitrary bytes from the sandbox, and whatever it accepts must respect the caps and
//! validations, map to `Detonation` signals that stay below `Malicious` on their own, and
//! serialize for the log.
#![no_main]

use av_core::{Policy, Verdict, decide};
use av_detonate::report::{
    MAX_ATTACK, MAX_DROPPED, MAX_FAMILIES, MAX_IOCS, MAX_SIGNATURES, is_attack_id, is_sha256,
    parse_report,
};
use av_detonate::signals::signals;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(facts) = parse_report(data, 1 << 20) else {
        return;
    };
    assert!(facts.signatures.len() <= MAX_SIGNATURES);
    assert!(facts.families.len() <= MAX_FAMILIES);
    assert!(facts.attack.len() <= MAX_ATTACK && facts.attack.iter().all(|a| is_attack_id(a)));
    assert!(
        facts.dropped.len() <= MAX_DROPPED && facts.dropped.iter().all(|d| is_sha256(&d.sha256))
    );
    assert!(facts.network.hosts.len() <= MAX_IOCS && facts.network.domains.len() <= MAX_IOCS);
    assert!(facts.malscore.is_none_or(|m| (0.0..=10.0).contains(&m)));
    for s in &facts.signatures {
        assert!(s.severity <= 5 && s.confidence <= 100);
        assert!(!s.name.chars().any(char::is_control));
    }
    let sigs = signals(1, &facts);
    for s in &sigs {
        assert!(
            s.id.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }
    assert_ne!(
        decide(&sigs, &Policy::default()).verdict,
        Verdict::Malicious
    );
    let _ = serde_json::to_string(&facts).expect("facts serialize");
});
