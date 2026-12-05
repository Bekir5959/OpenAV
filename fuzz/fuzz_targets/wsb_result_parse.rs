// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the Windows Sandbox result parser of `av-detonate` (D-424) must never panic on
//! arbitrary bytes from the sandbox's writable output folder; whatever it accepts must respect
//! the caps and validations, map to `Detonation` signals that stay below `Malicious` on their
//! own, and serialize for the log. The job parser (D-423) gets the same bytes.
#![no_main]

use av_core::{Direction, Policy, Verdict, decide};
use av_detonate::report::is_attack_id;
use av_detonate::wsb::job::parse_job;
use av_detonate::wsb::result::{
    MAX_ALERT_ATTACK, MAX_ALERTS, MAX_COMMAND_LINE, MAX_FILES, MAX_NETWORK, MAX_PATH_TEXT,
    MAX_PROCESSES, MAX_REGISTRY, is_rule_id, parse_result,
};
use av_detonate::wsb::signals::{MAX_RULE_SCORE, signals};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(job) = parse_job(data) {
        let again = parse_job(job.to_json().expect("job serializes").as_bytes());
        assert_eq!(again.as_ref(), Ok(&job));
    }
    let Ok(r) = parse_result(data, 1 << 20) else {
        return;
    };
    assert!(r.processes.len() <= MAX_PROCESSES && r.files.len() <= MAX_FILES);
    assert!(r.registry.len() <= MAX_REGISTRY && r.network.len() <= MAX_NETWORK);
    assert!(r.alerts.len() <= MAX_ALERTS);
    for p in &r.processes {
        assert!(p.image.len() <= MAX_PATH_TEXT && p.command_line.len() <= MAX_COMMAND_LINE);
        assert!(!p.command_line.chars().any(char::is_control));
    }
    for a in &r.alerts {
        assert!(is_rule_id(&a.rule_id) && a.attack.len() <= MAX_ALERT_ATTACK);
        assert!(a.attack.iter().all(|t| is_attack_id(t)));
        assert!(!a.rule_name.chars().any(char::is_control));
    }
    let sigs = signals(&r);
    for s in &sigs {
        assert!(
            s.id.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        assert!(s.score <= i32::from(MAX_RULE_SCORE));
        assert!(s.direction != Direction::Benign && s.direction != Direction::Malicious);
    }
    assert_ne!(
        decide(&sigs, &Policy::default()).verdict,
        Verdict::Malicious
    );
    let again = parse_result(
        serde_json::to_string(&r).expect("result serializes").as_bytes(),
        1 << 22,
    );
    assert_eq!(again.as_ref(), Ok(&r));
});
