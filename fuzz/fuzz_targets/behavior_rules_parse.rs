// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_behavior::parse_rules_bytes` (behaviour rule TOML) must never panic on
//! arbitrary bytes; every accepted rule satisfies the schema invariants; and a set built from
//! accepted rules can evaluate a small fixed event stream without panicking, with every alert
//! carrying a capped `Behavior` signal.
#![no_main]

use av_behavior::rules::{MAX_RULE_SCORE, parse_rules_bytes};
use av_behavior::{
    DeviceMap, Engine, EngineConfig, Event, EventKind, EventSource, ProcessKey, RuleSet,
};
use av_core::SignalSource;
use libfuzzer_sys::fuzz_target;

fn events() -> Vec<Event> {
    let k = |pid| ProcessKey {
        pid,
        start_time: u64::from(pid),
    };
    let ev = |time, process, kind| Event {
        time,
        process,
        thread_id: None,
        kind,
        source: EventSource::Synthetic,
    };
    let start = |time, pid, parent, image: &str, cmd: &str| {
        ev(
            time,
            k(pid),
            EventKind::ProcessStart {
                parent: k(parent),
                image: image.into(),
                command_line: cmd.into(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
        )
    };
    vec![
        start(1, 1, 0, r"C:\Office\WINWORD.EXE", "winword"),
        start(
            2,
            2,
            1,
            r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
            "cmd /c x",
        ),
        start(
            3,
            3,
            2,
            r"C:\Windows\powershell.exe",
            "powershell -enc AAAA",
        ),
        ev(
            4,
            k(3),
            EventKind::FileRename {
                from: r"C:\d\a.docx".into(),
                to: r"C:\d\a.locked".into(),
            },
        ),
        ev(
            5,
            k(3),
            EventKind::RegistrySetValue {
                key: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
                value: "x".into(),
                data_preview: None,
            },
        ),
        ev(
            6,
            k(2),
            EventKind::DnsQuery {
                name: "Example.COM.".into(),
            },
        ),
        ev(
            7,
            ProcessKey::NONE,
            EventKind::Lost {
                count: 1,
                reason: "fuzz".into(),
            },
        ),
        ev(
            8,
            k(3),
            EventKind::FileWrite {
                path: r"C:\d\b.txt".into(),
            },
        ),
    ]
}

fuzz_target!(|data: &[u8]| {
    let Ok(rules) = parse_rules_bytes(data, "<fuzz>") else {
        return;
    };
    for r in &rules {
        assert!(r.id.starts_with("B-"));
        assert!(!r.attack.is_empty() && !r.false_positives.is_empty());
        assert!(!r.tests.positive.is_empty() && !r.tests.negative.is_empty());
        assert!((1..=MAX_RULE_SCORE).contains(&r.score));
        assert!(!r.conditions.is_empty());
        assert!(r.allow.iter().all(|a| a.score < r.score));
    }
    let Ok(set) = RuleSet::new(rules) else {
        return;
    };
    let Ok(mut engine) = Engine::new(set, EngineConfig::default(), DeviceMap::new()) else {
        return;
    };
    for e in events() {
        for a in engine.process(&e) {
            assert_eq!(a.signal.source, SignalSource::Behavior);
            assert!(a.signal.score <= MAX_RULE_SCORE);
            assert!(!a.matched.is_empty());
        }
    }
});
