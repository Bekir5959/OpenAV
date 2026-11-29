// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_scan::names::check_name` must never panic on arbitrary Unicode names, must
//! only emit well-formed `NAME-` signals, and name tricks alone must never reach `Suspicious`.
#![no_main]

use av_core::{Direction, Policy, Signal, SignalSource, Verdict, decide};
use av_scan::names::check_name;
use libfuzzer_sys::fuzz_target;

const KNOWN: [(&str, i32); 5] = [
    ("NAME-BIDI-CONTROL", 35),
    ("NAME-DOUBLE-EXT", 25),
    ("NAME-PADDED-EXT", 25),
    ("NAME-SYSTEM-MASQUERADE", 30),
    ("NAME-LOOKALIKE", 25),
];

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}')
}

/// Runs `check_name`, checks the signal contract and returns the sorted signal ids.
fn checked(name: &str, parent: Option<&str>) -> Vec<String> {
    let signals: Vec<Signal> = check_name(name, parent);
    let mut ids = Vec::new();
    for s in &signals {
        let expected = KNOWN.iter().find(|(id, _)| *id == s.id);
        let (_, score) = expected.unwrap_or_else(|| panic!("unknown signal id {}", s.id));
        assert_eq!(s.score, *score);
        assert_eq!(s.source, SignalSource::Name);
        assert_eq!(s.direction, Direction::Suspicious);
        assert_eq!(s.attack.len(), 1);
        assert!(s.path.is_empty());
        assert!(!ids.contains(&s.id), "duplicate signal {}", s.id);
        ids.push(s.id.clone());
    }
    assert_eq!(
        decide(&signals, &Policy::default()).verdict,
        Verdict::Clean,
        "name tricks alone must not reach Suspicious"
    );
    let has = |id: &str| ids.iter().any(|i| i == id);

    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    assert_eq!(has("NAME-BIDI-CONTROL"), file.chars().any(is_bidi));
    if parent.is_none_or(str::is_empty) {
        assert!(
            !has("NAME-SYSTEM-MASQUERADE"),
            "masquerade needs a known directory"
        );
    }
    assert!(
        !(has("NAME-SYSTEM-MASQUERADE") && has("NAME-LOOKALIKE")),
        "an exact system name is not a look-alike"
    );
    if !file.contains('.') {
        assert!(
            ids.iter().all(|i| i == "NAME-BIDI-CONTROL"),
            "no extension, got {ids:?}"
        );
    }
    ids.sort();
    ids
}

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let (name, parent) = s.split_once('\u{0}').unwrap_or((&s, ""));
    let with_parent = checked(name, Some(parent));
    let without = checked(name, None);

    // Only the masquerade check looks at the directory.
    let stripped: Vec<&String> = with_parent
        .iter()
        .filter(|id| *id != "NAME-SYSTEM-MASQUERADE")
        .collect();
    assert_eq!(stripped, without.iter().collect::<Vec<_>>());

    // Matching is case-insensitive (ASCII case mapping leaves the rest of the string intact).
    assert_eq!(
        checked(
            &name.to_ascii_uppercase(),
            Some(&parent.to_ascii_uppercase())
        ),
        checked(
            &name.to_ascii_lowercase(),
            Some(&parent.to_ascii_lowercase())
        ),
    );

    // A system directory silences the masquerade signal for every name.
    assert_eq!(checked(name, Some("C:\\Windows\\System32")), without);
});
