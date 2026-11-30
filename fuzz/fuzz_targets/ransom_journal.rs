// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the ransomware guard's remediation journal parser (`av_ransom::journal`, Phase 8
//! WP B/D) must never panic on arbitrary bytes.
//!
//! The journal lives in the guard's private state directory but is read back as hostile input
//! (an offline rollback trusts nothing it reads). Invariants: every accepted record re-encodes
//! to one line that parses to the same record; a damaged line is counted, never fatal; no line
//! longer than `MAX_LINE` is accepted.
#![no_main]

use av_ransom::journal::{MAX_LINE, parse, parse_line};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parsed = parse(data);
    let lines = data
        .split(|b| *b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
        .count();
    assert!(parsed.records.len() + parsed.bad_lines.len() <= lines);
    for r in &parsed.records {
        let line = serde_json::to_vec(r).expect("encode");
        assert!(!line.contains(&b'\n'));
        if line.len() <= MAX_LINE {
            assert_eq!(&parse_line(&line).expect("re-parse"), r);
        }
    }
    if data.len() > MAX_LINE && !data.contains(&b'\n') {
        assert!(parse_line(data).is_err());
    }
});
