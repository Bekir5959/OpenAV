// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the tamper-evident log verifier and anchor parser (Phase 9 WP A, D-161).
//!
//! 1. Arbitrary bytes as a log segment and as an anchor: never a panic, and nothing random is
//!    ever accepted as a MAC'd record (a non-empty accepted log would be a forgery).
//! 2. The input split into entries that are sealed into a genuine log: it must verify and
//!    return exactly those records; changing any one byte of it must make verification fail.
#![no_main]

use av_tlog::{Anchor, Entry, GENESIS, LogKey, Record, Severity, chain_hash, verify};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = LogKey::from_bytes([0x42; 32]);
    if let Ok(v) = verify(data, &key) {
        assert_eq!(v.count, 0, "random bytes accepted as a MAC'd record");
    }
    let _ = Anchor::parse(data, &key);

    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let mut log = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut expected = Vec::new();
    for (i, chunk) in rest.chunks(97).take(16).enumerate() {
        let text = String::from_utf8_lossy(chunk);
        let severity = match chunk.first().map(|b| b % 3) {
            Some(0) => Severity::Info,
            Some(1) => Severity::Warning,
            _ => Severity::Alarm,
        };
        let entry = Entry::new(severity, &text, &text, &text).field(&text, &text);
        let seq = 1 + i as u64;
        // The timestamp is free text for the verifier (bounded, ASCII): use a fixed one.
        let (record, line) = Record::seal(
            &entry,
            seq,
            "2026-11-30T00:00:00Z".to_string(),
            &prev,
            u64::from(sel),
            &key,
        )
        .unwrap();
        prev = chain_hash(line.as_bytes());
        log.extend_from_slice(line.as_bytes());
        log.push(b'\n');
        expected.push(record);
    }
    let v = verify(&log, &key).expect("a sealed log must verify");
    assert_eq!(v.records, expected);
    if log.is_empty() {
        return;
    }
    let pos = usize::from(sel) * 131 % log.len();
    let mut tampered = log.clone();
    tampered[pos] = tampered[pos].wrapping_add(1 + sel % 255);
    assert!(
        verify(&tampered, &key).is_err(),
        "a changed byte at {pos} was not detected"
    );
});
