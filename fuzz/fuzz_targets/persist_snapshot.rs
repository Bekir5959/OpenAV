// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the persistence-baseline snapshot parser and diff of `av_ransom::persist`
//! (Phase 8 WP D) must never panic on arbitrary bytes.
//!
//! A snapshot file is read back from disk before a confirmed restore, so it is hostile input.
//! Invariants: an accepted snapshot respects every bound and re-encodes to a snapshot that
//! parses to the same value; its diff against itself is empty and against an empty snapshot
//! lists every point once.
#![no_main]

use av_ransom::persist::{MAX_ITEMS, Snapshot, diff, parse_snapshot};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = parse_snapshot(data) else {
        return;
    };
    assert!(s.items.len() <= MAX_ITEMS);
    let again = serde_json::to_vec(&s).expect("encode");
    assert_eq!(parse_snapshot(&again).expect("re-parse"), s);
    assert!(diff(&s, &s).is_empty());
    let empty = Snapshot {
        version: s.version,
        ..Snapshot::default()
    };
    let added = diff(&empty, &s);
    let ids: std::collections::BTreeSet<String> = s.items.iter().map(|i| i.id()).collect();
    assert_eq!(added.len(), ids.len());
    for c in &added {
        let _ = c.item();
    }
});
