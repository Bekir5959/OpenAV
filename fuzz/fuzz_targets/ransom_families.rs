// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the ransomware family database parser and the name/marker matcher of the
//! recovery assistant (Phase 8 WP E, D-152) must never panic on arbitrary input.
//!
//! The first input line is the file name, the rest the database text (also matched against the
//! built-in database). Invariants: an accepted database respects every cap; every candidate
//! has 1..=3 evidence kinds; glob matching is bounded.
#![no_main]

use av_ransom::recovery::family::{
    FamilyDb, Identifier, MAX_FAMILIES, MAX_PATTERNS, glob_match, marker_window,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (name, db_text) = text.split_once('\n').unwrap_or((&text, ""));
    let builtin = FamilyDb::builtin().expect("built-in database");
    let mut dbs = vec![builtin];
    if let Ok(db) = FamilyDb::parse(db_text) {
        assert!(db.families.len() <= MAX_FAMILIES);
        for f in &db.families {
            assert!(f.encrypted_names.len() <= MAX_PATTERNS);
            assert!(f.markers.iter().all(|m| (4..=64).contains(&m.bytes.len())));
        }
        let _ = marker_window(&db);
        dbs.push(db);
    }
    let _ = glob_match(name, db_text);
    for db in &dbs {
        let mut id = Identifier::new(db);
        id.observe_name(name);
        id.observe_content(name, data, data, data.len() as u64);
        for c in id.finish() {
            assert!((1..=3).contains(&c.strength));
            assert_eq!(c.strength, c.evidence.len());
        }
    }
});
