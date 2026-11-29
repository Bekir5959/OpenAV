// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_scan::hashdb::HashDb::parse` must never panic; a successfully parsed
//! database must only contain entries that are reported by `check` on their own digest.
#![no_main]

use av_scan::hashdb::{HashDb, parse_sha256_hex};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(db) = HashDb::parse(text) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let hex = line.split_whitespace().next().unwrap_or_default();
            if let Some(d) = parse_sha256_hex(hex) {
                assert!(db.check(&d).is_some(), "parsed entry not found");
            }
        }
    }
});
