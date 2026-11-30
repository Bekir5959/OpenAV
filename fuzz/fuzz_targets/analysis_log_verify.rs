// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the analysis log reader of `av-remote` (Phase 11, D-183) must never panic on
//! arbitrary bytes, and an accepted log must be a newline-terminated hash chain whose records
//! serialize back to lines the reader accepts again; the consent query over accepted records
//! must not panic either.
#![no_main]

use av_remote::consent::{Scope, is_granted};
use av_remote::log::{GENESIS, chain_hash, verify};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(records) = verify(data) else { return };
    if records.is_empty() {
        assert!(data.is_empty());
        return;
    }
    assert!(data.ends_with(b"\n"));
    assert_eq!(records[0].prev, GENESIS);
    for scope in Scope::ALL {
        let _ = is_granted(&records, scope, "http://127.0.0.1:8000");
    }
    // Rebuild the log from the parsed records: it must verify and give the same records.
    let mut rebuilt = Vec::new();
    let mut prev = GENESIS.to_string();
    for r in &records {
        let mut r = r.clone();
        r.prev = prev.clone();
        let line = r.to_line().expect("serialize");
        prev = chain_hash(line.as_bytes());
        rebuilt.extend_from_slice(line.as_bytes());
        rebuilt.push(b'\n');
    }
    let again = verify(&rebuilt).expect("rebuilt log verifies");
    assert_eq!(again.len(), records.len());
});
