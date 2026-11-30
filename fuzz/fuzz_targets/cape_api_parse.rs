// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the CAPE API answer parsers of `av-detonate` (Phase 11, D-184) — task creation,
//! hash search and task status — must never panic on arbitrary bytes, and an accepted task id is
//! always positive (it goes into a request path).
#![no_main]

use av_detonate::api::{parse_create, parse_search, parse_status};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(id) = parse_create(data) {
        assert!(id > 0);
    }
    if let Ok(Some((id, _))) = parse_search(data) {
        assert!(id > 0);
    }
    let _ = parse_status(data);
});
