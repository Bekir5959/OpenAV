// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: remote endpoint and consent scope parsing (Phase 11 WP A, D-180, D-182; audit
//! finding M-43, D-256).
//!
//! Invariants: never a panic; an endpoint that parses has a non-empty host without control or
//! space characters, a request path that starts with `/`, a host header that names the host, and
//! a plain `http://` endpoint parses only for a loopback host or when insecure HTTP is allowed;
//! a scope parses only from its own name and round-trips.
#![no_main]

use av_remote::consent::Scope;
use av_remote::endpoint::Endpoint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for allow_insecure in [false, true] {
        if let Ok(e) = Endpoint::parse(text, allow_insecure) {
            assert!(!e.host().is_empty());
            assert!(e.host().bytes().all(|b| b.is_ascii_graphic()));
            assert!(e.request_path("/x").starts_with('/'));
            assert!(e.host_header().contains(e.host().trim_matches(|c| c == '[' || c == ']')));
            if text.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) {
                assert!(e.is_loopback() || allow_insecure, "plain http only to loopback or opted in");
            }
        }
    }
    if let Some(s) = Scope::parse(text) {
        assert_eq!(s.as_str(), text);
        assert_eq!(Scope::parse(s.as_str()), Some(s));
    }
});
