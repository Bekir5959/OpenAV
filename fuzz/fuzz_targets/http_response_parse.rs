// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the HTTP/1.1 response parser of `av-remote` (Phase 11, D-181) must never panic
//! on arbitrary bytes from a remote server, and must respect its limits: the decoded body never
//! exceeds `max_body_bytes` and a 1xx status is never returned as the final answer.
#![no_main]

use av_remote::http::{HttpLimits, parse_response};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for (max_header_bytes, max_body_bytes) in [(64, 16), (4096, 1 << 16)] {
        let limits = HttpLimits {
            max_header_bytes,
            max_body_bytes,
            ..HttpLimits::default()
        };
        if let Ok(resp) = parse_response(data, &limits) {
            assert!(resp.body.len() <= max_body_bytes);
            assert!((200..600).contains(&resp.status));
            assert!(resp.headers.len() <= av_remote::http::MAX_HEADERS);
        }
    }
});
