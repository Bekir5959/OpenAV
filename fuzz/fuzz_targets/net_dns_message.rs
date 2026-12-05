// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_net::dns::parse_message` — never panics or loops (compression pointers),
//! respects its count and name limits, emits names without control characters, deterministic.
#![no_main]

use av_net::dns::{MAX_ANSWERS, MAX_QUESTIONS, RData, parse_message};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let result = parse_message(data);
    assert_eq!(parse_message(data), result);
    if let Ok(msg) = result {
        assert!(msg.questions.len() <= MAX_QUESTIONS);
        assert!(msg.answers.len() <= MAX_ANSWERS);
        let names = msg
            .questions
            .iter()
            .map(|q| &q.name)
            .chain(msg.answers.iter().map(|a| &a.name))
            .chain(msg.answers.iter().filter_map(|a| match &a.data {
                RData::Cname(c) => Some(c),
                _ => None,
            }));
        for n in names {
            // 255 wire bytes, each written as at most 4 characters (`\DDD`).
            assert!(!n.is_empty() && n.len() <= 255 * 4);
            assert!(n.bytes().all(|b| b.is_ascii_graphic()));
        }
    }
});
