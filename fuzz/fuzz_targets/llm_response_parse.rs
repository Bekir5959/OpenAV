// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the LLM provider envelopes and the vote parser of `av-llm` (Phase 11, D-187,
//! D-188) must never panic on arbitrary bytes from a provider, and an accepted vote must map to
//! one `Llm` signal that is never `Benign` or `Malicious` and never raises the score by more
//! than the cap.
#![no_main]

use av_core::{Direction, SignalSource};
use av_llm::provider::{parse_anthropic, parse_openai};
use av_llm::vote::{MAX_TECHNIQUES, parse_vote, vote_signal};
use libfuzzer_sys::fuzz_target;

fn check(text: &str) {
    let Ok(vote) = parse_vote(text) else { return };
    assert!(vote.confidence <= 100);
    assert!(vote.techniques.len() <= MAX_TECHNIQUES);
    assert!(!vote.rationale.chars().any(char::is_control));
    let s = vote_signal(&vote);
    assert_eq!(s.source, SignalSource::Llm);
    assert!(matches!(
        s.direction,
        Direction::Suspicious | Direction::Info
    ));
    assert!((0..=25).contains(&s.score));
}

fuzz_target!(|data: &[u8]| {
    for text in [parse_anthropic(data), parse_openai(data)]
        .into_iter()
        .flatten()
    {
        check(&text);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        check(text);
    }
});
