// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_net::intel::IndicatorSet::load_str` over arbitrary list text — never panics,
//! an error adds nothing, every accepted entry is normalized (score 1-60, `NET-` id) and is
//! found again by the matcher for its own value.
#![no_main]

use std::net::IpAddr;

use av_net::intel::{IndicatorKind, IndicatorSet, MAX_SCORE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut set = IndicatorSet::new();
    if set.load_str("fuzz.txt", &text).is_err() {
        assert!(set.is_empty());
        return;
    }
    let mut again = IndicatorSet::new();
    again.load_str("fuzz.txt", &text).unwrap();
    assert_eq!(again.len(), set.len());
    // Re-render every entry, load it alone and look it up by its own value.
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        let [kind, value, _, _] = f.as_slice() else {
            continue;
        };
        let mut one = IndicatorSet::new();
        one.load_str("one", line).unwrap();
        let hits = match *kind {
            "cidr" => {
                let addr: IpAddr = value.split('/').next().unwrap().parse().unwrap();
                one.match_ip(addr)
            }
            "domain" | "domain-suffix" => one.match_domain(value),
            "ja3" => one.match_fingerprint(IndicatorKind::Ja3, value),
            _ => one.match_fingerprint(IndicatorKind::Ja4, value),
        };
        assert_eq!(hits.len(), 1, "{line}");
        let hit = hits[0];
        assert!((1..=MAX_SCORE).contains(&hit.score));
        assert!(hit.id.starts_with("NET-"));
    }
});
