// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the text formats the service and the worker read from files (Phase 9).
//!
//! `config/service.toml` (the service configuration, `av_service::Config::parse`) and the
//! `ml-thresholds` artefact of a definition set (`av_worker::engine::parse_thresholds`).
//! Arbitrary bytes: never a panic; an accepted configuration stays within its bounds and
//! renders to text that parses back to the same value; accepted thresholds are finite.
#![no_main]

use av_service::Config;
use av_worker::engine::parse_thresholds;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(c) = Config::parse(text) {
        assert!((1..=3600).contains(&c.monitor_interval_secs));
        assert!((1..=16).contains(&c.realtime.workers));
        assert!(c.realtime.roots.len() <= 64);
        if let Ok(again) = c.render() {
            assert_eq!(Config::parse(&again).unwrap(), c);
        }
    }
    if let Ok(t) = parse_thresholds(text) {
        assert!(t.high_main.is_finite() && t.high_monotone.is_finite() && t.medium_main.is_finite());
    }
});
