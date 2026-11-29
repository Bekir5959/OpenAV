// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_device::parse_motw` is a total function over arbitrary `Zone.Identifier`
//! bytes — it must never panic, must respect its size caps and must be deterministic.
#![no_main]

use av_device::motw::{MAX_MOTW_BYTES, MAX_VALUE_CHARS, parse_motw};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let motw = parse_motw(data);
    assert_eq!(motw.truncated, data.len() > MAX_MOTW_BYTES);
    for value in [
        &motw.host_url,
        &motw.referrer_url,
        &motw.last_writer_package,
    ]
    .into_iter()
    .flatten()
    {
        assert!(value.chars().count() <= MAX_VALUE_CHARS);
        assert!(!value.chars().any(char::is_control));
    }
    // Values only come from inside a [ZoneTransfer] section.
    if !motw.has_zone_transfer {
        assert!(motw.zone.is_none() && motw.host_url.is_none() && motw.referrer_url.is_none());
    }
    // Only the explicitly trusted zones clear the untrusted flag.
    assert_eq!(motw.is_untrusted(), !matches!(motw.zone, Some(0..=2)));
    assert_eq!(parse_motw(data), motw);
});
