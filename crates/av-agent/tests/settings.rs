// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The settings window's model against the service's own configuration parser (Phase 12 WP C,
//! D-303): the defaults it shows are the service's defaults, and every text it writes is a
//! configuration the service accepts with exactly the switches the user chose.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use av_agent::settings::{CONFIG_FILE, Key, SWITCHES, Settings, read_config};
use av_service::config::{Config, ResponseMode};

/// The switch values as the service sees them.
fn service_values(c: &Config) -> Vec<bool> {
    SWITCHES
        .iter()
        .map(|sw| match sw.key {
            Key::Passive => c.response == ResponseMode::Passive,
            Key::Bool { section, key } => match (section, key) {
                ("realtime", "enabled") => c.realtime.enabled,
                ("realtime", "devices") => c.realtime.devices,
                ("guard", "enabled") => c.guard.enabled,
                ("guard", "canaries") => c.guard.canaries,
                ("guard", "memory_scan") => c.guard.memory_scan,
                ("guard", "terminate") => c.guard.terminate,
                ("guard", "quarantine_image") => c.guard.quarantine_image,
                ("guard", "block_network") => c.guard.block_network,
                ("driver", "enabled") => c.driver.enabled,
                ("driver", "enforce") => c.driver.enforce,
                ("driver", "block_suspicious") => c.driver.block_suspicious,
                other => panic!("switch {other:?} unknown to this test"),
            },
        })
        .collect()
}

#[test]
fn defaults_match_the_service() {
    let empty = Settings::parse("").unwrap();
    assert_eq!(empty.values(), service_values(&Config::parse("").unwrap()));
    for (i, sw) in SWITCHES.iter().enumerate() {
        assert_eq!(
            sw.default,
            service_values(&Config::default())[i],
            "{}",
            sw.label
        );
    }
}

#[test]
fn every_written_text_is_accepted_by_the_service() {
    let base = Config {
        channel: "beta".into(),
        ..Config::default()
    }
    .render()
    .unwrap();
    let s = Settings::parse(&base).unwrap();
    let before = service_values(&Config::parse(&base).unwrap());
    // Every combination of the switches.
    let n = SWITCHES.len();
    for bits in 0u32..(1 << n) {
        let values: Vec<bool> = (0..n).map(|i| bits & (1 << i) != 0).collect();
        let text = s.with_values(&values).unwrap();
        let c = Config::parse(&text).unwrap();
        // What the user chose where it applies; the file's value where it is greyed out.
        let expected: Vec<bool> = (0..n)
            .map(|i| {
                if Settings::applies(&values, i) {
                    values[i]
                } else {
                    before[i]
                }
            })
            .collect();
        assert_eq!(service_values(&c), expected, "{bits:b}");
        assert_eq!(c.channel, "beta", "other keys kept");
    }
}

#[test]
fn the_window_reads_the_service_configuration_file() {
    let d = tempfile::tempdir().unwrap();
    let layout = av_service::config::Layout::new(d.path());
    assert_eq!(layout.config_file(), d.path().join(CONFIG_FILE));
    assert!(read_config(d.path()).is_err(), "missing");
    std::fs::create_dir_all(layout.config_file().parent().unwrap()).unwrap();
    let text = Config::default().render().unwrap();
    std::fs::write(layout.config_file(), &text).unwrap();
    assert_eq!(read_config(d.path()).unwrap(), text);
    std::fs::write(layout.config_file(), vec![b'#'; 64 * 1024 + 1]).unwrap();
    assert!(read_config(d.path()).is_err(), "too large");
}
