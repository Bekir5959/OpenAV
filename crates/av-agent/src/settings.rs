// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The settings window's platform-independent model (Phase 12 WP C, D-303).
//!
//! The window edits the on/off switches of the service configuration (`config/service.toml`)
//! and nothing else: lists (watched roots, protected folders) and numbers stay with
//! `av-cli service set-config`. The configuration is edited as a TOML table, so every key the
//! window does not show is kept as it is; a missing switch shows the service's default (the
//! defaults here are checked against the service's own in the tests). The service validates the
//! result again when it receives it (`set_config`, D-267): this model never decides what is
//! valid beyond the dependencies the window greys out.

use toml::{Table, Value};

/// Longest configuration text accepted (the IPC and service limit, D-267).
pub const MAX_TEXT: usize = 64 * 1024;

/// The configuration file inside the service's data directory (`Layout::config_file`; the
/// tests check that both agree).
pub const CONFIG_FILE: &str = "config/service.toml";

/// Reads the configuration file of the data directory `data_dir` (at most [`MAX_TEXT`] bytes).
///
/// # Errors
/// Unreadable (the window runs elevated: the data directory is for administrators), too large
/// or not UTF-8.
pub fn read_config(data_dir: &std::path::Path) -> Result<String, String> {
    use std::io::Read;
    let path = data_dir.join(CONFIG_FILE);
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| {
            f.take(
                u64::try_from(MAX_TEXT)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut bytes)
        })
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > MAX_TEXT {
        return Err(format!(
            "{} is larger than {MAX_TEXT} bytes",
            path.display()
        ));
    }
    String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))
}

/// Where a switch lives in the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// `response = "passive"` (on) or `"policy"` (off).
    Passive,
    /// A boolean `key` in the table `section`.
    Bool {
        /// The table.
        section: &'static str,
        /// The key.
        key: &'static str,
    },
}

/// One switch of the settings window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch {
    /// Where it lives.
    pub key: Key,
    /// The check-box text.
    pub label: &'static str,
    /// The service's default when the key is missing.
    pub default: bool,
    /// The switch (index into [`SWITCHES`]) that must be on for this one to apply.
    pub requires: Option<usize>,
}

const fn bool_switch(
    section: &'static str,
    key: &'static str,
    label: &'static str,
    default: bool,
    requires: Option<usize>,
) -> Switch {
    Switch {
        key: Key::Bool { section, key },
        label,
        default,
        requires,
    }
}

/// The switches, in window order.
pub const SWITCHES: &[Switch] = &[
    Switch {
        key: Key::Passive,
        label: "Passive mode: detect and report only, never respond",
        default: false,
        requires: None,
    },
    bool_switch(
        "realtime",
        "enabled",
        "Real-time file protection",
        true,
        None,
    ),
    bool_switch(
        "realtime",
        "devices",
        "Scan newly arrived drives",
        false,
        Some(1),
    ),
    bool_switch(
        "guard",
        "enabled",
        "Ransomware guard and behaviour engine",
        false,
        None,
    ),
    bool_switch(
        "guard",
        "canaries",
        "Plant canary files in protected folders",
        false,
        Some(3),
    ),
    bool_switch(
        "guard",
        "memory_scan",
        "Scan the memory of suspicious processes",
        true,
        Some(3),
    ),
    bool_switch(
        "guard",
        "terminate",
        "Allow terminating a convicted process tree",
        false,
        Some(3),
    ),
    bool_switch(
        "guard",
        "quarantine_image",
        "Allow quarantining a convicted program",
        false,
        Some(3),
    ),
    bool_switch(
        "guard",
        "block_network",
        "Allow blocking a convicted program's network",
        false,
        Some(3),
    ),
    bool_switch(
        "driver",
        "enabled",
        "Pre-execution checks through the driver",
        false,
        None,
    ),
    bool_switch(
        "driver",
        "enforce",
        "Block malicious programs before they start (enforce)",
        false,
        Some(9),
    ),
    bool_switch(
        "driver",
        "block_suspicious",
        "Also block suspicious programs",
        false,
        Some(10),
    ),
];

/// A configuration opened for editing.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    table: Table,
}

impl Settings {
    /// Parses the configuration text.
    ///
    /// # Errors
    /// Too long, not TOML, or a switch with a value of the wrong type.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_TEXT {
            return Err("configuration too large".into());
        }
        let table: Table = text
            .parse()
            .map_err(|e: toml::de::Error| format!("configuration: {e}"))?;
        let s = Self { table };
        for (i, sw) in SWITCHES.iter().enumerate() {
            s.read(i).map_err(|e| format!("{}: {e}", sw.label))?;
        }
        Ok(s)
    }

    fn read(&self, index: usize) -> Result<bool, String> {
        let sw = SWITCHES.get(index).ok_or("no such switch")?;
        match sw.key {
            Key::Passive => match self.table.get("response") {
                None => Ok(sw.default),
                Some(Value::String(v)) if v == "passive" => Ok(true),
                Some(Value::String(v)) if v == "policy" => Ok(false),
                Some(_) => Err("response must be \"policy\" or \"passive\"".into()),
            },
            Key::Bool { section, key } => match self.table.get(section) {
                None => Ok(sw.default),
                Some(Value::Table(t)) => match t.get(key) {
                    None => Ok(sw.default),
                    Some(Value::Boolean(b)) => Ok(*b),
                    Some(_) => Err(format!("{section}.{key} must be true or false")),
                },
                Some(_) => Err(format!("{section} must be a table")),
            },
        }
    }

    /// The value of every switch, in [`SWITCHES`] order.
    #[must_use]
    pub fn values(&self) -> Vec<bool> {
        (0..SWITCHES.len())
            .map(|i| {
                self.read(i)
                    .unwrap_or_else(|_| SWITCHES.get(i).is_some_and(|s| s.default))
            })
            .collect()
    }

    /// Whether switch `index` applies with these `values` (every switch it requires is on).
    #[must_use]
    pub fn applies(values: &[bool], index: usize) -> bool {
        let mut at = index;
        // The chain is at most as long as the list (no cycles in SWITCHES; bounded anyway).
        for _ in 0..SWITCHES.len() {
            match SWITCHES.get(at).and_then(|s| s.requires) {
                None => return true,
                Some(r) => {
                    if !values.get(r).copied().unwrap_or(false) {
                        return false;
                    }
                    at = r;
                }
            }
        }
        false
    }

    /// The configuration text with `values` applied. A switch that does not apply (its
    /// requirement is off: the window greys it out and the service ignores it) keeps what the
    /// file says, so turning a feature off and on again does not lose its options; every key the
    /// window does not show is kept.
    ///
    /// # Errors
    /// `values` has the wrong length, or the result cannot be written as TOML.
    pub fn with_values(&self, values: &[bool]) -> Result<String, String> {
        if values.len() != SWITCHES.len() {
            return Err("wrong number of values".into());
        }
        let mut table = self.table.clone();
        for (i, sw) in SWITCHES.iter().enumerate() {
            if !Self::applies(values, i) {
                continue;
            }
            let on = values.get(i).copied().unwrap_or(false);
            match sw.key {
                Key::Passive => {
                    let v = if on { "passive" } else { "policy" };
                    table.insert("response".into(), Value::String(v.into()));
                }
                Key::Bool { section, key } => {
                    let entry = table
                        .entry(section.to_owned())
                        .or_insert_with(|| Value::Table(Table::new()));
                    let Value::Table(t) = entry else {
                        return Err(format!("{section} must be a table"));
                    };
                    t.insert(key.to_owned(), Value::Boolean(on));
                }
            }
        }
        let text = toml::to_string(&table).map_err(|e| format!("configuration: {e}"))?;
        if text.len() > MAX_TEXT {
            return Err("configuration too large".into());
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_keys_show_defaults_and_other_keys_are_kept() {
        let s = Settings::parse(
            "channel = \"beta\"\n[realtime]\nroots = ['C:\\Users']\nworkers = 4\n[driver]\nenabled = true\n",
        )
        .unwrap();
        let v = s.values();
        assert_eq!(v.len(), SWITCHES.len());
        assert!(!v[0], "policy by default");
        assert!(v[1], "real-time on by default");
        assert!(v[9], "driver enabled in the file");
        assert!(!v[10]);
        let mut changed = v.clone();
        changed[0] = true;
        changed[10] = true;
        let text = s.with_values(&changed).unwrap();
        let t: Table = text.parse().unwrap();
        assert_eq!(t["channel"].as_str(), Some("beta"));
        assert_eq!(t["response"].as_str(), Some("passive"));
        assert_eq!(t["realtime"]["workers"].as_integer(), Some(4));
        assert_eq!(t["realtime"]["roots"][0].as_str(), Some("C:\\Users"));
        assert_eq!(t["driver"]["enforce"].as_bool(), Some(true));
        assert_eq!(Settings::parse(&text).unwrap().values(), changed);
    }

    #[test]
    fn greyed_switches_keep_the_file_value() {
        let s = Settings::parse("").unwrap();
        let mut v = s.values();
        v[10] = true; // enforce without the driver
        v[11] = true; // block suspicious without enforce
        v[6] = true; // terminate without the guard
        assert!(!Settings::applies(&v, 10) && !Settings::applies(&v, 11));
        let t: Table = s.with_values(&v).unwrap().parse().unwrap();
        assert!(
            t["driver"].get("enforce").is_none(),
            "not applied, not written"
        );
        assert!(t["driver"].get("block_suspicious").is_none());
        assert!(t["guard"].get("terminate").is_none());
        // A greyed switch keeps the file's value (memory scanning survives the guard being off).
        let off = Settings::parse("[guard]\nenabled = true\nmemory_scan = false\n").unwrap();
        let mut w = off.values();
        assert!(!w[5]);
        w[3] = false;
        w[5] = true;
        let t: Table = off.with_values(&w).unwrap().parse().unwrap();
        assert_eq!(t["guard"]["enabled"].as_bool(), Some(false));
        assert_eq!(t["guard"]["memory_scan"].as_bool(), Some(false));
        v[9] = true;
        assert!(Settings::applies(&v, 11), "driver and enforce on");
        let t: Table = s.with_values(&v).unwrap().parse().unwrap();
        assert_eq!(t["driver"]["block_suspicious"].as_bool(), Some(true));
        assert!(s.with_values(&v[1..]).is_err());
    }

    #[test]
    fn hostile_text_is_refused() {
        assert!(Settings::parse("response = 3").is_err());
        assert!(Settings::parse("response = \"kill\"").is_err());
        assert!(Settings::parse("guard = 1").is_err());
        assert!(Settings::parse("[guard]\nenabled = \"yes\"").is_err());
        assert!(Settings::parse("[[").is_err());
        assert!(Settings::parse(&"#".repeat(MAX_TEXT + 1)).is_err());
        for (i, sw) in SWITCHES.iter().enumerate() {
            if let Some(r) = sw.requires {
                assert!(r < i, "dependencies point backwards: {}", sw.label);
            }
        }
    }
}
