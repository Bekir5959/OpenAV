// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Service configuration and data layout.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Largest configuration file.
pub const MAX_CONFIG_LEN: u64 = 64 * 1024;

/// The configuration file written at first start (equal to [`Config::default`]).
pub const DEFAULT_CONFIG: &str = "\
# OpenAV service configuration. Changes while the service runs raise a tamper.config alarm;
# restart the service (authorised stop) to apply them.
response = \"policy\"        # \"policy\" (P-VK-1 default) or \"passive\"
channel = \"stable\"
monitor_interval_secs = 30

[realtime]
enabled = true
roots = []
devices = false
workers = 2
initial_scan = false
";

/// How the service responds to detections (D-173).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// The P-VK-1 policy (default): reversible quarantine on decisive evidence, alerts
    /// otherwise; trust softens only the irreversible part.
    #[default]
    Policy,
    /// Detect and report only.
    Passive,
}

/// Real-time protection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RealtimeConfig {
    /// On or off.
    pub enabled: bool,
    /// Directories watched recursively.
    pub roots: Vec<PathBuf>,
    /// Also scan newly arrived volumes (Windows).
    pub devices: bool,
    /// Concurrent scans (= worker processes).
    pub workers: usize,
    /// Scan the existing files under the roots once at start.
    pub initial_scan: bool,
}

impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            roots: Vec::new(),
            devices: false,
            workers: 2,
            initial_scan: false,
        }
    }
}

/// The service configuration (`config/service.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Response mode.
    pub response: ResponseMode,
    /// Update channel.
    pub channel: String,
    /// Seconds between self-protection checks.
    pub monitor_interval_secs: u64,
    /// Real-time protection.
    pub realtime: RealtimeConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            response: ResponseMode::Policy,
            channel: "stable".to_string(),
            monitor_interval_secs: 30,
            realtime: RealtimeConfig::default(),
        }
    }
}

impl Config {
    /// Parses and checks a configuration file's text.
    ///
    /// # Errors
    /// Malformed TOML, unknown keys, out-of-range values.
    pub fn parse(text: &str) -> Result<Self, String> {
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CONFIG_LEN {
            return Err("configuration file too large".into());
        }
        let c: Self = toml::from_str(text).map_err(|e| format!("configuration: {e}"))?;
        if !(1..=3600).contains(&c.monitor_interval_secs) {
            return Err("monitor_interval_secs must be 1..=3600".into());
        }
        if !(1..=16).contains(&c.realtime.workers) {
            return Err("realtime.workers must be 1..=16".into());
        }
        if c.realtime.roots.len() > 64 {
            return Err("at most 64 real-time roots".into());
        }
        Ok(c)
    }
}

impl Config {
    /// The configuration as TOML text (what the installer writes); parsing it gives `self`.
    ///
    /// # Errors
    /// A value TOML cannot represent.
    pub fn render(&self) -> Result<String, String> {
        let text = toml::to_string(self).map_err(|e| format!("configuration: {e}"))?;
        if Self::parse(&text)? != *self {
            return Err("configuration does not round-trip".into());
        }
        Ok(text)
    }

    /// Reads and parses the configuration file (at most [`MAX_CONFIG_LEN`] bytes, opened
    /// without following links).
    ///
    /// # Errors
    /// An unreadable, oversized or invalid file.
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let file = av_fs::open_file_no_follow(path, false)
            .map_err(|e| format!("configuration {}: {e}", path.display()))?;
        let mut text = String::new();
        file.file()
            .take(MAX_CONFIG_LEN.saturating_add(1))
            .read_to_string(&mut text)
            .map_err(|e| format!("configuration {}: {e}", path.display()))?;
        Self::parse(&text)
    }
}

/// Where everything lives inside the service's private data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The data directory itself.
    pub data: PathBuf,
}

impl Layout {
    /// The layout of `data`.
    #[must_use]
    pub fn new(data: &Path) -> Self {
        Self {
            data: data.to_path_buf(),
        }
    }

    /// `config/service.toml`.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.data.join("config").join("service.toml")
    }

    /// `keys/install.key`.
    #[must_use]
    pub fn key_file(&self) -> PathBuf {
        self.data.join("keys").join("install.key")
    }

    /// `log/`.
    #[must_use]
    pub fn log_dir(&self) -> PathBuf {
        self.data.join("log")
    }

    /// `definitions/`.
    #[must_use]
    pub fn definitions_dir(&self) -> PathBuf {
        self.data.join("definitions")
    }

    /// `quarantine/`.
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.data.join("quarantine")
    }

    /// `worker/` (the workers' private temporary directory).
    #[must_use]
    pub fn worker_dir(&self) -> PathBuf {
        self.data.join("worker")
    }

    /// `run/` (pid file, Unix socket).
    #[must_use]
    pub fn run_dir(&self) -> PathBuf {
        self.data.join("run")
    }

    /// Creates the data directory (private) and its subdirectories.
    ///
    /// # Errors
    /// I/O errors, a link anywhere in the path.
    pub fn create(&self) -> std::io::Result<()> {
        match std::fs::create_dir_all(&self.data) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let root = av_fs::open_dir_no_follow(&self.data)
            .map_err(|e| std::io::Error::other(format!("data directory: {e}")))?;
        root.make_private()?;
        for sub in ["config", "keys", "log", "worker", "run"] {
            match std::fs::create_dir(self.data.join(sub)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            av_fs::open_dir_no_follow(&self.data.join(sub))
                .map_err(|e| std::io::Error::other(format!("{sub}: {e}")))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_validation() {
        let c = Config::parse("").unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(Config::parse(DEFAULT_CONFIG).unwrap(), Config::default());
        assert_eq!(c.response, ResponseMode::Policy);
        let c = Config::parse(
            "response = \"passive\"\n[realtime]\nroots = [\"/tmp/x\"]\nworkers = 3\n",
        )
        .unwrap();
        assert_eq!(c.response, ResponseMode::Passive);
        assert_eq!(c.realtime.workers, 3);
        assert!(Config::parse("unknown = 1\n").is_err());
        assert!(Config::parse("monitor_interval_secs = 0\n").is_err());
        assert!(Config::parse("[realtime]\nworkers = 99\n").is_err());
    }

    #[test]
    fn rendered_configuration_round_trips() {
        let mut c = Config {
            response: ResponseMode::Passive,
            ..Config::default()
        };
        c.realtime.roots = vec![PathBuf::from("/data/a \"b\""), PathBuf::from(r"C:\Users\x")];
        let text = c.render().unwrap();
        assert_eq!(Config::parse(&text).unwrap(), c);
    }

    #[test]
    fn layout_creates_private_directories() {
        let d = tempfile::tempdir().unwrap();
        let l = Layout::new(&d.path().join("data"));
        l.create().unwrap();
        l.create().unwrap();
        assert!(l.log_dir().is_dir() && l.run_dir().is_dir() && l.worker_dir().is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&l.data).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
    }
}
