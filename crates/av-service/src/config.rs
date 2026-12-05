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

[guard]
enabled = false
protect = []
canaries = true
baseline = true
baseline_max_files = 200000
backup_quota_mb = 1024
terminate = false
quarantine_image = false
block_network = false
memory_scan = true
memory_scans_per_minute = 6

[driver]
enabled = false
enforce = false
block_suspicious = false
block_elevated_unknown = true
workers = 2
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

/// Ransomware guard and behaviour engine settings (Phase 9.5 WP A, D-262). With the response
/// mode `policy` the guard may suspend a convicted process tree and roll its changes back
/// (both reversible); terminating, quarantining the image and blocking the network are
/// separate opt-ins. With `passive` it only detects and reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GuardConfig {
    /// On or off.
    pub enabled: bool,
    /// Protected folders (baseline backup, rollback scope); empty: behaviour rules only.
    pub protect: Vec<PathBuf>,
    /// Plant canary files in the protected folders (on by default since Phase 13 WP 4, D-439;
    /// without a protected folder there is nowhere to plant them).
    pub canaries: bool,
    /// Copy the protected folders into the backup cache at start.
    pub baseline: bool,
    /// Files the baseline walks at most.
    pub baseline_max_files: usize,
    /// Backup cache quota in MiB.
    pub backup_quota_mb: u64,
    /// Allow terminating a convicted process tree (opt-in).
    pub terminate: bool,
    /// Allow quarantining the image of a convicted process (opt-in).
    pub quarantine_image: bool,
    /// Block the network of a convicted image (opt-in, Windows).
    pub block_network: bool,
    /// Scan the memory of a process the guard finds suspicious (Phase 9.5 WP B).
    pub memory_scan: bool,
    /// Memory scans per minute at most; further requests are skipped and counted.
    pub memory_scans_per_minute: u32,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protect: Vec::new(),
            canaries: true,
            baseline: true,
            baseline_max_files: 200_000,
            backup_quota_mb: 1024,
            terminate: false,
            quarantine_image: false,
            block_network: false,
            memory_scan: true,
            memory_scans_per_minute: 6,
        }
    }
}

/// Minifilter driver dispatcher settings (Phase 9.5 WP C, D-265). Off by default; the driver
/// stays in audit mode unless `enforce` is set, and suspicious images are blocked only with
/// `block_suspicious`, or with `block_elevated_unknown` when an elevated process starts them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DriverConfig {
    /// Connect to the driver's port.
    pub enabled: bool,
    /// Enforce mode (the driver denies what the service answers `Block`).
    pub enforce: bool,
    /// Answer `Block` for suspicious images too.
    pub block_suspicious: bool,
    /// Answer `Block` for a suspicious image that nothing vouches for (no clean hash, no
    /// OS-verified signature) when an elevated process (high or system integrity) maps it:
    /// such a program would run with administrator rights (Phase 13 WP 3, D-436). On by
    /// default; it matters only in enforce mode.
    pub block_elevated_unknown: bool,
    /// Pre-warmed exec-profile workers (= concurrent scans).
    pub workers: usize,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            enforce: false,
            block_suspicious: false,
            block_elevated_unknown: true,
            workers: 2,
        }
    }
}

/// The network monitor (Phase 12 WP F2, D-321): connections and DNS per process from ETW,
/// matched against the indicator lists in `<data>/net-lists/`. Passive; off by default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkConfig {
    /// Run the monitor.
    pub enabled: bool,
}

/// What the installer writes into the first configuration (`av-service install`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallChoices {
    /// Real-time roots.
    pub watch: Vec<PathBuf>,
    /// Folders the ransomware guard protects (turns the guard on).
    pub protect: Vec<PathBuf>,
    /// Connect to the minifilter driver.
    pub driver: bool,
    /// Enforce mode for the driver.
    pub enforce: bool,
    /// Block suspicious images too.
    pub block_suspicious: bool,
    /// Passive response mode.
    pub passive: bool,
    /// Run the service as an anti-malware protected process (D-446).
    pub launch_protected: bool,
}

impl InstallChoices {
    /// The configuration these choices give.
    #[must_use]
    pub fn config(&self) -> Config {
        let mut c = Config::default();
        c.realtime.roots.clone_from(&self.watch);
        c.guard.enabled = !self.protect.is_empty();
        c.guard.protect.clone_from(&self.protect);
        c.driver.enabled = self.driver;
        c.driver.enforce = self.driver && self.enforce;
        c.driver.block_suspicious = self.driver && self.block_suspicious;
        if self.passive {
            c.response = ResponseMode::Passive;
        }
        c.launch_protected = self.launch_protected;
        c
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
    /// Ransomware guard and behaviour engine.
    pub guard: GuardConfig,
    /// Minifilter driver dispatcher.
    pub driver: DriverConfig,
    /// Network monitor (D-321).
    pub network: NetworkConfig,
    /// The service runs as an anti-malware protected process light (Windows, D-446): the
    /// service re-arms its launch protection at every start and lifts it for an authorised
    /// stop. Needs the early-launch driver `openavelam.sys` that names the service's signer.
    pub launch_protected: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            response: ResponseMode::Policy,
            channel: "stable".to_string(),
            monitor_interval_secs: 30,
            realtime: RealtimeConfig::default(),
            guard: GuardConfig::default(),
            driver: DriverConfig::default(),
            network: NetworkConfig::default(),
            launch_protected: false,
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
        if c.guard.protect.len() > 64 {
            return Err("at most 64 protected folders".into());
        }
        if !(1..=5_000_000).contains(&c.guard.baseline_max_files) {
            return Err("guard.baseline_max_files must be 1..=5000000".into());
        }
        if !(1..=1_048_576).contains(&c.guard.backup_quota_mb) {
            return Err("guard.backup_quota_mb must be 1..=1048576".into());
        }
        if !(1..=16).contains(&c.driver.workers) {
            return Err("driver.workers must be 1..=16".into());
        }
        if !(1..=600).contains(&c.guard.memory_scans_per_minute) {
            return Err("guard.memory_scans_per_minute must be 1..=600".into());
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

    /// `guard/` (the guard's backup cache, journal, canary list and incident details).
    #[must_use]
    pub fn guard_dir(&self) -> PathBuf {
        self.data.join("guard")
    }

    /// `findings/` (the desktop app's findings, activity counters and scan history).
    #[must_use]
    pub fn findings_dir(&self) -> PathBuf {
        self.data.join("findings")
    }

    /// `worker/` (the workers' private temporary directory).
    #[must_use]
    pub fn worker_dir(&self) -> PathBuf {
        self.data.join("worker")
    }

    /// `net-lists/` (indicator lists of the network monitor, `*.txt`; D-321).
    #[must_use]
    pub fn net_lists_dir(&self) -> PathBuf {
        self.data.join("net-lists")
    }

    /// `run/` (pid file, Unix socket).
    #[must_use]
    pub fn run_dir(&self) -> PathBuf {
        self.data.join("run")
    }

    /// Creates the data directory (private) and its subdirectories. An existing data directory
    /// is adopted only if its owner is the service's account (Unix: the effective user;
    /// Windows: the current user, SYSTEM or Administrators): an owner can always rewrite the
    /// permissions, so a directory someone else created beforehand is refused (audit M-06).
    ///
    /// # Errors
    /// I/O errors, a link anywhere in the path, a data directory with another owner.
    pub fn create(&self) -> std::io::Result<()> {
        match std::fs::create_dir_all(&self.data) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let root = av_fs::open_dir_no_follow(&self.data)
            .map_err(|e| std::io::Error::other(format!("data directory: {e}")))?;
        root.make_private()?;
        root.verify_private()
            .map_err(|e| std::io::Error::new(e.kind(), format!("data directory: {e}")))?;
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

    /// Audit M-06: an existing data directory open to others is made private and adopted.
    #[cfg(unix)]
    #[test]
    fn an_existing_open_data_directory_is_made_private() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o777)).unwrap();
        let layout = Layout::new(&data);
        layout.create().unwrap();
        let mode = std::fs::metadata(&data).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    /// Audit M-06: a data directory created beforehand by another account is refused.
    #[cfg(unix)]
    #[test]
    #[ignore = "needs root: gives the data directory another owner"]
    fn a_data_directory_owned_by_another_account_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let data = t.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::os::unix::fs::chown(&data, Some(65534), Some(65534)).unwrap();
        let e = Layout::new(&data).create().unwrap_err();
        assert!(e.to_string().contains("owned by uid 65534"), "{e}");
        assert!(
            !data.join("config").exists(),
            "nothing is created inside it"
        );
    }

    #[test]
    fn install_choices_give_the_configuration() {
        let c = InstallChoices {
            protect: vec![PathBuf::from("/p")],
            driver: true,
            enforce: true,
            ..InstallChoices::default()
        }
        .config();
        assert!(c.guard.enabled && c.driver.enabled && c.driver.enforce);
        assert!(!c.driver.block_suspicious);
        assert_eq!(c.response, ResponseMode::Policy);
        // Enforce without the driver turns nothing on.
        let c = InstallChoices {
            enforce: true,
            passive: true,
            ..InstallChoices::default()
        }
        .config();
        assert!(!c.driver.enabled && !c.driver.enforce && !c.guard.enabled);
        assert_eq!(c.response, ResponseMode::Passive);
        assert!(!c.launch_protected);
        assert_eq!(Config::parse(&c.render().unwrap()).unwrap(), c);
        // Launch protection is written into the configuration the service reads at start.
        let c = InstallChoices {
            launch_protected: true,
            ..InstallChoices::default()
        }
        .config();
        assert!(c.launch_protected);
        assert_eq!(Config::parse(&c.render().unwrap()).unwrap(), c);
    }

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
