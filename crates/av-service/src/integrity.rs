// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! User-mode self-protection: the integrity monitor (Phase 9 WP G, D-176).
//!
//! The monitor holds a list of **protected items**, each with a baseline taken when it was
//! registered, and compares every item with its baseline on each check (periodically from the
//! monitor loop, every `monitor_interval_secs`, and on demand through the `check_integrity`
//! IPC verb). A difference is a [`Finding`]; the service records each new finding as an alarm
//! (`tamper.<item>`) in the tamper-evident log.
//!
//! | Check | Baseline | Alarm |
//! |---|---|---|
//! | [`Check::Content`] | SHA-256 of the file (opened without following links) | `tamper.binary`, `tamper.config`, `tamper.key`, … |
//! | [`Check::PrivateDir`] | the directory is private (Unix: owner = service user, no group/other bits; Windows: owner is the service user, SYSTEM or Administrators) | `tamper.data_dir` |
//! | [`Check::NoNewModules`] | names of the loadable modules in a directory (`.exe`/`.dll`/`.sys`/`.ocx`/`.cpl` on Windows, `.so` elsewhere) | `tamper.binary` (a planted module) |
//! | [`Check::Service`] | the SCM configuration (type, start type, error control, image path, group, dependencies, account, failure actions) and DACL of a Windows service | `tamper.service_config` |
//!
//! The event log (chain + anchor), the active definition set (re-verified against its signed
//! manifest) and the update state are checked by their owners (`av-tlog`, `av-update`) from
//! the same check ([`crate::ServiceCore::check_integrity`]).
//!
//! **What this cannot do (before the Phase 10 driver).** It detects, it does not prevent: a
//! local administrator or SYSTEM code can change an item and restore it between two checks
//! (the interval is the window), change the item and the service's memory, or stop the service
//! first. Every comparison reads the file again in full (no size/time shortcut an attacker
//! could preserve), so a check costs one read of every protected file.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

#[cfg(windows)]
mod scm_win;

/// Most protected items.
pub const MAX_ITEMS: usize = 256;
/// Largest protected file (larger files are refused at registration).
pub const MAX_FILE_LEN: u64 = 1024 * 1024 * 1024;
/// Most module names remembered for one [`Check::NoNewModules`] directory.
const MAX_MODULES: usize = 4096;
/// Most findings reported per directory and check (the rest is counted in one finding).
const MAX_DIR_FINDINGS: usize = 16;

/// What is compared for a protected item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// The file's content (SHA-256). The baseline is the content at registration unless an
    /// expected digest is given ([`ProtectedItem::expect`]).
    Content,
    /// The directory stays private (`av_fs::SafeDir::verify_private`).
    PrivateDir,
    /// No loadable module appears in the directory (DLL planting next to the programs).
    NoNewModules,
    /// The SCM configuration and DACL of the Windows service with this name.
    Service(String),
}

/// An item under the monitor's protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedItem {
    /// Short unique name (`binary av-worker`, `configuration`, …), recorded as field `item`.
    pub name: String,
    /// The file or directory (for [`Check::Service`]: informational).
    pub path: PathBuf,
    /// The alarm kind recorded when the item changes (`tamper.` + `[a-z0-9._-]`).
    pub alarm: String,
    /// What is compared.
    pub check: Check,
    /// For [`Check::Content`]: the digest the file must have instead of its content at
    /// registration (the installation key is compared with the key the service holds).
    pub expect: Option<[u8; 32]>,
}

impl ProtectedItem {
    /// A file whose content must not change.
    #[must_use]
    pub fn file(name: &str, path: &Path, alarm: &str) -> Self {
        Self {
            name: name.to_string(),
            path: path.to_path_buf(),
            alarm: alarm.to_string(),
            check: Check::Content,
            expect: None,
        }
    }

    /// A directory that must stay private.
    #[must_use]
    pub fn private_dir(name: &str, path: &Path) -> Self {
        Self {
            name: name.to_string(),
            path: path.to_path_buf(),
            alarm: "tamper.data_dir".to_string(),
            check: Check::PrivateDir,
            expect: None,
        }
    }

    /// A directory in which no new loadable module may appear.
    #[must_use]
    pub fn module_dir(name: &str, path: &Path) -> Self {
        Self {
            name: name.to_string(),
            path: path.to_path_buf(),
            alarm: "tamper.binary".to_string(),
            check: Check::NoNewModules,
            expect: None,
        }
    }

    /// The SCM registration of a Windows service.
    #[must_use]
    pub fn service(name: &str, service: &str) -> Self {
        Self {
            name: name.to_string(),
            path: PathBuf::from(service),
            alarm: "tamper.service_config".to_string(),
            check: Check::Service(service.to_string()),
            expect: None,
        }
    }

    /// The same item compared with `digest` instead of its content at registration.
    #[must_use]
    pub fn expecting(mut self, digest: [u8; 32]) -> Self {
        self.expect = Some(digest);
        self
    }

    fn validate(&self) -> Result<(), String> {
        let kind_ok = self.alarm.len() <= 64
            && self.alarm.starts_with("tamper.")
            && self.alarm.len() > "tamper.".len()
            && self
                .alarm
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        if !kind_ok {
            return Err(format!(
                "alarm kind {:?} must be tamper.<[a-z0-9._-]>",
                self.alarm
            ));
        }
        if self.name.is_empty() || self.name.len() > 128 {
            return Err("item name must be 1..=128 bytes".into());
        }
        if self.expect.is_some() && self.check != Check::Content {
            return Err("an expected digest applies to file content only".into());
        }
        Ok(())
    }
}

/// How an item differs from its baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The content differs.
    Modified,
    /// The file, directory or service no longer exists.
    Missing,
    /// Something new appeared (a planted module).
    Appeared,
    /// It cannot be read (also: replaced by a link or reparse point).
    Unreadable,
    /// The directory is no longer private.
    Exposed,
}

impl Change {
    /// Name recorded as field `change`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Modified => "modified",
            Self::Missing => "missing",
            Self::Appeared => "appeared",
            Self::Unreadable => "unreadable",
            Self::Exposed => "exposed",
        }
    }
}

/// One difference found by a check, recorded as one alarm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Alarm kind (`tamper.*`, `update.stale`, …).
    pub kind: String,
    /// Text of the record.
    pub detail: String,
    /// Fields of the record (`item`, `path`, `change`, `expected`, `actual`).
    pub fields: Vec<(&'static str, String)>,
}

impl Finding {
    /// A finding with only a kind and a text.
    #[must_use]
    pub fn plain(kind: &str, detail: &str) -> Self {
        Self {
            kind: kind.to_string(),
            detail: detail.to_string(),
            fields: Vec::new(),
        }
    }

    fn of(item: &ProtectedItem, change: Change, detail: String) -> Self {
        Self {
            kind: item.alarm.clone(),
            detail: format!("{} ({}): {detail}", item.name, item.path.display()),
            fields: vec![
                ("item", item.name.clone()),
                ("path", item.path.display().to_string()),
                ("change", change.name().to_string()),
            ],
        }
    }

    fn with(mut self, key: &'static str, value: String) -> Self {
        self.fields.push((key, value));
        self
    }

    /// `kind: detail`, the form returned by `check_integrity`.
    #[must_use]
    pub fn line(&self) -> String {
        format!("{}: {}", self.kind, self.detail)
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.line())
    }
}

/// What an item looked like.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Digest([u8; 32]),
    Private,
    Modules(BTreeSet<String>),
    Service(String),
}

/// Why an item could not be observed.
#[derive(Debug)]
enum Problem {
    Missing(String),
    Unreadable(String),
    Exposed(String),
}

impl Problem {
    fn into_finding(self, item: &ProtectedItem) -> Finding {
        match self {
            Self::Missing(e) => Finding::of(item, Change::Missing, e),
            Self::Unreadable(e) => Finding::of(item, Change::Unreadable, e),
            Self::Exposed(e) => Finding::of(item, Change::Exposed, e),
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Missing(e) | Self::Unreadable(e) | Self::Exposed(e) => e,
        }
    }
}

fn io_problem(e: &io::Error) -> Problem {
    if e.kind() == io::ErrorKind::NotFound {
        Problem::Missing(format!("not found: {e}"))
    } else {
        Problem::Unreadable(e.to_string())
    }
}

fn open_problem(e: av_fs::OpenError) -> Problem {
    match e {
        av_fs::OpenError::Io(e) => io_problem(&e),
        other => Problem::Unreadable(other.to_string()),
    }
}

/// SHA-256 of a file opened without following links (at most [`MAX_FILE_LEN`] bytes).
fn digest_file(path: &Path) -> Result<[u8; 32], Problem> {
    let file = av_fs::open_file_no_follow(path, false).map_err(open_problem)?;
    let mut h = Sha256::new();
    let n = io::copy(
        &mut file.file().take(MAX_FILE_LEN.saturating_add(1)),
        &mut h,
    )
    .map_err(|e| io_problem(&e))?;
    if n > MAX_FILE_LEN {
        return Err(Problem::Unreadable(format!(
            "larger than {MAX_FILE_LEN} bytes"
        )));
    }
    Ok(h.finalize().into())
}

/// Whether a directory entry is a module the loader could pick up.
fn is_module(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let exts: &[&str] = if cfg!(windows) {
        &[".exe", ".dll", ".sys", ".ocx", ".cpl", ".drv", ".scr"]
    } else {
        &[".so"]
    };
    exts.iter().any(|e| lower.ends_with(e)) || (!cfg!(windows) && lower.contains(".so."))
}

fn modules(path: &Path) -> Result<BTreeSet<String>, Problem> {
    let dir = av_fs::open_dir_no_follow(path).map_err(open_problem)?;
    let names = dir.child_names().map_err(|e| io_problem(&e))?;
    let mut set = BTreeSet::new();
    for n in names {
        let n = n.to_string_lossy().into_owned();
        if is_module(&n) {
            if set.len() >= MAX_MODULES {
                return Err(Problem::Unreadable(format!(
                    "more than {MAX_MODULES} modules"
                )));
            }
            set.insert(n);
        }
    }
    Ok(set)
}

fn observe(check: &Check, path: &Path) -> Result<Seen, Problem> {
    match check {
        Check::Content => digest_file(path).map(Seen::Digest),
        Check::PrivateDir => {
            let dir = av_fs::open_dir_no_follow(path).map_err(open_problem)?;
            match dir.verify_private() {
                Ok(()) => Ok(Seen::Private),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    Err(Problem::Exposed(e.to_string()))
                }
                Err(e) => Err(io_problem(&e)),
            }
        }
        Check::NoNewModules => modules(path).map(Seen::Modules),
        Check::Service(name) => service_snapshot(name).map(Seen::Service),
    }
}

#[cfg(windows)]
fn service_snapshot(name: &str) -> Result<String, Problem> {
    match scm_win::snapshot(name) {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(Problem::Missing(format!("service {name} is not installed"))),
        Err(e) => Err(Problem::Unreadable(e)),
    }
}

#[cfg(not(windows))]
fn service_snapshot(name: &str) -> Result<String, Problem> {
    Err(Problem::Unreadable(format!(
        "service {name}: SCM services exist only on Windows"
    )))
}

/// The SCM snapshot of a Windows service as canonical text (`None`: not installed). Exposed
/// for the Windows tamper tests (WP K).
///
/// # Errors
/// The SCM cannot be queried; on other platforms always.
pub fn service_configuration(name: &str) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        scm_win::snapshot(name)
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "service {name}: SCM services exist only on Windows"
        ))
    }
}

fn hex(d: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    d.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The fields that differ between two canonical SCM snapshots (`key=value` lines).
fn service_diff(before: &str, after: &str) -> String {
    let parse = |s: &str| -> Vec<(String, String)> {
        s.lines()
            .map(|l| {
                let (k, v) = l.split_once('=').unwrap_or((l, ""));
                (k.to_string(), v.to_string())
            })
            .collect()
    };
    let (b, a) = (parse(before), parse(after));
    let mut out = Vec::new();
    for (k, v) in &a {
        match b.iter().find(|(bk, _)| bk == k) {
            Some((_, bv)) if bv == v => {}
            Some((_, bv)) => out.push(format!("{k}: {bv:?} -> {v:?}")),
            None => out.push(format!("{k}: (none) -> {v:?}")),
        }
    }
    for (k, v) in &b {
        if !a.iter().any(|(ak, _)| ak == k) {
            out.push(format!("{k}: {v:?} -> (none)"));
        }
    }
    out.join("; ")
}

/// Compares one observation with the baseline.
fn compare(item: &ProtectedItem, baseline: &Seen, now: Result<Seen, Problem>) -> Vec<Finding> {
    let now = match now {
        Ok(s) => s,
        Err(p) => return vec![p.into_finding(item)],
    };
    match (baseline, &now) {
        (Seen::Digest(b), Seen::Digest(n)) if b != n => {
            vec![
                Finding::of(item, Change::Modified, "content changed".into())
                    .with("expected", hex(b))
                    .with("actual", hex(n)),
            ]
        }
        (Seen::Modules(b), Seen::Modules(n)) => {
            let new: Vec<&String> = n.difference(b).collect();
            let mut out: Vec<Finding> = new
                .iter()
                .take(MAX_DIR_FINDINGS)
                .map(|m| {
                    Finding::of(item, Change::Appeared, format!("new module {m}"))
                        .with("module", (*m).clone())
                })
                .collect();
            if new.len() > MAX_DIR_FINDINGS {
                out.push(Finding::of(
                    item,
                    Change::Appeared,
                    format!(
                        "{} more new modules",
                        new.len().saturating_sub(MAX_DIR_FINDINGS)
                    ),
                ));
            }
            out
        }
        (Seen::Service(b), Seen::Service(n)) if b != n => {
            vec![Finding::of(item, Change::Modified, service_diff(b, n))]
        }
        _ => Vec::new(),
    }
}

/// The monitor: protected items and their baselines.
#[derive(Debug, Default)]
pub struct IntegrityMonitor {
    items: Mutex<Vec<(ProtectedItem, Seen)>>,
}

impl IntegrityMonitor {
    /// An empty monitor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the item's baseline now and protects it from the next check on.
    ///
    /// # Errors
    /// A malformed item, a duplicate name, more than [`MAX_ITEMS`] items, or an item that
    /// cannot be observed now (missing, unreadable, not private): nothing is protected then.
    pub fn register(&self, item: ProtectedItem) -> Result<(), String> {
        item.validate()?;
        let seen = observe(&item.check, &item.path)
            .map_err(|p| format!("{} ({}): {}", item.name, item.path.display(), p.text()))?;
        let baseline = match item.expect {
            Some(d) => Seen::Digest(d),
            None => seen,
        };
        let mut items = crate::core::lock(&self.items);
        if items.iter().any(|(i, _)| i.name == item.name) {
            return Err(format!("{} is already protected", item.name));
        }
        if items.len() >= MAX_ITEMS {
            return Err(format!("at most {MAX_ITEMS} protected items"));
        }
        items.push((item, baseline));
        Ok(())
    }

    /// Moves the baseline of the content item `name` to `digest` (an authorised change of the
    /// file, Phase 9.5 WP D). An unknown name changes nothing.
    pub fn rebaseline(&self, name: &str, digest: [u8; 32]) {
        let mut items = crate::core::lock(&self.items);
        if let Some((_, seen)) = items.iter_mut().find(|(i, _)| i.name == name) {
            *seen = Seen::Digest(digest);
        }
    }

    /// Names of the protected items.
    #[must_use]
    pub fn items(&self) -> Vec<String> {
        crate::core::lock(&self.items)
            .iter()
            .map(|(i, _)| i.name.clone())
            .collect()
    }

    /// Compares every item with its baseline. The items are read outside the lock.
    #[must_use]
    pub fn check(&self) -> Vec<Finding> {
        let snapshot: Vec<(ProtectedItem, Seen)> = crate::core::lock(&self.items).clone();
        snapshot
            .iter()
            .flat_map(|(item, baseline)| compare(item, baseline, observe(&item.check, &item.path)))
            .collect()
    }
}

/// SHA-256 of bytes (the in-memory key's expected file digest).
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Registers the items every service protects (called by [`crate::ServiceCore::start`]):
/// the programs of the installation and the worker program (`tamper.binary`), the install
/// directory against planted modules (`tamper.binary`), the configuration (`tamper.config`),
/// the installation key compared with the key the service holds (`tamper.key`), the data
/// directory's privacy (`tamper.data_dir`) and, on Windows, the SCM registration of the
/// service and the watchdog (`tamper.service_config`). An item that cannot be protected is
/// recorded as an `integrity.unprotected` warning (never silently skipped).
pub fn protect_defaults(core: &crate::ServiceCore) {
    let opts = core.options().clone();
    let layout = core.layout().clone();
    let mut items: Vec<ProtectedItem> = Vec::new();
    let mut programs: Vec<PathBuf> = Vec::new();
    if let Some(w) = &opts.worker_program {
        programs.push(w.clone());
    }
    for name in crate::core::PROGRAMS {
        let p = crate::core::program(&opts.install_dir, name);
        // Programs that are not part of this installation are not protected (av-agent, av-tray
        // and the helpers are optional); a program that disappears later is `missing`.
        if p.is_file() && !programs.iter().any(|q| q == &p) {
            programs.push(p);
        }
    }
    // An installation recorded its programs' digests under the installation key (D-231):
    // the programs are compared with those records, so a program replaced while the service
    // was stopped is found at the first check. Without records (development runs) the
    // baseline is what is found now.
    let installed = crate::install::has_records(&layout);
    for p in programs {
        let stem = p.file_stem().map_or_else(
            || p.display().to_string(),
            |s| s.to_string_lossy().into_owned(),
        );
        let item = ProtectedItem::file(&format!("binary {stem}"), &p, "tamper.binary");
        let recorded = crate::install::recorded_digest(&layout, core.key(), &stem);
        let problem = match &recorded {
            Ok(Some(_)) => None,
            Ok(None) if installed => Some(format!(
                "the installation has no digest record for {}",
                p.display()
            )),
            Ok(None) => None,
            Err(e) => Some(format!(
                "the digest record of {stem} cannot be trusted: {e}"
            )),
        };
        if let Some(problem) = problem {
            core.record(
                av_tlog::Entry::new(
                    av_tlog::Severity::Alarm,
                    "tamper.binary",
                    "monitor",
                    &problem,
                )
                .field("path", p.display()),
            );
        }
        items.push(match recorded {
            Ok(Some(digest)) => item.expecting(digest),
            _ => item,
        });
    }
    items.push(ProtectedItem::module_dir(
        "install directory",
        &opts.install_dir,
    ));
    items.push(ProtectedItem::file(
        "configuration",
        &layout.config_file(),
        "tamper.config",
    ));
    items.push(
        ProtectedItem::file("installation key", &layout.key_file(), "tamper.key")
            .expecting(sha256(core.key().bytes())),
    );
    items.push(ProtectedItem::private_dir("data directory", &layout.data));
    if let Some((service, watchdog)) = &opts.scm_names {
        for (label, name) in [
            ("service registration", service),
            ("watchdog registration", watchdog),
        ] {
            if !name.is_empty() {
                items.push(ProtectedItem::service(label, name));
            }
        }
    }
    for item in items {
        if let Err(e) = core.protect(item) {
            core.record(av_tlog::Entry::new(
                av_tlog::Severity::Warning,
                "integrity.unprotected",
                "monitor",
                &format!("not protected: {e}"),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(f: &[Finding]) -> Vec<(String, String)> {
        f.iter()
            .map(|f| {
                let change = f
                    .fields
                    .iter()
                    .find(|(k, _)| *k == "change")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                (f.kind.clone(), change)
            })
            .collect()
    }

    #[test]
    fn file_changes_are_found_and_cleared() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("prog");
        std::fs::write(&p, b"v1").unwrap();
        let m = IntegrityMonitor::new();
        m.register(ProtectedItem::file("binary prog", &p, "tamper.binary"))
            .unwrap();
        assert!(m.check().is_empty());
        std::fs::write(&p, b"v2").unwrap();
        let f = m.check();
        assert_eq!(kinds(&f), [("tamper.binary".into(), "modified".into())]);
        assert!(
            f[0].fields
                .iter()
                .any(|(k, v)| *k == "expected" && v.len() == 64)
        );
        std::fs::write(&p, b"v1").unwrap();
        assert!(m.check().is_empty(), "restored content is intact again");
        std::fs::remove_file(&p).unwrap();
        assert_eq!(
            kinds(&m.check()),
            [("tamper.binary".into(), "missing".into())]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_replaced_by_a_link_is_unreadable() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("cfg");
        let other = d.path().join("other");
        std::fs::write(&p, b"same").unwrap();
        std::fs::write(&other, b"same").unwrap();
        let m = IntegrityMonitor::new();
        m.register(ProtectedItem::file("configuration", &p, "tamper.config"))
            .unwrap();
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&other, &p).unwrap();
        assert_eq!(
            kinds(&m.check()),
            [("tamper.config".into(), "unreadable".into())]
        );
    }

    #[test]
    fn expected_digest_overrides_the_content_at_registration() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("install.key");
        std::fs::write(&p, b"attacker key").unwrap();
        let m = IntegrityMonitor::new();
        m.register(ProtectedItem::file("key", &p, "tamper.key").expecting(sha256(b"real key")))
            .unwrap();
        assert_eq!(
            kinds(&m.check()),
            [("tamper.key".into(), "modified".into())]
        );
        std::fs::write(&p, b"real key").unwrap();
        assert!(m.check().is_empty());
    }

    #[test]
    fn planted_modules_are_found() {
        let d = tempfile::tempdir().unwrap();
        let ext = if cfg!(windows) { "dll" } else { "so" };
        std::fs::write(d.path().join(format!("good.{ext}")), b"x").unwrap();
        let m = IntegrityMonitor::new();
        m.register(ProtectedItem::module_dir("install directory", d.path()))
            .unwrap();
        std::fs::write(d.path().join("notes.txt"), b"x").unwrap();
        assert!(m.check().is_empty(), "non-modules are not reported");
        std::fs::write(d.path().join(format!("evil.{ext}")), b"x").unwrap();
        let f = m.check();
        assert_eq!(kinds(&f), [("tamper.binary".into(), "appeared".into())]);
        assert!(f[0].detail.contains("evil."), "{}", f[0].detail);
        for i in 0..20 {
            std::fs::write(d.path().join(format!("m{i}.{ext}")), b"x").unwrap();
        }
        assert_eq!(m.check().len(), MAX_DIR_FINDINGS + 1, "bounded per check");
    }

    #[cfg(unix)]
    #[test]
    fn an_exposed_directory_is_found() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("data");
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        let m = IntegrityMonitor::new();
        m.register(ProtectedItem::private_dir("data directory", &p))
            .unwrap();
        assert!(m.check().is_empty());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            kinds(&m.check()),
            [("tamper.data_dir".into(), "exposed".into())]
        );
    }

    #[test]
    fn registration_is_validated() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, b"x").unwrap();
        let m = IntegrityMonitor::new();
        assert!(m.register(ProtectedItem::file("a", &p, "binary")).is_err());
        assert!(m.register(ProtectedItem::file("a", &p, "tamper.")).is_err());
        assert!(
            m.register(ProtectedItem::file("a", &p, "tamper.Bad"))
                .is_err()
        );
        assert!(m.register(ProtectedItem::file("", &p, "tamper.x")).is_err());
        assert!(
            m.register(ProtectedItem::file("a", &d.path().join("none"), "tamper.x"))
                .is_err(),
            "a missing file cannot be protected"
        );
        assert!(
            m.register(ProtectedItem::private_dir("a", d.path()).expecting([0; 32]))
                .is_err()
        );
        m.register(ProtectedItem::file("a", &p, "tamper.x"))
            .unwrap();
        assert!(
            m.register(ProtectedItem::file("a", &p, "tamper.x"))
                .is_err()
        );
        assert_eq!(m.items(), ["a"]);
        for i in 1..MAX_ITEMS {
            m.register(ProtectedItem::file(&format!("i{i}"), &p, "tamper.x"))
                .unwrap();
        }
        assert!(
            m.register(ProtectedItem::file("over", &p, "tamper.x"))
                .is_err()
        );
    }

    #[test]
    fn service_snapshots_are_diffed_by_field() {
        let d = service_diff("start=2\nimage=a\ndacl=x", "start=4\nimage=a\nextra=1");
        assert_eq!(
            d,
            "start: \"2\" -> \"4\"; extra: (none) -> \"1\"; dacl: \"x\" -> (none)"
        );
        assert_eq!(service_diff("a=1", "a=1"), "");
    }

    #[cfg(not(windows))]
    #[test]
    fn services_cannot_be_protected_without_an_scm() {
        let m = IntegrityMonitor::new();
        assert!(
            m.register(ProtectedItem::service("service", "OpenAV"))
                .is_err()
        );
        assert!(service_configuration("OpenAV").is_err());
    }
}
