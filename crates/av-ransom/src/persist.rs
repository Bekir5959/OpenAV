// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Persistence-point baseline: snapshot, diff and confirmed restore (Phase 8 WP D, P-6, D-148).
//!
//! User-mode ETW reports a registry write after it happened and without the old data, so undoing
//! persistence works from a **baseline**: a [`Snapshot`] of the persistence points taken while the
//! machine is believed clean, a [`diff`] against a later snapshot, and a restore of each change
//! **only when confirmed** (by the user, item by item or all at once).
//!
//! | Category | Windows source | Restore |
//! |---|---|---|
//! | Run keys | HKLM/HKCU `…\CurrentVersion\Run`, `RunOnce`, the WOW64 views, `Policies\Explorer\Run` | value set / deleted |
//! | Winlogon, AppInit | `Winlogon` `Shell`/`Userinit`; `Windows` `AppInit_DLLs`/`LoadAppInit_DLLs` | value set / deleted |
//! | IFEO | `Image File Execution Options\*` `Debugger` | value set / deleted |
//! | Services | `HKLM\SYSTEM\CurrentControlSet\Services\*` `ImagePath`, `Type`, `Start` | a service added since the baseline is deleted through the SCM; changed values are set back |
//! | COM hijack | `HKCU\Software\Classes\CLSID\*\InprocServer32` (default) | value set / deleted |
//! | Firewall rules | `…\SharedAccess\Parameters\FirewallPolicy\FirewallRules` | value set / deleted |
//! | Defender exclusions | `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\*` (may be unreadable: recorded as such) | value set / deleted |
//! | Startup folders | per-user and common Startup folders (name + SHA-256) | an added file is moved into the store (reversible) |
//! | Scheduled tasks | `%SystemRoot%\System32\Tasks` (name + SHA-256) | an added task is deleted with `schtasks /delete` |
//! | hosts | the hosts file (content, ≤ 1 MiB) | rewritten to the baseline content (the current one kept in the store) |
//! | WMI subscriptions | filters, consumers, bindings in `root\subscription` | **reported only** (manual removal; listed with their WMI path) |
//!
//! Linux (development backend): hosts, `~/.config/autostart` and `/etc/cron.d` as file items (an
//! added autostart or cron file is moved into the store), so the
//! snapshot / diff / restore logic runs in the Linux tests. Changes made before the baseline cannot
//! be found this way (only by comparing with known-good defaults) and anything a kernel-mode
//! attacker did is out of reach — stated in every report.
//!
//! A snapshot file is hostile input when read back: at most [`MAX_SNAPSHOT_BYTES`], at most
//! [`MAX_ITEMS`] items, bounded strings, unknown fields rejected. Fuzz target `persist_snapshot`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Largest snapshot file accepted.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
/// Most items in a snapshot.
pub const MAX_ITEMS: usize = 200_000;
/// Longest string kept in an item (the hosts file content has its own bound).
pub const MAX_TEXT: usize = 64 * 1024;
/// Largest hosts file kept in a snapshot.
pub const MAX_HOSTS: usize = 1024 * 1024;
/// Snapshot format version.
pub const SNAPSHOT_VERSION: u32 = 1;

/// Kind of persistence point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Run / RunOnce values.
    RunKey,
    /// Winlogon shell / userinit.
    Winlogon,
    /// AppInit DLLs.
    AppInit,
    /// Image File Execution Options debugger.
    Ifeo,
    /// Service entries.
    Service,
    /// Per-user COM server overrides.
    ComHijack,
    /// Firewall rules.
    Firewall,
    /// Defender exclusions.
    DefenderExclusion,
    /// Startup folder entries.
    StartupFolder,
    /// Scheduled tasks.
    ScheduledTask,
    /// The hosts file.
    Hosts,
    /// WMI event subscriptions.
    WmiSubscription,
}

/// A recorded value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Value {
    /// `REG_SZ`.
    Sz {
        /// Data.
        data: String,
    },
    /// `REG_EXPAND_SZ`.
    ExpandSz {
        /// Data.
        data: String,
    },
    /// `REG_MULTI_SZ`.
    MultiSz {
        /// Strings.
        data: Vec<String>,
    },
    /// `REG_DWORD`.
    Dword {
        /// Data.
        data: u32,
    },
    /// `REG_QWORD`.
    Qword {
        /// Data.
        data: u64,
    },
    /// Other registry types (hex).
    Binary {
        /// Hex data.
        hex: String,
        /// Registry type number.
        kind: u32,
    },
    /// A file (hash only).
    File {
        /// SHA-256 hex.
        sha256: String,
        /// Size.
        size: u64,
    },
    /// Text content (hosts file).
    Text {
        /// Content.
        content: String,
    },
    /// A description (WMI objects; report only).
    Description {
        /// Text.
        text: String,
    },
    /// The point exists but could not be read.
    Unreadable {
        /// Why.
        reason: String,
    },
}

/// One persistence item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// Category.
    pub category: Category,
    /// Registry key (`HKLM\…`, `HKCU\…`), folder or WMI namespace.
    pub location: String,
    /// Value name, file name or WMI relative path (empty: default value).
    pub name: String,
    /// The value.
    pub value: Value,
}

impl Item {
    /// Stable id of the point (category, location, name — not the value): 16 hex digits.
    #[must_use]
    pub fn id(&self) -> String {
        let mut h = Sha256::new();
        h.update(format!("{:?}", self.category).as_bytes());
        h.update([0]);
        h.update(self.location.to_lowercase().as_bytes());
        h.update([0]);
        h.update(self.name.to_lowercase().as_bytes());
        h.finalize()
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// A snapshot of the persistence points.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Format version ([`SNAPSHOT_VERSION`]).
    pub version: u32,
    /// FILETIME ticks when taken.
    pub created: u64,
    /// Items.
    pub items: Vec<Item>,
    /// Points that could not be read at all (reported).
    pub errors: Vec<String>,
}

/// Parses a snapshot file (hostile input).
///
/// # Errors
/// Oversized input, malformed JSON, unknown fields, too many items, overlong strings, an
/// unsupported version.
pub fn parse_snapshot(bytes: &[u8]) -> Result<Snapshot, String> {
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(format!("snapshot larger than {MAX_SNAPSHOT_BYTES} bytes"));
    }
    let s: Snapshot = serde_json::from_slice(bytes).map_err(|e| format!("snapshot: {e}"))?;
    if s.version != SNAPSHOT_VERSION {
        return Err(format!("unsupported snapshot version {}", s.version));
    }
    if s.items.len() > MAX_ITEMS {
        return Err(format!("snapshot has more than {MAX_ITEMS} items"));
    }
    for it in &s.items {
        let long = it.location.len() > MAX_TEXT
            || it.name.len() > MAX_TEXT
            || match &it.value {
                Value::Sz { data } | Value::ExpandSz { data } => data.len() > MAX_TEXT,
                Value::MultiSz { data } => {
                    data.len() > 4096 || data.iter().any(|d| d.len() > MAX_TEXT)
                }
                Value::Binary { hex, .. } => hex.len() > 2 * MAX_TEXT,
                Value::Text { content } => content.len() > MAX_HOSTS,
                Value::Description { text } | Value::Unreadable { reason: text } => {
                    text.len() > MAX_TEXT
                }
                Value::File { sha256, .. } => sha256.len() != 64,
                Value::Dword { .. } | Value::Qword { .. } => false,
            };
        if long {
            return Err(format!("snapshot item {} has an oversized field", it.id()));
        }
    }
    Ok(s)
}

/// How a point changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Not in the baseline.
    Added,
    /// In the baseline, gone now.
    Removed,
    /// Value differs.
    Changed,
}

/// One difference between a baseline and a current snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Item id.
    pub id: String,
    /// Kind.
    pub kind: ChangeKind,
    /// Baseline item.
    pub before: Option<Item>,
    /// Current item.
    pub after: Option<Item>,
}

impl Change {
    /// The item this change concerns (current, else baseline).
    #[must_use]
    pub fn item(&self) -> Option<&Item> {
        self.after.as_ref().or(self.before.as_ref())
    }
}

/// The differences between `base` and `now`, sorted by category and id.
#[must_use]
pub fn diff(base: &Snapshot, now: &Snapshot) -> Vec<Change> {
    let index = |s: &Snapshot| -> BTreeMap<String, Item> {
        s.items.iter().map(|i| (i.id(), i.clone())).collect()
    };
    let (b, n) = (index(base), index(now));
    let mut out = Vec::new();
    for (id, item) in &n {
        match b.get(id) {
            None => out.push(Change {
                id: id.clone(),
                kind: ChangeKind::Added,
                before: None,
                after: Some(item.clone()),
            }),
            Some(old) if old.value != item.value => out.push(Change {
                id: id.clone(),
                kind: ChangeKind::Changed,
                before: Some(old.clone()),
                after: Some(item.clone()),
            }),
            Some(_) => {}
        }
    }
    for (id, item) in &b {
        if !n.contains_key(id) {
            out.push(Change {
                id: id.clone(),
                kind: ChangeKind::Removed,
                before: Some(item.clone()),
                after: None,
            });
        }
    }
    out.sort_by(|x, y| {
        let cat = |c: &Change| c.item().map(|i| i.category);
        cat(x).cmp(&cat(y)).then_with(|| x.id.cmp(&y.id))
    });
    out
}

/// Where the file-based points live (the defaults per platform; tests use temporary folders).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roots {
    /// The hosts file.
    pub hosts: Option<PathBuf>,
    /// Startup folders.
    pub startup: Vec<PathBuf>,
    /// Scheduled-task folders.
    pub tasks: Vec<PathBuf>,
    /// Read the Windows registry and WMI points.
    pub registry: bool,
}

impl Roots {
    /// The platform defaults.
    #[must_use]
    pub fn platform() -> Self {
        imp::default_roots()
    }
}

fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = av_fs::open_file_no_follow(path, false).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.file()
        .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > max {
        return Err(format!("larger than {max} bytes"));
    }
    Ok(buf)
}

fn file_items(category: Category, dir: &Path, items: &mut Vec<Item>, errors: &mut Vec<String>) {
    let (files, errs) = crate::backup::walk_files(&[dir.to_path_buf()], 20_000, &[]);
    for (p, e) in errs {
        // A missing optional folder is not an error.
        if p != dir || !e.contains("No such file") && !e.contains("cannot find") {
            errors.push(format!("{}: {e}", p.display()));
        }
    }
    for f in files {
        let rel = f
            .strip_prefix(dir)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| f.to_string_lossy().into_owned());
        let value = match read_bounded(&f, 64 * 1024 * 1024) {
            Ok(d) => Value::File {
                sha256: sha_hex(&d),
                size: u64::try_from(d.len()).unwrap_or(u64::MAX),
            },
            Err(e) => Value::Unreadable { reason: e },
        };
        items.push(Item {
            category,
            location: dir.to_string_lossy().into_owned(),
            name: rel,
            value,
        });
    }
}

/// Takes a snapshot of the points under `roots`.
#[must_use]
pub fn collect(roots: &Roots) -> Snapshot {
    let mut items = Vec::new();
    let mut errors = Vec::new();
    if let Some(h) = &roots.hosts {
        match read_bounded(h, MAX_HOSTS) {
            Ok(d) => items.push(Item {
                category: Category::Hosts,
                location: h.to_string_lossy().into_owned(),
                name: String::new(),
                value: Value::Text {
                    content: String::from_utf8_lossy(&d).into_owned(),
                },
            }),
            Err(e) => errors.push(format!("{}: {e}", h.display())),
        }
    }
    for d in &roots.startup {
        file_items(Category::StartupFolder, d, &mut items, &mut errors);
    }
    for d in &roots.tasks {
        file_items(Category::ScheduledTask, d, &mut items, &mut errors);
    }
    if roots.registry {
        imp::registry_items(&mut items, &mut errors);
    }
    items.truncate(MAX_ITEMS);
    Snapshot {
        version: SNAPSHOT_VERSION,
        created: crate::guard::filetime_now(),
        items,
        errors,
    }
}

/// Undoes one change. `store` keeps files that are moved away (startup entries, the current
/// hosts file). Returns what was done.
///
/// # Errors
/// A message; the point was left as it is.
pub fn restore(change: &Change, store: &av_quarantine::Store) -> Result<String, String> {
    let item = change.item().ok_or_else(|| "empty change".to_owned())?;
    match item.category {
        Category::Hosts => restore_hosts(change, store),
        Category::StartupFolder => match change.kind {
            ChangeKind::Added => store_added_file(item, store, "startup entry"),
            _ => Err(
                "a removed or changed startup file cannot be restored from the baseline \
                      (only its hash is recorded)"
                    .to_owned(),
            ),
        },
        Category::ScheduledTask => imp::restore_task(change, store),
        Category::WmiSubscription => Err(format!(
            "WMI subscriptions are reported only; remove {} manually",
            item.name
        )),
        _ => imp::restore_registry(change),
    }
}

/// Moves a file point added after the baseline into the store (reversible).
fn store_added_file(
    item: &Item,
    store: &av_quarantine::Store,
    what: &str,
) -> Result<String, String> {
    let p = Path::new(&item.location).join(&item.name);
    let out = store
        .quarantine(
            &p,
            &av_quarantine::QuarantineRequest {
                reason: format!("remediation: {what} added after the baseline"),
                verdict: Some("remediation".to_owned()),
                ..av_quarantine::QuarantineRequest::default()
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "moved {} into the store as {}",
        p.display(),
        out.id
    ))
}

fn restore_hosts(change: &Change, store: &av_quarantine::Store) -> Result<String, String> {
    use std::io::Write;
    let (Some(before), ChangeKind::Changed) = (&change.before, change.kind) else {
        return Err("only a changed hosts file can be restored".to_owned());
    };
    let Value::Text { content } = &before.value else {
        return Err("baseline hosts content missing".to_owned());
    };
    let path = PathBuf::from(&before.location);
    let kept = store
        .copy_in(
            &path,
            &av_quarantine::QuarantineRequest {
                reason: "remediation: hosts file before restore".to_owned(),
                verdict: Some("remediation".to_owned()),
                force: true,
                ..av_quarantine::QuarantineRequest::default()
            },
        )
        .map_err(|e| format!("could not keep the current hosts file: {e}"))?;
    let f = av_fs::open_file_no_follow(&path, true).map_err(|e| e.to_string())?;
    let mut file = f.file();
    file.set_len(0).map_err(|e| e.to_string())?;
    file.write_all(content.as_bytes())
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(format!(
        "hosts rewritten to the baseline content; the previous one is item {}",
        kept.id
    ))
}

#[cfg(not(windows))]
mod imp {
    use super::{Change, ChangeKind, Item, Roots};

    pub(super) fn default_roots() -> Roots {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        Roots {
            hosts: Some("/etc/hosts".into()),
            startup: home
                .map(|h| h.join(".config").join("autostart"))
                .into_iter()
                .collect(),
            tasks: vec!["/etc/cron.d".into()],
            registry: false,
        }
    }

    pub(super) fn registry_items(_items: &mut Vec<Item>, errors: &mut Vec<String>) {
        errors.push("registry points exist on Windows only".to_owned());
    }

    pub(super) fn restore_registry(_c: &Change) -> Result<String, String> {
        Err("registry restore is Windows only".to_owned())
    }

    pub(super) fn restore_task(c: &Change, store: &av_quarantine::Store) -> Result<String, String> {
        // Development backend: a cron file added after the baseline is moved into the store.
        let item = c.item().ok_or_else(|| "empty change".to_owned())?;
        if c.kind != ChangeKind::Added {
            return Err(
                "a removed or changed task cannot be restored from the baseline (hash only)"
                    .to_owned(),
            );
        }
        super::store_added_file(item, store, "scheduled task")
    }
}

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY,
        RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegSetValueExW,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, DeleteService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    };
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

    use super::{Category, Change, ChangeKind, Item, MAX_TEXT, Roots, Value};

    const DELETE: u32 = 0x0001_0000;

    pub(super) fn default_roots() -> Roots {
        // System locations come from the operating system, never from the environment: a
        // per-user `HKCU\Environment` value can redirect `SystemRoot` / `windir` /
        // `ProgramData` also for an elevated process (D-229). `APPDATA` is the calling user's
        // own folder by definition.
        let windir = crate::process::windows_dir();
        let mut startup = Vec::new();
        if let Some(a) = std::env::var_os("APPDATA").map(PathBuf::from) {
            startup.push(a.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        if let Some(p) = program_data() {
            startup.push(p.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
        }
        Roots {
            hosts: windir
                .as_ref()
                .map(|w| w.join(r"System32\drivers\etc\hosts")),
            startup,
            tasks: windir.iter().map(|w| w.join(r"System32\Tasks")).collect(),
            registry: true,
        }
    }

    /// `<ProgramData>` from the known-folder API, never from the environment.
    fn program_data() -> Option<PathBuf> {
        let mut p: *mut u16 = std::ptr::null_mut();
        // SAFETY: FOLDERID_ProgramData is a valid GUID; `p` is a valid out-pointer that
        // receives a CoTaskMemAlloc'd, NUL-terminated string on success.
        let hr = unsafe {
            SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &raw mut p)
        };
        let mut units = Vec::new();
        if hr >= 0 && !p.is_null() {
            // A path is at most 32,767 units; the bound keeps the walk finite in any case.
            for i in 0..32_768usize {
                // SAFETY: on success `p` points to a NUL-terminated string; the loop stops at
                // the terminator, so every read is inside the allocation.
                let c = unsafe { *p.add(i) };
                if c == 0 {
                    break;
                }
                units.push(c);
            }
        }
        if !p.is_null() {
            // SAFETY: `p` was allocated by SHGetKnownFolderPath and is freed exactly once.
            unsafe { CoTaskMemFree(p.cast()) };
        }
        let dir = PathBuf::from(String::from_utf16_lossy(&units));
        (hr >= 0 && dir.is_absolute()).then_some(dir)
    }

    /// `<Windows directory>\System32\schtasks.exe`, with the directory from
    /// `GetSystemWindowsDirectoryW` (never `%SystemRoot%`: the caller is elevated, and a
    /// per-user environment value must not choose the program it runs, D-229).
    pub(super) fn schtasks_program() -> Result<PathBuf, String> {
        crate::process::windows_dir()
            .map(|w| w.join(r"System32\schtasks.exe"))
            .ok_or_else(|| "the Windows directory could not be determined".to_owned())
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: an open key from RegOpenKeyExW, closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn split(location: &str) -> Option<(HKEY, &str)> {
        if let Some(r) = location.strip_prefix(r"HKLM\") {
            Some((HKEY_LOCAL_MACHINE, r))
        } else {
            location
                .strip_prefix(r"HKCU\")
                .map(|r| (HKEY_CURRENT_USER, r))
        }
    }

    fn open(location: &str, access: u32) -> Result<Key, u32> {
        let (root, sub) = split(location).ok_or(87u32)?;
        let w = wide(sub);
        let mut k: HKEY = std::ptr::null_mut();
        // SAFETY: predefined root, NUL-terminated sub key, out pointer to a local.
        let rc =
            unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access | KEY_WOW64_64KEY, &raw mut k) };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Key(k))
    }

    fn decode(kind: u32, data: &[u8]) -> Value {
        let utf16 = |d: &[u8]| -> Vec<u16> {
            d.chunks_exact(2)
                .map(|c| {
                    u16::from_le_bytes([
                        c.first().copied().unwrap_or(0),
                        c.get(1).copied().unwrap_or(0),
                    ])
                })
                .collect()
        };
        let text = |d: &[u8]| {
            let u = utf16(d);
            let end = u.iter().position(|c| *c == 0).unwrap_or(u.len());
            String::from_utf16_lossy(u.get(..end).unwrap_or_default())
        };
        match kind {
            1 => Value::Sz { data: text(data) },
            2 => Value::ExpandSz { data: text(data) },
            4 if data.len() >= 4 => Value::Dword {
                data: u32::from_le_bytes([
                    data.first().copied().unwrap_or(0),
                    data.get(1).copied().unwrap_or(0),
                    data.get(2).copied().unwrap_or(0),
                    data.get(3).copied().unwrap_or(0),
                ]),
            },
            11 if data.len() >= 8 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(data.get(..8).unwrap_or(&[0; 8]));
                Value::Qword {
                    data: u64::from_le_bytes(b),
                }
            }
            7 => Value::MultiSz {
                data: String::from_utf16_lossy(&utf16(data))
                    .split('\0')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .take(4096)
                    .collect(),
            },
            k => Value::Binary {
                hex: data.iter().map(|b| format!("{b:02x}")).collect(),
                kind: k,
            },
        }
    }

    /// `(name, value)` of every value of a key (`Err` = the key could not be opened).
    fn values(location: &str) -> Result<Vec<(String, Value)>, u32> {
        let key = open(location, KEY_READ)?;
        let mut out = Vec::new();
        for i in 0..100_000u32 {
            let mut name = vec![0u16; 16_384];
            let mut name_len = u32::try_from(name.len()).unwrap_or(0);
            let mut data = vec![0u8; MAX_TEXT];
            let mut data_len = u32::try_from(data.len()).unwrap_or(0);
            let mut kind = 0u32;
            // SAFETY: open key; buffers with their lengths; out pointers to locals.
            let rc = unsafe {
                RegEnumValueW(
                    key.0,
                    i,
                    name.as_mut_ptr(),
                    &raw mut name_len,
                    std::ptr::null(),
                    &raw mut kind,
                    data.as_mut_ptr(),
                    &raw mut data_len,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            let n = String::from_utf16_lossy(
                name.get(..usize::try_from(name_len).unwrap_or(0))
                    .unwrap_or_default(),
            );
            if rc == 234 {
                // ERROR_MORE_DATA: larger than we keep.
                out.push((
                    n,
                    Value::Unreadable {
                        reason: format!("value data larger than {MAX_TEXT} bytes"),
                    },
                ));
                continue;
            }
            if rc != 0 {
                break;
            }
            let d = data
                .get(..usize::try_from(data_len).unwrap_or(0))
                .unwrap_or_default();
            out.push((n, decode(kind, d)));
        }
        Ok(out)
    }

    fn subkeys(location: &str) -> Result<Vec<String>, u32> {
        let key = open(location, KEY_READ)?;
        let mut out = Vec::new();
        for i in 0..100_000u32 {
            let mut name = vec![0u16; 512];
            let mut len = u32::try_from(name.len()).unwrap_or(0);
            // SAFETY: open key; `name` has `len` units; unused out parameters are null.
            let rc = unsafe {
                RegEnumKeyExW(
                    key.0,
                    i,
                    name.as_mut_ptr(),
                    &raw mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(
                name.get(..usize::try_from(len).unwrap_or(0))
                    .unwrap_or_default(),
            ));
        }
        Ok(out)
    }

    fn push_key(
        cat: Category,
        location: &str,
        only: Option<&[&str]>,
        items: &mut Vec<Item>,
        errors: &mut Vec<String>,
    ) {
        match values(location) {
            Ok(vals) => {
                for (name, value) in vals {
                    if only.is_none_or(|o| o.iter().any(|n| n.eq_ignore_ascii_case(&name))) {
                        items.push(Item {
                            category: cat,
                            location: location.to_owned(),
                            name,
                            value,
                        });
                    }
                }
            }
            Err(rc) if rc == ERROR_FILE_NOT_FOUND => {}
            Err(5) => items.push(Item {
                category: cat,
                location: location.to_owned(),
                name: "*".to_owned(),
                value: Value::Unreadable {
                    reason: "access denied".to_owned(),
                },
            }),
            Err(rc) => errors.push(format!("{location}: error {rc}")),
        }
    }

    pub(super) fn registry_items(items: &mut Vec<Item>, errors: &mut Vec<String>) {
        const CV: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
        const WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion";
        for root in ["HKLM", "HKCU"] {
            for base in [CV, WOW] {
                for k in ["Run", "RunOnce"] {
                    push_key(
                        Category::RunKey,
                        &format!(r"{root}\{base}\{k}"),
                        None,
                        items,
                        errors,
                    );
                }
            }
            push_key(
                Category::RunKey,
                &format!(r"{root}\{CV}\Policies\Explorer\Run"),
                None,
                items,
                errors,
            );
            push_key(
                Category::Winlogon,
                &format!(r"{root}\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
                Some(&["Shell", "Userinit"]),
                items,
                errors,
            );
        }
        for base in [r"SOFTWARE\Microsoft", r"SOFTWARE\WOW6432Node\Microsoft"] {
            push_key(
                Category::AppInit,
                &format!(r"HKLM\{base}\Windows NT\CurrentVersion\Windows"),
                Some(&["AppInit_DLLs", "LoadAppInit_DLLs"]),
                items,
                errors,
            );
        }
        let ifeo =
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        if let Ok(keys) = subkeys(ifeo) {
            for k in keys {
                push_key(
                    Category::Ifeo,
                    &format!(r"{ifeo}\{k}"),
                    Some(&["Debugger"]),
                    items,
                    errors,
                );
            }
        }
        let services = r"HKLM\SYSTEM\CurrentControlSet\Services";
        match subkeys(services) {
            Ok(keys) => {
                for k in keys {
                    push_key(
                        Category::Service,
                        &format!(r"{services}\{k}"),
                        Some(&["ImagePath", "Type", "Start"]),
                        items,
                        errors,
                    );
                }
            }
            Err(rc) => errors.push(format!("{services}: error {rc}")),
        }
        let clsid = r"HKCU\Software\Classes\CLSID";
        if let Ok(keys) = subkeys(clsid) {
            for k in keys.into_iter().take(20_000) {
                push_key(
                    Category::ComHijack,
                    &format!(r"{clsid}\{k}\InprocServer32"),
                    Some(&[""]),
                    items,
                    errors,
                );
            }
        }
        push_key(
            Category::Firewall,
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            None,
            items,
            errors,
        );
        for k in ["Paths", "Extensions", "Processes"] {
            push_key(
                Category::DefenderExclusion,
                &format!(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\{k}"),
                None,
                items,
                errors,
            );
        }
        match crate::wmi::subscriptions() {
            Ok(subs) => {
                for (path, text) in subs {
                    items.push(Item {
                        category: Category::WmiSubscription,
                        location: r"root\subscription".to_owned(),
                        name: path,
                        value: Value::Description { text },
                    });
                }
            }
            Err(e) => errors.push(format!("WMI subscriptions: {e}")),
        }
    }

    fn encode(v: &Value) -> Option<(u32, Vec<u8>)> {
        let wide_bytes =
            |s: &str| -> Vec<u8> { wide(s).into_iter().flat_map(u16::to_le_bytes).collect() };
        Some(match v {
            Value::Sz { data } => (1, wide_bytes(data)),
            Value::ExpandSz { data } => (2, wide_bytes(data)),
            Value::Dword { data } => (4, data.to_le_bytes().to_vec()),
            Value::Qword { data } => (11, data.to_le_bytes().to_vec()),
            Value::MultiSz { data } => {
                let mut units: Vec<u16> = Vec::new();
                for s in data {
                    units.extend(s.encode_utf16());
                    units.push(0);
                }
                units.push(0);
                (7, units.into_iter().flat_map(u16::to_le_bytes).collect())
            }
            Value::Binary { hex, kind } => {
                let bytes: Option<Vec<u8>> = (0..hex.len())
                    .step_by(2)
                    .map(|i| {
                        hex.get(i..i.saturating_add(2))
                            .and_then(|h| u8::from_str_radix(h, 16).ok())
                    })
                    .collect();
                (*kind, bytes?)
            }
            _ => return None,
        })
    }

    fn set(location: &str, name: &str, v: &Value) -> Result<(), String> {
        let (kind, data) = encode(v).ok_or_else(|| "value cannot be written back".to_owned())?;
        let key =
            open(location, KEY_SET_VALUE).map_err(|rc| format!("open {location}: error {rc}"))?;
        let w = wide(name);
        let len = u32::try_from(data.len()).map_err(|_| "too large".to_owned())?;
        // SAFETY: open key; NUL-terminated name; `data` has `len` readable bytes.
        let rc = unsafe { RegSetValueExW(key.0, w.as_ptr(), 0, kind, data.as_ptr(), len) };
        if rc != 0 {
            return Err(format!("set {location}\\{name}: error {rc}"));
        }
        Ok(())
    }

    fn delete(location: &str, name: &str) -> Result<(), String> {
        let key =
            open(location, KEY_SET_VALUE).map_err(|rc| format!("open {location}: error {rc}"))?;
        let w = wide(name);
        // SAFETY: open key; NUL-terminated name.
        let rc = unsafe { RegDeleteValueW(key.0, w.as_ptr()) };
        if rc != 0 && rc != ERROR_FILE_NOT_FOUND {
            return Err(format!("delete {location}\\{name}: error {rc}"));
        }
        Ok(())
    }

    fn delete_service(name: &str) -> Result<(), String> {
        // SAFETY: local SCM, connect right only; null result checked.
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Err(format!(
                "OpenSCManager: {}",
                std::io::Error::last_os_error()
            ));
        }
        let w = wide(name);
        // SAFETY: open SCM handle; NUL-terminated service name; DELETE right.
        let svc = unsafe { OpenServiceW(scm, w.as_ptr(), DELETE) };
        let result = if svc.is_null() {
            Err(format!(
                "OpenService {name}: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            // SAFETY: open service handle with DELETE access.
            let ok = unsafe { DeleteService(svc) };
            // SAFETY: handle from OpenServiceW, closed once.
            unsafe { CloseServiceHandle(svc) };
            if ok == 0 {
                Err(format!(
                    "DeleteService {name}: {}",
                    std::io::Error::last_os_error()
                ))
            } else {
                Ok(())
            }
        };
        // SAFETY: handle from OpenSCManagerW, closed once.
        unsafe { CloseServiceHandle(scm) };
        result
    }

    pub(super) fn restore_registry(c: &Change) -> Result<String, String> {
        let item = c.item().ok_or_else(|| "empty change".to_owned())?;
        if matches!(item.value, Value::Unreadable { .. }) {
            return Err("the point was unreadable; nothing to restore".to_owned());
        }
        if item.category == Category::Service && c.kind == ChangeKind::Added {
            let svc = item
                .location
                .rsplit('\\')
                .next()
                .ok_or_else(|| "service name".to_owned())?;
            return match delete_service(svc) {
                Ok(()) => Ok(format!("service {svc} (added after the baseline) deleted")),
                // Already deleted by an earlier item of the same service.
                Err(e) if e.contains("1060") || e.contains("1072") => {
                    Ok(format!("service {svc} already deleted"))
                }
                Err(e) => Err(e),
            };
        }
        match (c.kind, &c.before) {
            (ChangeKind::Added, _) => {
                delete(&item.location, &item.name)?;
                Ok(format!("deleted {}\\{}", item.location, item.name))
            }
            (_, Some(before)) => {
                set(&before.location, &before.name, &before.value)?;
                Ok(format!("restored {}\\{}", before.location, before.name))
            }
            _ => Err("no baseline value".to_owned()),
        }
    }

    pub(super) fn restore_task(
        c: &Change,
        _store: &av_quarantine::Store,
    ) -> Result<String, String> {
        let item = c.item().ok_or_else(|| "empty change".to_owned())?;
        if c.kind != ChangeKind::Added {
            return Err(
                "a removed or changed task cannot be restored from the baseline (hash only)"
                    .to_owned(),
            );
        }
        let task = format!(r"\{}", item.name);
        let out = std::process::Command::new(schtasks_program()?)
            .args(["/delete", "/tn", &task, "/f"])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "schtasks /delete {task}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(format!(
            "scheduled task {task} (added after the baseline) deleted"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_dir(base: &Path, name: &str) -> PathBuf {
        let p = base.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&p).unwrap();
        p
    }

    /// The program an elevated restore runs and the system locations of the baseline come
    /// from `GetSystemWindowsDirectoryW` and the known-folder API: they are the real system
    /// directories whatever `%SystemRoot%` says (D-229).
    #[cfg(windows)]
    #[test]
    fn system_locations_do_not_come_from_the_environment() {
        let windir = crate::process::windows_dir().expect("Windows directory");
        let program = imp::schtasks_program().unwrap();
        assert_eq!(program, windir.join(r"System32\schtasks.exe"));
        assert!(program.is_absolute() && program.is_file(), "{program:?}");
        let roots = imp::default_roots();
        assert_eq!(
            roots.hosts,
            Some(windir.join(r"System32\drivers\etc\hosts"))
        );
        assert_eq!(roots.tasks, vec![windir.join(r"System32\Tasks")]);
        assert!(
            roots.startup.iter().any(|p| p.is_absolute()
                && p.ends_with(r"Microsoft\Windows\Start Menu\Programs\StartUp")),
            "{:?}",
            roots.startup
        );
        // No environment lookup of a system directory is left in this module.
        let source = include_str!("persist.rs");
        for name in ["SystemRoot", "windir", "ProgramData"] {
            let lookup = format!("var_os(\"{name}\")");
            assert!(
                !source.contains(&lookup),
                "{name} read from the environment"
            );
        }
    }

    #[test]
    fn snapshot_diff_restore_round_trip_on_file_points() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let hosts = base.join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        let startup = base.join("startup");
        std::fs::create_dir(&startup).unwrap();
        std::fs::write(startup.join("legit.lnk"), b"x").unwrap();
        let roots = Roots {
            hosts: Some(hosts.clone()),
            startup: vec![startup.clone()],
            tasks: vec![base.join("no-such-tasks")],
            registry: false,
        };
        let s0 = collect(&roots);
        assert!(s0.errors.is_empty(), "{:?}", s0.errors);
        let json = serde_json::to_vec(&s0).unwrap();
        assert_eq!(parse_snapshot(&json).unwrap(), s0);

        std::fs::write(&hosts, "127.0.0.1 localhost\n10.0.0.1 update.example\n").unwrap();
        std::fs::write(startup.join("evil.exe"), b"MZ").unwrap();
        let s1 = collect(&roots);
        let changes = diff(&s0, &s1);
        assert_eq!(changes.len(), 2, "{changes:#?}");
        assert!(changes.iter().all(|c| c.kind != ChangeKind::Changed
            || c.item().unwrap().category != Category::StartupFolder));

        let store = av_quarantine::Store::open(&private_dir(&base, "store")).unwrap();
        for c in &changes {
            restore(c, &store).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&hosts).unwrap(),
            "127.0.0.1 localhost\n"
        );
        assert!(!startup.join("evil.exe").exists());
        assert!(
            startup.join("legit.lnk").exists(),
            "items outside the diff are untouched"
        );
        assert!(
            diff(&s0, &collect(&roots)).is_empty(),
            "back to the baseline"
        );
        // Both the changed hosts file and the startup entry are kept in the store.
        assert_eq!(store.list().unwrap().len(), 2);
    }

    #[test]
    fn hostile_snapshots_are_refused() {
        assert!(parse_snapshot(b"{").is_err());
        assert!(parse_snapshot(br#"{"version":2,"created":0,"items":[],"errors":[]}"#).is_err());
        assert!(
            parse_snapshot(br#"{"version":1,"created":0,"items":[],"errors":[],"x":1}"#).is_err()
        );
        let long = format!(
            r#"{{"version":1,"created":0,"errors":[],"items":[{{"category":"run_key","location":"HKLM\\x","name":"a","value":{{"type":"sz","data":"{}"}}}}]}}"#,
            "a".repeat(MAX_TEXT + 1)
        );
        assert!(parse_snapshot(long.as_bytes()).is_err());
        let bad_hash = r#"{"version":1,"created":0,"errors":[],"items":[{"category":"startup_folder","location":"d","name":"a","value":{"type":"file","sha256":"00","size":1}}]}"#;
        assert!(parse_snapshot(bad_hash.as_bytes()).is_err());
        let ok = r#"{"version":1,"created":5,"errors":[],"items":[{"category":"service","location":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\x","name":"Start","value":{"type":"dword","data":3}}]}"#;
        assert_eq!(parse_snapshot(ok.as_bytes()).unwrap().items.len(), 1);
    }

    #[test]
    fn ids_ignore_value_and_case() {
        let a = Item {
            category: Category::RunKey,
            location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            name: "Updater".to_owned(),
            value: Value::Sz {
                data: "a".to_owned(),
            },
        };
        let mut b = a.clone();
        b.location = b.location.to_uppercase();
        b.value = Value::Sz {
            data: "b".to_owned(),
        };
        assert_eq!(a.id(), b.id());
        assert_eq!(a.id().len(), 16);
    }
}
