//! Windows side of the provider that is not COM: configuration (HKLM only), the findings log
//! (restrictive ACL, append-only for users) and COM/AMSI registration used by `av-cli amsi` and
//! `DllRegisterServer`.
//!
//! Registration changes system settings: it only ever runs on an explicit administrator request.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
    GetFileSizeEx, INVALID_FILE_ATTRIBUTES, OPEN_ALWAYS, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
    RegGetValueW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use crate::record::MAX_LOG_BYTES;
use crate::{CLSID_STR, CONFIG_KEY, LOG_FILE, PRODUCT_DIR, PROVIDER_NAME};

/// Directory DACL: SYSTEM and Administrators full control (inherited), Authenticated Users may
/// only traverse and read attributes (no listing, no creating entries).
const LOG_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1000a0;;;AU)";
/// Log DACL: SYSTEM and Administrators full control, Authenticated Users append data, read
/// attributes and synchronize only (cannot read other users' findings, cannot truncate).
const LOG_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x100084;;;AU)";
/// Longest registry string / path we read (UTF-16 units).
const MAX_PATH_UNITS: usize = 32 * 1024;

/// Provider configuration, read once per host process from `HKLM\<CONFIG_KEY>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Findings log (`LogPath`, default `<ProgramData>\<PRODUCT_DIR>\amsi.log`); `None` when
    /// neither is available (findings are then not recorded).
    pub log_path: Option<PathBuf>,
    /// `Block` = 1: return `AMSI_RESULT_DETECTED` for high/critical findings.
    pub block: bool,
}

/// UTF-16, NUL-terminated; `None` when the input contains a NUL.
pub(crate) fn wide(s: &std::ffi::OsStr) -> Option<Vec<u16>> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    if v.contains(&0) {
        return None;
    }
    v.push(0);
    Some(v)
}

fn wide_str(s: &str) -> Option<Vec<u16>> {
    wide(std::ffi::OsStr::new(s))
}

/// Reads up to the first NUL of a host-supplied wide string, at most `max` units.
///
/// # Safety
/// `p` is null or points to readable UTF-16 data that is NUL-terminated or at least `max` units.
pub(crate) unsafe fn read_wstr(p: *const u16, max: usize) -> OsString {
    if p.is_null() {
        return OsString::new();
    }
    let mut n = 0usize;
    // SAFETY: the caller guarantees readability up to the NUL or `max` units; we stop at either.
    while n < max && unsafe { *p.add(n) } != 0 {
        n = n.saturating_add(1);
    }
    // SAFETY: `n` units were just read successfully.
    let units = unsafe { std::slice::from_raw_parts(p, n) };
    OsString::from_wide(units)
}

fn reg_get_sz(subkey: &str, value: &str) -> Result<Option<String>, WIN32_ERROR> {
    let (Some(k), Some(v)) = (wide_str(subkey), wide_str(value)) else {
        return Ok(None);
    };
    let mut buf = vec![0u16; 1024];
    let mut bytes = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(0);
    // SAFETY: k/v are NUL-terminated; buf is valid for `bytes` bytes; RegGetValueW with
    // RRF_RT_REG_SZ NUL-terminates the result and reports the size it wrote.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    match rc {
        ERROR_SUCCESS => {
            let units = usize::try_from(bytes / 2).unwrap_or(0).min(buf.len());
            let s = buf.get(..units).unwrap_or(&[]);
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            Ok(Some(String::from_utf16_lossy(s.get(..end).unwrap_or(&[]))))
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(e),
    }
}

fn reg_get_dword(subkey: &str, value: &str) -> Result<Option<u32>, WIN32_ERROR> {
    let (Some(k), Some(v)) = (wide_str(subkey), wide_str(value)) else {
        return Ok(None);
    };
    let mut data = 0u32;
    let mut bytes = 4u32;
    // SAFETY: k/v are NUL-terminated; `data` is a valid 4-byte buffer and `bytes` says so.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut data).cast(),
            &mut bytes,
        )
    };
    match rc {
        ERROR_SUCCESS if bytes == 4 => Ok(Some(data)),
        ERROR_SUCCESS => Ok(None),
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(e),
    }
}

/// `<ProgramData>` from the known-folder API (never from the host's environment, which the
/// scanned script controls).
fn program_data() -> Option<PathBuf> {
    let mut p: *mut u16 = std::ptr::null_mut();
    // SAFETY: FOLDERID_ProgramData is a valid GUID; `p` receives a CoTaskMemAlloc'd string.
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p) };
    let out = if hr >= 0 && !p.is_null() {
        // SAFETY: on success `p` is a NUL-terminated string owned by us.
        Some(PathBuf::from(unsafe { read_wstr(p, MAX_PATH_UNITS) }))
    } else {
        None
    };
    if !p.is_null() {
        // SAFETY: `p` was allocated by SHGetKnownFolderPath (also on failure it may be set).
        unsafe { CoTaskMemFree(p.cast()) };
    }
    out.filter(|d| d.is_absolute())
}

/// The default log path `<ProgramData>\<PRODUCT_DIR>\amsi.log`.
#[must_use]
pub fn default_log_path() -> Option<PathBuf> {
    program_data().map(|d| d.join(PRODUCT_DIR).join(LOG_FILE))
}

/// Reads the configuration (registry errors fall back to the defaults: passive, default log).
#[must_use]
pub fn read_config() -> Config {
    let configured = reg_get_sz(CONFIG_KEY, "LogPath")
        .ok()
        .flatten()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    Config {
        log_path: configured.or_else(default_log_path),
        block: matches!(reg_get_dword(CONFIG_KEY, "Block"), Ok(Some(1))),
    }
}

/// An owned security descriptor from SDDL.
struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn new(sddl: &str) -> Option<Self> {
        let w = wide_str(sddl)?;
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `w` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        (ok != 0 && !sd.is_null()).then_some(Self(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    fn dacl(&self) -> Option<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: self.0 is a valid descriptor; out pointers are valid locals.
        let ok =
            unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) };
        (ok != 0 && present != 0 && !dacl.is_null()).then_some(dacl)
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (LocalAlloc).
        unsafe { LocalFree(self.0) };
    }
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a valid handle owned by this guard.
        unsafe { CloseHandle(self.0) };
    }
}

fn open_log(path: &Path) -> Option<Handle> {
    let w = wide(path.as_os_str())?;
    let sd = Sd::new(LOG_FILE_SDDL)?;
    let sa = sd.attributes();
    // SAFETY: `w` is NUL-terminated; `sa` points to a descriptor alive for the call. The SD is
    // only applied if the file is created. FILE_FLAG_OPEN_REPARSE_POINT: never follow a link.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then_some(Handle(h))
}

/// Appends one line with a single `WriteFile` on an append-only handle (atomic with respect to
/// other appenders). Returns `false` when the log is unavailable, full or the write is short.
pub fn append_line(path: &Path, line: &[u8]) -> bool {
    let Ok(len) = u32::try_from(line.len()) else {
        return false;
    };
    let Some(h) = open_log(path) else {
        return false;
    };
    let mut size = 0i64;
    // SAFETY: valid handle with FILE_READ_ATTRIBUTES; `size` is a valid out pointer.
    if unsafe { GetFileSizeEx(h.0, &mut size) } == 0
        || u64::try_from(size).map_or(true, |s| s.saturating_add(u64::from(len)) > MAX_LOG_BYTES)
    {
        return false;
    }
    let mut written = 0u32;
    // SAFETY: `line` is valid for `len` bytes; synchronous handle, no OVERLAPPED.
    let ok = unsafe { WriteFile(h.0, line.as_ptr(), len, &mut written, std::ptr::null_mut()) };
    ok != 0 && written == len
}

// ---------------------------------------------------------------------------------------------
// Registration (explicit administrator action only).

fn win_err(what: &str, rc: WIN32_ERROR) -> String {
    let hint = if rc == 5 {
        " (access denied: run from an elevated administrator prompt)"
    } else {
        ""
    };
    format!("{what}: Windows error {rc}{hint}")
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key handle opened by RegCreateKeyExW and owned by this guard.
        unsafe { RegCloseKey(self.0) };
    }
}

fn create_key(subkey: &str) -> Result<Key, String> {
    let w = wide_str(subkey).ok_or("registry key contains NUL")?;
    let mut h: HKEY = std::ptr::null_mut();
    // SAFETY: `w` NUL-terminated; `h` receives a key handle closed by `Key`.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            std::ptr::null(),
            &mut h,
            std::ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win_err(&format!(r"create HKLM\{subkey}"), rc));
    }
    Ok(Key(h))
}

fn set_value(subkey: &str, name: Option<&str>, kind: u32, data: &[u8]) -> Result<(), String> {
    let key = create_key(subkey)?;
    let name_w = match name {
        Some(n) => Some(wide_str(n).ok_or("value name contains NUL")?),
        None => None,
    };
    let len = u32::try_from(data.len()).map_err(|_| "registry value too large".to_owned())?;
    // SAFETY: key is open with KEY_SET_VALUE; name is NUL-terminated or null (default value);
    // `data` is valid for `len` bytes.
    let rc = unsafe {
        RegSetValueExW(
            key.0,
            name_w.as_ref().map_or(std::ptr::null(), |n| n.as_ptr()),
            0,
            kind,
            data.as_ptr(),
            len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win_err(
            &format!(r"set HKLM\{subkey}\{}", name.unwrap_or("(default)")),
            rc,
        ));
    }
    Ok(())
}

fn set_sz(subkey: &str, name: Option<&str>, value: &std::ffi::OsStr) -> Result<(), String> {
    let w = wide(value).ok_or("registry value contains NUL")?;
    let bytes: Vec<u8> = w.iter().flat_map(|u| u.to_le_bytes()).collect();
    set_value(subkey, name, REG_SZ, &bytes)
}

fn delete_tree(subkey: &str) -> Result<bool, String> {
    let w = wide_str(subkey).ok_or("registry key contains NUL")?;
    // SAFETY: `w` is NUL-terminated; deletes only this key and its subkeys.
    let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, w.as_ptr()) };
    match rc {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        e => Err(win_err(&format!(r"delete HKLM\{subkey}"), e)),
    }
}

fn clsid_key() -> String {
    format!(r"SOFTWARE\Classes\CLSID\{CLSID_STR}")
}

fn provider_key() -> String {
    format!(r"SOFTWARE\Microsoft\AMSI\Providers\{CLSID_STR}")
}

fn attributes(path: &Path) -> Option<u32> {
    let w = wide(path.as_os_str())?;
    // SAFETY: `w` is NUL-terminated.
    let a = unsafe { GetFileAttributesW(w.as_ptr()) };
    (a != INVALID_FILE_ATTRIBUTES).then_some(a)
}

/// Owner of `path` is SYSTEM or Administrators.
fn owned_by_admins(path: &Path) -> Result<bool, String> {
    let w = wide(path.as_os_str()).ok_or("path contains NUL")?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `w` NUL-terminated; `owner` points into `sd`, which we free with LocalFree.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win_err(&format!("read owner of {}", path.display()), rc));
    }
    let ok = !owner.is_null()
        // SAFETY: `owner` is a valid SID inside `sd`.
        && unsafe {
            IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(owner, WinLocalSystemSid) != 0
        };
    // SAFETY: `sd` was LocalAlloc'd by GetNamedSecurityInfoW.
    unsafe { LocalFree(sd) };
    Ok(ok)
}

fn set_protected_dacl(path: &Path, sddl: &str) -> Result<(), String> {
    let w = wide(path.as_os_str()).ok_or("path contains NUL")?;
    let sd = Sd::new(sddl).ok_or("invalid security descriptor")?;
    let dacl = sd.dacl().ok_or("security descriptor without DACL")?;
    // SAFETY: `w` NUL-terminated; `dacl` points into `sd`, alive for the call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win_err(&format!("set ACL of {}", path.display()), rc));
    }
    Ok(())
}

/// Creates the default log directory and file with the restrictive ACLs. A pre-existing
/// directory must be a real directory owned by SYSTEM/Administrators (any user can create
/// folders under ProgramData, so a planted one is refused). A configured `LogPath` outside the
/// default directory is left to the administrator (only the file ACL is set).
fn ensure_log(path: &Path, is_default: bool) -> Result<Vec<String>, String> {
    let mut changes = Vec::new();
    let dir = path.parent().ok_or("log path has no parent directory")?;
    if is_default {
        match attributes(dir) {
            None => {
                let w = wide(dir.as_os_str()).ok_or("path contains NUL")?;
                let sd = Sd::new(LOG_DIR_SDDL).ok_or("invalid security descriptor")?;
                let sa = sd.attributes();
                // SAFETY: `w` NUL-terminated; `sa` points to a descriptor alive for the call.
                if unsafe { CreateDirectoryW(w.as_ptr(), &sa) } == 0 {
                    return Err(format!(
                        "create {}: {}",
                        dir.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                changes.push(format!(
                    "created directory {} (restricted ACL)",
                    dir.display()
                ));
            }
            Some(a) => {
                if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 || a & FILE_ATTRIBUTE_DIRECTORY == 0 {
                    return Err(format!(
                        "{} exists but is not a plain directory; refusing",
                        dir.display()
                    ));
                }
                if !owned_by_admins(dir)? {
                    return Err(format!(
                        "{} exists and is not owned by SYSTEM or Administrators; refusing",
                        dir.display()
                    ));
                }
                set_protected_dacl(dir, LOG_DIR_SDDL)?;
                changes.push(format!("reset ACL of directory {}", dir.display()));
            }
        }
    }
    if let Some(a) = attributes(path)
        && a & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(format!("{} is a reparse point; refusing", path.display()));
    }
    drop(open_log(path).ok_or_else(|| {
        format!(
            "create log {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )
    })?);
    set_protected_dacl(path, LOG_FILE_SDDL)?;
    changes.push(format!("log file {} (users: append only)", path.display()));
    Ok(changes)
}

/// Registers `dll` as an in-process COM server (ThreadingModel Both) and as an AMSI provider,
/// writes the `Block` setting and prepares the log. Returns a description of every change.
///
/// # Errors
/// Relative or missing DLL path, access denied (not elevated), registry or ACL failures.
pub fn register(dll: &Path, block: bool) -> Result<Vec<String>, String> {
    if !dll.is_absolute() {
        return Err(format!("DLL path must be absolute: {}", dll.display()));
    }
    if !dll.is_file() {
        return Err(format!("DLL not found: {}", dll.display()));
    }
    let mut changes = Vec::new();
    let config = read_config();
    let default = default_log_path();
    if let Some(log) = &config.log_path {
        changes.extend(ensure_log(log, default.as_ref() == Some(log))?);
    }
    set_value(
        CONFIG_KEY,
        Some("Block"),
        REG_DWORD,
        &u32::from(block).to_le_bytes(),
    )?;
    changes.push(format!(r"HKLM\{CONFIG_KEY}\Block = {}", u32::from(block)));
    let clsid = clsid_key();
    set_sz(&clsid, None, std::ffi::OsStr::new(PROVIDER_NAME))?;
    let inproc = format!(r"{clsid}\InprocServer32");
    set_sz(&inproc, None, dll.as_os_str())?;
    set_sz(
        &inproc,
        Some("ThreadingModel"),
        std::ffi::OsStr::new("Both"),
    )?;
    changes.push(format!(
        r"HKLM\{inproc} = {} (ThreadingModel Both)",
        dll.display()
    ));
    // The AMSI provider key last: AMSI hosts start loading the DLL once it exists.
    let provider = provider_key();
    set_sz(&provider, None, std::ffi::OsStr::new(PROVIDER_NAME))?;
    changes.push(format!(r"HKLM\{provider}"));
    Ok(changes)
}

/// Removes the AMSI provider key, the COM registration and the configuration key (in that
/// order). The log file is kept. Returns a description of every change.
///
/// # Errors
/// Access denied (not elevated) or registry failures.
pub fn unregister() -> Result<Vec<String>, String> {
    let mut changes = Vec::new();
    for key in [provider_key(), clsid_key(), CONFIG_KEY.to_owned()] {
        if delete_tree(&key)? {
            changes.push(format!(r"deleted HKLM\{key}"));
        }
    }
    if changes.is_empty() {
        changes.push("nothing registered".to_owned());
    }
    Ok(changes)
}

/// Registration and configuration state (read-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `InprocServer32` default value.
    pub dll: Option<String>,
    /// `InprocServer32\ThreadingModel`.
    pub threading_model: Option<String>,
    /// The AMSI provider key exists.
    pub provider_registered: bool,
    /// Effective configuration.
    pub config: Config,
}

/// Reads the registration state.
#[must_use]
pub fn status() -> Status {
    let inproc = format!(r"{}\InprocServer32", clsid_key());
    Status {
        dll: reg_get_sz(&inproc, "").ok().flatten(),
        threading_model: reg_get_sz(&inproc, "ThreadingModel").ok().flatten(),
        provider_registered: matches!(reg_get_sz(&provider_key(), ""), Ok(Some(_))),
        config: read_config(),
    }
}
