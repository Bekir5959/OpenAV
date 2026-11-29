// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows side of the provider that is not COM: configuration (HKLM only), the findings log
//! (restrictive ACL, append-only for users), the Application event-log fallback for lost records,
//! and COM/AMSI registration used by `av-cli amsi` and `DllRegisterServer`.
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
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorDacl, INHERIT_ONLY_ACE, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileAttributesW, GetFileInformationByHandle, INVALID_FILE_ATTRIBUTES,
    OPEN_EXISTING, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegGetValueW, RegSetValueExW,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

use crate::acl::{Ace, ObjectSecurity, Role, check_dll_location};
use crate::record::MAX_LOG_BYTES;
use crate::{CLSID_STR, CONFIG_KEY, EVENT_SOURCE, LOG_FILE, PRODUCT_DIR, PROVIDER_NAME};

/// `NT SERVICE\TrustedInstaller`.
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// ACE types whose trustee SID directly follows the access mask.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
/// Object ACE types (trustee position varies; treated as untrusted).
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;
/// Event id of "findings records lost" in the Application log.
pub const EVENT_ID_LOST_RECORDS: u32 = 1000;
/// Message file of the event source: the .NET Framework file whose every message is `%1`
/// (also used by `System.Diagnostics.EventLog.CreateEventSource`). If it is missing, Event
/// Viewer still shows the inserted text after a "description cannot be found" preamble.
const EVENT_MESSAGE_FILE: &str =
    r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";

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

/// Opens the log append-only. `create` (registration only) creates it with the restrictive ACL
/// and fails if it already exists; the provider never creates it (`OPEN_EXISTING`), so a host
/// process cannot be steered into creating files. FILE_FLAG_OPEN_REPARSE_POINT: never follow a
/// link.
fn open_log(path: &Path, create: bool) -> Option<Handle> {
    let w = wide(path.as_os_str())?;
    let sd = Sd::new(LOG_FILE_SDDL)?;
    let sa = sd.attributes();
    let (disposition, sa_ptr) = if create {
        (CREATE_NEW, &raw const sa)
    } else {
        (OPEN_EXISTING, std::ptr::null())
    };
    // SAFETY: `w` is NUL-terminated; `sa_ptr` is null or points to `sa`, whose descriptor `sd`
    // is alive for the call.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            sa_ptr,
            disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    (h != INVALID_HANDLE_VALUE && !h.is_null()).then_some(Handle(h))
}

/// Attributes, link count and size of an open file.
fn file_info(h: &Handle) -> Option<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data; all-zero is a valid value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle with FILE_READ_ATTRIBUTES; `info` is a valid out pointer.
    let ok = unsafe { GetFileInformationByHandle(h.0, &mut info) };
    (ok != 0).then_some(info)
}

/// A regular file with exactly one name (no hard link elsewhere, no reparse point).
fn plain_single_link(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
    info.nNumberOfLinks == 1
        && info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0
}

/// Appends one line with a single `WriteFile` on an append-only handle (atomic with respect to
/// other appenders). Returns `false` when the log is missing, locked, not a plain single-link
/// file, full, or the write is short (the caller counts and reports lost records).
pub fn append_line(path: &Path, line: &[u8]) -> bool {
    let Ok(len) = u32::try_from(line.len()) else {
        return false;
    };
    let Some(h) = open_log(path, false) else {
        return false;
    };
    let Some(info) = file_info(&h) else {
        return false;
    };
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if !plain_single_link(&info) || size.saturating_add(u64::from(len)) > MAX_LOG_BYTES {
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

fn set_string(
    subkey: &str,
    name: Option<&str>,
    value: &std::ffi::OsStr,
    kind: u32,
) -> Result<(), String> {
    let w = wide(value).ok_or("registry value contains NUL")?;
    let bytes: Vec<u8> = w.iter().flat_map(|u| u.to_le_bytes()).collect();
    set_value(subkey, name, kind, &bytes)
}

fn set_sz(subkey: &str, name: Option<&str>, value: &std::ffi::OsStr) -> Result<(), String> {
    set_string(subkey, name, value, REG_SZ)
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

/// A SID allocated by `ConvertStringSidToSidW` (freed with `LocalFree`).
struct OwnedSid(PSID);

impl OwnedSid {
    fn from_string(s: &str) -> Option<Self> {
        let w = wide_str(s)?;
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: `w` is NUL-terminated; `sid` receives a LocalAlloc'd SID freed in Drop.
        let ok = unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut sid) };
        (ok != 0 && !sid.is_null()).then_some(Self(sid))
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW (LocalAlloc).
        unsafe { LocalFree(self.0) };
    }
}

/// SYSTEM, Administrators or (when `ti` is given) TrustedInstaller.
fn trusted_sid(sid: PSID, ti: Option<&OwnedSid>) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: `sid` is a valid SID inside a live security descriptor or ACL.
    let well_known = unsafe {
        IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
    };
    // SAFETY: both are valid SIDs.
    well_known || ti.is_some_and(|t| unsafe { EqualSid(sid, t.0) } != 0)
}

/// Owner and DACL of a file or directory; the LocalAlloc'd descriptor is freed on drop.
struct SecurityInfo {
    sd: PSECURITY_DESCRIPTOR,
    owner: PSID,
    dacl: *mut ACL,
}

impl SecurityInfo {
    fn read(path: &Path) -> Result<Self, String> {
        let w = wide(path.as_os_str()).ok_or("path contains NUL")?;
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `w` NUL-terminated; `owner` and `dacl` point into `sd`, freed in Drop.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win_err(&format!("read security of {}", path.display()), rc));
        }
        Ok(Self { sd, owner, dacl })
    }

    /// The DACL's entries (`None` = null DACL). An entry that cannot be read is reported as an
    /// untrusted allow-everything entry (fail closed).
    fn aces(&self, owner_trusted: bool, ti: Option<&OwnedSid>) -> Option<Vec<Ace>> {
        if self.dacl.is_null() {
            return None;
        }
        // SAFETY: non-null DACL inside the live descriptor `self.sd`.
        let count = unsafe { (*self.dacl).AceCount };
        let mut out = Vec::with_capacity(usize::from(count));
        for i in 0..u32::from(count) {
            let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: valid ACL and index below AceCount; `p` receives a pointer into the ACL.
            if unsafe { GetAce(self.dacl, i, &mut p) } == 0 || p.is_null() {
                out.push(Ace {
                    allow: true,
                    inherit_only: false,
                    trusted: false,
                    mask: u32::MAX,
                });
                continue;
            }
            // SAFETY: every ACE starts with an ACE_HEADER; ACEs are DWORD-aligned in an ACL.
            let header = unsafe { std::ptr::read_unaligned(p.cast::<ACE_HEADER>()) };
            let inherit_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
            let a = p.cast::<ACCESS_ALLOWED_ACE>();
            let ace = match header.AceType {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                    // SAFETY: these ACE types are laid out as ACCESS_ALLOWED_ACE: header, mask,
                    // then the trustee SID starting at SidStart.
                    let mask = unsafe { std::ptr::read_unaligned(&raw const (*a).Mask) };
                    // SAFETY: as above; the address of SidStart is the trustee SID.
                    let sid: PSID = unsafe { &raw const (*a).SidStart }.cast_mut().cast();
                    // SAFETY: `sid` is a valid SID inside the ACE.
                    let owner_rights =
                        unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } != 0;
                    Ace {
                        allow: true,
                        inherit_only,
                        trusted: trusted_sid(sid, ti) || (owner_rights && owner_trusted),
                        mask,
                    }
                }
                ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                    // SAFETY: object ACEs also start with the header and the access mask.
                    let mask = unsafe { std::ptr::read_unaligned(&raw const (*a).Mask) };
                    Ace {
                        allow: true,
                        inherit_only,
                        trusted: false,
                        mask,
                    }
                }
                _ => Ace {
                    allow: false,
                    inherit_only,
                    trusted: false,
                    mask: 0,
                },
            };
            out.push(ace);
        }
        Some(out)
    }
}

impl Drop for SecurityInfo {
    fn drop(&mut self) {
        // SAFETY: `sd` was LocalAlloc'd by GetNamedSecurityInfoW.
        unsafe { LocalFree(self.sd) };
    }
}

/// Owner of `path` is SYSTEM or Administrators.
fn owned_by_admins(path: &Path) -> Result<bool, String> {
    let info = SecurityInfo::read(path)?;
    Ok(trusted_sid(info.owner, None))
}

/// Makes Administrators the owner of an object this registration just created (an elevated
/// token normally does that already).
fn ensure_admin_owner(path: &Path) -> Result<(), String> {
    if owned_by_admins(path)? {
        return Ok(());
    }
    let w = wide(path.as_os_str()).ok_or("path contains NUL")?;
    let admins = OwnedSid::from_string("S-1-5-32-544").ok_or("Administrators SID")?;
    // SAFETY: `w` NUL-terminated; `admins.0` is a valid SID alive for the call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            admins.0,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(win_err(&format!("set owner of {}", path.display()), rc));
    }
    Ok(())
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

/// Refuses a path with a reparse point (symlink, junction, mount point) in any existing
/// component.
fn reparse_free(path: &Path) -> Result<(), String> {
    for p in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        if let Some(a) = attributes(p)
            && a & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(format!(
                "{} is a reparse point (link or junction); refusing",
                p.display()
            ));
        }
    }
    Ok(())
}

fn object_security(
    path: &Path,
    role: Role,
    ti: Option<&OwnedSid>,
) -> Result<ObjectSecurity, String> {
    let attrs = attributes(path).ok_or_else(|| {
        format!(
            "read attributes of {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )
    })?;
    let info = SecurityInfo::read(path)?;
    let owner_trusted = trusted_sid(info.owner, ti);
    Ok(ObjectSecurity {
        path: path.display().to_string(),
        role,
        owner_trusted,
        reparse_point: attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        dacl: info.aces(owner_trusted, ti),
    })
}

/// Checks that only administrators can change the DLL or any directory above it
/// (`docs/THREAT_MODEL.md` T-90; the decision logic is [`check_dll_location`]).
///
/// # Errors
/// The first unsafe object, or a failure to read its security information.
pub fn check_dll_path(dll: &Path) -> Result<(), String> {
    let ti = OwnedSid::from_string(TRUSTED_INSTALLER_SID);
    let mut objects = vec![object_security(dll, Role::Dll, ti.as_ref())?];
    for (i, dir) in dll
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
        .enumerate()
    {
        let role = if i == 0 {
            Role::DllDirectory
        } else {
            Role::Ancestor
        };
        objects.push(object_security(dir, role, ti.as_ref())?);
    }
    check_dll_location(&objects)
}

/// Prepares the log at registration (the provider only ever opens an existing log). No
/// component of the path may be a reparse point. The directory must be owned by SYSTEM or
/// Administrators: the default directory is created with the restrictive ACL (a pre-existing
/// one gets it reset — any user can create folders under ProgramData, so a planted one not owned
/// by administrators is refused); a configured `LogPath` directory must already exist. A new log
/// file is created owned by Administrators; an existing one must be owned by SYSTEM or
/// Administrators. Either way it must be a plain file with exactly one name (no hard link).
fn ensure_log(path: &Path, is_default: bool) -> Result<Vec<String>, String> {
    let mut changes = Vec::new();
    let dir = path.parent().ok_or("log path has no parent directory")?;
    reparse_free(path)?;
    match attributes(dir) {
        None if is_default => {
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
            ensure_admin_owner(dir)?;
            changes.push(format!(
                "created directory {} (restricted ACL)",
                dir.display()
            ));
        }
        None => {
            return Err(format!(
                "log directory {} does not exist (create it as administrator first)",
                dir.display()
            ));
        }
        Some(a) => {
            if a & FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Err(format!("{} is not a directory; refusing", dir.display()));
            }
            if !owned_by_admins(dir)? {
                return Err(format!(
                    "{} exists and is not owned by SYSTEM or Administrators; refusing",
                    dir.display()
                ));
            }
            if is_default {
                set_protected_dacl(dir, LOG_DIR_SDDL)?;
                changes.push(format!("reset ACL of directory {}", dir.display()));
            }
        }
    }
    match attributes(path) {
        None => {
            drop(open_log(path, true).ok_or_else(|| {
                format!(
                    "create log {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                )
            })?);
            ensure_admin_owner(path)?;
        }
        Some(a) => {
            if a & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(format!("{} is not a plain file; refusing", path.display()));
            }
            if !owned_by_admins(path)? {
                return Err(format!(
                    "{} exists and is not owned by SYSTEM or Administrators; refusing (remove it as administrator)",
                    path.display()
                ));
            }
        }
    }
    let h = open_log(path, false).ok_or_else(|| {
        format!(
            "open log {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )
    })?;
    let info = file_info(&h).ok_or("read log file information")?;
    if !plain_single_link(&info) {
        return Err(format!(
            "{} has {} names (hard links) or is not a plain file; refusing",
            path.display(),
            info.nNumberOfLinks
        ));
    }
    drop(h);
    set_protected_dacl(path, LOG_FILE_SDDL)?;
    changes.push(format!(
        "log file {} (owner SYSTEM/Administrators, users: append only)",
        path.display()
    ));
    Ok(changes)
}

fn event_source_key() -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\EventLog\Application\{EVENT_SOURCE}")
}

fn register_event_source() -> Result<String, String> {
    let key = event_source_key();
    set_string(
        &key,
        Some("EventMessageFile"),
        std::ffi::OsStr::new(EVENT_MESSAGE_FILE),
        REG_EXPAND_SZ,
    )?;
    set_value(&key, Some("TypesSupported"), REG_DWORD, &7u32.to_le_bytes())?;
    Ok(format!(
        r"HKLM\{key} (event source for lost findings records)"
    ))
}

/// Writes `message` as a warning to the Application event log under [`EVENT_SOURCE`] — the
/// fallback sink when findings records cannot be written to the log (users cannot delete or
/// alter entries there; the caller rate-limits). Returns whether the event was written.
pub fn report_event(message: &str) -> bool {
    let (Some(source), Some(text)) = (wide_str(EVENT_SOURCE), wide_str(message)) else {
        return false;
    };
    // SAFETY: `source` is NUL-terminated; a null server name means the local computer.
    let h = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    if h.is_null() {
        return false;
    }
    let strings = [text.as_ptr()];
    // SAFETY: `h` is a valid event-log handle; `strings` holds one NUL-terminated string alive
    // for the call; no user SID and no raw data.
    let ok = unsafe {
        ReportEventW(
            h,
            EVENTLOG_WARNING_TYPE,
            0,
            EVENT_ID_LOST_RECORDS,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        )
    };
    // SAFETY: `h` came from RegisterEventSourceW and is closed exactly once.
    unsafe { DeregisterEventSource(h) };
    ok != 0
}

/// Registers `dll` as an in-process COM server (ThreadingModel Both) and as an AMSI provider,
/// writes the `Block` setting, prepares the log and the event-log source. Returns a description
/// of every change.
///
/// The DLL and every directory above it must be changeable by administrators only
/// ([`check_dll_path`]); `allow_unsafe_dll_path` accepts an unsafe location with a warning (CI
/// runners only — every AMSI host, including elevated ones, would load a DLL that a user can
/// replace).
///
/// # Errors
/// Relative, missing or unsafe DLL path, access denied (not elevated), registry or ACL failures.
pub fn register(
    dll: &Path,
    block: bool,
    allow_unsafe_dll_path: bool,
) -> Result<Vec<String>, String> {
    if !dll.is_absolute() {
        return Err(format!("DLL path must be absolute: {}", dll.display()));
    }
    if !dll.is_file() {
        return Err(format!("DLL not found: {}", dll.display()));
    }
    let mut changes = Vec::new();
    match check_dll_path(dll) {
        Ok(()) => changes.push(format!(
            "DLL location {} is changeable by administrators only",
            dll.display()
        )),
        Err(e) if allow_unsafe_dll_path => changes.push(format!(
            "WARNING: UNSAFE DLL LOCATION ACCEPTED (--allow-unsafe-dll-path, CI only): {e}"
        )),
        Err(e) => {
            return Err(format!(
                "refusing to register {}: {e}. Every AMSI host, including elevated and SYSTEM \
                 processes, loads this DLL: install it in a directory only administrators can \
                 change (for example under Program Files)",
                dll.display()
            ));
        }
    }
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
    match register_event_source() {
        Ok(c) => changes.push(c),
        Err(e) => changes.push(format!(
            "warning: event source not registered ({e}); lost findings records are reported \
             without a message file"
        )),
    }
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

/// Removes the AMSI provider key, the COM registration, the configuration key and the event
/// source (in that order). The log directory and file are kept and listed; an administrator-set
/// `LogPath` is printed before its key is removed. Returns a description of every change.
///
/// # Errors
/// Access denied (not elevated) or registry failures.
pub fn unregister() -> Result<Vec<String>, String> {
    let config = read_config();
    let configured = reg_get_sz(CONFIG_KEY, "LogPath").ok().flatten();
    let mut changes = Vec::new();
    for key in [
        provider_key(),
        clsid_key(),
        CONFIG_KEY.to_owned(),
        event_source_key(),
    ] {
        if delete_tree(&key)? {
            changes.push(format!(r"deleted HKLM\{key}"));
        }
    }
    if changes.is_empty() {
        changes.push("nothing registered".to_owned());
    }
    if let Some(lp) = configured {
        changes.push(format!(
            r"note: HKLM\{CONFIG_KEY}\LogPath was {lp:?} (administrator setting, removed with the configuration key; set it again after registering)"
        ));
    }
    if let Some(log) = &config.log_path {
        if attributes(log).is_some() {
            changes.push(format!("kept: log file {}", log.display()));
        }
        if let Some(dir) = log.parent()
            && attributes(dir).is_some()
        {
            changes.push(format!("kept: directory {}", dir.display()));
        }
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
