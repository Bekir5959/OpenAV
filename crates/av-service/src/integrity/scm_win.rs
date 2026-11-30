// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows: a canonical snapshot of a service's SCM registration (D-176).
//!
//! `QueryServiceConfigW`, `QueryServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)` and
//! `QueryServiceObjectSecurity(DACL)` → one `key=value` line per field. The SCM fills each
//! buffer with a fixed structure followed by the strings and arrays it points to; every
//! pointer is checked to lie inside the buffer the SCM filled before anything is read through
//! it, and strings are read up to their NUL *within* that buffer (never trusting a terminator
//! outside it). Every return code is checked.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Services::{
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceObjectSecurity, SC_ACTION, SC_MANAGER_CONNECT, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG,
};
use windows_sys::core::BOOL;

use crate::platform::win::{ScHandle, open_scm};

/// `READ_CONTROL` standard access right (read the DACL).
const READ_CONTROL: u32 = 0x0002_0000;
/// Largest buffer accepted from the SCM (the documented maximum for a configuration is 8 KiB).
const MAX_BUF: u32 = 64 * 1024;
/// Most failure actions read.
const MAX_ACTIONS: u32 = 64;

fn last_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// An 8-byte aligned buffer the SCM writes into.
struct Buf {
    words: Vec<u64>,
    len: usize,
}

impl Buf {
    fn new(len: u32) -> Self {
        let len = usize::try_from(len).unwrap_or(0);
        Self {
            words: vec![0; len.div_ceil(8)],
            len,
        }
    }

    fn ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast()
    }

    fn base(&self) -> usize {
        self.words.as_ptr() as usize
    }

    /// The bytes the SCM filled (a copy; no unsafe view needed).
    fn bytes(&self) -> Vec<u8> {
        let mut b: Vec<u8> = self.words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        b.truncate(self.len);
        b
    }

    /// The offset of `p` inside the filled part, if it points there.
    fn offset(&self, p: usize) -> Option<usize> {
        p.checked_sub(self.base()).filter(|o| *o < self.len)
    }

    /// The UTF-16 text at `p` (null: empty) up to its NUL inside the buffer; with `multi`, a
    /// double-NUL-terminated list joined with `,`.
    fn wide_at(&self, p: *const u16, multi: bool) -> Result<String, String> {
        if p.is_null() {
            return Ok(String::new());
        }
        let start = self
            .offset(p as usize)
            .filter(|o| o % 2 == 0)
            .ok_or("SCM string outside its buffer")?;
        let bytes = self.bytes();
        let tail = bytes.get(start..).ok_or("SCM string outside its buffer")?;
        let units: Vec<u16> = tail
            .chunks_exact(2)
            .map(|c| <[u8; 2]>::try_from(c).map_or(0, u16::from_ne_bytes))
            .collect();
        let mut parts: Vec<String> = Vec::new();
        let mut current: Vec<u16> = Vec::new();
        for u in units {
            if u != 0 {
                current.push(u);
                continue;
            }
            if !multi {
                return Ok(String::from_utf16_lossy(&current));
            }
            if current.is_empty() {
                return Ok(parts.join(","));
            }
            parts.push(String::from_utf16_lossy(&current));
            current.clear();
        }
        Err("SCM string without a terminator inside its buffer".into())
    }
}

/// Calls a size-query API twice (size, then data); a configuration that changes between the
/// calls is retried once.
fn query(what: &str, mut call: impl FnMut(*mut u8, u32, &mut u32) -> BOOL) -> Result<Buf, String> {
    for _ in 0..2 {
        let mut needed = 0u32;
        if call(std::ptr::null_mut(), 0, &mut needed) != 0 {
            return Ok(Buf::new(0));
        }
        // SAFETY: reads the calling thread's last-error value; no preconditions.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!(
                "{what}: {}",
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        if needed == 0 || needed > MAX_BUF {
            return Err(format!("{what}: implausible size {needed}"));
        }
        let mut buf = Buf::new(needed);
        let mut again = 0u32;
        if call(buf.ptr(), needed, &mut again) != 0 {
            return Ok(buf);
        }
        // SAFETY: as above.
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return Err(last_error(what));
        }
    }
    Err(format!("{what}: the size keeps changing"))
}

fn config_lines(svc: &ScHandle, out: &mut Vec<String>) -> Result<(), String> {
    let buf = query("QueryServiceConfigW", |p, size, needed| {
        // SAFETY: valid service handle opened with SERVICE_QUERY_CONFIG; `p` is null with size 0
        // or an 8-byte aligned buffer of `size` writable bytes; `needed` is a valid out pointer.
        unsafe { QueryServiceConfigW(svc.0, p.cast(), size, needed) }
    })?;
    if buf.len < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() {
        return Err("QueryServiceConfigW: short buffer".into());
    }
    // SAFETY: the buffer is 8-byte aligned (Vec<u64>), at least as large as the structure (checked
    // above) and was filled by a successful QueryServiceConfigW; the structure holds only
    // integers and pointers, so any bit pattern is a valid value.
    let c: QUERY_SERVICE_CONFIGW =
        unsafe { std::ptr::read(buf.words.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
    out.push(format!("type=0x{:x}", c.dwServiceType));
    out.push(format!("start={}", c.dwStartType));
    out.push(format!("error={}", c.dwErrorControl));
    out.push(format!("image={}", buf.wide_at(c.lpBinaryPathName, false)?));
    out.push(format!("group={}", buf.wide_at(c.lpLoadOrderGroup, false)?));
    out.push(format!(
        "dependencies={}",
        buf.wide_at(c.lpDependencies, true)?
    ));
    out.push(format!(
        "account={}",
        buf.wide_at(c.lpServiceStartName, false)?
    ));
    Ok(())
}

fn failure_lines(svc: &ScHandle, out: &mut Vec<String>) -> Result<(), String> {
    let buf = query(
        "QueryServiceConfig2W(failure actions)",
        |p, size, needed| {
            // SAFETY: valid service handle with SERVICE_QUERY_CONFIG; buffer as in `config_lines`.
            unsafe { QueryServiceConfig2W(svc.0, SERVICE_CONFIG_FAILURE_ACTIONS, p, size, needed) }
        },
    )?;
    if buf.len < std::mem::size_of::<SERVICE_FAILURE_ACTIONSW>() {
        return Err("QueryServiceConfig2W: short buffer".into());
    }
    // SAFETY: as in `config_lines` (aligned, large enough, filled by a successful call,
    // integers and pointers only).
    let f: SERVICE_FAILURE_ACTIONSW =
        unsafe { std::ptr::read(buf.words.as_ptr().cast::<SERVICE_FAILURE_ACTIONSW>()) };
    out.push(format!("failure_reset={}", f.dwResetPeriod));
    out.push(format!(
        "failure_command={}",
        buf.wide_at(f.lpCommand, false)?
    ));
    let count = f.cActions.min(MAX_ACTIONS);
    let mut actions = Vec::new();
    if count > 0 {
        let size = std::mem::size_of::<SC_ACTION>();
        let start = buf
            .offset(f.lpsaActions as usize)
            .ok_or("failure actions outside their buffer")?;
        let bytes = buf.bytes();
        for i in 0..usize::try_from(count).unwrap_or(0) {
            let at = i
                .checked_mul(size)
                .and_then(|o| o.checked_add(start))
                .ok_or("failure action offset overflows")?;
            let rec = bytes
                .get(at..at.saturating_add(size))
                .filter(|r| r.len() == size)
                .ok_or("failure actions outside their buffer")?;
            let word = |o: usize| {
                rec.get(o..o.saturating_add(4))
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map_or(0, u32::from_le_bytes)
            };
            actions.push(format!("{}:{}", word(0), word(4)));
        }
    }
    out.push(format!("failure_actions={}", actions.join(",")));
    Ok(())
}

fn dacl_line(svc: &ScHandle, out: &mut Vec<String>) -> Result<(), String> {
    let buf = query("QueryServiceObjectSecurity", |p, size, needed| {
        // SAFETY: valid service handle opened with READ_CONTROL; buffer as in `config_lines`.
        unsafe {
            QueryServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, p.cast(), size, needed)
        }
    })?;
    let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: the buffer holds the self-relative security descriptor the SCM just returned;
    // `text` receives a LocalAlloc'd string freed below.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            buf.words.as_ptr().cast_mut().cast(),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            &mut len,
        )
    };
    if ok == 0 || text.is_null() {
        return Err(last_error(
            "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        ));
    }
    let n = usize::try_from(len).unwrap_or(0).min(64 * 1024);
    // SAFETY: `text` points to `len` UTF-16 units (including the terminator) allocated by the
    // call above; the slice is read before the string is freed.
    let units = unsafe { std::slice::from_raw_parts(text, n) };
    let sddl = String::from_utf16_lossy(units.split(|u| *u == 0).next().unwrap_or(&[]));
    // SAFETY: allocated by ConvertSecurityDescriptorToStringSecurityDescriptorW; freed once.
    unsafe { LocalFree(text.cast()) };
    out.push(format!("dacl={sddl}"));
    Ok(())
}

/// The canonical snapshot of service `name` (`None`: not installed).
pub(super) fn snapshot(name: &str) -> Result<Option<String>, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let wname: Vec<u16> = OsStr::new(name).encode_wide().chain([0]).collect();
    // SAFETY: valid SCM handle and a NUL-terminated name.
    let h = unsafe { OpenServiceW(scm.0, wname.as_ptr(), SERVICE_QUERY_CONFIG | READ_CONTROL) };
    if h.is_null() {
        // SAFETY: reads the calling thread's last-error value.
        if unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(None);
        }
        return Err(last_error(&format!("OpenServiceW({name})")));
    }
    let svc = ScHandle(h);
    let mut lines = Vec::new();
    config_lines(&svc, &mut lines)?;
    failure_lines(&svc, &mut lines)?;
    dacl_line(&svc, &mut lines)?;
    Ok(Some(lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A system service every Windows installation has; reading its registration needs no
    /// administrator rights and changes nothing.
    #[test]
    fn a_system_service_snapshot_is_stable_and_complete() {
        let a = snapshot("EventLog")
            .unwrap()
            .expect("EventLog is installed");
        let b = snapshot("EventLog").unwrap().unwrap();
        assert_eq!(a, b);
        for key in [
            "type=",
            "start=",
            "image=",
            "account=",
            "failure_actions=",
            "dacl=D:",
        ] {
            assert!(a.contains(key), "{key} missing in {a}");
        }
        assert_eq!(snapshot("OpenAV.Test.NoSuchService.7f3a").unwrap(), None);
    }
}
