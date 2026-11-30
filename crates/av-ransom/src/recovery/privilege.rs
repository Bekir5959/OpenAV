// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Enables a privilege the process token already holds (Windows), e.g. `SeBackupPrivilege` for
//! reading files out of shadow copies. A privilege the token lacks is an error
//! (`ERROR_NOT_ALL_ASSIGNED`), never silently ignored.

use std::io;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful OpenProcessToken and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Enables `name` (e.g. `"SeBackupPrivilege"`) in the process token.
///
/// # Errors
/// If the token cannot be opened, the privilege is unknown, or the token does not hold it.
pub fn enable(name: &str) -> io::Result<()> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `wide` is NUL-terminated; `luid` is a valid out-pointer.
    if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut raw: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle of the current process; `raw` is a valid out-pointer.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token = Token(raw);
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token.0` is an open token handle with TOKEN_ADJUST_PRIVILEGES; `tp` is a valid
    // TOKEN_PRIVILEGES with one entry; the previous state is not requested.
    let ok = unsafe {
        AdjustTokenPrivileges(
            token.0,
            0,
            &tp,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: reads the thread's last-error value set by AdjustTokenPrivileges.
    if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the process token does not hold {name} (run as an elevated administrator)"),
        ));
    }
    Ok(())
}
