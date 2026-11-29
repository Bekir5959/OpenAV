// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Process snapshot (Toolhelp32) and NT device → drive letter mapping (QueryDosDevice).

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use crate::etw::EtwError;
use crate::etw_decode::MAX_STRING_CHARS;
use crate::matcher::DeviceMap;

/// Upper bound on snapshot entries.
const MAX_SNAPSHOT_PROCESSES: usize = 65_536;

/// A process that was running when the snapshot was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotProcess {
    /// Process id.
    pub pid: u32,
    /// Parent process id (as recorded at creation; may be stale or spoofed).
    pub parent_pid: u32,
    /// Creation time in FILETIME ticks (0 if the process could not be opened).
    pub create_time: u64,
    /// Full image path if the process could be opened, else the executable name.
    pub image: String,
}

/// Closes a handle on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a successful Win32 call, is owned by this guard
        // and is closed exactly once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(buf.get(..end).unwrap_or_default())
        .chars()
        .take(MAX_STRING_CHARS)
        .collect()
}

fn filetime(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// Creation time and full image path of a running process, if it can be opened.
fn process_details(pid: u32) -> Option<(u64, Option<String>)> {
    // SAFETY: plain call; a null return is handled.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let h = Handle(raw);
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: `h` is a valid process handle with PROCESS_QUERY_LIMITED_INFORMATION; all four
    // out pointers are valid FILETIMEs.
    let ok = unsafe {
        GetProcessTimes(
            h.0,
            &raw mut created,
            &raw mut exited,
            &raw mut kernel,
            &raw mut user,
        )
    };
    let create_time = if ok != 0 { filetime(created) } else { 0 };
    let mut buf = vec![0u16; 32_768];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` has `len` writable UTF-16 units; `len` is updated to the stored length.
    let ok = unsafe {
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &raw mut len)
    };
    let image = (ok != 0).then(|| {
        let n = usize::try_from(len).unwrap_or(0).min(buf.len());
        wide_to_string(buf.get(..n).unwrap_or_default())
    });
    Some((create_time, image))
}

/// Lists the running processes, sorted by creation time (parents before children).
///
/// # Errors
/// `CreateToolhelp32Snapshot` or `Process32FirstW` failing.
pub fn process_snapshot() -> Result<Vec<SnapshotProcess>, EtwError> {
    // SAFETY: plain call; INVALID_HANDLE_VALUE is handled.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(last_error("CreateToolhelp32Snapshot"));
    }
    let snap = Handle(raw);
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..PROCESSENTRY32W::default()
    };
    // SAFETY: valid snapshot handle; `entry` is writable with `dwSize` set as required.
    if unsafe { Process32FirstW(snap.0, &raw mut entry) } == 0 {
        return Err(last_error("Process32FirstW"));
    }
    let mut out = Vec::new();
    loop {
        let name = wide_to_string(&entry.szExeFile);
        let (create_time, image) = process_details(entry.th32ProcessID).unwrap_or((0, None));
        out.push(SnapshotProcess {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            create_time,
            image: image.unwrap_or(name),
        });
        if out.len() >= MAX_SNAPSHOT_PROCESSES {
            break;
        }
        // SAFETY: as for Process32FirstW; FALSE (end of list or error) ends the loop.
        if unsafe { Process32NextW(snap.0, &raw mut entry) } == 0 {
            break;
        }
    }
    out.sort_by_key(|p| (p.create_time, p.pid));
    Ok(out)
}

fn last_error(call: &'static str) -> EtwError {
    let code = std::io::Error::last_os_error()
        .raw_os_error()
        .and_then(|c| u32::try_from(c).ok())
        .unwrap_or(0);
    if code == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
        EtwError::NeedsAdministrator
    } else {
        EtwError::Win32 { call, code }
    }
}

/// Maps every NT device behind a drive letter (`\Device\HarddiskVolume3` → `C:`), for
/// [`crate::Engine::new`]. Letters whose device cannot be queried are skipped.
#[must_use]
pub fn device_map() -> DeviceMap {
    let mut map = DeviceMap::new();
    // SAFETY: plain call without arguments.
    let drives = unsafe { GetLogicalDrives() };
    for (i, letter) in ('A'..='Z').enumerate() {
        if drives & (1u32 << i) == 0 {
            continue;
        }
        let name: Vec<u16> = format!("{letter}:")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut target = vec![0u16; 1024];
        let cap = u32::try_from(target.len()).unwrap_or(0);
        // SAFETY: `name` is NUL-terminated; `target` has `cap` writable UTF-16 units.
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), cap) };
        if n == 0 {
            continue;
        }
        let stored = usize::try_from(n).unwrap_or(0).min(target.len());
        let device = wide_to_string(target.get(..stored).unwrap_or_default());
        if !device.is_empty() {
            map.insert(&device, &format!("{letter}:"));
        }
    }
    map
}
