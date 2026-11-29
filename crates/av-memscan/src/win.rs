// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows backend: `VirtualQueryEx` / `ReadProcessMemory` on a handle opened with
//! `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`. Nothing here can write to, suspend or
//! inject into the target. Protected (PPL) processes are detected first and skipped.
//!
//! Access rights: Windows 10/11 accept `PROCESS_QUERY_LIMITED_INFORMATION` for
//! `VirtualQueryEx`, `GetMappedFileNameW`, `QueryFullProcessImageNameW` and
//! `NtQueryInformationProcess(ProcessBasicInformation)`, but the documentation of the first two
//! still names `PROCESS_QUERY_INFORMATION`. If a query is refused with `ERROR_ACCESS_DENIED`, the
//! handle is reopened once with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` (still read-only;
//! the process creation time must match, so a reused process id is never picked up) and the
//! query is repeated.

use std::ffi::c_void;
use std::path::PathBuf;

use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_PARTIAL_COPY, FILETIME, GetLastError, HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
use windows_sys::Win32::System::ProcessStatus::{K32EnumProcesses, K32GetMappedFileNameW};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessInformation, GetProcessTimes, OpenProcess,
    PROCESS_BASIC_INFORMATION, PROCESS_NAME_NATIVE, PROCESS_PROTECTION_LEVEL_INFORMATION,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    PROTECTION_LEVEL_NONE, ProcessProtectionLevelInfo, QueryFullProcessImageNameW,
};

use crate::platform::ProcessList;
use crate::region::{Protection, Region, RegionKind, mem};
use crate::scan::{ImageLocation, MemorySource, OpenError, ReadOutcome, RegionList};

/// Upper bound on `VirtualQueryEx` calls per enumeration (free and reserved ranges included).
const MAX_QUERIES: usize = 1 << 20;
/// Upper bound on process ids listed.
const MAX_PIDS: usize = 1 << 16;
/// UTF-16 units for image and mapped-file names (the NT path limit).
const NAME_UNITS: usize = 32_768;
/// Offset of `ImageBaseAddress` in the process environment block (`PEB`): after four flag
/// bytes padded to a pointer and the `Mutant` handle — 0x10 on x64, 0x08 on x86.
const PEB_IMAGE_BASE_OFFSET: u64 = 2 * std::mem::size_of::<usize>() as u64;

/// An owned process handle.
#[derive(Debug)]
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by OpenProcess, is owned by this value and is closed
        // exactly once here.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn last_error() -> u32 {
    // SAFETY: reads the calling thread's last-error value; no preconditions.
    unsafe { GetLastError() }
}

fn open_handle(pid: u32, access: u32) -> Result<Handle, u32> {
    // SAFETY: plain FFI call with value arguments; the result is checked for null.
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        Err(last_error())
    } else {
        Ok(Handle(h))
    }
}

fn open_error(pid: u32, code: u32) -> OpenError {
    match code {
        ERROR_ACCESS_DENIED => OpenError::AccessDenied(format!(
            "process {pid}: access denied (other user, higher integrity or protected)"
        )),
        ERROR_INVALID_PARAMETER => OpenError::Exited(format!(
            "process {pid}: no such process (exited or system idle)"
        )),
        c => OpenError::Failed(format!("process {pid}: OpenProcess failed (error {c})")),
    }
}

/// Whether the process runs as a protected process (light). `None` if it cannot be queried.
fn protection_level(h: &Handle) -> Option<u32> {
    let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
    let size = u32::try_from(std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>()).ok()?;
    // SAFETY: `info` is a valid, writable PROCESS_PROTECTION_LEVEL_INFORMATION and `size` is its
    // exact size; the handle is valid for the duration of the call.
    let ok = unsafe {
        GetProcessInformation(
            h.0,
            ProcessProtectionLevelInfo,
            (&raw mut info).cast::<c_void>(),
            size,
        )
    };
    (ok != 0).then_some(info.ProtectionLevel)
}

/// Creation time of the process behind `h` (identifies it across a reopen).
fn creation_time(h: &Handle) -> Option<u64> {
    let mut times = [FILETIME::default(); 4];
    let [c, e, k, u] = &mut times;
    // SAFETY: four valid, writable FILETIME out pointers; the handle is valid for the call.
    let ok = unsafe { GetProcessTimes(h.0, c, e, k, u) };
    (ok != 0).then(|| (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
}

/// An opened process.
#[derive(Debug)]
pub(crate) struct WinProcess {
    pid: u32,
    handle: Handle,
    /// The handle carries `PROCESS_QUERY_INFORMATION` (after a refused limited query).
    full_query: bool,
}

impl WinProcess {
    pub(crate) fn open(pid: u32) -> Result<Self, OpenError> {
        // SAFETY: no preconditions.
        if pid == unsafe { GetCurrentProcessId() } {
            return Err(OpenError::Unsupported(
                "this scanner's own process (it holds the rule set) is not scanned".to_owned(),
            ));
        }
        // Query first with the minimal right, which protected processes still grant, so a
        // protected process is reported as such instead of as a generic access error.
        let query =
            open_handle(pid, PROCESS_QUERY_LIMITED_INFORMATION).map_err(|c| open_error(pid, c))?;
        if let Some(level) = protection_level(&query)
            && level != PROTECTION_LEVEL_NONE
        {
            return Err(OpenError::Protected(format!(
                "process {pid}: protected process (level {level:#x}); memory not readable from \
                 user mode"
            )));
        }
        drop(query);
        let handle = open_handle(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ)
            .map_err(|c| open_error(pid, c))?;
        Ok(Self {
            pid,
            handle,
            full_query: false,
        })
    }

    /// Reopens the process with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` once. `false` if
    /// already done, refused, or the process id now names another process.
    fn upgrade(&mut self) -> bool {
        if self.full_query {
            return false;
        }
        self.full_query = true;
        let Ok(h) = open_handle(self.pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) else {
            return false;
        };
        match (creation_time(&self.handle), creation_time(&h)) {
            (Some(a), Some(b)) if a == b => {
                self.handle = h;
                true
            }
            _ => false,
        }
    }

    /// Enumerates regions. `Err(code)` only if the very first query fails.
    fn enumerate(&self, max_regions: usize) -> Result<RegionList, u32> {
        let mut out = RegionList {
            regions: Vec::new(),
            truncated: false,
            malformed: 0,
            incomplete: None,
        };
        let mut address: usize = 0;
        let info_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        for _ in 0..MAX_QUERIES {
            // SAFETY: MEMORY_BASIC_INFORMATION is plain data; all-zero is a valid value.
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: `mbi` is valid and writable for `info_size` bytes; the address is only a
            // query value in the target's address space and is never dereferenced here.
            let written = unsafe {
                VirtualQueryEx(
                    self.handle.0,
                    address as *const c_void,
                    &raw mut mbi,
                    info_size,
                )
            };
            if written == 0 {
                let code = last_error();
                // ERROR_INVALID_PARAMETER: the address is past the highest user address — the
                // only normal end of the enumeration.
                if code == ERROR_INVALID_PARAMETER {
                    return Ok(out);
                }
                if address == 0 {
                    return Err(code);
                }
                out.incomplete = Some(format!(
                    "VirtualQueryEx failed at {address:#x} (error {code})"
                ));
                return Ok(out);
            }
            if written < info_size {
                out.malformed = out.malformed.saturating_add(1);
                out.incomplete = Some(format!("short VirtualQueryEx result at {address:#x}"));
                return Ok(out);
            }
            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            if mbi.State == mem::COMMIT {
                if out.regions.len() >= max_regions {
                    out.truncated = true;
                    return Ok(out);
                }
                out.regions.push(Region {
                    base: base as u64,
                    size: size as u64,
                    allocation_base: mbi.AllocationBase as usize as u64,
                    protection: Protection::from_windows(mbi.Protect),
                    kind: RegionKind::from_windows(mbi.Type),
                    special: false,
                    label: None,
                });
            }
            match base.checked_add(size) {
                Some(next) if next > address && size > 0 => address = next,
                _ => {
                    out.incomplete = Some(format!(
                        "no progress at {address:#x} (range {base:#x}+{size:#x})"
                    ));
                    return Ok(out);
                }
            }
        }
        out.incomplete = Some(format!(
            "more than {MAX_QUERIES} address ranges queried; stopped at {address:#x}"
        ));
        Ok(out)
    }

    /// The image path in Win32 (`flags` 0) or native (`PROCESS_NAME_NATIVE`) form.
    fn image_name(&self, flags: u32) -> Result<Vec<u16>, u32> {
        let mut buf = vec![0u16; NAME_UNITS];
        let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` is writable for `len` UTF-16 units and `len` is a valid in/out pointer;
        // on success `len` holds the number of characters written (without the terminator).
        let ok = unsafe {
            QueryFullProcessImageNameW(self.handle.0, flags, buf.as_mut_ptr(), &raw mut len)
        };
        if ok == 0 {
            return Err(last_error());
        }
        let n = usize::try_from(len).map_err(|_| ERROR_INSUFFICIENT_BUFFER)?;
        buf.truncate(n.min(NAME_UNITS));
        Ok(buf)
    }

    /// `PEB.ImageBaseAddress` of the target (target-writable; corroborated by the caller).
    fn peb_image_base(&self) -> Result<u64, String> {
        let mut info = PROCESS_BASIC_INFORMATION::default();
        let size = u32::try_from(std::mem::size_of::<PROCESS_BASIC_INFORMATION>())
            .map_err(|_| "PROCESS_BASIC_INFORMATION size".to_owned())?;
        let mut returned = 0u32;
        // SAFETY: `info` is a valid, writable PROCESS_BASIC_INFORMATION of exactly `size` bytes
        // and `returned` is a valid out pointer; the handle is valid for the call.
        let status = unsafe {
            NtQueryInformationProcess(
                self.handle.0,
                ProcessBasicInformation,
                (&raw mut info).cast::<c_void>(),
                size,
                &raw mut returned,
            )
        };
        if status < 0 {
            return Err(format!(
                "NtQueryInformationProcess failed (status {status:#x})"
            ));
        }
        let peb = info.PebBaseAddress as usize as u64;
        if peb == 0 {
            return Err("process has no PEB".to_owned());
        }
        let mut value = [0u8; std::mem::size_of::<usize>()];
        match self.read_raw(peb.saturating_add(PEB_IMAGE_BASE_OFFSET), &mut value) {
            ReadOutcome::Full => Ok(usize::from_ne_bytes(value) as u64),
            ReadOutcome::Partial(_) => Err("PEB partially readable".to_owned()),
            ReadOutcome::Failed(e) => Err(format!("PEB unreadable: {e}")),
        }
    }

    /// Lower-case name of the file mapped at `address` (`GetMappedFileNameW`, native form).
    fn mapped_file_name(&self, address: u64, buf: &mut [u16]) -> Result<String, u32> {
        let addr = usize::try_from(address).map_err(|_| ERROR_INVALID_PARAMETER)?;
        let size = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` is writable for `size` UTF-16 units; the address is only a query value
        // in the target's address space and is never dereferenced here.
        let n = unsafe {
            K32GetMappedFileNameW(self.handle.0, addr as *const c_void, buf.as_mut_ptr(), size)
        };
        if n == 0 {
            return Err(last_error());
        }
        let n = usize::try_from(n)
            .ok()
            .filter(|&n| n < buf.len())
            .ok_or(ERROR_INSUFFICIENT_BUFFER)?;
        Ok(String::from_utf16_lossy(buf.get(..n).unwrap_or_default()).to_lowercase())
    }

    fn read_raw(&self, address: u64, buf: &mut [u8]) -> ReadOutcome {
        let Ok(addr) = usize::try_from(address) else {
            return ReadOutcome::Failed("address outside this platform's range".to_owned());
        };
        let mut read: usize = 0;
        // SAFETY: `buf` is valid and writable for `buf.len()` bytes and `read` is a valid out
        // pointer; the source address belongs to the target process and is read by the kernel,
        // never dereferenced in this process.
        let ok = unsafe {
            ReadProcessMemory(
                self.handle.0,
                addr as *const c_void,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len(),
                &raw mut read,
            )
        };
        let read = read.min(buf.len());
        if ok != 0 && read == buf.len() {
            return ReadOutcome::Full;
        }
        let code = last_error();
        match (code, read) {
            (_, n) if n > 0 => ReadOutcome::Partial(n),
            (ERROR_PARTIAL_COPY, _) => {
                ReadOutcome::Failed("ERROR_PARTIAL_COPY with no bytes read".to_owned())
            }
            (c, _) => ReadOutcome::Failed(format!("ReadProcessMemory failed (error {c})")),
        }
    }
}

impl MemorySource for WinProcess {
    fn regions(&mut self, max_regions: usize) -> Result<RegionList, String> {
        let first = match self.enumerate(max_regions) {
            Err(ERROR_ACCESS_DENIED) if self.upgrade() => self.enumerate(max_regions),
            r => r,
        };
        first.map_err(|code| format!("VirtualQueryEx failed (error {code})"))
    }

    fn read(&mut self, address: u64, buf: &mut [u8]) -> ReadOutcome {
        self.read_raw(address, buf)
    }

    fn image_path(&mut self) -> Result<Option<PathBuf>, String> {
        use std::os::windows::ffi::OsStringExt;
        let name = self
            .image_name(0)
            .map_err(|c| format!("QueryFullProcessImageNameW failed (error {c})"))?;
        Ok(Some(PathBuf::from(std::ffi::OsString::from_wide(&name))))
    }

    fn image_location(&mut self, regions: &[Region], max_probes: usize) -> ImageLocation {
        let mut loc = ImageLocation::default();
        match self.peb_image_base() {
            Ok(b) => loc.peb_base = Some(b),
            Err(e) => loc.errors.push(e),
        }
        let native = match self.image_name(PROCESS_NAME_NATIVE) {
            Ok(n) => String::from_utf16_lossy(&n).to_lowercase(),
            Err(c) => {
                loc.errors.push(format!(
                    "native image path unavailable (QueryFullProcessImageNameW error {c})"
                ));
                return loc;
            }
        };
        let mut buf = vec![0u16; NAME_UNITS];
        let mut found = Vec::new();
        let mut answered = false;
        let mut last_err = None;
        let candidates: Vec<u64> = regions
            .iter()
            .filter(|r| r.kind == RegionKind::Image && r.base == r.allocation_base)
            .map(|r| r.base)
            .collect();
        for &base in candidates.iter().take(max_probes) {
            let name = match self.mapped_file_name(base, &mut buf) {
                Err(ERROR_ACCESS_DENIED) if self.upgrade() => self.mapped_file_name(base, &mut buf),
                r => r,
            };
            match name {
                Ok(name) => {
                    answered = true;
                    if name == native {
                        found.push(base);
                    }
                }
                Err(c) => last_err = Some(c),
            }
        }
        if candidates.len() > max_probes && found.is_empty() {
            loc.errors.push(format!(
                "more than {max_probes} image mappings; the image file's mapping was not among \
                 those queried"
            ));
        } else if answered {
            loc.file_bases = Some(found);
        } else {
            loc.errors.push(format!(
                "GetMappedFileNameW answered for no image mapping (last error {:?})",
                last_err
            ));
        }
        loc
    }
}

/// Every process id except this one; `truncated` if more than [`MAX_PIDS`] exist.
pub(crate) fn list_processes() -> Result<ProcessList, String> {
    let mut cap = 1024usize;
    loop {
        let mut pids = vec![0u32; cap];
        let bytes = u32::try_from(cap.saturating_mul(4)).map_err(|_| "too many processes")?;
        let mut needed: u32 = 0;
        // SAFETY: `pids` is writable for `bytes` bytes and `needed` is a valid out pointer.
        let ok = unsafe { K32EnumProcesses(pids.as_mut_ptr(), bytes, &raw mut needed) };
        if ok == 0 {
            return Err(format!("EnumProcesses failed (error {})", last_error()));
        }
        // A full buffer may mean truncation: retry larger, up to the cap.
        if needed >= bytes && cap < MAX_PIDS {
            cap = cap.saturating_mul(4).min(MAX_PIDS);
            continue;
        }
        let truncated = needed >= bytes;
        let count = usize::try_from(needed / 4).unwrap_or(0).min(cap);
        // SAFETY: no preconditions.
        let me = unsafe { GetCurrentProcessId() };
        pids.truncate(count);
        pids.retain(|&p| p != me);
        return Ok(ProcessList { pids, truncated });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_processes_without_self_and_refuses_self() {
        let list = list_processes().unwrap();
        assert!(!list.truncated);
        assert!(!list.pids.is_empty());
        assert!(!list.pids.contains(&std::process::id()));
        assert!(matches!(
            WinProcess::open(std::process::id()),
            Err(OpenError::Unsupported(_))
        ));
    }

    #[test]
    fn enumerates_and_reads_a_child_process() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut p = WinProcess::open(child.id()).unwrap();
        let list = p.regions(100_000).unwrap();
        assert!(!list.truncated);
        assert_eq!(list.incomplete, None);
        assert!(list.regions.iter().any(|r| r.kind == RegionKind::Image));
        let path = p.image_path().unwrap().unwrap();
        assert!(
            path.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("cmd.exe")
        );
        // The main image is located from the PEB and confirmed by the kernel's mapped-file
        // record, independently of its headers.
        let loc = p.image_location(&list.regions, 4096);
        let peb = loc.peb_base.unwrap();
        assert_eq!(loc.file_bases.as_deref(), Some([peb].as_slice()), "{loc:?}");
        let image = list
            .regions
            .iter()
            .find(|r| r.kind == RegionKind::Image && r.protection.read)
            .unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(p.read(image.base, &mut buf), ReadOutcome::Full);
        let mut mz = [0u8; 2];
        assert_eq!(p.read(peb, &mut mz), ReadOutcome::Full);
        assert_eq!(&mz, b"MZ");
        let _ = child.kill();
        let _ = child.wait();
    }
}
