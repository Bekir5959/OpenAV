//! Windows backend: `VirtualQueryEx` / `ReadProcessMemory` on a handle opened with
//! `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ` only. Nothing here can write to, suspend
//! or inject into the target. Protected (PPL) processes are detected first and skipped.

use std::ffi::c_void;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_PARTIAL_COPY, GetLastError,
    HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
use windows_sys::Win32::System::ProcessStatus::K32EnumProcesses;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessInformation, OpenProcess, PROCESS_PROTECTION_LEVEL_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROTECTION_LEVEL_NONE,
    ProcessProtectionLevelInfo, QueryFullProcessImageNameW,
};

use crate::region::{Protection, Region, RegionKind, mem};
use crate::scan::{MemorySource, OpenError, ReadOutcome, RegionList};

/// Upper bound on `VirtualQueryEx` calls per enumeration (free and reserved ranges included).
const MAX_QUERIES: usize = 1 << 20;
/// Upper bound on process ids listed.
const MAX_PIDS: usize = 1 << 16;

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

fn open_handle(pid: u32, access: u32) -> Result<Handle, u32> {
    // SAFETY: plain FFI call with value arguments; the result is checked for null.
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        // SAFETY: reads the calling thread's last-error value; no preconditions.
        Err(unsafe { GetLastError() })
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

/// An opened process.
#[derive(Debug)]
pub(crate) struct WinProcess {
    handle: Handle,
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
        Ok(Self { handle })
    }
}

impl MemorySource for WinProcess {
    fn regions(&mut self, max_regions: usize) -> Result<RegionList, String> {
        let mut out = RegionList {
            regions: Vec::new(),
            truncated: false,
            malformed: 0,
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
                // ERROR_INVALID_PARAMETER marks the end of the user address space.
                // SAFETY: no preconditions.
                let code = unsafe { GetLastError() };
                if code != ERROR_INVALID_PARAMETER && out.regions.is_empty() {
                    return Err(format!("VirtualQueryEx failed (error {code})"));
                }
                return Ok(out);
            }
            if written < info_size {
                out.malformed = out.malformed.saturating_add(1);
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
                _ => return Ok(out),
            }
        }
        out.truncated = true;
        Ok(out)
    }

    fn read(&mut self, address: u64, buf: &mut [u8]) -> ReadOutcome {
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
        // SAFETY: no preconditions.
        let code = unsafe { GetLastError() };
        match (code, read) {
            (_, n) if n > 0 => ReadOutcome::Partial(n),
            (ERROR_PARTIAL_COPY, _) => {
                ReadOutcome::Failed("ERROR_PARTIAL_COPY with no bytes read".to_owned())
            }
            (c, _) => ReadOutcome::Failed(format!("ReadProcessMemory failed (error {c})")),
        }
    }

    fn image_path(&mut self) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        let mut buf = vec![0u16; 32_768];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` is writable for `len` UTF-16 units and `len` is a valid in/out pointer;
        // on success `len` holds the number of characters written (without the terminator).
        let ok =
            unsafe { QueryFullProcessImageNameW(self.handle.0, 0, buf.as_mut_ptr(), &raw mut len) };
        if ok == 0 {
            return None;
        }
        let name = buf.get(..usize::try_from(len).ok()?)?;
        Some(PathBuf::from(std::ffi::OsString::from_wide(name)))
    }
}

/// Every process id except this one.
pub(crate) fn list_processes() -> Result<Vec<u32>, String> {
    let mut cap = 1024usize;
    loop {
        let mut pids = vec![0u32; cap];
        let bytes = u32::try_from(cap.saturating_mul(4)).map_err(|_| "too many processes")?;
        let mut needed: u32 = 0;
        // SAFETY: `pids` is writable for `bytes` bytes and `needed` is a valid out pointer.
        let ok = unsafe { K32EnumProcesses(pids.as_mut_ptr(), bytes, &raw mut needed) };
        if ok == 0 {
            // SAFETY: no preconditions.
            return Err(format!("EnumProcesses failed (error {})", unsafe {
                GetLastError()
            }));
        }
        // A full buffer may mean truncation: retry larger, up to the cap.
        if needed >= bytes && cap < MAX_PIDS {
            cap = cap.saturating_mul(4).min(MAX_PIDS);
            continue;
        }
        let count = usize::try_from(needed / 4).unwrap_or(0).min(cap);
        // SAFETY: no preconditions.
        let me = unsafe { GetCurrentProcessId() };
        pids.truncate(count);
        pids.retain(|&p| p != me);
        return Ok(pids);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_processes_without_self_and_refuses_self() {
        let pids = list_processes().unwrap();
        assert!(!pids.is_empty());
        assert!(!pids.contains(&std::process::id()));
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
        assert!(list.regions.iter().any(|r| r.kind == RegionKind::Image));
        let path = p.image_path().unwrap();
        assert!(
            path.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("cmd.exe")
        );
        let image = list
            .regions
            .iter()
            .find(|r| r.kind == RegionKind::Image && r.protection.read)
            .unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(p.read(image.base, &mut buf), ReadOutcome::Full);
        let _ = child.kill();
        let _ = child.wait();
    }
}
