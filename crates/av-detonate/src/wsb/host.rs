// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The host side of a Windows Sandbox run (D-426): preflight checks and the process control
//! behind [`SandboxHost`].
//!
//! [`preflight`] is pure over [`HostFacts`] so every refusal is unit-tested; the Windows
//! implementation ([`WindowsHost`]) gathers the facts (edition from the registry, the
//! `WindowsSandbox.exe` program in the system directory, the CPUID hypervisor bit, firmware
//! virtualization, running sandbox processes), starts `WindowsSandbox.exe` from the system
//! directory (never through `PATH`) and stops a sandbox by terminating its processes. Nothing of
//! the sample is ever run on the host.

use std::fmt;
use std::path::Path;

/// Processes whose presence means a Windows Sandbox is running (case-insensitive image names).
/// `vmmemWindowsSandbox` is the VM's memory process; it is counted but never terminated (it
/// ends with the VM).
pub const SANDBOX_PROCESSES: [&str; 5] = [
    "WindowsSandbox.exe",
    "WindowsSandboxClient.exe",
    "WindowsSandboxRemoteSession.exe",
    "WindowsSandboxServer.exe",
    "vmmemWindowsSandbox",
];

/// Processes terminated to close a sandbox.
pub const STOP_PROCESSES: [&str; 4] = [
    "WindowsSandbox.exe",
    "WindowsSandboxClient.exe",
    "WindowsSandboxRemoteSession.exe",
    "WindowsSandboxServer.exe",
];

/// Whether a process image name belongs to a running sandbox.
#[must_use]
pub fn is_sandbox_process(name: &str) -> bool {
    SANDBOX_PROCESSES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

/// What the host knows about itself before a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFacts {
    /// `EditionID` from the registry (`Professional`, `Enterprise`, `Core` = Home, …).
    pub edition: Option<String>,
    /// `WindowsSandbox.exe` exists in the system directory (the optional feature is enabled).
    pub sandbox_program: bool,
    /// A hypervisor is running (CPUID leaf 1, ECX bit 31).
    pub hypervisor_present: bool,
    /// Virtualization enabled in firmware, if known (only meaningful while no hypervisor runs).
    pub firmware_virtualization: Option<bool>,
    /// Running processes of a Windows Sandbox.
    pub running_sandbox_processes: usize,
}

/// Memory and disk of the host (`None` = unknown).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Resources {
    /// Installed memory in MiB.
    pub total_ram_mb: Option<u64>,
    /// Memory available now in MiB.
    pub available_ram_mb: Option<u64>,
    /// Free space in MiB on the volume of the work directory.
    pub free_disk_mb: Option<u64>,
}

/// Least installed memory Windows Sandbox needs (MiB; Microsoft lists 4 GB, 8 GB recommended).
pub const MIN_TOTAL_RAM_MB: u64 = 4096;
/// Least free disk space on the work directory's volume (MiB; the sandbox needs about 1 GB).
pub const MIN_FREE_DISK_MB: u64 = 1024;

/// Why a run cannot start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightError {
    /// Not Windows.
    NotWindows,
    /// A Home edition: Windows Sandbox does not exist there.
    HomeEdition(String),
    /// The optional feature is not enabled.
    FeatureMissing,
    /// Virtualization is disabled in the firmware.
    VirtualizationOff,
    /// No hypervisor is running although the firmware allows it.
    HypervisorNotRunning,
    /// Another Windows Sandbox is running (only one instance is allowed).
    AlreadyRunning(usize),
    /// Less installed memory than [`MIN_TOTAL_RAM_MB`] (MiB found).
    LowMemory(u64),
    /// Less free disk space than [`MIN_FREE_DISK_MB`] on the work directory's volume (MiB found).
    LowDisk(u64),
}

impl fmt::Display for PreflightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWindows => f.write_str("Windows Sandbox runs only on Windows 10/11"),
            Self::HomeEdition(e) => write!(
                f,
                "this is a Windows Home edition ({e}); Windows Sandbox needs Windows 10/11 Pro, Enterprise or Education"
            ),
            Self::FeatureMissing => f.write_str(
                "Windows Sandbox is not enabled: run `Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All` as an administrator and restart",
            ),
            Self::VirtualizationOff => f.write_str(
                "hardware virtualization is disabled in the firmware: enable Intel VT-x / AMD-V (SVM) in the BIOS/UEFI settings and restart",
            ),
            Self::HypervisorNotRunning => f.write_str(
                "the Windows hypervisor is not running: restart after enabling Windows Sandbox, and check that `bcdedit` does not set hypervisorlaunchtype off",
            ),
            Self::AlreadyRunning(n) => write!(
                f,
                "another Windows Sandbox is running ({n} sandbox processes); only one instance is allowed — close it and retry"
            ),
            Self::LowMemory(m) => write!(
                f,
                "this PC has {m} MiB of memory; Windows Sandbox needs at least {MIN_TOTAL_RAM_MB} MiB"
            ),
            Self::LowDisk(m) => write!(
                f,
                "only {m} MiB free on the work directory's drive; at least {MIN_FREE_DISK_MB} MiB are needed"
            ),
        }
    }
}

impl std::error::Error for PreflightError {}

/// Checks the facts in order: edition, feature, virtualization, another instance.
///
/// # Errors
/// The first [`PreflightError`] that applies.
pub fn preflight(f: &HostFacts) -> Result<(), PreflightError> {
    if let Some(e) = &f.edition
        && e.to_ascii_lowercase().starts_with("core")
    {
        return Err(PreflightError::HomeEdition(e.clone()));
    }
    if !f.sandbox_program {
        return Err(PreflightError::FeatureMissing);
    }
    if !f.hypervisor_present {
        return Err(if f.firmware_virtualization == Some(false) {
            PreflightError::VirtualizationOff
        } else {
            PreflightError::HypervisorNotRunning
        });
    }
    if f.running_sandbox_processes > 0 {
        return Err(PreflightError::AlreadyRunning(f.running_sandbox_processes));
    }
    Ok(())
}

/// Checks memory and disk: refused below [`MIN_TOTAL_RAM_MB`] installed memory or
/// [`MIN_FREE_DISK_MB`] free disk space; unknown values are not refused.
///
/// # Errors
/// [`PreflightError::LowMemory`] or [`PreflightError::LowDisk`].
pub fn check_resources(r: &Resources) -> Result<(), PreflightError> {
    if let Some(m) = r.total_ram_mb.filter(|m| *m < MIN_TOTAL_RAM_MB) {
        return Err(PreflightError::LowMemory(m));
    }
    if let Some(d) = r.free_disk_mb.filter(|d| *d < MIN_FREE_DISK_MB) {
        return Err(PreflightError::LowDisk(d));
    }
    Ok(())
}

/// Starting, finding and stopping a sandbox (scripted in tests).
pub trait SandboxHost {
    /// The current facts.
    ///
    /// # Errors
    /// [`PreflightError::NotWindows`] where there is no sandbox at all.
    fn facts(&mut self) -> Result<HostFacts, PreflightError>;
    /// Starts a sandbox with the `.wsb` file `wsb` (returns once it was launched).
    ///
    /// # Errors
    /// A message when the program could not be started.
    fn start(&mut self, wsb: &Path) -> Result<(), String>;
    /// Stops every running sandbox; returns how many processes were terminated.
    ///
    /// # Errors
    /// A message when the processes could not be listed.
    fn stop_all(&mut self) -> Result<usize, String>;
    /// Memory and the free space on the volume of `dir` (unknown by default).
    fn resources(&mut self, dir: &Path) -> Resources {
        let _ = dir;
        Resources::default()
    }
}

/// The host of this machine: [`WindowsHost`] on Windows; elsewhere a host whose
/// [`SandboxHost::facts`] fails with [`PreflightError::NotWindows`] (so the refusal is logged
/// like every other preflight failure).
#[must_use]
pub fn system_host() -> Box<dyn SandboxHost> {
    #[cfg(windows)]
    {
        Box::new(WindowsHost)
    }
    #[cfg(not(windows))]
    {
        Box::new(Unsupported)
    }
}

/// The host outside Windows: nothing can run.
#[cfg(not(windows))]
#[derive(Debug, Default)]
pub struct Unsupported;

#[cfg(not(windows))]
impl SandboxHost for Unsupported {
    fn facts(&mut self) -> Result<HostFacts, PreflightError> {
        Err(PreflightError::NotWindows)
    }
    fn start(&mut self, _wsb: &Path) -> Result<(), String> {
        Err(PreflightError::NotWindows.to_string())
    }
    fn stop_all(&mut self) -> Result<usize, String> {
        Ok(0)
    }
}

/// The Windows host.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsHost;

#[cfg(windows)]
pub use win::system_dir;

#[cfg(windows)]
impl SandboxHost for WindowsHost {
    fn facts(&mut self) -> Result<HostFacts, PreflightError> {
        let sandbox_program =
            win::system_dir().is_some_and(|d| d.join("WindowsSandbox.exe").is_file());
        Ok(HostFacts {
            edition: win::edition_id(),
            sandbox_program,
            hypervisor_present: win::hypervisor_present(),
            firmware_virtualization: Some(win::firmware_virtualization()),
            running_sandbox_processes: win::processes()
                .map_err(|_| PreflightError::NotWindows)?
                .iter()
                .filter(|(_, name)| is_sandbox_process(name))
                .count(),
        })
    }

    fn start(&mut self, wsb: &Path) -> Result<(), String> {
        let program = win::system_dir()
            .ok_or("cannot find the system directory")?
            .join("WindowsSandbox.exe");
        std::process::Command::new(program)
            .arg(wsb)
            .spawn()
            .map(drop)
            .map_err(|e| format!("cannot start WindowsSandbox.exe: {e}"))
    }

    fn resources(&mut self, dir: &Path) -> Resources {
        let (total, avail) = win::memory_mb();
        Resources {
            total_ram_mb: total,
            available_ram_mb: avail,
            free_disk_mb: win::free_disk_mb(dir),
        }
    }

    fn stop_all(&mut self) -> Result<usize, String> {
        let procs = win::processes()?;
        let mut stopped = 0usize;
        for (pid, name) in procs {
            if STOP_PROCESSES.iter().any(|p| p.eq_ignore_ascii_case(&name)) && win::terminate(pid) {
                stopped = stopped.saturating_add(1);
            }
        }
        Ok(stopped)
    }
}

#[cfg(windows)]
mod win {
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    };
    use windows_sys::Win32::System::Threading::{
        IsProcessorFeaturePresent, OpenProcess, PF_VIRT_FIRMWARE_ENABLED, PROCESS_TERMINATE,
        TerminateProcess,
    };

    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned valid by the OS and is closed exactly once here.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The system directory (`GetSystemDirectoryW`), never an environment variable.
    #[must_use]
    pub fn system_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let len = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` has `len` writable UTF-16 units; the call returns the length written.
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), len) };
        let n = usize::try_from(n)
            .ok()
            .filter(|n| *n > 0 && *n < buf.len())?;
        let dir = PathBuf::from(String::from_utf16_lossy(buf.get(..n)?));
        dir.is_absolute().then_some(dir)
    }

    pub(super) fn edition_id() -> Option<String> {
        let key = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        let value = wide("EditionID");
        let mut buf = vec![0u16; 256];
        let mut size = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(0);
        // SAFETY: NUL-terminated key and value names; `buf` has `size` writable bytes and the
        // call writes at most that many (it updates `size`); RRF_RT_REG_SZ NUL-terminates.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        if rc != 0 {
            return None;
        }
        let units = usize::try_from(size / 2).ok()?.min(buf.len());
        let text = buf.get(..units)?;
        let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
        Some(String::from_utf16_lossy(text.get(..end)?))
    }

    /// Installed and available memory in MiB.
    pub(super) fn memory_mb() -> (Option<u64>, Option<u64>) {
        let mut m = MEMORYSTATUSEX {
            dwLength: u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).unwrap_or(0),
            ..MEMORYSTATUSEX::default()
        };
        // SAFETY: `m` is a valid MEMORYSTATUSEX with dwLength set.
        if unsafe { GlobalMemoryStatusEx(&raw mut m) } == 0 {
            return (None, None);
        }
        (Some(m.ullTotalPhys >> 20), Some(m.ullAvailPhys >> 20))
    }

    /// Free MiB available to the caller on the volume of `dir` (the nearest existing ancestor).
    pub(super) fn free_disk_mb(dir: &std::path::Path) -> Option<u64> {
        let existing = dir.ancestors().find(|a| a.is_dir())?;
        let mut path: Vec<u16> = existing.as_os_str().encode_wide().collect();
        path.push(0);
        let mut free = 0u64;
        // SAFETY: NUL-terminated path; one valid out pointer, the others may be null.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                path.as_ptr(),
                &raw mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(free >> 20)
    }

    pub(super) fn hypervisor_present() -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: CPUID leaf 1 exists on every x86-64 processor and has no side effects.
            #[allow(unused_unsafe)]
            let info = unsafe { std::arch::x86_64::__cpuid(1) };
            info.ecx & (1 << 31) != 0
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    }

    pub(super) fn firmware_virtualization() -> bool {
        // SAFETY: plain query without pointers.
        unsafe { IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) != 0 }
    }

    /// (pid, image name) of every process.
    pub(super) fn processes() -> Result<Vec<(u32, String)>, String> {
        // SAFETY: plain call; INVALID_HANDLE_VALUE is checked.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot list processes: {}",
                std::io::Error::last_os_error()
            ));
        }
        let snap = Handle(snap);
        let mut out = Vec::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
            ..PROCESSENTRY32W::default()
        };
        // SAFETY: valid snapshot handle; `entry` has dwSize set.
        let mut ok = unsafe { Process32FirstW(snap.0, &raw mut entry) };
        while ok != 0 {
            let name = &entry.szExeFile;
            let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
            let name = String::from_utf16_lossy(name.get(..end).unwrap_or_default());
            out.push((entry.th32ProcessID, name));
            // SAFETY: as above.
            ok = unsafe { Process32NextW(snap.0, &raw mut entry) };
        }
        Ok(out)
    }

    /// Terminates `pid`; whether it worked.
    pub(super) fn terminate(pid: u32) -> bool {
        // SAFETY: plain call; a null handle is checked.
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if h.is_null() {
            return false;
        }
        let h = Handle(h);
        // SAFETY: valid handle with PROCESS_TERMINATE access.
        unsafe { TerminateProcess(h.0, 1) != 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> HostFacts {
        HostFacts {
            edition: Some("Professional".into()),
            sandbox_program: true,
            hypervisor_present: true,
            firmware_virtualization: Some(false),
            running_sandbox_processes: 0,
        }
    }

    #[test]
    fn preflight_order_and_messages() {
        assert_eq!(preflight(&ok()), Ok(()));
        let home = HostFacts {
            edition: Some("CoreSingleLanguage".into()),
            sandbox_program: false,
            ..ok()
        };
        let e = preflight(&home).unwrap_err();
        assert_eq!(e, PreflightError::HomeEdition("CoreSingleLanguage".into()));
        assert!(e.to_string().contains("Pro, Enterprise or Education"));
        assert_eq!(
            preflight(&HostFacts {
                sandbox_program: false,
                ..ok()
            }),
            Err(PreflightError::FeatureMissing)
        );
        assert_eq!(
            preflight(&HostFacts {
                hypervisor_present: false,
                ..ok()
            }),
            Err(PreflightError::VirtualizationOff)
        );
        for fw in [Some(true), None] {
            assert_eq!(
                preflight(&HostFacts {
                    hypervisor_present: false,
                    firmware_virtualization: fw,
                    ..ok()
                }),
                Err(PreflightError::HypervisorNotRunning)
            );
        }
        let e = preflight(&HostFacts {
            running_sandbox_processes: 2,
            ..ok()
        })
        .unwrap_err();
        assert_eq!(e, PreflightError::AlreadyRunning(2));
        assert!(e.to_string().contains("only one instance"));
        // An unknown edition is not refused on its own.
        assert_eq!(
            preflight(&HostFacts {
                edition: None,
                ..ok()
            }),
            Ok(())
        );
    }

    #[test]
    fn resource_checks() {
        assert_eq!(check_resources(&Resources::default()), Ok(()));
        let ok = Resources {
            total_ram_mb: Some(16_384),
            available_ram_mb: Some(100),
            free_disk_mb: Some(MIN_FREE_DISK_MB),
        };
        assert_eq!(check_resources(&ok), Ok(()));
        let e = check_resources(&Resources {
            total_ram_mb: Some(3000),
            ..ok
        })
        .unwrap_err();
        assert_eq!(e, PreflightError::LowMemory(3000));
        assert!(e.to_string().contains("4096"));
        assert_eq!(
            check_resources(&Resources {
                free_disk_mb: Some(10),
                ..ok
            }),
            Err(PreflightError::LowDisk(10))
        );
    }

    #[test]
    fn sandbox_process_names() {
        assert!(is_sandbox_process("windowssandbox.exe"));
        assert!(is_sandbox_process("vmmemWindowsSandbox"));
        assert!(!is_sandbox_process("explorer.exe"));
        assert!(STOP_PROCESSES.iter().all(|p| SANDBOX_PROCESSES.contains(p)));
    }

    #[cfg(not(windows))]
    #[test]
    fn system_host_is_windows_only() {
        let mut h = system_host();
        assert_eq!(h.facts(), Err(PreflightError::NotWindows));
        assert!(h.start(Path::new("/x.wsb")).is_err());
        assert_eq!(h.stop_all(), Ok(0));
    }
}
