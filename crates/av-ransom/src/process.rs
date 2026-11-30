// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Opt-in process response: inspect, suspend, resume, terminate (Phase 8 WP C, P-VK-9, P-6,
//! D-145).
//!
//! Every action opens the process **first** and then checks, on that handle, that its creation
//! time equals the one in the [`ProcessKey`] the verdict was made for: the handle pins the
//! process object, so a reused PID can never be hit. A process is never touched when
//!
//! * it cannot be opened with the needed rights, or its creation time is unknown (`0`) or
//!   differs;
//! * it is the System / idle process, a session-critical system process (by image name),
//!   system-critical (`IsProcessCritical`) or protected / PPL (`ProcessProtectionLevelInfo`);
//! * it is our own process or one of our ancestors (the shell, terminal or service host running
//!   the guard).
//!
//! Windows: `NtSuspendProcess` / `NtResumeProcess` (ntdll; undocumented but stable, linked with
//! `raw-dylib`) and `TerminateProcess`. Linux (development backend): a pidfd is opened first,
//! the start time is checked in `/proc/<pid>/stat` (field 22, clock ticks since boot — the value
//! the Linux development sensor puts into the key), then `SIGSTOP` / `SIGCONT` / `SIGKILL` are
//! sent through the pidfd.

use std::path::PathBuf;

use av_behavior::ProcessKey;
use serde::Serialize;

/// Session-critical system programs that are never stopped: on Windows file names under
/// `<Windows directory>\System32` (the directory from `GetSystemWindowsDirectoryW`), on Linux
/// absolute paths. Protection by name applies only to an image at exactly such a path
/// ([`protected_images`]) and only to a process that is not a descendant of the convicted
/// subject (the guard decides that: a real service host is a child of `services.exe` or
/// `wininit.exe`, never of the attacker). The pseudo-processes without an image (System,
/// Registry, Secure System, MemCompression) and Defender's engine are protected by the PID,
/// critical-process and protected-process (PPL) checks instead.
pub const NEVER_STOP_WINDOWS: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
];

/// See [`NEVER_STOP_WINDOWS`]: the Linux development backend's init system.
pub const NEVER_STOP_LINUX: &[&str] = &[
    "/sbin/init",
    "/usr/sbin/init",
    "/lib/systemd/systemd",
    "/usr/lib/systemd/systemd",
];

/// What [`inspect`] learned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessFacts {
    /// Full image path as the operating system reports it for the live process.
    pub image: Option<PathBuf>,
    /// Why the process must not be touched, if so (operating-system checks: critical,
    /// protected, could not be opened or checked; the guard's own process and its ancestors;
    /// PID 0/4; an unknown creation time).
    pub protected: Option<String>,
    /// The image is a session-critical system program at its exact path ([`protected_images`]).
    /// The guard honours this only for a process outside the convicted tree.
    pub name_protected: Option<String>,
    /// Whether the exit of this instance can be observed later: `true` when the instance was
    /// verified (opened, creation time checked) or refused only at the open (it becomes "no
    /// such process" when it exits); `false` for PID 0/4, our own process and ancestors and an
    /// unknown creation time.
    pub observable: bool,
}

impl ProcessFacts {
    /// The protection reason, with name protection when `by_name` is allowed.
    #[must_use]
    pub fn protection(&self, by_name: bool) -> Option<&str> {
        self.protected.as_deref().or(if by_name {
            self.name_protected.as_deref()
        } else {
            None
        })
    }
}

/// The exact paths of the session-critical system programs on this machine; empty when the
/// Windows directory cannot be determined (no name protection then).
#[must_use]
pub fn protected_images() -> Vec<PathBuf> {
    if cfg!(windows) {
        imp::windows_dir().map_or_else(Vec::new, |w| {
            NEVER_STOP_WINDOWS
                .iter()
                .map(|n| w.join("System32").join(n))
                .collect()
        })
    } else {
        NEVER_STOP_LINUX.iter().map(PathBuf::from).collect()
    }
}

/// Whether `image` is exactly one of `paths` (case-insensitive on Windows).
fn is_one_of(image: &std::path::Path, paths: &[PathBuf]) -> bool {
    let norm = |p: &std::path::Path| {
        let s = p.to_string_lossy();
        if cfg!(windows) {
            s.to_lowercase().replace('/', "\\")
        } else {
            s.into_owned()
        }
    };
    let image = norm(image);
    paths.iter().any(|p| norm(p) == image)
}

fn name_protected(image: Option<&PathBuf>, paths: &[PathBuf]) -> Option<String> {
    let image = image?;
    is_one_of(image, paths).then(|| format!("session-critical system process {}", image.display()))
}

/// Facts of a verified running instance (name protection is added by [`inspect`]).
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
fn verified(image: Option<PathBuf>, protected: Option<String>) -> ProcessFacts {
    ProcessFacts {
        image,
        protected,
        name_protected: None,
        observable: true,
    }
}

fn unobservable(reason: &str) -> ProcessFacts {
    ProcessFacts {
        image: None,
        protected: Some(reason.to_owned()),
        name_protected: None,
        observable: false,
    }
}

/// Inspects `key` without changing it.
///
/// `Ok` means the very instance of the key is running; its `protected` reason is set when it
/// must not be touched — also when it could not be opened or checked. `Err` means that
/// instance is not running any more: it exited, was reaped, or its PID now belongs to another
/// process (the new process is never acted on).
///
/// # Errors
/// A message saying why the instance is not running.
pub fn inspect(key: ProcessKey, ancestors_of_self: &[u32]) -> Result<ProcessFacts, String> {
    if key.pid == 0 || key.pid == 4 {
        return Ok(unobservable("System / idle process"));
    }
    if key.pid == std::process::id() || ancestors_of_self.contains(&key.pid) {
        return Ok(unobservable(
            "the guard's own process or one of its ancestors",
        ));
    }
    if key.start_time == 0 {
        return Ok(unobservable(
            "creation time unknown: identity cannot be verified",
        ));
    }
    let mut facts = imp::inspect(key)?;
    facts.name_protected = name_protected(facts.image.as_ref(), &protected_images());
    Ok(facts)
}

/// The result of a successful [`suspend`], [`resume`] or [`terminate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Acted {
    /// The action was carried out.
    Done,
    /// The process (the very instance of the key) had already exited or was terminating, so
    /// there was nothing left to stop; the reason says which. Not a refusal.
    AlreadyGone(String),
}

/// Suspends `key` (re-checked on the handle).
///
/// # Errors
/// A message; nothing was done (an instance that already exited is `Ok(AlreadyGone)`).
pub fn suspend(key: ProcessKey) -> Result<Acted, String> {
    imp::act(key, imp::Action::Suspend)
}

/// Resumes `key`.
///
/// # Errors
/// A message; nothing was done.
pub fn resume(key: ProcessKey) -> Result<Acted, String> {
    imp::act(key, imp::Action::Resume)
}

/// Terminates `key`.
///
/// # Errors
/// A message; nothing was done (an instance that already exited is `Ok(AlreadyGone)`).
pub fn terminate(key: ProcessKey) -> Result<Acted, String> {
    imp::act(key, imp::Action::Terminate)
}

/// Process ids of our ancestors (parent first), as far as they can be read.
#[must_use]
pub fn ancestors_of_self() -> Vec<u32> {
    imp::ancestors_of_self()
}

/// The [`ProcessKey`] of a live process (pid + the creation time this platform's sensor uses),
/// for the development sensor and tests.
///
/// # Errors
/// A message when the process cannot be read.
pub fn key_of(pid: u32) -> Result<ProcessKey, String> {
    imp::key_of(pid)
}

/// Why a process could not be opened for checking (shared by the platform backends).
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
enum OpenFailure {
    /// The instance is not running any more (no such process, or exited).
    Gone(String),
    /// A process with the pid runs, but it is another instance (creation time differs).
    Mismatch(String),
    /// It could not be opened or checked (rights, protection): never touched; its exit shows
    /// later as "no such process".
    Refused(String),
    /// The key cannot name a process this backend can ever open (pid out of range): never
    /// touched, and its exit cannot be observed. (Windows takes every `u32` pid.)
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Unverifiable(String),
}

impl OpenFailure {
    /// `inspect`'s answer for the failure: `Err` (not running) for a gone or reused instance,
    /// `Ok` with a protection reason when it exists but cannot be checked.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    fn inspect_result(self) -> Result<ProcessFacts, String> {
        match self {
            Self::Gone(e) | Self::Mismatch(e) => Err(e),
            Self::Unverifiable(e) => Ok(unobservable(&e)),
            // Refused at the open: it becomes "no such process" once it exits.
            Self::Refused(e) => Ok(ProcessFacts {
                image: None,
                protected: Some(e),
                name_protected: None,
                observable: true,
            }),
        }
    }

    /// `act`'s answer for the failure: a stop of a gone instance is `AlreadyGone`; everything
    /// else (resume of a gone instance, another instance, a refusal) is an error.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    fn act_result(self, stopping: bool) -> Result<Acted, String> {
        match self {
            Self::Gone(e) if stopping => Ok(Acted::AlreadyGone(e)),
            Self::Gone(e) | Self::Mismatch(e) | Self::Refused(e) | Self::Unverifiable(e) => Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::OwnedFd;

    use av_behavior::ProcessKey;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    use super::{Acted, OpenFailure, ProcessFacts};

    pub(super) fn windows_dir() -> Option<std::path::PathBuf> {
        None
    }

    pub(super) enum Action {
        Suspend,
        Resume,
        Terminate,
    }

    /// `(ppid, starttime)` from `/proc/<pid>/stat`.
    pub(super) fn stat(pid: u32) -> Result<(u32, u64), String> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|e| format!("process {pid}: {e}"))?;
        // `comm` may contain spaces and parentheses: fields start after the last ')'.
        let rest = text
            .rsplit_once(')')
            .map(|(_, r)| r)
            .ok_or_else(|| format!("process {pid}: malformed stat"))?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // rest[0] = state (field 3), so field n is at index n - 3.
        let ppid = fields
            .get(1)
            .and_then(|f| f.parse().ok())
            .ok_or_else(|| format!("process {pid}: no ppid"))?;
        let start = fields
            .get(19)
            .and_then(|f| f.parse().ok())
            .ok_or_else(|| format!("process {pid}: no start time"))?;
        Ok((ppid, start))
    }

    pub(super) fn key_of(pid: u32) -> Result<ProcessKey, String> {
        let (_, start) = stat(pid)?;
        Ok(ProcessKey {
            pid,
            start_time: start,
        })
    }

    fn gone(pid: u32) -> OpenFailure {
        OpenFailure::Gone(format!("process {pid} has already exited"))
    }

    /// Whether the instance behind `fd` has exited: a pidfd becomes readable once the whole
    /// thread group is gone (a zombie main thread with live threads is still running).
    fn exited(fd: &OwnedFd) -> bool {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&zero)).is_ok_and(|n| n > 0)
            && fds
                .first()
                .is_some_and(|f| f.revents().contains(PollFlags::IN))
    }

    /// Opens a pidfd for `key` and checks, while it pins the instance, that the instance is
    /// the one of the key and that it has not exited.
    fn open_checked(key: ProcessKey) -> Result<OwnedFd, OpenFailure> {
        let raw = i32::try_from(key.pid)
            .map_err(|_| OpenFailure::Unverifiable("pid out of range".to_owned()))?;
        let pid = Pid::from_raw(raw)
            .ok_or_else(|| OpenFailure::Unverifiable("invalid pid".to_owned()))?;
        let fd = pidfd_open(pid, PidfdFlags::empty()).map_err(|e| {
            if e == Errno::SRCH {
                gone(key.pid)
            } else {
                OpenFailure::Refused(format!("process {}: cannot open: {e}", key.pid))
            }
        })?;
        // The pidfd now pins this process instance; check that it is the one of the verdict.
        // Its stat can be unreadable because it was reaped (the pidfd then reports the exit)
        // or because /proc hides it (`hidepid`): only the former is "gone".
        let start = match stat(key.pid) {
            Ok((_, start)) => start,
            Err(_) if exited(&fd) => return Err(gone(key.pid)),
            Err(e) => return Err(OpenFailure::Refused(e)),
        };
        if start != key.start_time {
            return Err(OpenFailure::Mismatch(format!(
                "process {} is a different instance (PID reused); not touched",
                key.pid
            )));
        }
        if exited(&fd) {
            return Err(gone(key.pid));
        }
        Ok(fd)
    }

    pub(super) fn inspect(key: ProcessKey) -> Result<ProcessFacts, String> {
        let _fd = match open_checked(key) {
            Ok(fd) => fd,
            Err(f) => return f.inspect_result(),
        };
        let Ok((ppid, _)) = stat(key.pid) else {
            return Err(format!("process {} has already exited", key.pid));
        };
        let image = std::fs::read_link(format!("/proc/{}/exe", key.pid)).ok();
        let protected = if key.pid == 1 || key.pid == 2 || ppid == 2 {
            Some("init or kernel thread".to_owned())
        } else {
            None
        };
        Ok(super::verified(image, protected))
    }

    pub(super) fn act(key: ProcessKey, action: Action) -> Result<Acted, String> {
        let stopping = !matches!(action, Action::Resume);
        let fd = match open_checked(key) {
            Ok(fd) => fd,
            Err(f) => return f.act_result(stopping),
        };
        let sig = match action {
            Action::Suspend => Signal::STOP,
            Action::Resume => Signal::CONT,
            Action::Terminate => Signal::KILL,
        };
        match pidfd_send_signal(&fd, sig) {
            Ok(()) => Ok(Acted::Done),
            // The pinned instance exited between the check and the signal.
            Err(e) if e == Errno::SRCH => gone(key.pid).act_result(stopping),
            Err(e) => Err(format!("process {}: {e}", key.pid)),
        }
    }

    pub(super) fn ancestors_of_self() -> Vec<u32> {
        let mut out = Vec::new();
        let mut pid = std::process::id();
        while out.len() < 64 {
            match stat(pid) {
                Ok((ppid, _)) if ppid > 0 && ppid != pid => {
                    out.push(ppid);
                    pid = ppid;
                }
                _ => break,
            }
        }
        out
    }
}

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;

    use av_behavior::ProcessKey;
    use windows_sys::Win32::Foundation::{
        CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessInformation, GetProcessTimes, IsProcessCritical, OpenProcess,
        PROCESS_NAME_WIN32, PROCESS_PROTECTION_LEVEL_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, PROTECTION_LEVEL_NONE, ProcessProtectionLevelInfo,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    use super::{Acted, OpenFailure, ProcessFacts, verified};

    /// The Windows directory (`GetSystemWindowsDirectoryW`), never an environment variable.
    pub(super) fn windows_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let len = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` has `len` writable UTF-16 units; the call returns the length written.
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), len) };
        let n = usize::try_from(n)
            .ok()
            .filter(|n| *n > 0 && *n < buf.len())?;
        let dir = PathBuf::from(String::from_utf16_lossy(buf.get(..n)?));
        dir.is_absolute().then_some(dir)
    }

    /// `ERROR_INVALID_PARAMETER`: what `OpenProcess` returns for a pid no process has.
    const ERROR_INVALID_PARAMETER: i32 = 87;

    /// Exit code of a process terminated by the guard.
    const TERMINATED_EXIT_CODE: u32 = 1;

    #[link(name = "ntdll", kind = "raw-dylib")]
    unsafe extern "system" {
        fn NtSuspendProcess(process: HANDLE) -> i32;
        fn NtResumeProcess(process: HANDLE) -> i32;
    }

    pub(super) enum Action {
        Suspend,
        Resume,
        Terminate,
    }

    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle returned by a successful OpenProcess / snapshot call, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn creation_time(h: &Handle) -> Result<u64, String> {
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        // SAFETY: valid process handle with query rights; four out pointers to locals.
        let ok = unsafe { GetProcessTimes(h.0, &raw mut c, &raw mut e, &raw mut k, &raw mut u) };
        if ok == 0 {
            return Err(format!(
                "GetProcessTimes failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok((u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
    }

    /// Opens `key` with `rights` and checks, on that handle, the creation time and that the
    /// instance has not exited.
    fn open_checked(key: ProcessKey, rights: u32) -> Result<Handle, OpenFailure> {
        // SYNCHRONIZE: the exit is read from the process object's signalled state.
        // SAFETY: plain call; a null result is checked.
        let h = unsafe { OpenProcess(rights | PROCESS_SYNCHRONIZE, 0, key.pid) };
        if h.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER) {
                return Err(OpenFailure::Gone(format!(
                    "process {} has already exited (no such process)",
                    key.pid
                )));
            }
            return Err(OpenFailure::Refused(format!(
                "process {}: cannot open ({err}); not touched",
                key.pid
            )));
        }
        let h = Handle(h);
        let created = creation_time(&h).map_err(OpenFailure::Refused)?;
        if created != key.start_time {
            return Err(OpenFailure::Mismatch(format!(
                "process {} is a different instance (PID reused); not touched",
                key.pid
            )));
        }
        if let Some(code) = exit_code(&h) {
            return Err(OpenFailure::Gone(format!(
                "process {} has already exited (exit code {code:#x})",
                key.pid
            )));
        }
        Ok(h)
    }

    fn image(h: &Handle) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32_768];
        let mut len = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` has `len` writable UTF-16 units; the call updates `len`.
        let ok = unsafe {
            QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &raw mut len)
        };
        if ok == 0 {
            return None;
        }
        let n = usize::try_from(len).unwrap_or(0).min(buf.len());
        Some(PathBuf::from(String::from_utf16_lossy(
            buf.get(..n).unwrap_or_default(),
        )))
    }

    pub(super) fn inspect(key: ProcessKey) -> Result<ProcessFacts, String> {
        let h = match open_checked(
            key,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE,
        ) {
            Ok(h) => h,
            // Gone or another instance: not running. Any other failure to open with the
            // needed rights: never touch it.
            Err(f) => return f.inspect_result(),
        };
        let image = image(&h);
        let mut critical = 0;
        // SAFETY: valid handle with query rights; out pointer to a local BOOL.
        let ok = unsafe { IsProcessCritical(h.0, &raw mut critical) };
        if ok == 0 {
            return Ok(verified(
                image,
                Some("criticality could not be determined".to_owned()),
            ));
        }
        if critical != 0 {
            return Ok(verified(image, Some("system-critical process".to_owned())));
        }
        let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION { ProtectionLevel: 0 };
        let size =
            u32::try_from(std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>()).unwrap_or(0);
        // SAFETY: valid handle; `info` is a properly sized and aligned out buffer.
        let ok = unsafe {
            GetProcessInformation(
                h.0,
                ProcessProtectionLevelInfo,
                (&raw mut info).cast(),
                size,
            )
        };
        if ok == 0 {
            return Ok(verified(
                image,
                Some("protection level could not be determined".to_owned()),
            ));
        }
        if info.ProtectionLevel != PROTECTION_LEVEL_NONE {
            return Ok(verified(
                image,
                Some(format!(
                    "protected process (level {:#x})",
                    info.ProtectionLevel
                )),
            ));
        }
        Ok(verified(image, None))
    }

    /// `STATUS_PROCESS_IS_TERMINATING`.
    const STATUS_PROCESS_IS_TERMINATING: i32 = 0xC000_010A_u32 as i32;

    /// The exit code of the process behind `h` once it has exited (the process object is
    /// signalled), or `None` while it runs. Needs `SYNCHRONIZE` on the handle. The signalled
    /// state decides, not the code: a live process may exit with 259 (`STILL_ACTIVE`).
    fn exit_code(h: &Handle) -> Option<u32> {
        // SAFETY: valid handle opened with SYNCHRONIZE; a zero timeout never blocks.
        if unsafe { WaitForSingleObject(h.0, 0) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: valid handle with (at least limited) query rights; out pointer to a local.
        let ok = unsafe { GetExitCodeProcess(h.0, &raw mut code) };
        Some(if ok != 0 { code } else { 0 })
    }

    pub(super) fn act(key: ProcessKey, action: Action) -> Result<Acted, String> {
        let rights = match action {
            Action::Suspend | Action::Resume => PROCESS_SUSPEND_RESUME,
            Action::Terminate => PROCESS_TERMINATE,
        } | PROCESS_QUERY_LIMITED_INFORMATION;
        let stopping = !matches!(action, Action::Resume);
        let h = match open_checked(key, rights) {
            Ok(h) => h,
            Err(f) => return f.act_result(stopping),
        };
        let gone = |why: String| {
            OpenFailure::Gone(format!("process {}: {why}", key.pid)).act_result(stopping)
        };
        match action {
            Action::Suspend | Action::Resume => {
                // SAFETY: valid handle with PROCESS_SUSPEND_RESUME, checked against the key.
                let status = unsafe {
                    match action {
                        Action::Suspend => NtSuspendProcess(h.0),
                        _ => NtResumeProcess(h.0),
                    }
                };
                if status == STATUS_PROCESS_IS_TERMINATING {
                    return gone("already terminating".to_owned());
                }
                if status < 0 {
                    return Err(format!("process {}: NTSTATUS {status:#x}", key.pid));
                }
            }
            Action::Terminate => {
                // SAFETY: valid handle with PROCESS_TERMINATE, checked against the key.
                let ok = unsafe { TerminateProcess(h.0, TERMINATED_EXIT_CODE) };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    // A process that exits while we terminate it refuses with access denied.
                    if let Some(code) = exit_code(&h) {
                        return gone(format!("exited meanwhile (exit code {code:#x})"));
                    }
                    return Err(format!(
                        "process {}: TerminateProcess failed: {err}",
                        key.pid
                    ));
                }
            }
        }
        Ok(Acted::Done)
    }

    pub(super) fn key_of(pid: u32) -> Result<ProcessKey, String> {
        // SAFETY: plain call; a null result is checked.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return Err(format!("process {pid}: cannot open"));
        }
        let h = Handle(h);
        Ok(ProcessKey {
            pid,
            start_time: creation_time(&h)?,
        })
    }

    pub(super) fn ancestors_of_self() -> Vec<u32> {
        // SAFETY: plain call; INVALID_HANDLE_VALUE is checked.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let snap = Handle(snap);
        let mut parents = std::collections::HashMap::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
            ..PROCESSENTRY32W::default()
        };
        // SAFETY: valid snapshot handle; `entry` has dwSize set.
        let mut ok = unsafe { Process32FirstW(snap.0, &raw mut entry) };
        while ok != 0 {
            parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            // SAFETY: as above.
            ok = unsafe { Process32NextW(snap.0, &raw mut entry) };
        }
        let mut out = Vec::new();
        let mut pid = std::process::id();
        while let Some(&ppid) = parents.get(&pid) {
            if ppid == 0 || ppid == pid || out.contains(&ppid) || out.len() >= 64 {
                break;
            }
            out.push(ppid);
            pid = ppid;
        }
        out
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use av_behavior::ProcessKey;

    use super::ProcessFacts;

    pub(super) enum Action {
        Suspend,
        Resume,
        Terminate,
    }

    pub(super) fn inspect(_key: ProcessKey) -> Result<ProcessFacts, String> {
        Err("process response is supported on Windows and Linux only".to_owned())
    }
    pub(super) fn windows_dir() -> Option<std::path::PathBuf> {
        None
    }
    pub(super) fn act(_key: ProcessKey, _a: Action) -> Result<super::Acted, String> {
        Err("process response is supported on Windows and Linux only".to_owned())
    }
    pub(super) fn key_of(_pid: u32) -> Result<ProcessKey, String> {
        Err("unsupported platform".to_owned())
    }
    pub(super) fn ancestors_of_self() -> Vec<u32> {
        Vec::new()
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;

    /// Name protection is a separate reason the guard may ignore (for the convicted tree);
    /// operating-system protection always counts.
    #[test]
    fn name_protection_is_optional_os_protection_is_not() {
        let named = ProcessFacts {
            image: None,
            protected: None,
            name_protected: Some("session-critical system process svchost.exe".to_owned()),
            observable: true,
        };
        assert!(named.protection(true).is_some());
        assert!(
            named.protection(false).is_none(),
            "a tree process is never shielded by its name"
        );
        let critical = ProcessFacts {
            protected: Some("system-critical process".to_owned()),
            ..named
        };
        assert!(critical.protection(false).is_some());
    }

    /// A protected name counts only for an image at its exact path: a copy named
    /// `svchost.exe` in a user-writable folder below the Windows directory, a look-alike folder
    /// or any other folder is not protected.
    #[test]
    fn names_protect_only_exact_system_images() {
        let p = |s: &str| PathBuf::from(s);
        if cfg!(windows) {
            let paths = vec![p(r"C:\Windows\System32\svchost.exe")];
            assert!(name_protected(Some(&p(r"C:\Windows\System32\svchost.exe")), &paths).is_some());
            assert!(name_protected(Some(&p(r"c:\windows\system32\SVCHOST.EXE")), &paths).is_some());
            for other in [
                r"C:\Windows\Temp\svchost.exe",
                r"C:\Windows\Tasks\svchost.exe",
                r"C:\Windows\System32\spool\drivers\color\svchost.exe",
                r"C:\WindowsX\System32\svchost.exe",
                r"C:\Users\a\AppData\Local\Temp\svchost.exe",
            ] {
                assert!(name_protected(Some(&p(other)), &paths).is_none(), "{other}");
            }
            assert!(name_protected(None, &paths).is_none());
            let images = protected_images();
            assert_eq!(images.len(), NEVER_STOP_WINDOWS.len());
            assert!(images.iter().all(|i| i.is_absolute()));
        } else {
            let paths = vec![p("/usr/lib/systemd/systemd")];
            assert!(name_protected(Some(&p("/usr/lib/systemd/systemd")), &paths).is_some());
            for other in [
                "/tmp/systemd",
                "/usr/lib/systemd/x/systemd",
                "/usr/lib/systemdX/systemd",
            ] {
                assert!(name_protected(Some(&p(other)), &paths).is_none(), "{other}");
            }
            assert!(name_protected(None, &paths).is_none());
            assert_eq!(protected_images().len(), NEVER_STOP_LINUX.len());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn suspend_resume_terminate_a_child_and_refuse_wrong_instances() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = key_of(child.id()).unwrap();
        let facts = inspect(key, &ancestors_of_self()).unwrap();
        assert_eq!(facts.protected, None, "{facts:?}");
        assert!(facts.image.is_some());
        assert_eq!(suspend(key).unwrap(), Acted::Done);
        let state = |pid: u32| {
            let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
            s.rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .next()
                .unwrap()
                .to_owned()
        };
        // Signals are delivered asynchronously: wait (bounded) for the state change.
        let wait_for = |want_stopped: bool| {
            for _ in 0..200 {
                if (state(child.id()) == "T") == want_stopped {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            false
        };
        assert!(wait_for(true), "stopped");
        assert_eq!(resume(key).unwrap(), Acted::Done);
        assert!(wait_for(false), "running again");
        // A key with another start time is a different instance: refused.
        let wrong = ProcessKey {
            pid: key.pid,
            start_time: key.start_time + 1,
        };
        assert!(suspend(wrong).unwrap_err().contains("different instance"));
        assert!(inspect(wrong, &[]).is_err());
        assert_eq!(terminate(key).unwrap(), Acted::Done);
        let status = child.wait().unwrap();
        assert!(!status.success());
        // The reaped instance is gone: nothing left to stop, which is not a refusal.
        assert!(
            matches!(suspend(key), Ok(Acted::AlreadyGone(why)) if why.contains("exited")),
            "gone"
        );
        assert!(matches!(terminate(key), Ok(Acted::AlreadyGone(_))));
        assert!(resume(key).is_err(), "resuming a gone process is an error");
    }

    /// An instance that exited but was not reaped yet (zombie) is reported as gone, never as a
    /// failed stop, and inspection says it is not running.
    #[test]
    fn exited_processes_are_already_stopped_not_refused() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = key_of(child.id()).unwrap();
        child.kill().unwrap();
        // Wait (bounded) until the kernel shows the zombie, without reaping it.
        for _ in 0..200 {
            if inspect(key, &[]).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(matches!(suspend(key), Ok(Acted::AlreadyGone(_))));
        assert!(matches!(terminate(key), Ok(Acted::AlreadyGone(_))));
        assert!(inspect(key, &[]).unwrap_err().contains("exited"));
        child.wait().unwrap();
    }

    #[test]
    fn own_and_ancestor_processes_are_protected() {
        let me = key_of(std::process::id()).unwrap();
        let f = inspect(me, &[]).unwrap();
        assert!(f.protected.unwrap().contains("own process"));
        let anc = ancestors_of_self();
        assert!(!anc.is_empty());
        let parent = key_of(anc[0]).unwrap();
        assert!(inspect(parent, &anc).unwrap().protected.is_some());
        let sys = inspect(
            ProcessKey {
                pid: 4,
                start_time: 1,
            },
            &[],
        )
        .unwrap();
        assert!(sys.protected.is_some());
        let unknown = inspect(
            ProcessKey {
                pid: 12345,
                start_time: 0,
            },
            &[],
        )
        .unwrap();
        assert!(unknown.protected.unwrap().contains("unknown"));
    }
}

#[cfg(all(test, windows))]
mod win_tests {
    use super::*;

    /// Exited instances (not elevated: the test's own child, kept alive as an object by the
    /// `Child` handle): suspend and terminate report `AlreadyGone`, inspect says "exited",
    /// resume is an error; a running child is suspended, resumed and terminated, and another
    /// creation time is refused.
    #[test]
    fn exited_and_running_children() {
        let ping = || {
            std::process::Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut running = ping();
        let key = key_of(running.id()).unwrap();
        assert_eq!(inspect(key, &[]).unwrap().protected, None);
        let wrong = ProcessKey {
            pid: key.pid,
            start_time: key.start_time + 1,
        };
        assert!(suspend(wrong).unwrap_err().contains("different instance"));
        assert!(inspect(wrong, &[]).is_err());
        assert_eq!(suspend(key).unwrap(), Acted::Done);
        assert_eq!(resume(key).unwrap(), Acted::Done);
        assert_eq!(terminate(key).unwrap(), Acted::Done);
        let status = running.wait().unwrap();
        assert!(!status.success());

        let mut exited = ping();
        let key = key_of(exited.id()).unwrap();
        exited.kill().unwrap();
        exited.wait().unwrap();
        // `exited` still holds its handle: the process object exists, the instance has exited.
        assert!(matches!(suspend(key), Ok(Acted::AlreadyGone(why)) if why.contains("exited")));
        assert!(matches!(terminate(key), Ok(Acted::AlreadyGone(_))));
        assert!(inspect(key, &[]).unwrap_err().contains("exited"));
        assert!(resume(key).is_err(), "nothing to resume");
        drop(exited);
        // With the last handle gone the pid names no process (or, if reused already, another
        // instance): never a stop of something else.
        match suspend(key) {
            Ok(Acted::AlreadyGone(_)) => {}
            Err(e) => assert!(e.contains("different instance"), "{e}"),
            other => panic!("{other:?}"),
        }
    }
}
