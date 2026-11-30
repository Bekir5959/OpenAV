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

/// Image names of session-critical system processes that are never stopped.
pub const NEVER_STOP: &[&str] = &[
    "system",
    "registry",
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
    "memcompression",
    "secure system",
    "msmpeng.exe",
    "init",
    "systemd",
];

/// What [`inspect`] learned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessFacts {
    /// Full image path as the operating system reports it for the live process.
    pub image: Option<PathBuf>,
    /// Why the process must not be touched, if so.
    pub protected: Option<String>,
}

/// Image basename, lower case.
fn basename(p: &std::path::Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn name_protected(image: Option<&PathBuf>) -> Option<String> {
    let name = basename(image?);
    NEVER_STOP
        .contains(&name.as_str())
        .then(|| format!("session-critical system process {name}"))
}

/// Inspects `key` without changing it. `Err` means the process is gone or the key does not
/// match a live process (never acted on).
///
/// # Errors
/// A message when the process is gone, not accessible or a different instance.
pub fn inspect(key: ProcessKey, ancestors_of_self: &[u32]) -> Result<ProcessFacts, String> {
    if key.pid == 0 || key.pid == 4 {
        return Ok(ProcessFacts {
            image: None,
            protected: Some("System / idle process".to_owned()),
        });
    }
    if key.pid == std::process::id() || ancestors_of_self.contains(&key.pid) {
        return Ok(ProcessFacts {
            image: None,
            protected: Some("the guard's own process or one of its ancestors".to_owned()),
        });
    }
    if key.start_time == 0 {
        return Ok(ProcessFacts {
            image: None,
            protected: Some("creation time unknown: identity cannot be verified".to_owned()),
        });
    }
    let mut facts = imp::inspect(key)?;
    if facts.protected.is_none() {
        facts.protected = name_protected(facts.image.as_ref());
    }
    Ok(facts)
}

/// Suspends `key` (re-checked on the handle).
///
/// # Errors
/// A message; nothing was done.
pub fn suspend(key: ProcessKey) -> Result<(), String> {
    imp::act(key, imp::Action::Suspend)
}

/// Resumes `key`.
///
/// # Errors
/// A message; nothing was done.
pub fn resume(key: ProcessKey) -> Result<(), String> {
    imp::act(key, imp::Action::Resume)
}

/// Terminates `key`.
///
/// # Errors
/// A message; nothing was done.
pub fn terminate(key: ProcessKey) -> Result<(), String> {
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

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::OwnedFd;

    use av_behavior::ProcessKey;
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

    use super::ProcessFacts;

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

    fn open_checked(key: ProcessKey) -> Result<OwnedFd, String> {
        let raw = i32::try_from(key.pid).map_err(|_| "pid out of range".to_owned())?;
        let pid = Pid::from_raw(raw).ok_or_else(|| "invalid pid".to_owned())?;
        let fd = pidfd_open(pid, PidfdFlags::empty())
            .map_err(|e| format!("process {}: cannot open: {e}", key.pid))?;
        // The pidfd now pins this process instance; check that it is the one of the verdict.
        let (_, start) = stat(key.pid)?;
        if start != key.start_time {
            return Err(format!(
                "process {} is a different instance (PID reused); not touched",
                key.pid
            ));
        }
        Ok(fd)
    }

    pub(super) fn inspect(key: ProcessKey) -> Result<ProcessFacts, String> {
        let _fd = open_checked(key)?;
        let (ppid, _) = stat(key.pid)?;
        let image = std::fs::read_link(format!("/proc/{}/exe", key.pid)).ok();
        let protected = if key.pid == 1 || key.pid == 2 || ppid == 2 {
            Some("init or kernel thread".to_owned())
        } else {
            None
        };
        Ok(ProcessFacts { image, protected })
    }

    pub(super) fn act(key: ProcessKey, action: Action) -> Result<(), String> {
        let fd = open_checked(key)?;
        let sig = match action {
            Action::Suspend => Signal::STOP,
            Action::Resume => Signal::CONT,
            Action::Terminate => Signal::KILL,
        };
        pidfd_send_signal(&fd, sig).map_err(|e| format!("process {}: {e}", key.pid))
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
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessInformation, GetProcessTimes, IsProcessCritical, OpenProcess, PROCESS_NAME_WIN32,
        PROCESS_PROTECTION_LEVEL_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, PROTECTION_LEVEL_NONE,
        ProcessProtectionLevelInfo, QueryFullProcessImageNameW, TerminateProcess,
    };

    use super::ProcessFacts;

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

    fn open_checked(key: ProcessKey, rights: u32) -> Result<Handle, String> {
        // SAFETY: plain call; a null result is checked.
        let h = unsafe { OpenProcess(rights, 0, key.pid) };
        if h.is_null() {
            return Err(format!(
                "process {}: cannot open ({}); not touched",
                key.pid,
                std::io::Error::last_os_error()
            ));
        }
        let h = Handle(h);
        if creation_time(&h)? != key.start_time {
            return Err(format!(
                "process {} is a different instance (PID reused); not touched",
                key.pid
            ));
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
            Err(e) if e.contains("different instance") => return Err(e),
            Err(e) => {
                // Any failure to open with the needed rights: never touch it.
                return Ok(ProcessFacts {
                    image: None,
                    protected: Some(e),
                });
            }
        };
        let image = image(&h);
        let mut critical = 0;
        // SAFETY: valid handle with query rights; out pointer to a local BOOL.
        let ok = unsafe { IsProcessCritical(h.0, &raw mut critical) };
        if ok == 0 {
            return Ok(ProcessFacts {
                image,
                protected: Some("criticality could not be determined".to_owned()),
            });
        }
        if critical != 0 {
            return Ok(ProcessFacts {
                image,
                protected: Some("system-critical process".to_owned()),
            });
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
            return Ok(ProcessFacts {
                image,
                protected: Some("protection level could not be determined".to_owned()),
            });
        }
        if info.ProtectionLevel != PROTECTION_LEVEL_NONE {
            return Ok(ProcessFacts {
                image,
                protected: Some(format!(
                    "protected process (level {:#x})",
                    info.ProtectionLevel
                )),
            });
        }
        Ok(ProcessFacts {
            image,
            protected: None,
        })
    }

    pub(super) fn act(key: ProcessKey, action: Action) -> Result<(), String> {
        let rights = match action {
            Action::Suspend | Action::Resume => PROCESS_SUSPEND_RESUME,
            Action::Terminate => PROCESS_TERMINATE,
        } | PROCESS_QUERY_LIMITED_INFORMATION;
        let h = open_checked(key, rights)?;
        match action {
            Action::Suspend | Action::Resume => {
                // SAFETY: valid handle with PROCESS_SUSPEND_RESUME, checked against the key.
                let status = unsafe {
                    match action {
                        Action::Suspend => NtSuspendProcess(h.0),
                        _ => NtResumeProcess(h.0),
                    }
                };
                if status < 0 {
                    return Err(format!("process {}: NTSTATUS {status:#x}", key.pid));
                }
            }
            Action::Terminate => {
                // SAFETY: valid handle with PROCESS_TERMINATE, checked against the key.
                let ok = unsafe { TerminateProcess(h.0, TERMINATED_EXIT_CODE) };
                if ok == 0 {
                    return Err(format!(
                        "process {}: TerminateProcess failed: {}",
                        key.pid,
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }
        Ok(())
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
    pub(super) fn act(_key: ProcessKey, _a: Action) -> Result<(), String> {
        Err("process response is supported on Windows and Linux only".to_owned())
    }
    pub(super) fn key_of(_pid: u32) -> Result<ProcessKey, String> {
        Err("unsupported platform".to_owned())
    }
    pub(super) fn ancestors_of_self() -> Vec<u32> {
        Vec::new()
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
        suspend(key).unwrap();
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
        resume(key).unwrap();
        assert!(wait_for(false), "running again");
        // A key with another start time is a different instance: refused.
        let wrong = ProcessKey {
            pid: key.pid,
            start_time: key.start_time + 1,
        };
        assert!(suspend(wrong).unwrap_err().contains("different instance"));
        assert!(inspect(wrong, &[]).is_err());
        terminate(key).unwrap();
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert!(suspend(key).is_err(), "gone");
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
