// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Opt-in process response: inspect, suspend, resume, terminate (Phase 8 WP C, P-VK-9, P-6,
//! D-145).
//!
//! Every action opens the process **first** and then checks, on that handle, that its creation
//! time equals the one in the [`ProcessKey`] the verdict was made for: the handle pins the
//! process object, so a reused PID can never be hit. A process is never touched when
//!
//! * its creation time is unknown (`0`) or differs;
//! * it is the System / idle process, a session-critical system process (by image name),
//!   system-critical (`IsProcessCritical`) **with a system image**, or protected / PPL
//!   (`ProcessProtectionLevelInfo`);
//! * it is our own process or one of our ancestors (the shell, terminal or service host running
//!   the guard).
//!
//! Protection is only what the operating system itself vouches for (D-224). Two things a
//! process can arrange for itself are **not** protection:
//!
//! * **refusing the stop rights** (any process can deny `PROCESS_SUSPEND_RESUME` /
//!   `PROCESS_TERMINATE` in its own DACL): [`ProcessFacts::stop_refused`] — the guard reports
//!   it as an alarm. [`enable_debug_privilege`] lets an elevated guard open such a process
//!   anyway;
//! * **marking itself critical** (`RtlSetProcessIsCritical`, an elevated process): a critical
//!   process whose image is not one of the system images is suspended, never terminated
//!   ([`ProcessFacts::suspend_only`]; terminating a critical process stops the machine).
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

/// The system programs that start the session-critical ones (file names under
/// `<Windows directory>\System32`): a process is shielded by its image name only when its live
/// parent is one of these at its exact path ([`started_by_system`], D-225) — and, of these,
/// the one that starts *that* program ([`LEGITIMATE_PARENTS_WINDOWS`], D-239).
pub const SYSTEM_PARENTS_WINDOWS: &[&str] =
    &["smss.exe", "wininit.exe", "winlogon.exe", "services.exe"];

/// Which system program starts each program of [`NEVER_STOP_WINDOWS`] (D-239). Name
/// protection asks for exactly this parent: `winlogon.exe` is not a protected process, so an
/// elevated attacker can name it as the (spoofed) parent of a new process — that must not make
/// a `svchost.exe`, which only `services.exe` starts, untouchable. The session manager's own
/// children usually have no live parent (the `smss.exe` instance that starts a session exits)
/// and the first `smss.exe` is started by the kernel: those are shielded by the
/// critical-process and protected-process checks, as before.
pub const LEGITIMATE_PARENTS_WINDOWS: &[(&str, &[&str])] = &[
    ("smss.exe", &["smss.exe"]),
    ("csrss.exe", &["smss.exe"]),
    ("wininit.exe", &["smss.exe"]),
    ("winlogon.exe", &["smss.exe"]),
    ("services.exe", &["wininit.exe"]),
    ("lsass.exe", &["wininit.exe"]),
    ("lsaiso.exe", &["wininit.exe"]),
    ("svchost.exe", &["services.exe"]),
    // Session 0 and the user sessions.
    ("fontdrvhost.exe", &["wininit.exe", "winlogon.exe"]),
    ("dwm.exe", &["winlogon.exe"]),
];

/// The file names of the programs that legitimately start the name-protected Windows program
/// `name` (compared without regard to case); empty for any other name.
#[must_use]
pub fn legitimate_parents_windows(name: &str) -> &'static [&'static str] {
    LEGITIMATE_PARENTS_WINDOWS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map_or(&[], |(_, parents)| parents)
}

/// What [`inspect`] learned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessFacts {
    /// Full image path as the operating system reports it for the live process.
    pub image: Option<PathBuf>,
    /// Why the process must not be touched, if so (operating-system checks: critical with a
    /// system image, protected / PPL, could not be checked; the guard's own process and its
    /// ancestors; PID 0/4; an unknown creation time).
    pub protected: Option<String>,
    /// The operating system refused the rights needed to stop the process, and nothing says
    /// it is protected: **not** protection (a process can deny these rights itself). The
    /// guard cannot stop it and raises an alarm.
    pub stop_refused: Option<String>,
    /// The process is marked critical but its image is not a system image: it may be
    /// suspended, never terminated.
    pub suspend_only: Option<String>,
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

/// The exact paths of the programs whose children may be shielded by their image name
/// ([`SYSTEM_PARENTS_WINDOWS`]; the init system on Linux); empty when the Windows directory
/// cannot be determined.
#[must_use]
pub fn system_parent_images() -> Vec<PathBuf> {
    if cfg!(windows) {
        imp::windows_dir().map_or_else(Vec::new, |w| {
            SYSTEM_PARENTS_WINDOWS
                .iter()
                .map(|n| w.join("System32").join(n))
                .collect()
        })
    } else {
        NEVER_STOP_LINUX.iter().map(PathBuf::from).collect()
    }
}

/// The exact paths of the programs that legitimately start the name-protected program
/// `image` (D-239): on Windows the parents [`LEGITIMATE_PARENTS_WINDOWS`] names for it, on
/// Linux the init system. Empty when `image` is not a name-protected program at its exact
/// path ([`protected_images`]) or the Windows directory cannot be determined.
#[must_use]
pub fn system_parent_images_for(image: &std::path::Path) -> Vec<PathBuf> {
    if !is_one_of(image, &protected_images()) {
        return Vec::new();
    }
    if cfg!(windows) {
        let name = image
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        imp::windows_dir().map_or_else(Vec::new, |w| {
            legitimate_parents_windows(&name)
                .iter()
                .map(|n| w.join("System32").join(n))
                .collect()
        })
    } else {
        system_parent_images()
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
        stop_refused: None,
        suspend_only: None,
        name_protected: None,
        observable: true,
    }
}

fn unobservable(reason: &str) -> ProcessFacts {
    ProcessFacts {
        image: None,
        protected: Some(reason.to_owned()),
        stop_refused: None,
        suspend_only: None,
        name_protected: None,
        observable: false,
    }
}

/// What the operating system reported about a verified running instance.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
struct OsFacts {
    image: Option<PathBuf>,
    /// `IsProcessCritical`; `None` when it could not be determined.
    critical: Option<bool>,
    /// The protection level when the process is protected (PPL); `Err` when it could not be
    /// determined.
    protection_level: Result<Option<u32>, ()>,
    /// The stop rights were refused (the facts were read through a query-only handle).
    refused: Option<String>,
}

/// Turns the operating system's answers into [`ProcessFacts`] (D-224): only a protected
/// (PPL) process and a critical process with a system image (or none at all) are protected;
/// a critical process with any other image is suspend-only; refused stop rights on a process
/// that is not protected are reported as refused, never as protection.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn classify(os: OsFacts, system_images: &[PathBuf]) -> ProcessFacts {
    let mut facts = verified(os.image, None);
    match (os.protection_level, os.critical) {
        (Ok(Some(level)), _) => {
            facts.protected = Some(format!("protected process (level {level:#x})"));
        }
        (Err(()), _) => {
            facts.protected = Some("protection level could not be determined".to_owned());
        }
        (Ok(None), None) => {
            facts.protected = Some("criticality could not be determined".to_owned());
        }
        (Ok(None), Some(true)) => match &facts.image {
            None => {
                facts.protected = Some("system-critical process without an image".to_owned());
            }
            Some(image) if is_one_of(image, system_images) => {
                facts.protected = Some("system-critical process".to_owned());
            }
            Some(image) => {
                facts.suspend_only = Some(format!(
                    "marked critical, but {} is not a system image: suspended, never terminated",
                    image.display()
                ));
            }
        },
        (Ok(None), Some(false)) => {}
    }
    if facts.protected.is_none() {
        facts.stop_refused = os.refused;
    }
    facts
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
    // (The checks below need no handle; everything else is read from the opened instance.)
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

/// The Windows directory from `GetSystemWindowsDirectoryW` (never an environment variable);
/// `None` on other platforms or when it cannot be determined.
#[must_use]
pub fn windows_dir() -> Option<PathBuf> {
    imp::windows_dir()
}

/// Enables `SeDebugPrivilege` in the guard's own token (Windows; an elevated administrator
/// holds it disabled), so that a process which denies the stop rights in its own DACL can
/// still be opened (D-224). A no-op on other platforms.
///
/// # Errors
/// A message when the token does not hold the privilege (not elevated) or it cannot be
/// enabled; the guard then reports refused stops as alarms.
pub fn enable_debug_privilege() -> Result<(), String> {
    imp::enable_debug_privilege()
}

/// The live parent of a process, read from the operating system at the time of the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentFacts {
    /// The parent instance (PID and creation time).
    pub key: ProcessKey,
    /// Its image.
    pub image: Option<PathBuf>,
}

/// The parent of the running instance `key` as the operating system reports it now: `None`
/// when `key` is not running, its parent has exited, or the process with the parent's PID was
/// created after `key` (the PID was reused: not the parent).
#[must_use]
pub fn live_parent(key: ProcessKey) -> Option<ParentFacts> {
    let (pid, start, image) = imp::parent_of(key)?;
    // A parent exists before its child.
    (pid != 0 && pid != key.pid && start != 0 && start <= key.start_time).then_some(ParentFacts {
        key: ProcessKey {
            pid,
            start_time: start,
        },
        image,
    })
}

/// Whether a process started by `parent` may be shielded by its image name (D-225): the
/// parent is running and is one of `system_parents` ([`system_parent_images`]) at its exact
/// path (a real service host is started by `services.exe`, `services.exe` by `wininit.exe`,
/// the desktop window manager by `winlogon.exe`; on Linux by the init system). Decided from
/// operating-system facts at the time of the response — what the guard's process tree knows
/// or has forgotten never grants protection.
#[must_use]
pub fn started_by_system(parent: Option<&ParentFacts>, system_parents: &[PathBuf]) -> bool {
    parent
        .and_then(|p| p.image.as_ref())
        .is_some_and(|image| is_one_of(image, system_parents))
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
            // Refused at the open: nothing about it can be read, so nothing says it is
            // protected (D-224). It becomes "no such process" once it exits.
            Self::Refused(e) => Ok(ProcessFacts {
                image: None,
                protected: None,
                stop_refused: Some(e),
                suspend_only: None,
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

    pub(super) fn enable_debug_privilege() -> Result<(), String> {
        Ok(())
    }

    /// `(pid, start time, image)` of the parent of the running instance `key`.
    pub(super) fn parent_of(key: ProcessKey) -> Option<(u32, u64, Option<std::path::PathBuf>)> {
        let _fd = open_checked(key).ok()?;
        let (ppid, _) = stat(key.pid).ok()?;
        let (_, start) = stat(ppid).ok()?;
        let image = std::fs::read_link(format!("/proc/{ppid}/exe")).ok();
        // The parent must still be the same instance after its image was read.
        (stat(ppid).ok()?.1 == start).then_some((ppid, start, image))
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

    use super::{Acted, OpenFailure, OsFacts, ProcessFacts, classify};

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

    pub(super) fn enable_debug_privilege() -> Result<(), String> {
        crate::recovery::privilege::enable("SeDebugPrivilege").map_err(|e| e.to_string())
    }

    /// `(pid, creation time, image)` of the parent of the running instance `key`: the parent
    /// PID from a process snapshot, checked on a handle of `key` (same instance, running) and
    /// read from a handle of the parent.
    pub(super) fn parent_of(key: ProcessKey) -> Option<(u32, u64, Option<PathBuf>)> {
        let _child = open_checked(key, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        let ppid = *parent_pids().get(&key.pid)?;
        // SAFETY: plain call; a null result is checked.
        let h = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                ppid,
            )
        };
        if h.is_null() {
            return None;
        }
        let h = Handle(h);
        let created = creation_time(&h).ok()?;
        // An exited parent whose object is kept alive by a handle is not a live parent.
        if exit_code(&h).is_some() {
            return None;
        }
        Some((ppid, created, image(&h)))
    }

    /// PID → parent PID of every process in a snapshot (empty when it cannot be taken).
    fn parent_pids() -> std::collections::HashMap<u32, u32> {
        let mut parents = std::collections::HashMap::new();
        // SAFETY: plain call; INVALID_HANDLE_VALUE is checked.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return parents;
        }
        let snap = Handle(snap);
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
        parents
    }

    pub(super) fn inspect(key: ProcessKey) -> Result<ProcessFacts, String> {
        let (h, refused) = match open_checked(
            key,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE,
        ) {
            Ok(h) => (h, None),
            // The stop rights were refused. That alone says nothing: any process can deny
            // them in its own DACL. Read the facts through a query-only handle (which the
            // system grants also for protected processes) and let them decide.
            Err(OpenFailure::Refused(why)) => {
                match open_checked(key, PROCESS_QUERY_LIMITED_INFORMATION) {
                    Ok(h) => (h, Some(why)),
                    Err(OpenFailure::Refused(_)) => {
                        return OpenFailure::Refused(why).inspect_result();
                    }
                    Err(f) => return f.inspect_result(),
                }
            }
            // Gone or another instance: not running.
            Err(f) => return f.inspect_result(),
        };
        let image = image(&h);
        let mut critical = 0;
        // SAFETY: valid handle with query rights; out pointer to a local BOOL.
        let ok = unsafe { IsProcessCritical(h.0, &raw mut critical) };
        let critical = (ok != 0).then_some(critical != 0);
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
        let protection_level = if ok == 0 {
            Err(())
        } else {
            Ok((info.ProtectionLevel != PROTECTION_LEVEL_NONE).then_some(info.ProtectionLevel))
        };
        Ok(classify(
            OsFacts {
                image,
                critical,
                protection_level,
                refused,
            },
            &super::protected_images(),
        ))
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
        let parents = parent_pids();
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
    pub(super) fn enable_debug_privilege() -> Result<(), String> {
        Ok(())
    }
    pub(super) fn parent_of(_key: ProcessKey) -> Option<(u32, u64, Option<std::path::PathBuf>)> {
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
            stop_refused: None,
            suspend_only: None,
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

    fn os(image: Option<&str>, critical: Option<bool>, level: Result<Option<u32>, ()>) -> OsFacts {
        OsFacts {
            image: image.map(PathBuf::from),
            critical,
            protection_level: level,
            refused: None,
        }
    }

    /// D-224: refused stop rights are never protection. Only a protected (PPL) process and a
    /// critical process with a system image (or without any) are protected; a process that
    /// marked itself critical is suspend-only.
    #[test]
    fn refused_rights_and_self_made_criticality_are_not_protection() {
        let system = if cfg!(windows) {
            r"C:\Windows\System32\svchost.exe"
        } else {
            "/usr/lib/systemd/systemd"
        };
        let user = if cfg!(windows) {
            r"C:\Users\a\AppData\Local\Temp\x.exe"
        } else {
            "/tmp/x"
        };
        let images = vec![PathBuf::from(system)];
        let denied = || Some("cannot open (access denied); not touched".to_owned());

        // Total refusal at the open: nothing says "protected".
        let f = OpenFailure::Refused("cannot open".to_owned())
            .inspect_result()
            .unwrap();
        assert_eq!(f.protected, None, "a refused open is not protection");
        assert!(f.stop_refused.is_some() && f.observable);
        assert!(f.protection(true).is_none());

        // Stop rights refused, facts readable: an ordinary process is "refused", not protected.
        let f = classify(
            OsFacts {
                refused: denied(),
                ..os(Some(user), Some(false), Ok(None))
            },
            &images,
        );
        assert_eq!(f.protected, None);
        assert!(f.stop_refused.is_some());
        // ... a protected (PPL) or genuinely critical one stays protected, without the alarm.
        for genuine in [
            os(Some(user), Some(false), Ok(Some(0x31))),
            os(Some(system), Some(true), Ok(None)),
            os(None, Some(true), Ok(None)),
        ] {
            let f = classify(
                OsFacts {
                    refused: denied(),
                    ..genuine
                },
                &images,
            );
            assert!(f.protected.is_some(), "{f:?}");
            assert_eq!(f.stop_refused, None, "{f:?}");
            assert_eq!(f.suspend_only, None, "{f:?}");
        }

        // Critical with an image that is not a system image: suspended, never terminated.
        let f = classify(os(Some(user), Some(true), Ok(None)), &images);
        assert_eq!(f.protected, None, "self-made criticality is not protection");
        assert!(f.suspend_only.is_some());
        // Critical with a system image, or facts that could not be read: untouched as before.
        assert!(
            classify(os(Some(system), Some(true), Ok(None)), &images)
                .protected
                .is_some()
        );
        assert!(
            classify(os(Some(user), None, Ok(None)), &images)
                .protected
                .is_some()
        );
        assert!(
            classify(os(Some(user), Some(false), Err(())), &images)
                .protected
                .is_some()
        );
        // An ordinary process: nothing.
        let f = classify(os(Some(user), Some(false), Ok(None)), &images);
        assert_eq!(
            (f.protected, f.stop_refused, f.suspend_only),
            (None, None, None)
        );
    }

    /// D-225: name protection needs a live parent that is a system parent at its exact path.
    #[test]
    fn name_protection_needs_a_live_system_parent() {
        let (parent_image, other) = if cfg!(windows) {
            (
                r"C:\Windows\System32\services.exe",
                r"C:\Users\a\launcher.exe",
            )
        } else {
            ("/usr/lib/systemd/systemd", "/tmp/launcher")
        };
        let parents = vec![PathBuf::from(parent_image)];
        let parent = |image: Option<&str>| ParentFacts {
            key: ProcessKey {
                pid: 700,
                start_time: 5,
            },
            image: image.map(PathBuf::from),
        };
        assert!(started_by_system(
            Some(&parent(Some(parent_image))),
            &parents
        ));
        assert!(
            !started_by_system(None, &parents),
            "no live parent (launcher exited, or never known): no name protection"
        );
        assert!(!started_by_system(Some(&parent(Some(other))), &parents));
        assert!(!started_by_system(Some(&parent(None)), &parents));
        assert!(!started_by_system(Some(&parent(Some(parent_image))), &[]));
        if cfg!(windows) {
            assert_eq!(system_parent_images().len(), SYSTEM_PARENTS_WINDOWS.len());
            // A service host is not a parent that grants name protection.
            assert!(
                !system_parent_images()
                    .iter()
                    .any(|p| p.ends_with("svchost.exe"))
            );
        }
    }

    /// D-239: every name-protected program has its own legitimate parent, all of them system
    /// parents; `winlogon.exe` (not a protected process, so usable as a spoofed parent) vouches
    /// only for the programs it really starts, never for a service host.
    #[test]
    fn each_protected_name_has_its_own_parent() {
        for name in NEVER_STOP_WINDOWS {
            let parents = legitimate_parents_windows(name);
            assert!(!parents.is_empty(), "{name} has no parent row");
            for p in parents {
                assert!(SYSTEM_PARENTS_WINDOWS.contains(p), "{name}: {p}");
            }
        }
        assert_eq!(LEGITIMATE_PARENTS_WINDOWS.len(), NEVER_STOP_WINDOWS.len());
        assert_eq!(legitimate_parents_windows("svchost.exe"), ["services.exe"]);
        assert_eq!(legitimate_parents_windows("SvcHost.EXE"), ["services.exe"]);
        assert_eq!(legitimate_parents_windows("lsass.exe"), ["wininit.exe"]);
        assert_eq!(legitimate_parents_windows("dwm.exe"), ["winlogon.exe"]);
        for (name, parents) in LEGITIMATE_PARENTS_WINDOWS {
            let by_winlogon = parents.contains(&"winlogon.exe");
            assert_eq!(
                by_winlogon,
                matches!(*name, "dwm.exe" | "fontdrvhost.exe"),
                "{name}"
            );
        }
        assert!(legitimate_parents_windows("notepad.exe").is_empty());
        // The paths: only for a protected image at its exact path.
        let protected = protected_images();
        assert!(system_parent_images_for(std::path::Path::new("/tmp/svchost.exe")).is_empty());
        if cfg!(windows) {
            let svchost = protected
                .iter()
                .find(|p| p.ends_with("svchost.exe"))
                .unwrap();
            let parents = system_parent_images_for(svchost);
            assert_eq!(parents.len(), 1);
            assert!(parents[0].ends_with("services.exe"));
            assert_eq!(parents[0].parent(), svchost.parent());
            let copy = svchost.parent().unwrap().join("Tasks").join("svchost.exe");
            assert!(system_parent_images_for(&copy).is_empty());
        } else {
            assert_eq!(
                system_parent_images_for(&protected[0]),
                system_parent_images()
            );
        }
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

    /// The live parent comes from the operating system: a child of this test process has it
    /// as its parent (not a system parent → no name protection); a wrong instance or an
    /// exited process has none.
    #[test]
    fn live_parent_is_read_from_the_operating_system() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let key = key_of(child.id()).unwrap();
        let parent = live_parent(key).expect("the test process is the live parent");
        assert_eq!(parent.key, key_of(std::process::id()).unwrap());
        assert_eq!(parent.image, std::env::current_exe().ok());
        assert!(!started_by_system(Some(&parent), &system_parent_images()));
        let wrong = ProcessKey {
            pid: key.pid,
            start_time: key.start_time + 1,
        };
        assert_eq!(live_parent(wrong), None, "another instance");
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            live_parent(key),
            None,
            "an exited process has no live parent"
        );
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
        // Its live parent is this test process: not a system parent.
        let parent = live_parent(key).expect("live parent");
        assert_eq!(parent.key.pid, std::process::id());
        assert!(!started_by_system(Some(&parent), &system_parent_images()));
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

    /// A process that denies the stop rights in its own DACL (D-224): inspection reports
    /// "stop refused" (never "protected"); once `SeDebugPrivilege` is enabled (an elevated
    /// run, as on the CI runner) the same process is opened and stopped anyway.
    #[test]
    fn a_process_that_denies_the_stop_rights_is_not_protected() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SetKernelObjectSecurity,
        };

        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let key = key_of(child.id()).unwrap();
        // Deny PROCESS_TERMINATE (0x1) and PROCESS_SUSPEND_RESUME (0x800) to everyone, allow
        // the rest: what a process can do to itself.
        let sddl: Vec<u16> = "D:(D;;0x0801;;;WD)(A;;GA;;;WD)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: the child's handle is open with full access (we created the process) and
        // `sd` is the valid descriptor from the call above.
        let ok = unsafe {
            SetKernelObjectSecurity(child.as_raw_handle(), DACL_SECURITY_INFORMATION, sd)
        };
        let set_error = std::io::Error::last_os_error();
        // SAFETY: `sd` was allocated by the conversion and is freed once.
        unsafe { LocalFree(sd.cast()) };
        assert_ne!(ok, 0, "{set_error}");

        let before = inspect(key, &[]).unwrap();
        assert_eq!(
            before.protected, None,
            "a DACL is not protection: {before:?}"
        );
        // Another test of this process may have enabled the privilege already; without it
        // the stop rights are refused.
        if let Some(why) = &before.stop_refused {
            assert!(!why.is_empty());
            assert!(suspend(key).is_err(), "refused without the privilege");
        }
        match enable_debug_privilege() {
            Ok(()) => {
                let after = inspect(key, &[]).unwrap();
                assert_eq!(
                    (after.protected.clone(), after.stop_refused.clone()),
                    (None, None),
                    "with SeDebugPrivilege the DACL does not hold: {after:?}"
                );
                assert_eq!(suspend(key).unwrap(), Acted::Done);
                assert_eq!(terminate(key).unwrap(), Acted::Done);
            }
            // Not elevated: the refusal stays, reported as refused.
            Err(_) => {
                assert!(inspect(key, &[]).unwrap().stop_refused.is_some());
                // The handle we hold from the creation still has full access.
                child.kill().unwrap();
            }
        }
        let _ = child.wait();
    }
}
