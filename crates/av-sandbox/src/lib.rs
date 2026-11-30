// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Starts a worker program in a sandbox and hands back its pipes (Phase 9 WP D, D-169).
//!
//! **Windows** (the product): the program runs in an **AppContainer** (a per-profile SID, no
//! capabilities: no network, no access to user files, the registry or other processes beyond
//! what "ALL APPLICATION PACKAGES" may touch), inside a **job object** (killed when the job
//! handle closes, a memory limit, a process limit, UI restrictions, no breakaway), with an
//! **explicit handle list** (only its stdin/stdout pipes and the null device are inherited)
//! and process **mitigation policies** (heap terminate, bottom-up/high-entropy ASLR, strict
//! handle checks, no legacy extension points, no untrusted fonts, no remote or low-label image
//! loads, System32 first). The caller names the directories the AppContainer may read
//! (program, definitions) or write (its private temporary directory); they are granted to the
//! profile's SID with an inheritable ACE. Children of the worker (the RAR and emulator helper
//! programs the engine starts) inherit the AppContainer token and the job. Not used, with
//! reasons (D-169): arbitrary code guard (`yara-x` JITs its rule code), the Microsoft-only
//! image signature policy (our own helper programs are not Microsoft-signed), the Win32k
//! system-call filter (not verified with the helpers yet).
//!
//! **Elsewhere** (development and tests): a plain child process with a cleared environment.
//! This is **not** a security boundary; the product's parsing worker runs on Windows.

#[cfg(windows)]
mod windows;

/// Quotes one Windows command-line argument by the MSVC `argv` rules (the routine the
/// sandbox launcher uses; the service installer builds its SCM command line with it).
#[cfg(windows)]
pub use windows::quote as quote_windows_arg;

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::PathBuf;

/// What to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCommand {
    /// Absolute path of the program (never searched on `PATH`).
    pub program: PathBuf,
    /// Arguments.
    pub args: Vec<OsString>,
    /// The complete environment (nothing is inherited).
    pub env: Vec<(OsString, OsString)>,
    /// Working directory (must be readable by the sandbox).
    pub current_dir: PathBuf,
}

/// The sandbox's limits and grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// AppContainer profile name (`[A-Za-z0-9.-]`, ≤ 64 characters), e.g. `OpenAV.Worker`.
    pub profile: String,
    /// Job memory limit in bytes (all processes of the job together).
    pub memory_limit: u64,
    /// Most processes alive in the job at once (the worker plus its helpers).
    pub max_processes: u32,
    /// Directories (and everything below) the sandbox may read and execute.
    pub read_dirs: Vec<PathBuf>,
    /// Directories (and everything below) the sandbox may read, write and delete in.
    pub write_dirs: Vec<PathBuf>,
}

/// Kills, waits for and describes a started child.
pub trait Control: Send + fmt::Debug {
    /// The process id.
    fn pid(&self) -> u32;
    /// `Some(exit code)` once the child has ended, without blocking.
    fn try_wait(&mut self) -> Option<i64>;
    /// Terminates the child (and on Windows every process of its job). Idempotent.
    fn kill(&mut self);
    /// Waits for the child to end and returns its exit code (`None` when it cannot be read).
    fn wait(&mut self) -> Option<i64>;
}

/// A started child: its stdin, its stdout and its controller.
pub struct SandboxedChild {
    /// The child's standard input.
    pub stdin: Box<dyn Write + Send>,
    /// The child's standard output.
    pub stdout: Box<dyn Read + Send>,
    /// Controller.
    pub control: Box<dyn Control>,
}

impl fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

/// Whether [`spawn`] gives a real sandbox on this platform (Windows) or a plain child.
#[must_use]
pub const fn is_isolating() -> bool {
    cfg!(windows)
}

/// Starts `cmd` under `policy` with piped stdin/stdout and stderr on the null device.
///
/// # Errors
/// A relative program path, an invalid profile name, or any OS error while preparing the
/// sandbox or starting the process (nothing is left running on error).
pub fn spawn(cmd: &SandboxCommand, policy: &SandboxPolicy) -> io::Result<SandboxedChild> {
    if !cmd.program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program path is not absolute (never searched on PATH)",
        ));
    }
    let valid_profile = !policy.profile.is_empty()
        && policy.profile.len() <= 64
        && policy
            .profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if !valid_profile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid sandbox profile name",
        ));
    }
    imp_spawn(cmd, policy)
}

#[cfg(windows)]
fn imp_spawn(cmd: &SandboxCommand, policy: &SandboxPolicy) -> io::Result<SandboxedChild> {
    windows::spawn(cmd, policy)
}

#[cfg(not(windows))]
fn imp_spawn(cmd: &SandboxCommand, _policy: &SandboxPolicy) -> io::Result<SandboxedChild> {
    use std::process::{Command, Stdio};
    let mut command = Command::new(&cmd.program);
    // Own process group, so `kill` ends the worker and everything it started (as the job
    // object does on Windows).
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command
        .args(&cmd.args)
        .env_clear()
        .envs(cmd.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&cmd.current_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    match (child.stdin.take(), child.stdout.take()) {
        (Some(stdin), Some(stdout)) => Ok(SandboxedChild {
            stdin: Box::new(stdin),
            stdout: Box::new(stdout),
            control: Box::new(PlainChild::new(child)),
        }),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            Err(io::Error::other("the child's pipes were not created"))
        }
    }
}

/// A plain child process (development backend).
///
/// On Unix the child leads its own process group. The group is killed while the child is
/// still unreaped (an exited but unreaped child keeps its process id, so the group id cannot
/// have been reused by an unrelated process): `try_wait` and `wait` first wait without reaping,
/// kill what is left of the group (helpers the worker started), and only then reap.
#[cfg(not(windows))]
#[derive(Debug)]
struct PlainChild {
    child: std::process::Child,
    reaped: bool,
}

#[cfg(not(windows))]
impl PlainChild {
    fn new(child: std::process::Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    /// Kills the child's process group (Unix), only while the child is not reaped.
    fn kill_group(&self) {
        #[cfg(unix)]
        if !self.reaped
            && let Some(pid) = i32::try_from(self.child.id())
                .ok()
                .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }

    /// Whether the child has exited, without reaping it (`block`: wait for that).
    #[cfg(unix)]
    fn exited_unreaped(&self, block: bool) -> bool {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        let Some(pid) = i32::try_from(self.child.id()).ok().and_then(Pid::from_raw) else {
            return false;
        };
        let mut options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
        if !block {
            options |= WaitIdOptions::NOHANG;
        }
        loop {
            match waitid(WaitId::Pid(pid), options) {
                Ok(status) => return status.is_some(),
                Err(rustix::io::Errno::INTR) => {}
                Err(_) => return false,
            }
        }
    }

    fn code(status: std::process::ExitStatus) -> i64 {
        i64::from(status.code().unwrap_or(-1))
    }
}

#[cfg(not(windows))]
impl Control for PlainChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Option<i64> {
        if self.reaped {
            return self.child.try_wait().ok().flatten().map(Self::code);
        }
        #[cfg(unix)]
        {
            if !self.exited_unreaped(false) {
                return None;
            }
            self.kill_group();
        }
        let status = self.child.try_wait().ok().flatten()?;
        self.reaped = true;
        Some(Self::code(status))
    }

    fn kill(&mut self) {
        self.kill_group();
        let _ = self.child.kill();
    }

    fn wait(&mut self) -> Option<i64> {
        #[cfg(unix)]
        if !self.reaped && self.exited_unreaped(true) {
            self.kill_group();
        }
        let status = self.child.wait().ok()?;
        self.reaped = true;
        Some(Self::code(status))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn policy() -> SandboxPolicy {
        SandboxPolicy {
            profile: "OpenAV.Test".into(),
            memory_limit: 256 * 1024 * 1024,
            max_processes: 4,
            read_dirs: Vec::new(),
            write_dirs: Vec::new(),
        }
    }

    #[test]
    fn plain_child_pipes_environment_and_kill() {
        let cmd = SandboxCommand {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "read x; echo \"$x:$FOO:$HOME\"".into()],
            env: vec![("FOO".into(), "bar".into())],
            current_dir: std::env::temp_dir(),
        };
        let mut child = spawn(&cmd, &policy()).unwrap();
        child.stdin.write_all(b"hi\n").unwrap();
        let mut out = String::new();
        child.stdout.read_to_string(&mut out).unwrap();
        // The environment is exactly what was given (HOME is not inherited).
        assert_eq!(out.trim(), "hi:bar:");
        assert_eq!(child.control.wait(), Some(0));

        let cmd = SandboxCommand {
            args: vec!["-c".into(), "sleep 30".into()],
            ..cmd
        };
        let mut child = spawn(&cmd, &policy()).unwrap();
        assert!(child.control.pid() > 0);
        assert_eq!(child.control.try_wait(), None);
        child.control.kill();
        child.control.kill();
        assert!(child.control.wait().is_some());
    }

    /// What the worker started is killed with it, even when the worker itself has exited
    /// (the job object's "kill on close" on Windows).
    #[test]
    fn helpers_of_an_exited_child_are_killed() {
        let cmd = SandboxCommand {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "/bin/sleep 30 & echo $!".into()],
            env: Vec::new(),
            current_dir: std::env::temp_dir(),
        };
        let mut child = spawn(&cmd, &policy()).unwrap();
        let mut line = String::new();
        let mut byte = [0u8; 1];
        while child.stdout.read(&mut byte).unwrap() == 1 && byte[0] != b'\n' {
            line.push(char::from(byte[0]));
        }
        let helper: u32 = line.trim().parse().unwrap();
        assert_eq!(child.control.wait(), Some(0));
        let alive = |pid: u32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                !s.rsplit(')')
                    .next()
                    .unwrap_or("")
                    .trim_start()
                    .starts_with('Z')
            })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while alive(helper) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!alive(helper), "helper {helper} survived its worker");
    }

    #[test]
    fn rejects_relative_programs_and_bad_profiles() {
        let cmd = SandboxCommand {
            program: PathBuf::from("sh"),
            args: Vec::new(),
            env: Vec::new(),
            current_dir: std::env::temp_dir(),
        };
        assert_eq!(
            spawn(&cmd, &policy()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let cmd = SandboxCommand {
            program: PathBuf::from("/bin/true"),
            ..cmd
        };
        let bad = SandboxPolicy {
            profile: "bad name".into(),
            ..policy()
        };
        assert_eq!(
            spawn(&cmd, &bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!is_isolating());
    }
}
