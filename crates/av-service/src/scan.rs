// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! On-demand scan jobs for the desktop app (Phase 12 WP E3, D-308).
//!
//! One job at a time. A job first counts the files (so the app can show "1,284 / 1,890"), then
//! scans them with the service's engine and response policy; every non-clean result becomes a
//! finding. **Directories are listed and files are read while impersonating the user who asked
//! for the scan** (Windows: an impersonation token duplicated from the verified client
//! process), so a scan never reveals what that user could not read; the worker, the response
//! and the records run as the service. Links and junctions are never followed, and the
//! service's own data directory is skipped.
//!
//! Outside Windows (the development and test harness, D-269) there is no impersonation: the
//! development service runs as the developer.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use av_core::Verdict;
use av_ipc::app::{
    FoundBy, MAX_ATTENTION, MAX_PATH, ScanAction, ScanItem, ScanKind, ScanPhase, ScanState,
    ScanSummary, cut,
};
use av_ipc::{ClientIdentity, Response};
use av_tlog::{Entry, Severity};

use crate::core::{ServiceCore, lock, now_unix, read_for_scan};

/// Deepest directory level walked.
pub const MAX_DEPTH: usize = 128;
/// How often a paused job looks at its controls.
const PAUSE_POLL: Duration = Duration::from_millis(200);

#[derive(Debug)]
struct Job {
    state: Mutex<ScanState>,
    pause: AtomicBool,
    stop: AtomicBool,
}

/// The current or last job.
#[derive(Debug, Default)]
pub struct Jobs {
    current: Mutex<Option<Arc<Job>>>,
}

impl Jobs {
    /// The current or last job's state.
    #[must_use]
    pub fn state(&self) -> Option<ScanState> {
        lock(&self.current).as_ref().map(|j| lock(&j.state).clone())
    }

    fn running(&self) -> Option<Arc<Job>> {
        lock(&self.current)
            .as_ref()
            .filter(|j| {
                matches!(
                    lock(&j.state).phase,
                    ScanPhase::Counting | ScanPhase::Running | ScanPhase::Paused
                )
            })
            .cloned()
    }
}

/// The identity a scan reads files as.
pub(crate) use platform::UserContext;

#[cfg(windows)]
mod platform {
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY,
        TokenImpersonation,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, SetThreadToken,
    };

    /// An impersonation token of the client's user, closed on drop.
    #[derive(Debug)]
    pub(crate) struct UserContext(HANDLE);

    // SAFETY: a token handle is a kernel object reference usable from any thread; it is only
    // closed once, in `drop`.
    unsafe impl Send for UserContext {}
    // SAFETY: as above; the handle is never mutated, only passed to Win32 calls.
    unsafe impl Sync for UserContext {}

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a handle this module opened, closed once.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// Drops the calling thread's impersonation if `f` did not return normally.
    struct Revert {
        armed: bool,
    }

    impl Drop for Revert {
        fn drop(&mut self) {
            if self.armed {
                // SAFETY: removes this thread's impersonation token (unwinding path; the
                // job is lost either way, so the result is not needed).
                unsafe { SetThreadToken(std::ptr::null(), std::ptr::null_mut()) };
            }
        }
    }

    impl UserContext {
        /// The user of the verified client process `pid`.
        pub(crate) fn of_client(pid: u32) -> Result<Self, String> {
            // SAFETY: plain call; the handle is owned below.
            let process = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
            if process.0.is_null() {
                return Err(format!("the client process {pid} cannot be opened"));
            }
            let mut token: HANDLE = std::ptr::null_mut();
            // SAFETY: a valid process handle; out-pointer to a local handle.
            if unsafe { OpenProcessToken(process.0, TOKEN_DUPLICATE | TOKEN_QUERY, &mut token) }
                == 0
            {
                return Err("the client's token cannot be opened".into());
            }
            let token = Owned(token);
            let mut imp: HANDLE = std::ptr::null_mut();
            // SAFETY: a valid primary token with TOKEN_DUPLICATE; out-pointer to a local
            // handle; default security.
            let ok = unsafe {
                DuplicateTokenEx(
                    token.0,
                    TOKEN_IMPERSONATE | TOKEN_QUERY,
                    std::ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut imp,
                )
            };
            if ok == 0 {
                return Err("the client's token cannot be duplicated".into());
            }
            Ok(Self(imp))
        }

        /// Runs `f` on this thread as the user; `Err` (and `f` is not run) when the
        /// impersonation cannot be set: a scan never falls back to the service's rights.
        pub(crate) fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
            // SAFETY: null thread = the calling thread; a valid impersonation token.
            if unsafe { SetThreadToken(std::ptr::null(), self.0) } == 0 {
                return Err("impersonating the user failed".into());
            }
            // Reverts on every way out of `f`, an unwinding panic included (audit B-2).
            let mut back = Revert { armed: true };
            let out = f();
            back.armed = false;
            // SAFETY: removes this thread's impersonation token.
            if unsafe { SetThreadToken(std::ptr::null(), std::ptr::null_mut()) } == 0 {
                // The thread would go on as the user: the job ends here.
                return Err("ending the impersonation failed".into());
            }
            Ok(out)
        }

        /// The user's profile directory.
        pub(crate) fn profile(&self) -> Option<PathBuf> {
            use std::os::windows::ffi::OsStringExt;
            use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;
            let mut buf = vec![0u16; 1024];
            let mut len = u32::try_from(buf.len()).ok()?;
            // SAFETY: a token with TOKEN_QUERY; `buf` holds `len` UTF-16 units.
            if unsafe { GetUserProfileDirectoryW(self.0, buf.as_mut_ptr(), &mut len) } == 0 {
                return None;
            }
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            buf.truncate(end);
            Some(PathBuf::from(std::ffi::OsString::from_wide(&buf)))
        }

        /// The roots of a quick scan.
        pub(crate) fn quick_roots(&self) -> Vec<PathBuf> {
            self.profile()
                .map(|p| {
                    vec![
                        p.join("Downloads"),
                        p.join("Desktop"),
                        p.join("AppData").join("Local").join("Temp"),
                    ]
                })
                .unwrap_or_default()
        }
    }

    impl Drop for UserContext {
        fn drop(&mut self) {
            // SAFETY: the token duplicated in `of_client`, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// The fixed drives (`C:\`, …).
    pub(crate) fn full_roots() -> Vec<PathBuf> {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        const DRIVE_FIXED: u32 = 3;
        // SAFETY: plain call.
        let mask = unsafe { GetLogicalDrives() };
        (0u8..26)
            .filter(|i| mask & (1u32 << i) != 0)
            .filter_map(|i| {
                let root = format!("{}:\\", char::from(b'A'.saturating_add(i)));
                let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
                // SAFETY: a NUL-terminated root path.
                (unsafe { GetDriveTypeW(wide.as_ptr()) } == DRIVE_FIXED).then(|| root.into())
            })
            .collect()
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::PathBuf;

    /// The development harness reads as the service's own user (D-269).
    #[derive(Debug)]
    pub(crate) struct UserContext;

    impl UserContext {
        pub(crate) fn of_client(_pid: u32) -> Result<Self, String> {
            Ok(Self)
        }

        pub(crate) fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
            Ok(f())
        }

        pub(crate) fn quick_roots(&self) -> Vec<PathBuf> {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|h| vec![h.join("Downloads"), h.join("Desktop")])
                .unwrap_or_default()
        }
    }

    pub(crate) fn full_roots() -> Vec<PathBuf> {
        vec![PathBuf::from("/")]
    }
}

/// Whether `path` is `dir` or below it. On Windows the comparison ignores case and the `\\?\`
/// prefix, as the file system does.
fn is_inside(path: &Path, dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let norm = |p: &Path| -> Vec<String> {
            let text = p.to_string_lossy();
            let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
            text.split(['\\', '/'])
                .filter(|c| !c.is_empty())
                .map(str::to_lowercase)
                .collect()
        };
        let (p, d) = (norm(path), norm(dir));
        !d.is_empty() && p.len() >= d.len() && p.iter().zip(&d).all(|(a, b)| a == b)
    }
    #[cfg(not(windows))]
    {
        path.starts_with(dir)
    }
}

/// Walks `roots` depth-first without following links, skipping `skip`, calling `file` for each
/// regular file; stops when `file` returns `false`. Directory listings run as `user`;
/// unreadable directories are reported through `unreadable`.
fn walk(
    roots: &[PathBuf],
    skip: &Path,
    user: &UserContext,
    file: &mut dyn FnMut(&Path) -> bool,
    unreadable: &mut dyn FnMut(&Path, &str),
) {
    // The data directory is recognised however a path to it is spelled: case, `\\?\`, short
    // (8.3) names (audit B-3).
    let skip = std::fs::canonicalize(skip).unwrap_or_else(|_| skip.to_path_buf());
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().rev().map(|r| (r.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let real = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if is_inside(&dir, &skip) || is_inside(&real, &skip) {
            continue;
        }
        let listed = user.run(|| -> std::io::Result<Vec<(PathBuf, std::fs::FileType)>> {
            let mut out = Vec::new();
            for e in std::fs::read_dir(&dir)? {
                let e = e?;
                out.push((e.path(), e.file_type()?));
            }
            Ok(out)
        });
        let entries = match listed {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                unreadable(&dir, &e.to_string());
                continue;
            }
            Err(e) => {
                unreadable(&dir, &e);
                continue;
            }
        };
        let mut subdirs = Vec::new();
        for (path, kind) in entries {
            // `file_type` does not follow links; links and junctions are skipped.
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    subdirs.push((path, depth.saturating_add(1)));
                }
            } else if kind.is_file() && !file(&path) {
                return;
            }
        }
        subdirs.sort();
        stack.extend(subdirs.into_iter().rev());
    }
}

fn status_name(v: Verdict, complete: bool) -> &'static str {
    match v {
        Verdict::Malicious => "malicious",
        Verdict::Suspicious => "suspicious",
        Verdict::Clean if !complete => "not_scanned",
        Verdict::Clean => "clean",
    }
}

impl ServiceCore {
    /// Starts a scan for `client` (Phase 12 WP E3).
    pub(crate) fn scan_start(
        &self,
        kind: ScanKind,
        path: Option<&str>,
        client: &ClientIdentity,
    ) -> Response {
        if self.inner.scans.running().is_some() {
            return Response::Error {
                code: "busy".into(),
                message: "a scan is already running".into(),
            };
        }
        let user = match UserContext::of_client(client.peer.pid) {
            Ok(u) => u,
            Err(e) => {
                return Response::Error {
                    code: "failed".into(),
                    message: e,
                };
            }
        };
        let roots: Vec<PathBuf> = match (kind, path) {
            (ScanKind::Quick, _) => user.quick_roots(),
            (ScanKind::Full, _) => platform::full_roots(),
            (ScanKind::Folder, Some(p)) => {
                let p = PathBuf::from(p);
                let is_dir = user.run(|| std::fs::symlink_metadata(&p).map(|m| m.is_dir()));
                if !p.is_absolute() || !matches!(is_dir, Ok(Ok(true))) {
                    return Response::Error {
                        code: "invalid".into(),
                        message: "the folder does not exist or cannot be read".into(),
                    };
                }
                vec![p]
            }
            (ScanKind::Folder, None) => {
                return Response::Error {
                    code: "invalid".into(),
                    message: "a folder scan needs a path".into(),
                };
            }
        };
        let roots: Vec<PathBuf> = roots
            .into_iter()
            .filter(|r| matches!(user.run(|| r.is_dir()), Ok(true)))
            .collect();
        let scope = cut(
            &roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join("; "),
            MAX_PATH,
        );
        let state = ScanState {
            id: self.inner.app.next_scan_id(),
            kind,
            scope,
            phase: ScanPhase::Counting,
            started: now_unix(),
            total: None,
            done: 0,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            not_scanned: 0,
            current: String::new(),
            attention: Vec::new(),
            attention_more: 0,
            error: None,
        };
        let job = Arc::new(Job {
            state: Mutex::new(state.clone()),
            pause: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        *lock(&self.inner.scans.current) = Some(Arc::clone(&job));
        self.record(
            Entry::new(
                Severity::Info,
                "scan.started",
                "app",
                "on-demand scan started",
            )
            .field("scan", state.id)
            .field("scope", &state.scope)
            .field("pid", client.peer.pid)
            .field("user", &client.peer.user),
        );
        let core = self.clone();
        let spawned = std::thread::Builder::new()
            .name("av-scan-job".into())
            .spawn(move || core.run_scan(&job, &roots, &user));
        if let Err(e) = spawned {
            let mut st = lock(&self.inner.scans.current);
            if let Some(j) = st.as_ref() {
                let mut s = lock(&j.state);
                s.phase = ScanPhase::Failed;
                s.error = Some(format!("the scan thread did not start: {e}"));
            }
            *st = None;
        }
        Response::Scan {
            state: Some(Box::new(state)),
        }
    }

    /// Pauses, resumes or stops the running scan.
    pub(crate) fn scan_control(&self, action: ScanAction) -> Response {
        let Some(job) = self.inner.scans.running() else {
            return Response::Error {
                code: "invalid".into(),
                message: "no scan is running".into(),
            };
        };
        match action {
            ScanAction::Pause => job.pause.store(true, Ordering::SeqCst),
            ScanAction::Resume => job.pause.store(false, Ordering::SeqCst),
            ScanAction::Stop => job.stop.store(true, Ordering::SeqCst),
        }
        {
            let mut s = lock(&job.state);
            if s.phase == ScanPhase::Running && action == ScanAction::Pause {
                s.phase = ScanPhase::Paused;
            } else if s.phase == ScanPhase::Paused && action == ScanAction::Resume {
                s.phase = ScanPhase::Running;
            }
        }
        Response::Scan {
            state: Some(Box::new(lock(&job.state).clone())),
        }
    }

    /// Waits while paused; `false` when the job must stop (stopped or the service shuts down).
    fn proceed(&self, job: &Job) -> bool {
        while job.pause.load(Ordering::SeqCst) && !job.stop.load(Ordering::SeqCst) {
            if self.sleep(PAUSE_POLL) {
                return false;
            }
        }
        !job.stop.load(Ordering::SeqCst) && !self.is_shutting_down()
    }

    fn attention(job: &Job, item: ScanItem) {
        let mut s = lock(&job.state);
        if s.attention.len() < MAX_ATTENTION {
            s.attention.push(item);
        } else {
            s.attention_more = s.attention_more.saturating_add(1);
        }
    }

    fn run_scan(&self, job: &Job, roots: &[PathBuf], user: &UserContext) {
        let skip = self.layout().data.clone();
        // 1. Count (only lists files: a pause takes effect when scanning starts).
        let mut total = 0u64;
        walk(
            roots,
            &skip,
            user,
            &mut |_| {
                total = total.saturating_add(1);
                !job.stop.load(Ordering::SeqCst) && !self.is_shutting_down()
            },
            &mut |_, _| {},
        );
        {
            let mut s = lock(&job.state);
            s.total = Some(total);
            if s.phase == ScanPhase::Counting {
                s.phase = if job.pause.load(Ordering::SeqCst) {
                    ScanPhase::Paused
                } else {
                    ScanPhase::Running
                };
            }
        }
        // 2. Scan.
        walk(
            roots,
            &skip,
            user,
            &mut |path| {
                if !self.proceed(job) {
                    return false;
                }
                {
                    let mut s = lock(&job.state);
                    s.current = cut(&path.display().to_string(), MAX_PATH);
                    if s.phase == ScanPhase::Paused {
                        s.phase = ScanPhase::Running;
                    }
                }
                let outcome = user
                    .run(|| read_for_scan(path))
                    .and_then(|r| r)
                    .and_then(|read| self.judge_finding(path, read, FoundBy::Scan));
                let mut s = lock(&job.state);
                s.done = s.done.saturating_add(1);
                match outcome {
                    Ok((report, finding)) => {
                        let status = status_name(report.verdict, report.complete);
                        match status {
                            "malicious" => s.malicious = s.malicious.saturating_add(1),
                            "suspicious" => s.suspicious = s.suspicious.saturating_add(1),
                            "not_scanned" => s.not_scanned = s.not_scanned.saturating_add(1),
                            _ => s.clean = s.clean.saturating_add(1),
                        }
                        drop(s);
                        if status != "clean" {
                            let reason = if report.verdict == Verdict::Clean {
                                report.reasons.join("; ")
                            } else {
                                report
                                    .signals
                                    .iter()
                                    .map(|x| x.id.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            };
                            Self::attention(
                                job,
                                ScanItem {
                                    status: status.into(),
                                    path: cut(&path.display().to_string(), MAX_PATH),
                                    reason: cut(&reason, MAX_PATH),
                                    finding,
                                },
                            );
                        }
                    }
                    Err(e) => {
                        s.not_scanned = s.not_scanned.saturating_add(1);
                        drop(s);
                        // A file that could not be read or scanned is never counted as clean.
                        self.inner.app.count(now_unix(), Verdict::Clean, false);
                        Self::attention(
                            job,
                            ScanItem {
                                status: "not_scanned".into(),
                                path: cut(&path.display().to_string(), MAX_PATH),
                                reason: cut(&e, MAX_PATH),
                                finding: None,
                            },
                        );
                    }
                }
                true
            },
            &mut |dir, e| {
                Self::attention(
                    job,
                    ScanItem {
                        status: "not_scanned".into(),
                        path: cut(&dir.display().to_string(), MAX_PATH),
                        reason: cut(&format!("folder cannot be read: {e}"), MAX_PATH),
                        finding: None,
                    },
                );
            },
        );
        // 3. Finish.
        let stopped = job.stop.load(Ordering::SeqCst) || self.is_shutting_down();
        let summary = {
            let s = lock(&job.state);
            ScanSummary {
                id: s.id,
                kind: s.kind,
                scope: s.scope.clone(),
                started: s.started,
                ended: now_unix(),
                files: s.done,
                suspicious: s.suspicious,
                malicious: s.malicious,
                not_scanned: s.not_scanned,
                stopped,
            }
        };
        self.record(
            Entry::new(
                if summary.malicious > 0 {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                "scan.finished",
                "app",
                if stopped {
                    "on-demand scan stopped"
                } else {
                    "on-demand scan finished"
                },
            )
            .field("scan", summary.id)
            .field("files", summary.files)
            .field("suspicious", summary.suspicious)
            .field("malicious", summary.malicious)
            .field("not_scanned", summary.not_scanned),
        );
        self.inner.app.scan_finished(summary);
        // The final phase is published after the history holds the scan.
        let mut s = lock(&job.state);
        s.phase = if stopped {
            ScanPhase::Stopped
        } else {
            ScanPhase::Done
        };
        s.current.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit B-3: the data directory is skipped when a root names it by another spelling.
    #[test]
    fn the_data_directory_is_skipped_under_another_spelling() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("data/x")).unwrap();
        std::fs::write(d.path().join("data/x/own"), b"3").unwrap();
        let user = UserContext::of_client(std::process::id()).unwrap();
        let mut seen = 0;
        // The root reaches the data directory through `..`.
        walk(
            &[d.path().join("data").join("x").join("..")],
            &d.path().join("data"),
            &user,
            &mut |_| {
                seen += 1;
                true
            },
            &mut |_, _| {},
        );
        assert_eq!(seen, 0);
        #[cfg(windows)]
        {
            assert!(is_inside(
                Path::new(r"\\?\C:\ProgramData\OpenAV\vault"),
                Path::new(r"c:\programdata\openav")
            ));
            assert!(!is_inside(
                Path::new(r"C:\ProgramData\OpenAVx"),
                Path::new(r"C:\ProgramData\OpenAV")
            ));
        }
    }

    #[test]
    fn walks_skip_links_and_the_data_directory() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::create_dir_all(d.path().join("data/x")).unwrap();
        std::fs::write(d.path().join("a/b/one"), b"1").unwrap();
        std::fs::write(d.path().join("two"), b"2").unwrap();
        std::fs::write(d.path().join("data/x/own"), b"3").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(d.path().join("a"), d.path().join("loop")).unwrap();
        let user = UserContext::of_client(std::process::id()).unwrap();
        let mut seen = Vec::new();
        walk(
            &[d.path().to_path_buf()],
            &d.path().join("data"),
            &user,
            &mut |p| {
                seen.push(p.strip_prefix(d.path()).unwrap().to_path_buf());
                true
            },
            &mut |_, _| {},
        );
        seen.sort();
        assert_eq!(seen, vec![PathBuf::from("a/b/one"), PathBuf::from("two")]);
        // `false` from the callback stops the walk.
        let mut n = 0;
        walk(
            &[d.path().to_path_buf()],
            &d.path().join("data"),
            &user,
            &mut |_| {
                n += 1;
                false
            },
            &mut |_, _| {},
        );
        assert_eq!(n, 1);
        // A missing root is reported as unreadable, never as empty-and-clean.
        let mut bad = Vec::new();
        walk(
            &[d.path().join("missing")],
            &d.path().join("data"),
            &user,
            &mut |_| true,
            &mut |p, e| bad.push((p.to_path_buf(), e.to_string())),
        );
        assert_eq!(bad.len(), 1);
    }

    /// The scan reads as the client's user: on Windows an impersonation token of the client
    /// process (here the test process itself), with the profile's quick-scan folders.
    #[cfg(windows)]
    #[test]
    fn the_client_user_is_impersonated() {
        let user = UserContext::of_client(std::process::id()).unwrap();
        assert_eq!(user.run(|| 7).unwrap(), 7);
        let profile = user.profile().expect("profile directory");
        assert!(profile.is_dir(), "{}", profile.display());
        assert!(user.quick_roots().iter().all(|r| r.starts_with(&profile)));
        assert!(!platform::full_roots().is_empty());
        assert!(UserContext::of_client(u32::MAX).is_err(), "no such process");
    }
}
