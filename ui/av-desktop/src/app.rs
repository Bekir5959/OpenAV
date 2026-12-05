// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The Tauri shell of the desktop app (Phase 12 WP E, D-305, D-308, D-309, D-310).
//!
//! The app is an unprivileged agent-role client of the service: every command below asks the
//! verified service over the ACL'd IPC and turns the answer into a view model of
//! `av-desktop-model`; the web front end only draws those. Actions that weaken protection run
//! the verified `av-cli` next to this program elevated (UAC prompt) and report only whether it
//! succeeded. Paths the app acts on (show in folder) come from the service, never from the
//! web view; the web view can name findings and vault entries only by their identifiers.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use av_core::Verdict;
use av_desktop_model::{capevm, machine, mark, remote, tools, view};
use av_ipc::app::{ScanAction, ScanKind};
use av_ipc::{CallError, Endpoint, Request, Response};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

/// How often the alert watcher looks for new Malicious findings.
const WATCH_EVERY: Duration = Duration::from_secs(2);
/// The per-session single-instance event.
const SHOW_EVENT: &str = "Local\\OpenAV.Desktop.Show";
/// How long the tray popup waits after a focus loss before it closes: showing a window moves the
/// focus from the web view to the window and back, which reports a loss that is over at once.
const TRAY_BLUR_GRACE: Duration = Duration::from_millis(250);

/// Why a command could not answer.
#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    /// `unreachable`, `untrusted`, `refused`, `cancelled` or `failed`.
    kind: &'static str,
    /// Text for the log (the front end shows its own short sentence).
    message: String,
}

fn failure(kind: &'static str, message: impl Into<String>) -> Failure {
    Failure {
        kind,
        message: message.into(),
    }
}

type Answer<T> = Result<T, Failure>;

struct Service {
    endpoint: Endpoint,
    server: PathBuf,
    install: PathBuf,
}

/// The app's state.
struct AppState {
    service: Service,
    /// Malicious findings an alert was already shown for.
    alerted: Mutex<BTreeSet<u64>>,
    /// Findings up to this identifier existed when the app started (no alert for them).
    baseline: AtomicU64,
    /// Where the tray popup is anchored (physical pixels, the click point).
    tray_anchor: Mutex<Option<(f64, f64)>>,
    /// The tray popup is on screen (`tray_ready` showed it); focus changes before that belong
    /// to the hidden window's start and never close it (D-312).
    tray_shown: AtomicBool,
    /// The tray popup's last reported focus state.
    tray_focused: AtomicBool,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Service {
    fn locate() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
        let install = exe.parent().ok_or("own directory unknown")?.to_path_buf();
        Ok(Self {
            endpoint: Endpoint::default_for(Path::new("")),
            server: install.join("av-service.exe"),
            install,
        })
    }

    fn call(&self, r: &Request) -> Answer<Response> {
        match av_ipc::call(&self.endpoint, Some(&self.server), r) {
            Ok(Response::Error { code, message }) => Err(failure(
                if code == "denied" {
                    "refused"
                } else {
                    "failed"
                },
                format!("{code}: {message}"),
            )),
            Ok(resp) => Ok(resp),
            Err(CallError::WrongServer(e)) => Err(failure("untrusted", e)),
            Err(e) => Err(failure("unreachable", e.to_string())),
        }
    }
}

fn unexpected(verb: &str) -> Failure {
    failure("failed", format!("unexpected answer to {verb}"))
}

fn state(app: &AppHandle) -> tauri::State<'_, AppState> {
    app.state::<AppState>()
}

/// The Overview screen.
#[derive(Debug, Serialize)]
struct Overview {
    figures: Vec<view::Figure>,
    review: Vec<view::FindingRow>,
    protection: view::Protection,
    scans: Vec<view::ScanRow>,
    attention: bool,
}

fn activity(
    s: &Service,
) -> Answer<(
    Vec<av_ipc::app::HourCounts>,
    Vec<av_ipc::app::ScanSummary>,
    u64,
)> {
    match s.call(&Request::Activity)? {
        Response::Activity {
            hours,
            scans,
            unreviewed,
        } => Ok((hours, scans, unreviewed)),
        _ => Err(unexpected("activity")),
    }
}

fn status(s: &Service) -> Answer<av_ipc::ServiceStatus> {
    match s.call(&Request::Status)? {
        Response::Status(st) => Ok(st),
        _ => Err(unexpected("status")),
    }
}

fn switches(s: &Service) -> Answer<av_ipc::app::Switches> {
    match s.call(&Request::Settings)? {
        Response::Settings(sw) => Ok(sw),
        _ => Err(unexpected("settings")),
    }
}

fn page(
    s: &Service,
    before: Option<u64>,
    max: u32,
) -> Answer<(Vec<av_ipc::app::FindingSummary>, bool)> {
    match s.call(&Request::Findings { before, max })? {
        Response::Findings { items, more } => Ok((items, more)),
        _ => Err(unexpected("findings")),
    }
}

/// The machine posture (D-313); `Err` when the service does not answer it.
fn posture(s: &Service) -> Answer<Vec<av_ipc::checks::Check>> {
    match s.call(&Request::Posture)? {
        Response::Posture { checks } => Ok(checks),
        _ => Err(unexpected("posture")),
    }
}

#[tauri::command(async)]
fn overview(app: AppHandle, offset: i64) -> Answer<Overview> {
    let st = state(&app);
    let s = &st.service;
    let (hours, scans, unreviewed) = activity(s)?;
    let status = status(s)?;
    let sw = switches(s)?;
    let (items, _) = page(s, None, 50)?;
    let t = now();
    Ok(Overview {
        figures: view::figures(&view::today(&hours, t, offset)),
        review: items
            .iter()
            .filter(|f| !f.reviewed && !f.trusted)
            .take(10)
            .map(|f| view::finding_row(f, t, offset))
            .collect(),
        protection: view::protection(&status, &sw, posture(s).ok().as_deref()),
        scans: scans
            .iter()
            .take(5)
            .map(|x| view::scan_row(x, t, offset))
            .collect(),
        attention: unreviewed > 0,
    })
}

#[derive(Debug, Serialize)]
struct FindingList {
    rows: Vec<view::FindingRow>,
    next: Option<u64>,
    attention: bool,
}

#[tauri::command(async)]
fn findings(app: AppHandle, offset: i64, before: Option<u64>) -> Answer<FindingList> {
    let st = state(&app);
    let (items, more) = page(&st.service, before, 50)?;
    let (_, _, unreviewed) = activity(&st.service)?;
    let t = now();
    Ok(FindingList {
        next: if more {
            items.last().map(|f| f.id)
        } else {
            None
        },
        rows: items
            .iter()
            .map(|f| view::finding_row(f, t, offset))
            .collect(),
        attention: unreviewed > 0,
    })
}

fn record(s: &Service, id: u64) -> Answer<av_ipc::app::FindingRecord> {
    match s.call(&Request::Finding { id })? {
        Response::Finding(f) => Ok(*f),
        _ => Err(unexpected("finding")),
    }
}

#[tauri::command(async)]
fn finding(app: AppHandle, id: u64, offset: i64) -> Answer<view::FindingPage> {
    let st = state(&app);
    // Opening a finding is looking at it.
    st.service.call(&Request::ReviewFinding { id })?;
    let f = record(&st.service, id)?;
    Ok(view::finding_page(&f, now(), offset))
}

#[tauri::command(async)]
fn move_to_vault(app: AppHandle, id: u64) -> Answer<()> {
    match state(&app)
        .service
        .call(&Request::QuarantineFinding { id })?
    {
        Response::Done { .. } => Ok(()),
        _ => Err(unexpected("quarantine_finding")),
    }
}

#[tauri::command(async)]
fn show_in_folder(app: AppHandle, id: u64) -> Answer<()> {
    let f = record(&state(&app).service, id)?;
    // Explorer takes the DOS form, not the service's `\\?\` form (D-311).
    let path = view::display_path(&f.summary.path);
    // Windows paths cannot contain quotes; anything else is refused rather than quoted.
    if path.contains('"') || path.is_empty() {
        return Err(failure("failed", "unusable path"));
    }
    use std::os::windows::process::CommandExt;
    std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{path}\""))
        .spawn()
        .map(|_| ())
        .map_err(|e| failure("failed", e.to_string()))
}

#[derive(Debug, Serialize)]
struct Vault {
    rows: Vec<view::VaultRow>,
    count: String,
}

#[tauri::command(async)]
fn vault(app: AppHandle, offset: i64) -> Answer<Vault> {
    match state(&app).service.call(&Request::Vault)? {
        Response::Vault { items } => {
            let t = now();
            Ok(Vault {
                count: av_desktop_model::format::files(u64::try_from(items.len()).unwrap_or(0)),
                rows: items
                    .iter()
                    .map(|v| view::vault_row(v, t, offset))
                    .collect(),
            })
        }
        _ => Err(unexpected("vault")),
    }
}

/// An argument the elevated command line may receive: non-empty, `[A-Za-z0-9-]` only and not
/// starting with `-` (so a value can never be taken as an option).
fn safe_argument(a: &str) -> bool {
    !a.is_empty()
        && !a.starts_with('-')
        && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Runs `av-cli` next to this program elevated (a UAC prompt) with `args` and waits for it.
fn elevated(s: &Service, args: &[&str]) -> Answer<()> {
    let args: Vec<Arg<'_>> = args.iter().map(|a| Arg::Word(a)).collect();
    elevated_args(s, &args)
}

/// One argument of an elevated command line, each kind with its own check (D-320).
#[derive(Debug, Clone, Copy)]
enum Arg<'a> {
    /// A fixed word, number or id ([`safe_argument`]).
    Word(&'a str),
    /// An option name written in this program's source (`--to`), never from the web view.
    Flag(&'static str),
    /// A path the user picked ([`picked_path`], not ending in `\`), quoted.
    Path(&'a str),
    /// A drive (`C:`).
    Drive(&'a str),
    /// A shadow copy device (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`).
    Device(&'a str),
    /// A name filter: letters, digits, space, `.`, `_`, `-`, not starting with `-`, quoted.
    Text(&'a str),
}

impl Arg<'_> {
    /// The argument as it goes onto the command line, or `None` when it fails its check.
    fn render(self) -> Option<String> {
        match self {
            Self::Word(w) => safe_argument(w).then(|| w.to_owned()),
            Self::Flag(f) => f
                .strip_prefix("--")
                .is_some_and(|n| {
                    !n.is_empty() && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                })
                .then(|| f.to_owned()),
            Self::Path(p) => (picked_path(p) && !p.ends_with('\\')).then(|| format!("\"{p}\"")),
            Self::Drive(d) => {
                let b = d.as_bytes();
                (b.len() == 2
                    && b.first().is_some_and(u8::is_ascii_alphabetic)
                    && b.get(1) == Some(&b':'))
                .then(|| d.to_owned())
            }
            Self::Device(d) => d
                .strip_prefix("\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy")
                .is_some_and(|n| {
                    !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit())
                })
                .then(|| d.to_owned()),
            Self::Text(t) => (!t.is_empty()
                && t.len() <= 64
                && !t.starts_with('-')
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b)))
            .then(|| format!("\"{t}\"")),
        }
    }
}

/// Runs `av-cli` next to this program elevated (a UAC prompt) with checked arguments and
/// waits for it.
fn elevated_args(s: &Service, args: &[Arg<'_>]) -> Answer<()> {
    // Every argument passes the check of its kind: fixed words, numbers and ids unquoted;
    // picked paths and name filters quoted with no quote inside; nothing the web view could
    // shape can reach the elevated command line as an option (audit B-18, D-279, D-320).
    let Some(rendered) = args
        .iter()
        .map(|a| a.render())
        .collect::<Option<Vec<String>>>()
    else {
        return Err(failure("failed", "bad argument"));
    };
    run_elevated(&s.install.join("av-cli.exe"), &rendered.join(" "))
}

/// Starts `program` elevated (a UAC prompt) with the already checked `params`, hidden, and
/// waits for it; its exit code 0 is success.
fn run_elevated(program: &Path, params: &str) -> Answer<()> {
    // Only an installed program is started elevated: it and every folder above it can be
    // changed by administrators alone (audit B-19, D-327).
    av_ipc::trust::check_elevation_target(program).map_err(|e| failure("not_installed", e))?;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
    let wide = |t: &str| -> Vec<u16> { t.encode_utf16().chain(std::iter::once(0)).collect() };
    let file = wide(&program.to_string_lossy());
    let params = wide(params);
    let verb = wide("runas");
    // SAFETY: SHELLEXECUTEINFOW is plain data; all zero is its empty value.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: `info` and the strings it points to live until the call returns.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: reads this thread's last error right after the call.
        let e = unsafe { GetLastError() };
        return Err(if e == ERROR_CANCELLED {
            failure("cancelled", "the administrator prompt was cancelled")
        } else {
            failure("failed", format!("could not start the command line ({e})"))
        });
    }
    if info.hProcess.is_null() {
        return Err(failure("failed", "no process handle"));
    }
    let mut code = 1u32;
    // SAFETY: a process handle returned by ShellExecuteExW (SEE_MASK_NOCLOSEPROCESS), closed
    // once after waiting.
    unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
    }
    if code == 0 {
        Ok(())
    } else {
        Err(failure(
            "failed",
            format!("the command line ended with {code}"),
        ))
    }
}

#[tauri::command(async)]
fn trust(app: AppHandle, id: u64) -> Answer<()> {
    elevated(&state(&app).service, &["service", "trust", &id.to_string()])
}

#[tauri::command(async)]
fn vault_restore(app: AppHandle, id: String) -> Answer<()> {
    elevated(&state(&app).service, &["service", "vault-restore", &id])
}

#[tauri::command(async)]
fn vault_delete(app: AppHandle, id: String) -> Answer<()> {
    elevated(&state(&app).service, &["service", "vault-delete", &id])
}

fn scan_state(s: &Service) -> Answer<Option<view::ScanPage>> {
    match s.call(&Request::ScanStatus)? {
        Response::Scan { state } => Ok(state.map(|x| view::scan_page(&x))),
        _ => Err(unexpected("scan_status")),
    }
}

#[tauri::command(async)]
fn scan_status(app: AppHandle) -> Answer<Option<view::ScanPage>> {
    scan_state(&state(&app).service)
}

#[tauri::command(async)]
fn scan_start(
    app: AppHandle,
    kind: String,
    path: Option<String>,
) -> Answer<Option<view::ScanPage>> {
    let kind = match kind.as_str() {
        "quick" => ScanKind::Quick,
        "full" => ScanKind::Full,
        "folder" => ScanKind::Folder,
        _ => return Err(failure("failed", "unknown scan kind")),
    };
    let s = &state(&app).service;
    s.call(&Request::ScanStart { kind, path })?;
    scan_state(s)
}

#[tauri::command(async)]
fn scan_control(app: AppHandle, action: String) -> Answer<Option<view::ScanPage>> {
    let action = match action.as_str() {
        "pause" => ScanAction::Pause,
        "resume" => ScanAction::Resume,
        "stop" => ScanAction::Stop,
        _ => return Err(failure("failed", "unknown scan action")),
    };
    let s = &state(&app).service;
    s.call(&Request::ScanControl { action })?;
    scan_state(s)
}

/// The Windows folder picker (on its own STA thread, owned by the main window).
#[tauri::command(async)]
fn choose_folder(app: AppHandle) -> Answer<Option<String>> {
    let owner = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as usize);
    std::thread::spawn(move || pick(owner, true))
        .join()
        .map_err(|_| failure("failed", "the folder picker failed"))?
}

fn pick(owner: Option<usize>, folders: bool) -> Answer<Option<String>> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog,
        SIGDN_FILESYSPATH,
    };
    let fail = |e: windows::core::Error| failure("failed", e.to_string());
    // SAFETY: COM initialised on this (new) thread and uninitialised before it ends; the
    // dialog and the item are reference-counted COM objects released by `Drop`; the returned
    // string is freed with CoTaskMemFree once copied.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(fail)?;
        let result = (|| -> Answer<Option<String>> {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).map_err(fail)?;
            let opts = dialog.GetOptions().map_err(fail)?;
            let kind = if folders {
                FOS_PICKFOLDERS
            } else {
                FOS_FILEMUSTEXIST
            };
            dialog
                .SetOptions(opts | kind | FOS_FORCEFILESYSTEM)
                .map_err(fail)?;
            let hwnd = owner.map(|h| HWND(h as *mut std::ffi::c_void));
            if dialog.Show(hwnd).is_err() {
                // Cancelled (or no owner): nothing chosen.
                return Ok(None);
            }
            let item = dialog.GetResult().map_err(fail)?;
            let name = item.GetDisplayName(SIGDN_FILESYSPATH).map_err(fail)?;
            let text = name
                .to_string()
                .map_err(|e| failure("failed", e.to_string()));
            CoTaskMemFree(Some(name.0 as *const std::ffi::c_void));
            text.map(Some)
        })();
        CoUninitialize();
        result
    }
}

/// A path the user picked, as the tools may receive it: an absolute DOS path (`C:\…`) or a
/// UNC path (`\\server\share\…`), never one that could read as an option (D-318).
fn picked_path(p: &str) -> bool {
    let b = p.as_bytes();
    let drive = b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_alphabetic)
        && b.get(1) == Some(&b':')
        && b.get(2) == Some(&b'\\');
    let unc = p.starts_with("\\\\") && !p.starts_with("\\\\?\\") && !p.starts_with("\\\\.\\");
    (drive || unc) && p.len() <= 4096 && !p.contains('"') && !p.contains('\0')
}

/// Most output read from a tool.
const MAX_TOOL_OUTPUT: u64 = 4 * 1024 * 1024;

/// Runs `av-cli` next to this program as the signed-in user (no elevation, no console window)
/// and returns its exit code and bounded standard output; the hostile file is parsed in that
/// process, never in this one (D-318).
fn run_tool(s: &Service, args: &[&std::ffi::OsStr]) -> Answer<(i32, String)> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    /// `CREATE_NO_WINDOW`.
    const NO_WINDOW: u32 = 0x0800_0000;
    let mut child = std::process::Command::new(s.install.join("av-cli.exe"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .creation_flags(NO_WINDOW)
        .spawn()
        .map_err(|e| failure("failed", format!("could not start the command line: {e}")))?;
    let mut out = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(MAX_TOOL_OUTPUT)
            .read_to_end(&mut out)
            .map_err(|e| failure("failed", e.to_string()))?;
    }
    // Output beyond the bound is not read: end the tool instead of waiting on a full pipe.
    if u64::try_from(out.len()).unwrap_or(u64::MAX) >= MAX_TOOL_OUTPUT {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| failure("failed", e.to_string()))?;
    Ok((
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out).into_owned(),
    ))
}

/// Identifies the ransomware family from the files in a folder the user picked (offline,
/// read-only; D-318).
#[tauri::command(async)]
fn identify_ransomware(app: AppHandle, path: String) -> Answer<tools::IdentifyView> {
    if !picked_path(&path) {
        return Err(failure("failed", "not a folder path"));
    }
    let (code, text) = run_tool(
        &state(&app).service,
        &[
            "recover".as_ref(),
            "identify".as_ref(),
            "--jsonl".as_ref(),
            "--".as_ref(),
            path.as_ref(),
        ],
    )?;
    if code != 0 {
        return Err(failure(
            "failed",
            format!("the identification ended with {code}"),
        ));
    }
    tools::identify(&text).map_err(|e| failure("failed", e))
}

/// Analyses a capture file the user picked (TLS fingerprints, DNS, findings against the
/// installed indicator lists, if any; D-318).
#[tauri::command(async)]
fn analyze_capture(app: AppHandle, path: String) -> Answer<tools::CaptureView> {
    if !picked_path(&path) {
        return Err(failure("failed", "not a file path"));
    }
    let s = &state(&app).service;
    let lists = s.install.join("net-lists");
    let mut args: Vec<&std::ffi::OsStr> = vec!["net".as_ref(), "pcap".as_ref()];
    if lists.is_dir() {
        args.push("--lists".as_ref());
        args.push(lists.as_os_str());
    }
    args.push("--".as_ref());
    args.push(path.as_ref());
    let (code, text) = run_tool(s, &args)?;
    Ok(tools::capture(code, &text))
}

/// The Windows "Save as" picker for a recovered file, suggesting `name` (its separators and
/// stream colons removed).
#[tauri::command(async)]
fn choose_save(app: AppHandle, name: String) -> Answer<Option<String>> {
    let owner = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as usize);
    let name: String = name
        .chars()
        .filter(|c| !matches!(c, '\\' | '/' | ':' | '"') && !c.is_control())
        .take(200)
        .collect();
    std::thread::spawn(move || pick_save(owner, &name))
        .join()
        .map_err(|_| failure("failed", "the save picker failed"))?
}

fn pick_save(owner: Option<usize>, name: &str) -> Answer<Option<String>> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        FOS_FORCEFILESYSTEM, FOS_OVERWRITEPROMPT, FileSaveDialog, IFileSaveDialog,
        SIGDN_FILESYSPATH,
    };
    let fail = |e: windows::core::Error| failure("failed", e.to_string());
    // SAFETY: as in `pick`: COM initialised and uninitialised on this thread, reference-counted
    // objects released by `Drop`, the returned string freed with CoTaskMemFree once copied.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(fail)?;
        let result = (|| -> Answer<Option<String>> {
            let dialog: IFileSaveDialog =
                CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER).map_err(fail)?;
            let opts = dialog.GetOptions().map_err(fail)?;
            dialog
                .SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT)
                .map_err(fail)?;
            if !name.is_empty() {
                dialog
                    .SetFileName(&windows::core::HSTRING::from(name))
                    .map_err(fail)?;
            }
            let hwnd = owner.map(|h| HWND(h as *mut std::ffi::c_void));
            if dialog.Show(hwnd).is_err() {
                return Ok(None);
            }
            let item = dialog.GetResult().map_err(fail)?;
            let path = item.GetDisplayName(SIGDN_FILESYSPATH).map_err(fail)?;
            let text = path
                .to_string()
                .map_err(|e| failure("failed", e.to_string()));
            CoTaskMemFree(Some(path.0 as *const std::ffi::c_void));
            text.map(Some)
        })();
        CoUninitialize();
        result
    }
}

/// Copies a file out of a shadow copy into a new file (elevated `av-cli recover shadow-copy`,
/// a UAC prompt; D-320).
#[tauri::command(async)]
fn restore_from_shadow(app: AppHandle, device: String, path: String, to: String) -> Answer<()> {
    elevated_args(
        &state(&app).service,
        &[
            Arg::Word("recover"),
            Arg::Word("shadow-copy"),
            Arg::Flag("--shadow"),
            Arg::Device(&device),
            Arg::Flag("--path"),
            Arg::Path(&path),
            Arg::Flag("--to"),
            Arg::Path(&to),
        ],
    )
}

/// Most list output read back from the elevated run.
const MAX_LIST_FILE: u64 = 16 * 1024 * 1024;

/// Lists the deleted files of a drive (elevated `av-cli recover undelete list --out`, a UAC
/// prompt): the list is written to a new file in this user's temporary folder and read back
/// here (D-320).
#[tauri::command(async)]
fn undelete_list(
    app: AppHandle,
    drive: String,
    name: Option<String>,
) -> Answer<tools::DeletedView> {
    use std::io::Read;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let out = std::env::temp_dir().join(format!(
        "openav-undelete-{}-{nanos}.jsonl",
        std::process::id()
    ));
    let out_text = out.to_string_lossy().into_owned();
    let mut args = vec![
        Arg::Word("recover"),
        Arg::Word("undelete"),
        Arg::Word("list"),
        Arg::Flag("--volume"),
        Arg::Drive(&drive),
        Arg::Flag("--jsonl"),
        Arg::Flag("--out"),
        Arg::Path(&out_text),
    ];
    if let Some(n) = name.as_deref().filter(|n| !n.is_empty()) {
        args.push(Arg::Flag("--name"));
        args.push(Arg::Text(n));
    }
    let ran = elevated_args(&state(&app).service, &args);
    let mut text = String::new();
    let read =
        std::fs::File::open(&out).and_then(|f| f.take(MAX_LIST_FILE).read_to_string(&mut text));
    let _ = std::fs::remove_file(&out);
    ran?;
    read.map_err(|e| failure("failed", format!("the list could not be read back: {e}")))?;
    tools::deleted(&text).map_err(|e| failure("failed", e))
}

/// Extracts one deleted file into a new file (elevated `av-cli recover undelete extract`, a UAC
/// prompt; D-320).
#[tauri::command(async)]
fn undelete_extract(
    app: AppHandle,
    drive: String,
    record: u64,
    sequence: u16,
    to: String,
) -> Answer<()> {
    let (record, sequence) = (record.to_string(), sequence.to_string());
    elevated_args(
        &state(&app).service,
        &[
            Arg::Word("recover"),
            Arg::Word("undelete"),
            Arg::Word("extract"),
            Arg::Flag("--volume"),
            Arg::Drive(&drive),
            Arg::Flag("--record"),
            Arg::Word(&record),
            Arg::Flag("--sequence"),
            Arg::Word(&sequence),
            Arg::Flag("--to"),
            Arg::Path(&to),
        ],
    )
}

/// The user's own remote-analysis folder: `%LOCALAPPDATA%\OpenAV\remote` (D-322).
fn remote_dir() -> Answer<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("OpenAV").join("remote"))
        .ok_or_else(|| failure("failed", "no local application data folder"))
}

fn remote_files(dir: &Path) -> remote::RemoteFiles {
    let f = |n: &str| dir.join(n).to_string_lossy().into_owned();
    remote::RemoteFiles {
        log: f("analysis.log"),
        cape_token: f("cape.token"),
        llm_key: f("llm.key"),
    }
}

/// Whether the installed command line has the sandbox interface of D-427 (`detonate
/// --preflight`, `[detonation] backend`, Windows Sandbox); asked once (D-324).
fn wsb_supported(s: &Service) -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if let Some(known) = SUPPORTED.get() {
        return *known;
    }
    // Only an answer is kept; a command line that could not be started is asked again next
    // time (audit M-7, D-328).
    match run_tool(s, &["detonate".as_ref(), "--help".as_ref()]) {
        Ok((_, text)) => *SUPPORTED.get_or_init(|| text.contains("--preflight")),
        Err(_) => false,
    }
}

/// The local CAPE VM's configuration written by its set-up (`%LOCALAPPDATA%\OpenAV\
/// cape-local.toml`, D-325), if any.
fn local_cape() -> Option<remote::LocalCape> {
    use std::io::Read;
    let dir = std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("OpenAV"))?;
    let mut text = String::new();
    std::fs::File::open(dir.join("cape-local.toml"))
        .ok()?
        .take(64 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    remote::local_cape(&text)
}

/// The local CAPE VM's token, read only from inside the user's own OpenAV folder.
fn local_cape_token() -> Answer<String> {
    use std::io::Read;
    let c = local_cape().ok_or_else(|| failure("failed", "no local CAPE VM set-up found"))?;
    let base = std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("OpenAV"))
        .ok_or_else(|| failure("failed", "no local application data folder"))?;
    let path = PathBuf::from(&c.token_file);
    let inside = path
        .canonicalize()
        .ok()
        .zip(base.canonicalize().ok())
        .is_some_and(|(p, b)| p.starts_with(b));
    if !inside {
        return Err(failure(
            "failed",
            "the local CAPE VM's token is not in your OpenAV folder",
        ));
    }
    let mut text = String::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(4096).read_to_string(&mut text))
        .map_err(|e| failure("failed", format!("the local CAPE VM's token: {e}")))?;
    key_text(&text).map(str::to_owned).ok_or_else(|| {
        failure(
            "failed",
            "the local CAPE VM's token is not one printable line",
        )
    })
}

#[derive(Debug, Serialize)]
struct RemoteSettings {
    wsb_supported: bool,
    local_cape: Option<remote::LocalCape>,
    form: remote::RemoteForm,
    has_cape_token: bool,
    has_llm_key: bool,
    consent: Vec<remote::ConsentRow>,
    problem: Option<String>,
}

/// The remote-analysis set-up and the consent state `av-cli consent status` reports.
#[tauri::command(async)]
fn remote_settings(app: AppHandle) -> Answer<RemoteSettings> {
    let dir = remote_dir()?;
    let form: remote::RemoteForm = std::fs::read(dir.join("form.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let config = dir.join("remote.toml");
    let (consent, problem) = if config.is_file() {
        let (code, text) = run_tool(
            &state(&app).service,
            &[
                "consent".as_ref(),
                "--config".as_ref(),
                config.as_os_str(),
                "status".as_ref(),
            ],
        )?;
        if code == 0 {
            (remote::consent_rows(&text), None)
        } else {
            (Vec::new(), Some(tail(&text)))
        }
    } else {
        (Vec::new(), None)
    };
    Ok(RemoteSettings {
        wsb_supported: wsb_supported(&state(&app).service),
        local_cape: local_cape(),
        form,
        has_cape_token: dir.join("cape.token").is_file(),
        has_llm_key: dir.join("llm.key").is_file(),
        consent,
        problem,
    })
}

/// The last lines of a tool's output (its error message).
fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines
        .iter()
        .skip(lines.len().saturating_sub(3))
        .copied()
        .collect::<Vec<&str>>()
        .join(" ")
        .chars()
        .take(1000)
        .collect()
}

/// A key as the user pasted it: one line, printable, bounded.
fn key_text(k: &str) -> Option<&str> {
    let k = k.trim();
    (!k.is_empty() && k.len() <= 4096 && k.chars().all(|c| c.is_ascii_graphic())).then_some(k)
}

/// Saves the user's endpoints (and keys, when given) into their own remote-analysis folder;
/// the command line reads them from there (D-322).
#[tauri::command(async)]
fn save_remote(
    app: AppHandle,
    form: remote::RemoteForm,
    cape_token: Option<String>,
    llm_key: Option<String>,
    use_local_token: bool,
) -> Answer<RemoteSettings> {
    // The local CAPE VM's token replaces a typed one (D-325).
    let cape_token = if use_local_token {
        Some(local_cape_token()?)
    } else {
        cape_token
    };
    let dir = remote_dir()?;
    if form.sandbox == "windows-sandbox" && !wsb_supported(&state(&app).service) {
        return Err(failure(
            "invalid",
            "this installation's command line has no Windows Sandbox support",
        ));
    }
    let text =
        remote::config_text(&form, &remote_files(&dir)).map_err(|e| failure("invalid", e))?;
    let io = |e: std::io::Error| failure("failed", e.to_string());
    std::fs::create_dir_all(&dir).map_err(io)?;
    for (value, name) in [(&cape_token, "cape.token"), (&llm_key, "llm.key")] {
        if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
            let k = key_text(v).ok_or_else(|| {
                failure("invalid", "a key must be one line of printable characters")
            })?;
            std::fs::write(dir.join(name), k).map_err(io)?;
        }
    }
    std::fs::write(dir.join("remote.toml"), text).map_err(io)?;
    std::fs::write(
        dir.join("form.json"),
        serde_json::to_vec(&form).map_err(|e| failure("failed", e.to_string()))?,
    )
    .map_err(io)?;
    remote_settings(app)
}

fn scope_ok(scope: &str) -> Answer<&str> {
    matches!(
        scope,
        "cape-lookup" | "cape-upload" | "llm" | "local-sandbox"
    )
    .then_some(scope)
    .ok_or_else(|| failure("failed", "unknown consent scope"))
}

/// The consent notice for `scope` as the command line shows it (nothing is recorded).
#[tauri::command(async)]
fn consent_notice(app: AppHandle, scope: String, networking: bool) -> Answer<String> {
    let scope = scope_ok(&scope)?;
    let config = remote_dir()?.join("remote.toml");
    let mut args: Vec<&std::ffi::OsStr> = vec![
        "consent".as_ref(),
        "--config".as_ref(),
        config.as_os_str(),
        "grant".as_ref(),
        scope.as_ref(),
    ];
    // The local sandbox has one consent without and one with network access (D-427).
    if networking && scope == "local-sandbox" {
        args.push("--networking".as_ref());
    }
    let (_, text) = run_tool(&state(&app).service, &args)?;
    // The notice without the command-line hint about --accept.
    Ok(text
        .lines()
        .filter(|l| !l.contains("--accept"))
        .collect::<Vec<&str>>()
        .join("\n")
        .trim()
        .to_owned())
}

/// Grants (after the user agreed to the notice) or revokes the consent for `scope` (D-322).
#[tauri::command(async)]
fn consent_set(
    app: AppHandle,
    scope: String,
    grant: bool,
    networking: bool,
) -> Answer<RemoteSettings> {
    let scope = scope_ok(&scope)?;
    let config = remote_dir()?.join("remote.toml");
    let mut args: Vec<&std::ffi::OsStr> = vec![
        "consent".as_ref(),
        "--config".as_ref(),
        config.as_os_str(),
        if grant { "grant" } else { "revoke" }.as_ref(),
        scope.as_ref(),
    ];
    if networking && scope == "local-sandbox" {
        args.push("--networking".as_ref());
    }
    if grant {
        args.push("--accept".as_ref());
    }
    let (code, text) = run_tool(&state(&app).service, &args)?;
    if code != 0 {
        return Err(failure("failed", tail(&text)));
    }
    remote_settings(app)
}

/// Tests the sandbox connection with a hash lookup of OpenAV's own command-line program
/// (`detonate --lookup-only --consent-once`): only that hash is sent, the consent for this
/// one lookup is recorded in the analysis log, and no file is uploaded (D-322).
#[tauri::command(async)]
fn test_sandbox(app: AppHandle) -> Answer<RemoteResult> {
    let s = &state(&app).service;
    let config = remote_dir()?.join("remote.toml");
    let probe = s.install.join("av-cli.exe");
    let mut args: Vec<&std::ffi::OsStr> = vec!["detonate".as_ref(), "--config".as_ref()];
    args.push(config.as_os_str());
    // The connection test is a CAPE hash lookup; a command line that knows other backends
    // would otherwise follow `[detonation] backend` and refuse `--lookup-only` (D-427).
    if wsb_supported(s) {
        args.extend([
            std::ffi::OsStr::new("--sandbox"),
            std::ffi::OsStr::new("cape"),
        ]);
    }
    args.extend([
        std::ffi::OsStr::new("--lookup-only"),
        std::ffi::OsStr::new("--consent-once"),
        std::ffi::OsStr::new("--"),
        probe.as_os_str(),
    ]);
    let (code, text) = run_tool(s, &args)?;
    Ok(RemoteResult {
        ok: code != 3,
        lines: tools::capture(code, &text).lines,
    })
}

/// The configured sandbox's readiness (`detonate --preflight`; sends nothing, D-324).
#[tauri::command(async)]
fn sandbox_preflight(app: AppHandle) -> Answer<remote::PreflightView> {
    let s = &state(&app).service;
    if !wsb_supported(s) {
        return Err(failure("failed", "this command line has no sandbox check"));
    }
    let config = remote_dir()?.join("remote.toml");
    let (_, text) = run_tool(
        s,
        &[
            "detonate".as_ref(),
            "--config".as_ref(),
            config.as_os_str(),
            "--preflight".as_ref(),
            "--format".as_ref(),
            "jsonl".as_ref(),
        ],
    )?;
    remote::preflight(&text).map_err(|e| failure("failed", e))
}

#[derive(Debug, Serialize)]
struct RemoteResult {
    ok: bool,
    lines: Vec<String>,
}

/// Sends a finding's file to the user's sandbox, or its evidence summary to the AI analyst,
/// through the command line, which checks the recorded consent again (D-322).
#[tauri::command(async)]
fn ask_remote(app: AppHandle, id: u64, kind: String) -> Answer<RemoteResult> {
    let verb = match kind.as_str() {
        "sandbox" => "detonate",
        "analyst" => "analyze",
        _ => return Err(failure("failed", "unknown analysis")),
    };
    let st = state(&app);
    let f = record(&st.service, id)?;
    let path = view::display_path(&f.summary.path);
    if !picked_path(&path) || !Path::new(&path).is_file() {
        return Err(failure(
            "failed",
            "the file is no longer at its place (moved to the vault or deleted)",
        ));
    }
    let config = remote_dir()?.join("remote.toml");
    let (code, text) = run_tool(
        &st.service,
        &[
            verb.as_ref(),
            "--config".as_ref(),
            config.as_os_str(),
            "--".as_ref(),
            path.as_ref(),
        ],
    )?;
    let v = tools::capture(code, &text);
    Ok(RemoteResult {
        ok: code == 0 || code == 1 || code == 2,
        lines: v.lines,
    })
}

/// The installed local CAPE VM scripts (`<install>\cape-vm`), if any (D-326).
fn cape_vm_dir(s: &Service) -> Option<PathBuf> {
    let d = s.install.join("cape-vm");
    d.join("00-preflight.ps1").is_file().then_some(d)
}

/// Where the app keeps each script's last result and the progress of the running one.
fn cape_vm_work() -> Answer<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|d| PathBuf::from(d).join("OpenAV").join("cape-vm-app"))
        .ok_or_else(|| failure("failed", "no local application data folder"))
}

/// Base64 (standard alphabet, padded) for `-EncodedCommand`.
fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18_u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                let idx = usize::try_from((n >> shift) & 63).unwrap_or(0);
                out.push(char::from(A.get(idx).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A path inside a PowerShell single-quoted string that itself holds a double-quoted argument:
/// no quote of either kind, no NUL or line break.
fn ps_path_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= 4096 && !p.contains(['\'', '"', '\0', '\n', '\r', '`'])
}

/// An ISO path for a CAPE VM script: a picked path that fits a double-quoted argument, not
/// ending in `\\` (which would escape the closing quote and shift the arguments; audit M-2,
/// D-328).
fn cape_vm_file_ok(f: &str) -> bool {
    picked_path(f) && ps_path_ok(f) && !f.ends_with('\\')
}

/// Where a set-up script's result and progress go.
#[derive(Debug, Clone, Copy)]
enum CapeOut<'a> {
    /// A read-only script running as the user: files in the user's own folder.
    User {
        result: &'a Path,
        progress: &'a Path,
    },
    /// An elevated script: a fresh run folder `id` that the elevated side creates below
    /// `base` after making `base` administrators-only (users may read), so that no process of
    /// the user can redirect the elevated writes (audit M-3, D-328).
    Admin { base: &'a Path, id: &'a str },
}

/// Exit codes of the elevated prologue: the output folder is a link, or not owned by
/// administrators or SYSTEM.
const OUT_UNSAFE: [i32; 2] = [90, 91];

/// The PowerShell program that runs one set-up script with `-Json`, its standard output and
/// progress (standard error) into the files of `out`, and exits with the script's code. Every
/// value is a checked path or a word from the closed script list (D-326, D-328).
fn cape_vm_command(script: &Path, args: &[String], out: CapeOut<'_>) -> Option<String> {
    if !ps_path_ok(&script.to_string_lossy()) {
        return None;
    }
    let files = match out {
        CapeOut::User { result, progress } => {
            let (r, p) = (result.to_string_lossy(), progress.to_string_lossy());
            if !ps_path_ok(&r) || !ps_path_ok(&p) {
                return None;
            }
            format!("$result = '{r}'; $progress = '{p}'; ")
        }
        CapeOut::Admin { base, id } => {
            let b = base.to_string_lossy();
            if !ps_path_ok(&b)
                || id.len() < 8
                || id.len() > 64
                || !id.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return None;
            }
            format!(
                "$ErrorActionPreference = 'Stop'; $base = '{b}'; \
                 $admins = 'S-1-5-32-544'; $system = 'S-1-5-18'; \
                 if (Test-Path -LiteralPath $base) {{ \
                   $i = Get-Item -LiteralPath $base -Force; \
                   if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) {{ exit 90 }}; \
                   $o = (Get-Acl -LiteralPath $base).GetOwner([Security.Principal.SecurityIdentifier]).Value; \
                   if ($o -ne $admins -and $o -ne $system) {{ exit 91 }} \
                 }} else {{ New-Item -ItemType Directory -Path $base | Out-Null }}; \
                 $acl = New-Object Security.AccessControl.DirectorySecurity; \
                 $acl.SetAccessRuleProtection($true, $false); \
                 $acl.SetOwner([Security.Principal.SecurityIdentifier]$admins); \
                 foreach ($sid in @($system, $admins)) {{ $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }}; \
                 $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-545', 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))); \
                 Set-Acl -LiteralPath $base -AclObject $acl; \
                 Get-ChildItem -LiteralPath $base -Directory | Where-Object {{ $_.LastWriteTime -lt (Get-Date).AddDays(-1) }} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue; \
                 $dir = Join-Path $base '{id}'; New-Item -ItemType Directory -Path $dir | Out-Null; \
                 $result = Join-Path $dir 'result.json'; $progress = Join-Path $dir 'progress.log'; "
            )
        }
    };
    let mut arg_line = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\"",
        script.to_string_lossy()
    );
    for a in args {
        arg_line.push(' ');
        arg_line.push_str(a);
    }
    arg_line.push_str(" -Json");
    Some(format!(
        "{files}$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '{arg_line}' \
         -RedirectStandardOutput $result -RedirectStandardError $progress -WindowStyle Hidden \
         -Wait -PassThru; exit $p.ExitCode"
    ))
}

/// The progress file of the running script, for [`cape_vm_progress`].
static CAPE_PROGRESS: Mutex<Option<PathBuf>> = Mutex::new(None);

#[derive(Debug, Serialize)]
struct CapeVm {
    available: bool,
    scripts: Vec<capevm::Script>,
    last: Vec<Option<capevm::ScriptResult>>,
}

fn last_result(work: &Path, id: &str) -> Option<capevm::ScriptResult> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(work.join(format!("{id}.json")))
        .ok()?
        .take(
            u64::try_from(capevm::MAX_OUTPUT)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_string(&mut text)
        .ok()?;
    capevm::parse(id, &text).ok()
}

/// The local CAPE VM row: whether the scripts are installed and each script's last result.
#[tauri::command(async)]
fn cape_vm(app: AppHandle) -> Answer<CapeVm> {
    let available = cape_vm_dir(&state(&app).service).is_some();
    let work = cape_vm_work()?;
    Ok(CapeVm {
        available,
        scripts: capevm::SCRIPTS.to_vec(),
        last: capevm::SCRIPTS
            .iter()
            .map(|s| last_result(&work, s.id))
            .collect(),
    })
}

/// Runs one set-up script (elevated through UAC unless it is read-only) and returns its
/// result (D-326).
#[tauri::command(async)]
fn cape_vm_run(
    app: AppHandle,
    script: String,
    profile: String,
    dry_run: bool,
    final_check: bool,
    files: Vec<String>,
) -> Answer<capevm::ScriptResult> {
    use std::io::Read;
    let s = &state(&app).service;
    let dir =
        cape_vm_dir(s).ok_or_else(|| failure("failed", "the CAPE VM scripts are not installed"))?;
    let sc = capevm::script_by_id(&script).ok_or_else(|| failure("failed", "unknown script"))?;
    let mut args = Vec::new();
    if sc.profile {
        if !capevm::profile_ok(&profile) {
            return Err(failure("failed", "unknown profile"));
        }
        args.push(format!("-Profile {profile}"));
    }
    if dry_run && sc.dry_run {
        args.push("-DryRun".to_owned());
    }
    // `00-preflight -Final`: the isolation check after the set-up (no sizing then).
    if final_check {
        if sc.id != "00-preflight" {
            return Err(failure("failed", "only the PC check has a final mode"));
        }
        args.retain(|a| !a.starts_with("-Profile"));
        args.push("-Final".to_owned());
    }
    if files.len() != usize::from(sc.files) || !files.iter().all(|f| cape_vm_file_ok(f)) {
        return Err(failure("failed", "choose the files this step needs"));
    }
    match (sc.id, files.as_slice()) {
        ("03-ubuntu-autoinstall", [iso, sums]) => {
            args.push(format!("-IsoPath \"{iso}\" -Sha256SumsPath \"{sums}\""));
        }
        ("09-guest-install", [iso]) => args.push(format!("-WindowsIso \"{iso}\"")),
        _ => {}
    }
    let work = cape_vm_work()?;
    std::fs::create_dir_all(&work).map_err(|e| failure("failed", e.to_string()))?;
    let script_path = dir.join(format!("{}.ps1", sc.id));
    // The script runs elevated: the same rule as for the program (D-327).
    if sc.elevated {
        av_ipc::trust::check_elevation_target(&script_path)
            .map_err(|e| failure("not_installed", e))?;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let id = format!("{nanos:x}{:08x}", std::process::id());
    let admin_base = std::env::var_os("ProgramData")
        .map(|d| PathBuf::from(d).join("OpenAV-cape-vm"))
        .ok_or_else(|| failure("failed", "no ProgramData folder"))?;
    let run = admin_base.join(&id);
    let (result, progress) = if sc.elevated {
        (run.join("result.json"), run.join("progress.log"))
    } else {
        (
            work.join(format!("{}.{id}.run.json", sc.id)),
            work.join(format!("progress.{id}.log")),
        )
    };
    let out = if sc.elevated {
        CapeOut::Admin {
            base: &admin_base,
            id: &id,
        }
    } else {
        CapeOut::User {
            result: &result,
            progress: &progress,
        }
    };
    if let Ok(mut current) = CAPE_PROGRESS.lock() {
        *current = Some(progress.clone());
    }
    let command = cape_vm_command(&script_path, &args, out)
        .ok_or_else(|| failure("failed", "a path cannot be passed to PowerShell"))?;
    let encoded: Vec<u8> = command.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let params = format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {}",
        base64(&encoded)
    );
    let ps = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32\\WindowsPowerShell\\v1.0\\powershell.exe"))
        .ok_or_else(|| failure("failed", "no Windows folder"))?;
    let ran = if sc.elevated {
        run_elevated(&ps, &params)
    } else {
        use std::os::windows::process::CommandExt;
        std::process::Command::new(&ps)
            .args(params.split(' '))
            .creation_flags(0x0800_0000)
            .status()
            .map(|_| ())
            .map_err(|e| failure("failed", e.to_string()))
    };
    // A script that ended with 1 (failed) or 2 (blocked) still wrote its result.
    if let Err(f) = &ran {
        if f.kind == "cancelled" || f.kind == "not_installed" {
            return Err(failure(f.kind, f.message.clone()));
        }
        if OUT_UNSAFE
            .iter()
            .any(|c| f.message.ends_with(&format!("ended with {c}")))
        {
            return Err(failure(
                "failed",
                format!(
                    "{} is not safe for administrator output (a link, or not owned by \
                     administrators); remove it as an administrator",
                    admin_base.display()
                ),
            ));
        }
    }
    let mut text = String::new();
    std::fs::File::open(&result)
        .and_then(|f| {
            f.take(
                u64::try_from(capevm::MAX_OUTPUT)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_string(&mut text)
        })
        .map_err(|e| failure("failed", format!("the script gave no result: {e}")))?;
    let r = capevm::parse(sc.id, &text).map_err(|e| failure("failed", e))?;
    // Kept, as the user, as the step's last result for the next start of the page.
    let _ = std::fs::write(work.join(format!("{}.json", sc.id)), &text);
    if !sc.elevated {
        let _ = std::fs::remove_file(&result);
        let _ = std::fs::remove_file(&progress);
    }
    Ok(r)
}

/// The last lines of the running script's progress.
#[tauri::command(async)]
fn cape_vm_progress() -> Answer<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let Some(path) = CAPE_PROGRESS.lock().ok().and_then(|p| p.clone()) else {
        return Ok(Vec::new());
    };
    let Ok(mut f) = std::fs::File::open(&path) else {
        return Ok(Vec::new());
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(16 * 1024)));
    let mut bytes = Vec::new();
    let _ = f.take(16 * 1024).read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text
        .lines()
        .map(|l| {
            l.chars()
                .filter(|c| !c.is_control())
                .take(500)
                .collect::<String>()
        })
        .filter(|l| !l.trim().is_empty())
        .collect();
    Ok(lines
        .iter()
        .skip(lines.len().saturating_sub(20))
        .cloned()
        .collect())
}

#[derive(Debug, Serialize)]
struct ProcessRow {
    pid: u32,
    name: String,
}

/// Most processes listed.
const MAX_PROCESSES: usize = 2000;

/// The running processes (a ToolHelp snapshot, as the user), sorted by name, for the memory
/// scan picker (D-319).
#[tauri::command(async)]
fn processes() -> Answer<Vec<ProcessRow>> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: a snapshot handle checked against INVALID_HANDLE_VALUE and closed once below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(failure("failed", "could not list the processes"));
    }
    let mut rows = Vec::new();
    // SAFETY: PROCESSENTRY32W is plain data; all zero is a valid value before dwSize is set.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0);
    // SAFETY: `snap` is a valid snapshot and `entry` a properly sized entry.
    let mut more = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while more && rows.len() < MAX_PROCESSES {
        // The name is NUL-terminated inside its fixed array; never read past the array.
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(entry.szExeFile.get(..len).unwrap_or_default());
        // pid 0 (idle) and 4 (System) are not user processes.
        if entry.th32ProcessID > 4 {
            rows.push(ProcessRow {
                pid: entry.th32ProcessID,
                name,
            });
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }
    // SAFETY: closes the snapshot handle opened above, once.
    unsafe { CloseHandle(snap) };
    rows.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.pid.cmp(&b.pid))
    });
    Ok(rows)
}

/// Asks the service's memory scanner to scan one process (D-319); the result is recorded in
/// the event log.
#[tauri::command(async)]
fn scan_memory(app: AppHandle, pid: u32) -> Answer<String> {
    match state(&app).service.call(&Request::ScanMemory { pid })? {
        Response::Done { message } => Ok(message),
        _ => Err(unexpected("scan_memory")),
    }
}

/// The Windows file picker (a file, not a folder).
#[tauri::command(async)]
fn choose_file(app: AppHandle) -> Answer<Option<String>> {
    let owner = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map(|h| h.0 as usize);
    std::thread::spawn(move || pick(owner, false))
        .join()
        .map_err(|_| failure("failed", "the file picker failed"))?
}

#[derive(Debug, Serialize)]
struct Log {
    rows: Vec<view::LogRow>,
}

#[tauri::command(async)]
fn event_log(app: AppHandle, offset: i64) -> Answer<Log> {
    let s = &state(&app).service;
    // The head first, then the warnings and alarms among the newest records.
    let head = match s.call(&Request::Alarms {
        since: u64::MAX,
        max: 1,
    })? {
        Response::Alarms { head, .. } => head,
        _ => return Err(unexpected("alarms")),
    };
    let mut rows = Vec::new();
    let mut since = head.saturating_sub(5000);
    let t = now();
    for _ in 0..40 {
        match s.call(&Request::Alarms { since, max: 256 })? {
            Response::Alarms { records, .. } => {
                let Some(last) = records.last().map(|r| r.seq) else {
                    break;
                };
                rows.extend(records.iter().map(|r| view::log_row(r, t, offset)));
                since = last;
            }
            _ => return Err(unexpected("alarms")),
        }
    }
    rows.reverse();
    rows.truncate(500);
    Ok(Log { rows })
}

#[derive(Debug, Serialize)]
struct Settings {
    switches: Vec<view::SwitchRow>,
    about: Vec<view::Detail>,
}

#[tauri::command(async)]
fn settings(app: AppHandle) -> Answer<Settings> {
    let s = &state(&app).service;
    let sw = switches(s)?;
    let st = status(s).ok();
    Ok(Settings {
        switches: view::switch_rows(&sw),
        about: view::about(env!("CARGO_PKG_VERSION"), st.as_ref()),
    })
}

#[tauri::command(async)]
fn set_switch(app: AppHandle, key: String, on: bool) -> Answer<Settings> {
    let key = match key.as_str() {
        "respond" | "terminate" | "rollback" | "block-network" | "network" => key,
        _ => return Err(failure("failed", "unknown switch")),
    };
    elevated(
        &state(&app).service,
        &["service", "set-switch", &key, if on { "on" } else { "off" }],
    )?;
    settings(app)
}

#[derive(Debug, Serialize)]
struct ProtectionPage {
    sections: Vec<machine::CheckSection>,
}

/// The Protection page's checks (D-313).
#[tauri::command(async)]
fn protection(app: AppHandle) -> Answer<ProtectionPage> {
    Ok(ProtectionPage {
        sections: machine::sections(&posture(&state(&app).service)?),
    })
}

fn boot_view(s: &Service, offset: i64) -> Answer<machine::BootView> {
    match s.call(&Request::BootStatus)? {
        Response::Boot(b) => Ok(machine::boot(&b, now(), offset)),
        _ => Err(unexpected("boot_status")),
    }
}

/// The system disk's boot records against the service's baseline (D-315).
#[tauri::command(async)]
fn boot_records(app: AppHandle, offset: i64) -> Answer<machine::BootView> {
    boot_view(&state(&app).service, offset)
}

/// Takes a new boot baseline through the elevated command line (a UAC prompt; D-315).
#[tauri::command(async)]
fn take_baseline(app: AppHandle, offset: i64) -> Answer<machine::BootView> {
    let s = &state(&app).service;
    elevated(s, &["service", "boot-baseline"])?;
    boot_view(s, offset)
}

#[derive(Debug, Serialize)]
struct Shadows {
    rows: Vec<machine::ShadowRow>,
    /// Why the list could not be read.
    problem: Option<String>,
}

/// The shadow copies (D-316); a failure of the listing is shown, not hidden.
#[tauri::command(async)]
fn shadow_copies(app: AppHandle, offset: i64) -> Answer<Shadows> {
    match state(&app).service.call(&Request::ShadowCopies) {
        Ok(Response::ShadowCopies { items }) => Ok(Shadows {
            rows: machine::shadows(&items, now(), offset),
            problem: None,
        }),
        Ok(_) => Err(unexpected("shadow_copies")),
        Err(f) if f.kind == "failed" => Ok(Shadows {
            rows: Vec::new(),
            problem: Some(
                f.message
                    .strip_prefix("failed: ")
                    .unwrap_or(&f.message)
                    .to_owned(),
            ),
        }),
        Err(f) => Err(f),
    }
}

/// Verifies the event log now (D-314).
#[tauri::command(async)]
fn verify_log(app: AppHandle) -> Answer<machine::LogVerdict> {
    match state(&app).service.call(&Request::VerifyLog)? {
        Response::LogCheck(c) => Ok(machine::log_verdict(&c)),
        _ => Err(unexpected("verify_log")),
    }
}

/// Opens the source link (a constant; the web view cannot name another address).
#[tauri::command]
fn open_source() -> Answer<()> {
    std::process::Command::new("explorer.exe")
        .arg(view::SOURCE_URL)
        .spawn()
        .map(|_| ())
        .map_err(|e| failure("failed", e.to_string()))
}

#[derive(Debug, Serialize)]
struct Tray {
    last_scan: String,
    finding: Option<view::FindingRow>,
    problem: Option<view::ProtectionRow>,
}

#[tauri::command(async)]
fn tray_view(app: AppHandle, offset: i64) -> Answer<Tray> {
    let s = &state(&app).service;
    let (_, scans, _) = activity(s)?;
    let (items, _) = page(s, None, 20)?;
    let st = status(s)?;
    let sw = switches(s)?;
    let t = now();
    Ok(Tray {
        last_scan: scans.first().map_or_else(
            || "No scan yet".to_owned(),
            |x| {
                format!(
                    "Last scan {}",
                    av_desktop_model::format::stamp(x.ended, t, offset)
                )
            },
        ),
        finding: items
            .iter()
            .find(|f| !f.reviewed && !f.trusted)
            .map(|f| view::finding_row(f, t, offset)),
        problem: view::protection(&st, &sw, posture(s).ok().as_deref())
            .rows
            .into_iter()
            .find(|r| r.tone == "warn"),
    })
}

#[tauri::command(async)]
fn alert_view(app: AppHandle, id: u64) -> Answer<view::Alert> {
    let f = record(&state(&app).service, id)?;
    Ok(view::alert(&f))
}

#[derive(Debug, Serialize)]
struct Brand {
    path: &'static str,
    version: &'static str,
}

/// The AV mark's path (the one source, D-306) and the version, for the title bar and About.
#[tauri::command]
fn brand() -> Brand {
    Brand {
        path: mark::PATH,
        version: env!("CARGO_PKG_VERSION"),
    }
}

/// Shows the main window on `route` (from the tray popup or an alert).
#[tauri::command]
fn open_main(app: AppHandle, route: String) -> Answer<()> {
    let w = main_window(&app).map_err(|e| failure("failed", e))?;
    let _ = w.show();
    let _ = w.set_focus();
    let _ = w.emit("navigate", route);
    Ok(())
}

/// The tray popup measured itself: size it and put it above the click.
#[tauri::command]
fn tray_ready(app: AppHandle, height: f64) -> Answer<()> {
    let Some(w) = app.get_webview_window("tray") else {
        return Ok(());
    };
    let scale = w.scale_factor().unwrap_or(1.0);
    let height = height.clamp(80.0, 600.0);
    let _ = w.set_size(tauri::LogicalSize::new(340.0, height));
    if let Some((x, y)) = *state(&app)
        .tray_anchor
        .lock()
        .map_err(|_| failure("failed", "lock"))?
    {
        let wpx = 340.0 * scale;
        let hpx = height * scale;
        let _ = w.set_position(tauri::PhysicalPosition::new(
            (x - wpx).max(0.0),
            (y - hpx - 12.0 * scale).max(0.0),
        ));
    }
    let st = state(&app);
    st.tray_focused.store(true, Ordering::SeqCst);
    st.tray_shown.store(true, Ordering::SeqCst);
    let _ = w.show();
    let _ = w.set_focus();
    Ok(())
}

/// The alert measured itself: size and centre it.
#[tauri::command]
fn alert_ready(window: WebviewWindow, height: f64) -> Answer<()> {
    let _ = window.set_size(tauri::LogicalSize::new(520.0, height.clamp(120.0, 900.0)));
    let _ = window.center();
    let _ = window.show();
    let _ = window.set_focus();
    Ok(())
}

/// A page the app can be started on (`--route PAGE`): a fixed name or `finding/N`.
fn valid_route(r: &str) -> bool {
    matches!(
        r,
        "overview"
            | "findings"
            | "scan"
            | "vault"
            | "log"
            | "protection"
            | "settings"
            | "settings/about"
    ) || r
        .strip_prefix("finding/")
        .is_some_and(|n| !n.is_empty() && n.len() <= 20 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn main_window(app: &AppHandle) -> Result<WebviewWindow, String> {
    main_window_on(app, None)
}

fn main_window_on(app: &AppHandle, route: Option<&str>) -> Result<WebviewWindow, String> {
    if let Some(w) = app.get_webview_window("main") {
        return Ok(w);
    }
    let url = match route.filter(|r| valid_route(r)) {
        Some(r) => format!("index.html?route={r}"),
        None => "index.html".to_owned(),
    };
    WebviewWindowBuilder::new(app, "main", WebviewUrl::App(url.into()))
        .title("Overview \\ OpenAV")
        .inner_size(1280.0, 820.0)
        .min_inner_size(900.0, 600.0)
        .decorations(false)
        .visible(false)
        .build()
        .map_err(|e| e.to_string())
}

/// Opens the tray popup anchored at `at`. A popup opened by a click closes when it loses focus;
/// a `pinned` one (`--popup`) stays until Escape or one of its buttons, because a start from
/// another program does not make this one the foreground program (D-312).
fn show_tray_popup(app: &AppHandle, at: (f64, f64), pinned: bool) {
    if let Ok(mut a) = state(app).tray_anchor.lock() {
        *a = Some(at);
    }
    if let Some(w) = app.get_webview_window("tray") {
        let _ = w.emit("refresh", ());
        return;
    }
    let built =
        WebviewWindowBuilder::new(app, "tray", WebviewUrl::App("index.html?view=tray".into()))
            .title("OpenAV")
            .inner_size(340.0, 200.0)
            .decorations(false)
            .resizable(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .visible(false)
            .build();
    let Ok(w) = built else {
        return;
    };
    state(app).tray_shown.store(false, Ordering::SeqCst);
    if pinned {
        return;
    }
    let handle = w.clone();
    w.on_window_event(move |e| {
        let tauri::WindowEvent::Focused(focused) = e else {
            return;
        };
        let st = state(handle.app_handle());
        // The web view takes the focus while the window is still hidden and gives it up
        // when the window is shown; only a loss after that is the user's.
        if !st.tray_shown.load(Ordering::SeqCst) {
            return;
        }
        st.tray_focused.store(*focused, Ordering::SeqCst);
        if !*focused {
            let closing = handle.clone();
            std::thread::spawn(move || {
                std::thread::sleep(TRAY_BLUR_GRACE);
                let st = state(closing.app_handle());
                if st.tray_shown.load(Ordering::SeqCst) && !st.tray_focused.load(Ordering::SeqCst) {
                    let _ = closing.close();
                }
            });
        }
    });
}

fn open_alert(app: &AppHandle, id: u64) {
    let label = format!("alert-{id}");
    if app.get_webview_window(&label).is_some() {
        return;
    }
    let _ = WebviewWindowBuilder::new(
        app,
        &label,
        WebviewUrl::App(format!("index.html?view=alert&id={id}").into()),
    )
    .title("OpenAV")
    .inner_size(520.0, 360.0)
    .decorations(false)
    .resizable(false)
    .always_on_top(true)
    .center()
    .visible(false)
    .build();
}

/// Opens an alert for each new Malicious finding (in passive mode as well; D-310).
fn watch(app: AppHandle) {
    loop {
        std::thread::sleep(WATCH_EVERY);
        let st = state(&app);
        let Ok((items, _)) = page(&st.service, None, 20) else {
            continue;
        };
        let base = st.baseline.load(Ordering::SeqCst);
        if base == 0 {
            // First answer: what exists already is not new.
            let newest = items.first().map_or(1, |f| f.id);
            st.baseline.store(newest.max(1), Ordering::SeqCst);
            continue;
        }
        for f in items.iter().rev() {
            let new = f.id > base && f.verdict == Verdict::Malicious && !f.reviewed && !f.trusted;
            if !new {
                continue;
            }
            let fresh = st
                .alerted
                .lock()
                .map(|mut a| a.insert(f.id))
                .unwrap_or(false);
            if fresh {
                let handle = app.clone();
                let id = f.id;
                let _ = app.run_on_main_thread(move || open_alert(&handle, id));
            }
        }
    }
}

/// One app per session: a second start asks the first to show its window.
fn single_instance() -> Option<usize> {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};
    let name: Vec<u16> = SHOW_EVENT
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: a NUL-terminated name; default security; auto-reset, not signalled.
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
    // SAFETY: reads this thread's last error right after the call.
    let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if event.is_null() {
        return None;
    }
    if existed {
        // SAFETY: the event handle just opened.
        unsafe { SetEvent(event) };
        return None;
    }
    Some(event as usize)
}

fn wait_for_show(app: AppHandle, event: usize) {
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    loop {
        // SAFETY: the event handle owned by this process for its whole life.
        unsafe { WaitForSingleObject(event as windows_sys::Win32::Foundation::HANDLE, INFINITE) };
        let handle = app.clone();
        let _ = app.run_on_main_thread(move || {
            if let Ok(w) = main_window(&handle) {
                let _ = w.show();
                let _ = w.set_focus();
            }
        });
    }
}

/// Runs the app; `--background` starts with the tray only (the logon start, D-310);
/// `--route PAGE` opens the main window on that page; `--popup` also opens the tray popup at
/// the bottom-right corner of the primary work area, as a click on the icon would (D-311), and
/// keeps it open when it loses focus (D-312).
pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let background = args.iter().any(|a| a == "--background");
    let popup = args.iter().any(|a| a == "--popup");
    let route: Option<String> = args
        .iter()
        .position(|a| a == "--route")
        .and_then(|i| args.get(i.saturating_add(1)))
        .filter(|r| valid_route(r))
        .cloned();
    let Some(event) = single_instance() else {
        return ExitCode::SUCCESS;
    };
    let service = match Service::locate() {
        Ok(s) => s,
        Err(_) => return ExitCode::from(1),
    };
    let tray_icon = mark::tile(32).ok();
    let built = tauri::Builder::default()
        .manage(AppState {
            service,
            alerted: Mutex::new(BTreeSet::new()),
            baseline: AtomicU64::new(0),
            tray_anchor: Mutex::new(None),
            tray_shown: AtomicBool::new(false),
            tray_focused: AtomicBool::new(false),
        })
        .invoke_handler(tauri::generate_handler![
            brand,
            overview,
            findings,
            finding,
            move_to_vault,
            show_in_folder,
            vault,
            trust,
            vault_restore,
            vault_delete,
            scan_status,
            scan_start,
            scan_control,
            choose_folder,
            event_log,
            settings,
            set_switch,
            protection,
            boot_records,
            take_baseline,
            shadow_copies,
            verify_log,
            identify_ransomware,
            analyze_capture,
            choose_file,
            processes,
            scan_memory,
            choose_save,
            restore_from_shadow,
            undelete_list,
            undelete_extract,
            remote_settings,
            save_remote,
            consent_notice,
            consent_set,
            ask_remote,
            test_sandbox,
            sandbox_preflight,
            cape_vm,
            cape_vm_run,
            cape_vm_progress,
            open_source,
            tray_view,
            alert_view,
            open_main,
            tray_ready,
            alert_ready
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut tray = tauri::tray::TrayIconBuilder::with_id("openav").tooltip("OpenAV");
            if let Some(t) = &tray_icon {
                tray = tray.icon(tauri::image::Image::new_owned(
                    t.data.clone(),
                    t.size,
                    t.size,
                ));
            }
            tray.on_tray_icon_event(move |_tray, e| {
                if let tauri::tray::TrayIconEvent::Click {
                    position,
                    button_state: tauri::tray::MouseButtonState::Up,
                    ..
                } = e
                {
                    show_tray_popup(&handle, (position.x, position.y), false);
                }
            })
            .build(app)?;
            if popup && let Ok(Some(m)) = app.primary_monitor() {
                let area = m.work_area();
                let right = f64::from(area.position.x) + f64::from(area.size.width);
                let bottom = f64::from(area.position.y) + f64::from(area.size.height);
                show_tray_popup(app.handle(), (right, bottom), true);
            }
            if !background {
                let w = main_window_on(app.handle(), route.as_deref())
                    .map_err(std::io::Error::other)?;
                w.show()?;
            }
            let watcher = app.handle().clone();
            std::thread::spawn(move || watch(watcher));
            let shower = app.handle().clone();
            std::thread::spawn(move || wait_for_show(shower, event));
            Ok(())
        })
        .on_window_event(|window, e| {
            // Closing the main window hides it: the tray keeps running.
            if let tauri::WindowEvent::CloseRequested { api, .. } = e
                && window.label() == "main"
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!());
    match built {
        Ok(app) => {
            app.run(|_, e| {
                // The app lives in the tray: closing every window does not end it.
                if let tauri::RunEvent::ExitRequested { api, code, .. } = e
                    && code.is_none()
                {
                    api.prevent_exit();
                }
            });
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::from(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nowhere() -> Service {
        Service {
            endpoint: Endpoint("\\\\.\\pipe\\OpenAV-test-no-such-pipe".into()),
            server: PathBuf::from("C:\\no\\such\\av-service.exe"),
            install: PathBuf::from("C:\\no\\such"),
        }
    }

    /// No elevated command line is started with an argument the web view could have shaped.
    #[test]
    fn elevated_arguments_are_words_numbers_and_ids_only() {
        let s = nowhere();
        for bad in [
            vec!["service", "trust", "1 & calc"],
            vec!["service", "vault-restore", "..\\x"],
            vec!["service", "set-switch", "respond", "on\""],
            vec!["service", ""],
            vec!["service", "vault-restore", "--help"],
            vec!["service", "vault-delete", "-x"],
        ] {
            let e = elevated(&s, &bad).unwrap_err();
            assert_eq!(
                (e.kind, e.message.as_str()),
                ("failed", "bad argument"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn cape_vm_commands_take_only_checked_paths() {
        let p = |s: &str| PathBuf::from(s);
        let script = p("C:\\Program Files\\OpenAV\\cape-vm\\02-create-vm.ps1");
        let base = p("C:\\ProgramData\\OpenAV-cape-vm");
        let c = cape_vm_command(
            &script,
            &["-Profile Balanced".to_owned()],
            CapeOut::Admin {
                base: &base,
                id: "18f3a2b4c5d6e7f800001234",
            },
        )
        .unwrap();
        assert!(c.contains("-File \"C:\\Program Files\\OpenAV\\cape-vm\\02-create-vm.ps1\" -Profile Balanced -Json'"), "{c}");
        // The elevated side refuses a linked or foreign-owned output folder, secures it and
        // creates a fresh run folder (audit M-3).
        assert!(c.contains("ReparsePoint) { exit 90 }"));
        assert!(c.contains("exit 91"));
        assert!(c.contains("SetAccessRuleProtection($true, $false)"));
        assert!(c.contains("$dir = Join-Path $base '18f3a2b4c5d6e7f800001234'; New-Item"));
        assert!(c.ends_with("exit $p.ExitCode"));
        for bad_id in ["", "short", "zz3a2b4c5d6e7f80", "18f3a2b4'; calc; '"] {
            assert!(
                cape_vm_command(
                    &script,
                    &[],
                    CapeOut::Admin {
                        base: &base,
                        id: bad_id
                    }
                )
                .is_none(),
                "{bad_id}"
            );
        }
        let user = cape_vm_command(
            &p("C:\\Program Files\\OpenAV\\cape-vm\\07-guest-check.ps1"),
            &[],
            CapeOut::User {
                result: &p("C:\\Users\\u\\r.json"),
                progress: &p("C:\\Users\\u\\p.log"),
            },
        )
        .unwrap();
        assert!(
            user.starts_with(
                "$result = 'C:\\Users\\u\\r.json'; $progress = 'C:\\Users\\u\\p.log'; "
            )
        );
        for bad in ["C:\\it's\\x.ps1", "C:\\a\"b.ps1", "C:\\a`b.ps1", ""] {
            assert!(
                cape_vm_command(
                    &p(bad),
                    &[],
                    CapeOut::User {
                        result: &p("C:\\r"),
                        progress: &p("C:\\g")
                    }
                )
                .is_none(),
                "{bad}"
            );
        }
        assert!(!ps_path_ok("C:\\a\nb"));
        // A trailing backslash would escape the closing quote (audit M-2).
        assert!(cape_vm_file_ok("C:\\iso\\ubuntu.iso"));
        assert!(!cape_vm_file_ok("C:\\iso\\"));
        assert!(!cape_vm_file_ok("C:\\it's.iso"));
        assert!(!cape_vm_file_ok("relative.iso"));
    }

    #[test]
    fn keys_and_scopes_are_checked() {
        assert_eq!(key_text("  sk-ant-abc123 \n"), Some("sk-ant-abc123"));
        assert_eq!(key_text("a b"), None);
        assert_eq!(key_text("a\nb"), None);
        assert_eq!(key_text(""), None);
        assert_eq!(key_text(&"k".repeat(4097)), None);
        for ok in ["cape-lookup", "cape-upload", "llm", "local-sandbox"] {
            assert_eq!(scope_ok(ok).ok(), Some(ok));
        }
        for bad in ["", "--accept", "all", "llm "] {
            assert!(scope_ok(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_argument_kind_is_checked() {
        let ok = [
            (Arg::Word("recover"), "recover"),
            (Arg::Flag("--to"), "--to"),
            (
                Arg::Path("C:\\Users\\u\\a b.docx"),
                "\"C:\\Users\\u\\a b.docx\"",
            ),
            (Arg::Drive("D:"), "D:"),
            (
                Arg::Device("\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12"),
                "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12",
            ),
            (Arg::Text("report 2026.docx"), "\"report 2026.docx\""),
        ];
        for (a, want) in ok {
            assert_eq!(a.render().as_deref(), Some(want), "{a:?}");
        }
        for bad in [
            Arg::Flag("-x"),
            Arg::Flag("--To"),
            Arg::Path("C:\\dir\\"),
            Arg::Path("-C:\\x"),
            Arg::Drive("C"),
            Arg::Drive("1:"),
            Arg::Drive("C:\\"),
            Arg::Device("\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1"),
            Arg::Device("\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1 x"),
            Arg::Text("-x"),
            Arg::Text("a\"b"),
            Arg::Text("a&b"),
            Arg::Text(""),
        ] {
            assert_eq!(bad.render(), None, "{bad:?}");
        }
    }

    #[test]
    fn picked_paths_never_read_as_options() {
        for ok in [
            "C:\\Users\\u\\Desktop",
            "d:\\x.pcap",
            "\\\\server\\share\\a",
        ] {
            assert!(picked_path(ok), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "--lists",
            "C:",
            "C:x",
            "relative\\x",
            "\\\\?\\C:\\x",
            "\\\\.\\PhysicalDrive0",
            "C:\\a\"b",
            "C:\\a\0b",
        ] {
            assert!(!picked_path(bad), "{bad}");
        }
        assert!(!picked_path(&format!("C:\\{}", "a".repeat(4096))));
    }

    #[test]
    fn start_routes_are_a_closed_list() {
        for ok in [
            "overview",
            "vault",
            "protection",
            "settings/about",
            "finding/42",
        ] {
            assert!(valid_route(ok), "{ok}");
        }
        for bad in [
            "",
            "finding/",
            "finding/4a",
            "../x",
            "overview?x",
            "https://x",
            "finding/1/2",
        ] {
            assert!(!valid_route(bad), "{bad}");
        }
    }

    /// A service that is not running is "unreachable" (the screen says so; never an empty
    /// list).
    #[test]
    fn a_missing_service_is_unreachable() {
        let e = nowhere().call(&Request::Status).unwrap_err();
        assert_eq!(e.kind, "unreachable", "{}", e.message);
    }
}
