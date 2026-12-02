// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The Windows tray (Phase 12 WP B, D-301, D-302).
//!
//! A hidden top-level window (message-only windows do not receive Explorer's `TaskbarCreated`
//! broadcast) owns one notification-area icon. The relay and the status poll run on background
//! threads and hand their results to the window through a bounded channel plus a posted
//! message; the window thread owns the [`Model`] and only renders it: icon, tooltip, balloon
//! notifications (Windows 10/11 show them as toasts), the context menu and two message boxes.
//! No text is ever interpreted: the shell and the message box draw plain text, `&` is doubled
//! in menu items, and everything from the service was escaped by the model.
//!
//! The window procedure never unwinds into the system: a panic ends the message loop.

use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use av_ipc::ServiceStatus;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM,
    LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT,
    NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, IDI_ERROR, IDI_SHIELD, IDI_WARNING, KillTimer,
    LoadIconW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG,
    MessageBoxW, PM_REMOVE, PeekMessageW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, TPM_NONOTIFY, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_NULL,
    WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};

use crate::ui::{
    self, Command, Icon, Level, MenuItem, Model, Notification, PAUSE_FOR, StatusError, wide,
    wide_buf,
};
use crate::{Event, RelayOptions, Target, fetch_status, relay};

/// The icon's callback message.
const WM_TRAY: u32 = WM_APP + 1;
/// "The channel has messages".
const WM_INBOX: u32 = WM_APP + 2;
/// The one-second timer (rate-limit summaries, pause expiry, re-adding a missing icon).
const TIMER_ID: usize = 1;
/// The icon's identifier.
const ICON_ID: u32 = 1;
/// Messages the channel holds; a full channel makes the producer wait (no unbounded memory).
const INBOX: usize = 4096;
/// Most channel messages applied per window message (the menu stays responsive in a flood).
const DRAIN_MAX: usize = 512;
/// Seconds between attempts to add the icon while the notification area is missing.
const ADD_RETRY_SECS: u32 = 10;
/// The window class.
const CLASS: &str = "OpenAV.Tray";
/// The per-session single-instance mutex.
const MUTEX: &str = "Local\\OpenAV.Tray";

/// What the background threads hand to the window.
#[derive(Debug)]
pub enum Msg {
    /// A relay event.
    Event(Event),
    /// A status poll.
    Status(Result<ServiceStatus, StatusError>),
}

/// `TaskbarCreated`: Explorer restarted and the icon must be added again.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

struct App {
    hwnd: HWND,
    shell: bool,
    data_dir: Option<PathBuf>,
    model: Model,
    inbox: Receiver<Msg>,
    icon_added: bool,
    shown: Option<(Icon, String)>,
    retry: u32,
    notified: u64,
    last: Option<Notification>,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Runs `f` on the window thread's state; `None` when there is none or it is in use (a nested
/// message loop: the work is picked up by the next message or timer tick).
fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|cell| {
        let mut guard = cell.try_borrow_mut().ok()?;
        guard.as_mut().map(f)
    })
}

/// Hands messages to the window from any thread.
#[derive(Debug, Clone)]
pub struct Poster {
    hwnd: usize,
    tx: SyncSender<Msg>,
}

impl Poster {
    /// Queues `m` (waiting while the channel is full) and wakes the window; `false` when the
    /// window is gone.
    pub fn send(&self, m: Msg) -> bool {
        let mut m = m;
        loop {
            match self.tx.try_send(m) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(back)) => {
                    m = back;
                    // Wake the window in case it missed a message, then wait a little.
                    self.wake();
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        self.wake();
        true
    }

    fn wake(&self) {
        // SAFETY: PostMessageW may be called from any thread with any window handle; a handle
        // of a destroyed window makes it fail, which is harmless (the channel is the truth).
        unsafe {
            PostMessageW(self.hwnd as HWND, WM_INBOX, 0, 0);
        }
    }
}

/// The tray window, owned by the thread that created it.
#[derive(Debug)]
pub struct Window {
    hwnd: HWND,
}

impl Window {
    /// Creates the hidden window on this thread; with `shell`, its icon is added to the
    /// notification area (tests pass `false` and look at the model only). With the service's
    /// `data_dir`, the menu offers the settings window.
    ///
    /// # Errors
    /// This thread already has a tray window, or a Win32 call failed.
    pub fn create(shell: bool, data_dir: Option<PathBuf>) -> Result<(Self, Poster), String> {
        if APP.with(|c| c.borrow().is_some()) {
            return Err("this thread already has a tray window".into());
        }
        let class = wide(CLASS);
        // SAFETY: a null module name returns this program's module handle; no ownership.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
        };
        // SAFETY: `wc` and the class name it points to are valid for the call.
        if unsafe { RegisterClassW(&wc) } == 0 {
            // SAFETY: reads the calling thread's last error.
            let e = unsafe { GetLastError() };
            if e != ERROR_CLASS_ALREADY_EXISTS {
                return Err(format!("RegisterClassW failed ({e})"));
            }
        }
        let message = wide("TaskbarCreated");
        // SAFETY: a valid NUL-terminated string.
        let taskbar = unsafe { RegisterWindowMessageW(message.as_ptr()) };
        TASKBAR_CREATED.store(taskbar, Ordering::Relaxed);
        let title = wide("OpenAV");
        // SAFETY: class and title are valid NUL-terminated strings; the window is never shown.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            // SAFETY: reads the calling thread's last error.
            return Err(format!("CreateWindowExW failed ({})", unsafe {
                GetLastError()
            }));
        }
        let (tx, inbox) = sync_channel(INBOX);
        APP.with(|c| {
            *c.borrow_mut() = Some(App {
                hwnd,
                shell,
                data_dir,
                model: Model::new(),
                inbox,
                icon_added: false,
                shown: None,
                retry: 0,
                notified: 0,
                last: None,
            });
        });
        // SAFETY: our window; a timer without a callback posts WM_TIMER to it.
        unsafe {
            SetTimer(hwnd, TIMER_ID, 1000, None);
        }
        with_app(App::render);
        Ok((
            Self { hwnd },
            Poster {
                hwnd: hwnd as usize,
                tx,
            },
        ))
    }

    /// Dispatches the messages waiting for this thread without blocking; `false` once the
    /// message loop was asked to end.
    pub fn pump(&self) -> bool {
        let mut msg = empty_msg();
        // SAFETY: `msg` is a valid MSG buffer; messages of every window of this thread.
        while unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
            if msg.message == windows_sys::Win32::UI::WindowsAndMessaging::WM_QUIT {
                return false;
            }
            // SAFETY: a message just retrieved for this thread.
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        true
    }

    /// Runs the message loop until the window is closed; returns the exit code.
    #[must_use]
    pub fn run_loop(&self) -> i32 {
        let mut msg = empty_msg();
        loop {
            // SAFETY: `msg` is a valid MSG buffer; messages of every window of this thread.
            let r = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
            if r == 0 {
                return i32::try_from(msg.wParam).unwrap_or(1);
            }
            if r == -1 {
                return 1;
            }
            // SAFETY: a message just retrieved for this thread.
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    /// Reads the model (`None` while it is in use by a nested message loop).
    pub fn with_model<R>(&self, f: impl FnOnce(&Model) -> R) -> Option<R> {
        with_app(|a| f(&a.model))
    }

    /// Notifications shown so far and the last one.
    #[must_use]
    pub fn notified(&self) -> Option<(u64, Option<Notification>)> {
        with_app(|a| (a.notified, a.last.clone()))
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        with_app(App::remove_icon);
        // SAFETY: our window and timer; destroying an already destroyed window fails
        // harmlessly.
        unsafe {
            KillTimer(self.hwnd, TIMER_ID);
            DestroyWindow(self.hwnd);
        }
        APP.with(|c| {
            if let Ok(mut g) = c.try_borrow_mut() {
                *g = None;
            }
        });
    }
}

fn empty_msg() -> MSG {
    MSG {
        hwnd: std::ptr::null_mut(),
        message: 0,
        wParam: 0,
        lParam: 0,
        time: 0,
        pt: POINT { x: 0, y: 0 },
    }
}

impl App {
    fn nid(&self) -> NOTIFYICONDATAW {
        // SAFETY: NOTIFYICONDATAW is plain data (integers, arrays, raw handles, a GUID); all
        // zero is its documented empty value.
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0);
        nid.hWnd = self.hwnd;
        nid.uID = ICON_ID;
        nid
    }

    /// Applies what the channel holds (bounded per call).
    fn drain(&mut self, now: Instant) {
        for _ in 0..DRAIN_MAX {
            let Ok(m) = self.inbox.try_recv() else {
                break;
            };
            let n = match m {
                Msg::Event(e) => self.model.on_event(&e, now),
                Msg::Status(r) => self.model.on_status(r, now),
            };
            if let Some(n) = n {
                self.notify(n);
            }
        }
        self.render();
    }

    fn tick(&mut self, now: Instant) {
        if let Some(n) = self.model.tick(now) {
            self.notify(n);
        }
        if self.shell && !self.icon_added {
            self.retry = self.retry.saturating_add(1);
            if self.retry >= ADD_RETRY_SECS {
                self.retry = 0;
                self.render();
            }
        }
    }

    /// Brings the icon and tooltip in line with the model (adds the icon when missing).
    fn render(&mut self) {
        if !self.shell {
            return;
        }
        let icon = self.model.health().icon();
        let tip = self.model.tooltip();
        if self.icon_added && self.shown.as_ref() == Some(&(icon, tip.clone())) {
            return;
        }
        let mut nid = self.nid();
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP | NIF_MESSAGE;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = stock_icon(icon);
        nid.szTip = wide_buf(&tip);
        if self.icon_added {
            // SAFETY: a fully initialised NOTIFYICONDATAW for our window's icon.
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) } == 0 {
                // The icon is gone (Explorer restarted before its broadcast arrived).
                self.icon_added = false;
                return;
            }
        } else {
            // SAFETY: as above.
            if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } == 0 {
                return;
            }
            nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            // SAFETY: as above; selects the version-4 callback layout.
            unsafe {
                Shell_NotifyIconW(NIM_SETVERSION, &nid);
            }
            self.icon_added = true;
        }
        self.shown = Some((icon, tip));
    }

    fn notify(&mut self, n: Notification) {
        if self.shell {
            if !self.icon_added {
                self.render();
            }
            let mut nid = self.nid();
            nid.uFlags = NIF_INFO;
            nid.szInfoTitle = wide_buf(&n.title);
            nid.szInfo = wide_buf(&n.body);
            nid.dwInfoFlags = match n.level {
                Level::Info => NIIF_INFO,
                Level::Warning => NIIF_WARNING,
                Level::Alarm => NIIF_ERROR,
            };
            // SAFETY: a fully initialised NOTIFYICONDATAW for our window's icon.
            if !self.icon_added || unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) } == 0 {
                self.model.requeue(&n);
                return;
            }
        }
        self.notified = self.notified.saturating_add(1);
        self.last = Some(n);
    }

    fn remove_icon(&mut self) {
        if self.icon_added {
            let nid = self.nid();
            // SAFETY: removes our own icon.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            self.icon_added = false;
        }
    }
}

fn stock_icon(icon: Icon) -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
    let id = match icon {
        Icon::Ok => IDI_SHIELD,
        Icon::Warning => IDI_WARNING,
        Icon::Error => IDI_ERROR,
    };
    // SAFETY: a system icon by its predefined identifier (shared, never destroyed).
    unsafe { LoadIconW(std::ptr::null_mut(), id) }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match catch_unwind(AssertUnwindSafe(|| handle(hwnd, msg, lparam))) {
        Ok(Some(r)) => r,
        // SAFETY: the default handling of a message for our own window.
        Ok(None) => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        Err(_) => {
            // SAFETY: ends this thread's message loop; the state is no longer trusted.
            unsafe { PostQuitMessage(70) };
            0
        }
    }
}

fn handle(hwnd: HWND, msg: u32, lparam: LPARAM) -> Option<LRESULT> {
    let now = Instant::now();
    match msg {
        WM_INBOX => {
            with_app(|a| a.drain(now));
            Some(0)
        }
        WM_TIMER => {
            with_app(|a| {
                a.drain(now);
                a.tick(now);
            });
            Some(0)
        }
        WM_TRAY => {
            // Version 4: the low word of lParam is the event.
            let event = u32::try_from(lparam & 0xFFFF).unwrap_or(0);
            if event == WM_CONTEXTMENU || event == NIN_SELECT || event == NIN_SELECT + 1 {
                show_menu(hwnd, now);
            } else if event == NIN_BALLOONUSERCLICK {
                show_recent(hwnd);
            }
            Some(0)
        }
        WM_DESTROY => {
            with_app(App::remove_icon);
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            Some(0)
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            with_app(|a| {
                a.icon_added = false;
                a.render();
            });
            Some(0)
        }
        _ => None,
    }
}

fn show_menu(hwnd: HWND, now: Instant) {
    // The model is read and released before the menu's own message loop runs.
    let Some((items, data_dir)) = with_app(|a| {
        (
            ui::menu(&a.model, now, a.data_dir.is_some()),
            a.data_dir.clone(),
        )
    }) else {
        return;
    };
    // SAFETY: creates a menu owned here and destroyed below.
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    for item in &items {
        let (flags, id, text) = match item {
            MenuItem::Label(t) => (MF_STRING | MF_GRAYED, 1usize, Some(t.as_str())),
            MenuItem::Command(c, t) => (MF_STRING, usize::from(c.id()), Some(t.as_str())),
            MenuItem::Separator => (MF_SEPARATOR, 0, None),
        };
        let w = text.map(wide);
        let ptr = w.as_ref().map_or(std::ptr::null(), |w| w.as_ptr());
        // SAFETY: our menu; the text is NUL-terminated and copied by the call.
        unsafe {
            AppendMenuW(menu, flags, id, ptr);
        }
    }
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: our window and menu; `pt` is a valid POINT. The foreground switch and the
    // trailing WM_NULL are the documented way to make a notification-area menu close when the
    // user clicks elsewhere.
    let chosen = unsafe {
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let r = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        r
    };
    let command = u16::try_from(chosen).ok().and_then(Command::from_id);
    match command {
        Some(Command::Recent) => show_recent(hwnd),
        Some(Command::Pause) => {
            with_app(|a| a.model.pause(Instant::now(), PAUSE_FOR));
        }
        Some(Command::Resume) => {
            with_app(|a| a.model.resume());
        }
        Some(Command::Settings) => {
            if let Some(dir) = data_dir
                && let Err(e) = open_settings(&dir)
            {
                owned_message_box(hwnd, &crate::escape(&e), "OpenAV settings", true);
            }
        }
        Some(Command::About) => {
            owned_message_box(
                hwnd,
                &ui::about_text(env!("CARGO_PKG_VERSION")),
                "About OpenAV",
                false,
            );
        }
        Some(Command::Exit) => {
            // SAFETY: our window; WM_DESTROY removes the icon and ends the loop.
            unsafe {
                DestroyWindow(hwnd);
            }
        }
        None => {}
    }
}

fn show_recent(hwnd: HWND) {
    let Some(text) = with_app(|a| {
        let t = ui::recent_text(&a.model);
        a.model.acknowledge();
        a.render();
        t
    }) else {
        return;
    };
    owned_message_box(hwnd, &text, "OpenAV — recent alerts", false);
}

/// Starts `av-tray --settings --data-dir DIR` elevated (a UAC prompt; the tray itself never
/// holds administrator rights). A cancelled prompt is not an error.
fn open_settings(data_dir: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::ERROR_CANCELLED;
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    // Only an installed copy is started elevated (audit B-19, D-327).
    av_ipc::trust::check_elevation_target(&exe)?;
    let dir = data_dir
        .to_str()
        .ok_or("the data directory is not valid Unicode")?;
    let exe_w = wide(&exe.to_string_lossy());
    let params = wide(&format!("--settings --data-dir {}", ui::quote_arg(dir)));
    let verb = wide("runas");
    // SAFETY: SHELLEXECUTEINFOW is plain data; all zero is its empty value.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe_w.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    // SAFETY: `info` and the strings it points to live until the call returns.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: reads the calling thread's last error right after the call.
        let e = unsafe { GetLastError() };
        if e != ERROR_CANCELLED {
            return Err(format!("could not start the settings window ({e})"));
        }
    }
    Ok(())
}

/// A modal message box with plain text and no owner window.
pub fn message_box(text: &str, caption: &str, error: bool) {
    owned_message_box(std::ptr::null_mut(), text, caption, error);
}

/// A modal message box with plain text, owned by our window.
fn owned_message_box(hwnd: HWND, text: &str, caption: &str, error: bool) {
    let t = wide(text);
    let c = wide(caption);
    let icon = if error {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    // SAFETY: NUL-terminated strings valid for the call; a null owner is allowed.
    unsafe {
        MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), MB_OK | icon);
    }
}

/// The per-session single-instance guard.
#[derive(Debug)]
struct Instance(windows_sys::Win32::Foundation::HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: a handle from CreateMutexW, closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Runs the tray until the user exits it; `Ok(None)` when another tray already runs in this
/// session.
///
/// # Errors
/// The window or the single-instance mutex could not be created.
pub fn run(
    target: &Target,
    interval: Duration,
    data_dir: Option<PathBuf>,
) -> Result<Option<i32>, String> {
    let name = wide(MUTEX);
    // SAFETY: a NUL-terminated name; default security; not initially owned.
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    // SAFETY: reads the calling thread's last error right after the call.
    let last = unsafe { GetLastError() };
    if mutex.is_null() {
        return Err(format!("CreateMutexW failed ({last})"));
    }
    let _instance = Instance(mutex);
    if last == ERROR_ALREADY_EXISTS {
        return Ok(None);
    }
    let (window, poster) = Window::create(true, data_dir)?;
    let stop = Arc::new(AtomicBool::new(false));

    let relay_thread = {
        let (target, poster, stop) = (target.clone(), poster.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            let opts = RelayOptions {
                interval,
                duration: None,
                since: None,
            };
            let mut sink = |e: Event| {
                if !poster.send(Msg::Event(e)) {
                    stop.store(true, Ordering::Relaxed);
                }
            };
            relay(&target, &opts, &mut sink, &|| stop.load(Ordering::Relaxed));
        })
    };
    let status_thread = {
        let (target, stop) = (target.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if !poster.send(Msg::Status(fetch_status(&target))) {
                    break;
                }
                let started = Instant::now();
                while started.elapsed() < interval && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        })
    };
    let code = window.run_loop();
    stop.store(true, Ordering::Relaxed);
    drop(window);
    // The threads notice the flag within one IPC timeout; a failed join (a panic there) does
    // not change how the tray ended.
    let _ = relay_thread.join();
    let _ = status_thread.join();
    Ok(Some(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alarm() -> av_tlog::Record {
        serde_json::from_value(serde_json::json!({
            "seq": 1, "ts": "2026-12-01T00:00:00Z", "severity": "alarm", "kind": "rt.detection",
            "source": "realtime", "detail": "evil\u{202E}txt.exe", "fields": {},
            "lost": 0, "prev": "0".repeat(64), "mac": "0".repeat(64)
        }))
        .unwrap()
    }

    fn pump_until(w: &Window, done: impl Fn(&Window) -> bool) {
        let started = Instant::now();
        while !done(w) {
            assert!(w.pump(), "the message loop ended");
            assert!(started.elapsed() < Duration::from_secs(10), "timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn posted_messages_reach_the_model() {
        let (w, poster) = Window::create(false, None).unwrap();
        assert!(
            Window::create(false, None).is_err(),
            "one window per thread"
        );
        let status = av_ipc::ServiceStatus {
            integrity_ok: true,
            log: av_ipc::message::LogStatus {
                intact: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let sender = std::thread::spawn(move || {
            assert!(poster.send(Msg::Status(Ok(status))));
            assert!(poster.send(Msg::Event(Event::Connected { head: 0 })));
            assert!(poster.send(Msg::Event(Event::Record(alarm()))));
            poster
        });
        let poster = sender.join().unwrap();
        pump_until(&w, |w| {
            w.with_model(Model::health) == Some(ui::Health::Alarm(1))
        });
        let (count, last) = w.notified().unwrap();
        assert_eq!(count, 1);
        let last = last.unwrap();
        assert_eq!(last.level, Level::Alarm);
        assert!(last.body.contains("evil\\u{202E}txt.exe"), "{}", last.body);
        assert!(!last.body.chars().any(char::is_control));

        // A flood larger than the channel: the producer waits, nothing is lost, the window
        // stays responsive.
        let flood = std::thread::spawn(move || {
            for _ in 0..(INBOX * 2) {
                assert!(poster.send(Msg::Event(Event::Record(alarm()))));
            }
            poster
        });
        let target = u64::try_from(INBOX * 2 + 1).unwrap();
        pump_until(&w, |w| {
            w.with_model(Model::health) == Some(ui::Health::Alarm(target))
        });
        let poster = flood.join().unwrap();
        let (count, _) = w.notified().unwrap();
        assert!(count <= u64::try_from(ui::RATE_MAX).unwrap(), "{count}");

        drop(w);
        assert!(
            !poster.send(Msg::Event(Event::Connected { head: 0 })),
            "window gone"
        );
    }
}
