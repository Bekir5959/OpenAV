// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The settings window (Phase 12 WP C, D-303): one check box per [`SWITCHES`] entry, OK and
//! Cancel, plain Win32 controls (no markup). It runs in an elevated `av-tray --settings`
//! started by the tray through a UAC prompt; it reads the configuration file of the data
//! directory and applies a change by piping the new text to `av-cli service set-config -`
//! next to it, so the service (which admits only the administrator CLI for `set_config`,
//! D-267) validates, records and applies it. The tray itself stays an unprivileged, read-only
//! client.

use std::cell::RefCell;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON,
    CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    HMENU, IDCANCEL, IDOK, IsDialogMessageW, MSG, PostQuitMessage, RegisterClassW, SW_SHOW,
    SendMessageW, ShowWindow, TranslateMessage, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_SETFONT,
    WNDCLASSW, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

use crate::settings::{SWITCHES, Settings, read_config};
use crate::ui::{truncate_utf16, wide};

/// Check-box states (`BST_UNCHECKED`, `BST_CHECKED`).
const BST_UNCHECKED: u32 = 0;
const BST_CHECKED: u32 = 1;
/// The window class.
const CLASS: &str = "OpenAV.Settings";
/// First check-box identifier.
const FIRST_BOX: usize = 100;
/// Layout in pixels.
const MARGIN: i32 = 12;
const ROW: i32 = 24;
const WIDTH: i32 = 460;
const BUTTON_W: i32 = 90;
const BUTTON_H: i32 = 26;
/// Rows of check boxes (a dozen; the cast cannot truncate).
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
const ROWS: i32 = SWITCHES.len() as i32;
/// The first check box's top.
const BOXES_Y: i32 = MARGIN + ROW + MARGIN / 2;
/// The buttons' top.
const BUTTONS_Y: i32 = BOXES_Y + ROW * ROWS + MARGIN;
/// Window height (buttons, margin and the caption).
const HEIGHT: i32 = BUTTONS_Y + BUTTON_H + 2 * MARGIN + 40;
/// The OK button's left edge (Cancel follows it).
const OK_X: i32 = WIDTH - 2 * (BUTTON_W + MARGIN) - MARGIN;
const CANCEL_X: i32 = OK_X + BUTTON_W + MARGIN;
/// Longest CLI output shown in a message box (UTF-16 units).
const OUTPUT_MAX: usize = 2000;

struct Dialog {
    boxes: Vec<HWND>,
    settings: Settings,
    cli: PathBuf,
}

thread_local! {
    static DIALOG: RefCell<Option<Dialog>> = const { RefCell::new(None) };
}

fn with_dialog<R>(f: impl FnOnce(&mut Dialog) -> R) -> Option<R> {
    DIALOG.with(|c| {
        let mut g = c.try_borrow_mut().ok()?;
        g.as_mut().map(f)
    })
}

/// The window, owned by the thread that created it.
#[derive(Debug)]
pub(crate) struct Window {
    hwnd: HWND,
}

impl Window {
    /// Creates the (visible) window for `settings`; OK pipes the result to `cli`.
    pub(crate) fn create(settings: Settings, cli: PathBuf) -> Result<Self, String> {
        if DIALOG.with(|c| c.borrow().is_some()) {
            return Err("this thread already has a settings window".into());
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
            // COLOR_BTNFACE + 1: the dialog background.
            hbrBackground: 16usize as _,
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
        let title = wide("OpenAV settings");
        // SAFETY: valid NUL-terminated strings; a top-level window without a parent.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                class.as_ptr(),
                title.as_ptr(),
                WS_CAPTION | WS_SYSMENU,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                WIDTH,
                HEIGHT,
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
        child(
            hwnd,
            "STATIC",
            "Folders, lists and numbers: av-cli service set-config.",
            0,
            0,
            (MARGIN, MARGIN, WIDTH.saturating_sub(3 * MARGIN), ROW),
        );
        let mut y = BOXES_Y;
        let values = settings.values();
        let mut boxes = Vec::with_capacity(SWITCHES.len());
        for (i, sw) in SWITCHES.iter().enumerate() {
            let indent = if sw.requires.is_some() {
                3 * MARGIN
            } else {
                MARGIN
            };
            let b = child(
                hwnd,
                "BUTTON",
                sw.label,
                BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
                FIRST_BOX.saturating_add(i),
                (
                    indent,
                    y,
                    WIDTH.saturating_sub(indent).saturating_sub(2 * MARGIN),
                    ROW,
                ),
            );
            let state = if values.get(i).copied().unwrap_or(false) {
                BST_CHECKED
            } else {
                BST_UNCHECKED
            };
            // SAFETY: our check box; BM_SETCHECK takes the state in wParam.
            unsafe { SendMessageW(b, BM_SETCHECK, state as usize, 0) };
            boxes.push(b);
            y = y.saturating_add(ROW);
        }
        child(
            hwnd,
            "BUTTON",
            "OK",
            BS_DEFPUSHBUTTON as u32 | WS_TABSTOP,
            IDOK as usize,
            (OK_X, BUTTONS_Y, BUTTON_W, BUTTON_H),
        );
        child(
            hwnd,
            "BUTTON",
            "Cancel",
            BS_PUSHBUTTON as u32 | WS_TABSTOP,
            IDCANCEL as usize,
            (CANCEL_X, BUTTONS_Y, BUTTON_W, BUTTON_H),
        );
        DIALOG.with(|c| {
            *c.borrow_mut() = Some(Dialog {
                boxes,
                settings,
                cli,
            });
        });
        with_dialog(Dialog::refresh);
        Ok(Self { hwnd })
    }

    /// The check-box states.
    #[cfg(test)]
    pub(crate) fn values(&self) -> Option<Vec<bool>> {
        with_dialog(|d| d.values())
    }

    /// Whether each check box can be changed now.
    #[cfg(test)]
    pub(crate) fn enabled(&self) -> Option<Vec<bool>> {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
        with_dialog(|d| {
            d.boxes
                .iter()
                // SAFETY: our child windows.
                .map(|&b| unsafe { IsWindowEnabled(b) } != 0)
                .collect()
        })
    }

    /// Ticks or clears check box `index` as a click would.
    #[cfg(test)]
    pub(crate) fn click(&self, index: usize) {
        let Some(b) = with_dialog(|d| d.boxes.get(index).copied()).flatten() else {
            return;
        };
        let id = FIRST_BOX.saturating_add(index);
        // SAFETY: our check box and window; BM_GETCHECK/BM_SETCHECK and the WM_COMMAND a click
        // sends (identifier in the low word, BN_CLICKED in the high word, the control).
        unsafe {
            let on = SendMessageW(b, BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
            let next = if on { BST_UNCHECKED } else { BST_CHECKED };
            SendMessageW(b, BM_SETCHECK, next as usize, 0);
            SendMessageW(
                self.hwnd,
                WM_COMMAND,
                (id & 0xFFFF) | ((BN_CLICKED as usize) << 16),
                b as isize,
            );
        }
    }

    /// The configuration text OK would apply.
    #[cfg(test)]
    pub(crate) fn text(&self) -> Option<Result<String, String>> {
        with_dialog(|d| d.settings.with_values(&d.values()))
    }

    /// Shows the window and runs its message loop until it is closed.
    pub(crate) fn run(&self) -> i32 {
        // SAFETY: our window.
        unsafe { ShowWindow(self.hwnd, SW_SHOW) };
        let mut msg = MSG {
            hwnd: std::ptr::null_mut(),
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        };
        loop {
            // SAFETY: `msg` is a valid MSG buffer.
            let r = unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) };
            if r == 0 {
                return i32::try_from(msg.wParam).unwrap_or(1);
            }
            if r == -1 {
                return 1;
            }
            // SAFETY: a message just retrieved for this thread; IsDialogMessageW gives the
            // window Tab and Enter navigation.
            unsafe {
                if IsDialogMessageW(self.hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: our window; destroying an already destroyed window fails harmlessly.
        unsafe { DestroyWindow(self.hwnd) };
        DIALOG.with(|c| {
            if let Ok(mut g) = c.try_borrow_mut() {
                *g = None;
            }
        });
    }
}

fn child(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    id: usize,
    (x, y, w, h): (i32, i32, i32, i32),
) -> HWND {
    let class = wide(class);
    let text = wide(text);
    // SAFETY: valid NUL-terminated strings; `id` is the child identifier (passed as the menu
    // handle, as documented for child windows); the font is a shared stock object.
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            parent,
            id as HMENU,
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null(),
        );
        SendMessageW(
            hwnd,
            WM_SETFONT,
            GetStockObject(DEFAULT_GUI_FONT) as usize,
            1,
        );
        hwnd
    }
}

impl Dialog {
    fn values(&self) -> Vec<bool> {
        self.boxes
            .iter()
            // SAFETY: our check boxes.
            .map(|&b| unsafe { SendMessageW(b, BM_GETCHECK, 0, 0) } == BST_CHECKED as isize)
            .collect()
    }

    /// Greys out the switches whose requirement is off.
    fn refresh(&mut self) {
        let values = self.values();
        for (i, &b) in self.boxes.iter().enumerate() {
            let on = Settings::applies(&values, i);
            // SAFETY: our check box.
            unsafe { EnableWindow(b, i32::from(on)) };
        }
    }
}

/// What a click on OK leads to, decided while the dialog state is borrowed and carried out
/// after it is released (a message box runs a nested message loop).
enum Outcome {
    Applied,
    Failed(String),
}

fn apply(text: &str, cli: &Path) -> Outcome {
    use std::os::windows::process::CommandExt;
    /// No console window for the CLI.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // This window runs elevated: it starts only an installed av-cli (audit B-19, D-327).
    if let Err(e) = av_ipc::trust::check_elevation_target(cli) {
        return Outcome::Failed(e);
    }
    let child = Command::new(cli)
        .args(["service", "set-config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Outcome::Failed(format!("{}: {e}", cli.display())),
    };
    // The configuration is written on its own thread while stdout and stderr are drained, so a
    // child that answers before reading all of its input cannot block both sides (audit B-20).
    let input = child.stdin.take().map(|mut i| {
        let text = text.to_owned();
        std::thread::spawn(move || i.write_all(text.as_bytes()))
    });
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return Outcome::Failed(format!("{}: {e}", cli.display())),
    };
    match input.map(std::thread::JoinHandle::join) {
        None | Some(Ok(Ok(()))) => {}
        Some(Ok(Err(e))) => return Outcome::Failed(format!("{}: {e}", cli.display())),
        Some(Err(_)) => return Outcome::Failed(format!("{}: input thread failed", cli.display())),
    }
    if out.status.success() {
        Outcome::Applied
    } else {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Escape line by line so that the CLI's own line breaks stay readable.
        let escaped: Vec<String> = text.lines().map(crate::escape).collect();
        Outcome::Failed(truncate_utf16(&escaped.join("\n"), OUTPUT_MAX))
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match catch_unwind(AssertUnwindSafe(|| handle(hwnd, msg, wparam))) {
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

fn handle(hwnd: HWND, msg: u32, wparam: WPARAM) -> Option<LRESULT> {
    match msg {
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let code = (wparam >> 16) & 0xFFFF;
            if id == IDOK as usize {
                on_ok(hwnd);
            } else if id == IDCANCEL as usize {
                // SAFETY: our window.
                unsafe { DestroyWindow(hwnd) };
            } else if id >= FIRST_BOX && code == BN_CLICKED as usize {
                with_dialog(Dialog::refresh);
            }
            Some(0)
        }
        WM_CLOSE => {
            // SAFETY: our window.
            unsafe { DestroyWindow(hwnd) };
            Some(0)
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            Some(0)
        }
        _ => None,
    }
}

fn on_ok(hwnd: HWND) {
    let Some((text, cli)) = with_dialog(|d| (d.settings.with_values(&d.values()), d.cli.clone()))
    else {
        return;
    };
    let outcome = match text {
        Ok(t) => apply(&t, &cli),
        Err(e) => Outcome::Failed(crate::escape(&e)),
    };
    match outcome {
        Outcome::Applied => {
            crate::tray::message_box(
                "The service accepted and applied the new settings.",
                "OpenAV settings",
                false,
            );
            // SAFETY: our window.
            unsafe { DestroyWindow(hwnd) };
        }
        Outcome::Failed(e) => crate::tray::message_box(
            &format!("The settings were not applied:\n\n{e}"),
            "OpenAV settings",
            true,
        ),
    }
}

/// Runs the settings window for the service whose data directory is `data_dir`; `av-cli` is
/// the one next to this program.
///
/// # Errors
/// The configuration cannot be read or parsed, or the window cannot be created.
pub fn run(data_dir: &Path) -> Result<i32, String> {
    let text = read_config(data_dir)?;
    let settings = Settings::parse(&text)?;
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let cli = exe
        .parent()
        .ok_or("own directory unknown")?
        .join(format!("av-cli{}", std::env::consts::EXE_SUFFIX));
    let window = Window::create(settings, cli)?;
    Ok(window.run())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_boxes_follow_the_configuration_and_their_requirements() {
        let settings =
            Settings::parse("[driver]\nenabled = true\nenforce = true\n[guard]\nenabled = false\n")
                .unwrap();
        let w = Window::create(settings, PathBuf::from("av-cli.exe")).unwrap();
        let values = w.values().unwrap();
        assert_eq!(values.len(), SWITCHES.len());
        assert!(values[9] && values[10] && !values[11]);
        let enabled = w.enabled().unwrap();
        assert!(enabled[10] && enabled[11], "driver and enforce on");
        assert!(!enabled[6], "terminate needs the guard");
        // Turning the driver off greys out enforce and block-suspicious; OK leaves them as the
        // file has them (the service ignores them while the driver is off).
        w.click(9);
        let enabled = w.enabled().unwrap();
        assert!(!enabled[10] && !enabled[11]);
        let t: toml::Table = w.text().unwrap().unwrap().parse().unwrap();
        assert_eq!(t["driver"]["enabled"].as_bool(), Some(false));
        assert_eq!(t["driver"]["enforce"].as_bool(), Some(true));
        // Turning the guard on enables its options.
        w.click(3);
        assert!(w.enabled().unwrap()[6]);
        drop(w);
        assert!(
            Window::create(Settings::parse("").unwrap(), PathBuf::new()).is_ok(),
            "a new window after the old one is gone"
        );
    }
}
