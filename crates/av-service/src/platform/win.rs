// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows: the SCM service host (service and watchdog), the installer and the event-log
//! fallback (D-171, D-172).
//!
//! Raw `windows-sys` calls only. Every return code is checked; the SCM callbacks (service main,
//! control handler) never unwind into the SCM (`catch_unwind`). The service runs as LocalSystem
//! with its own unrestricted service SID, failure actions that restart it, and a protected DACL
//! (SYSTEM and Administrators full control, interactive and service logons may only query):
//! a non-administrator cannot stop, reconfigure or delete it. An administrator can, which is
//! the user-mode limit (THREAT_MODEL T-213).

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use av_tlog::{Entry, Fallback};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_SPECIFIC_ERROR,
    GetLastError, HANDLE, LocalFree, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_SID_INFO,
    SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW,
};

use av_ipc::Endpoint;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};

use crate::config::{Config, Layout, ResponseMode};
use crate::core::{CoreOptions, ServiceCore};
use crate::host::{Supervisor, WatchdogTarget, run_watchdog};
use crate::watchdog::WatchdogConfig;

/// SCM name of the service.
pub const SERVICE_NAME: &str = "OpenAV";
/// SCM name of the watchdog service (D-172).
pub const WATCHDOG_NAME: &str = "OpenAVWatchdog";
/// Event log source name of the fallback channel.
pub const EVENT_SOURCE: &str = "OpenAV";
/// Protected DACL of the services: SYSTEM and Administrators full control; interactive users
/// (IU) and service logons (SU) query configuration and status, enumerate dependents and
/// interrogate only (no start, stop, change or delete).
pub const SERVICE_SDDL: &str = "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)\
(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";
/// `DELETE` standard access right.
const DELETE_ACCESS: u32 = 0x0001_0000;

pub(crate) fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn wide_str(s: &str) -> Vec<u16> {
    wide(OsStr::new(s))
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// An SCM handle (closed on drop).
pub(crate) struct ScHandle(pub(crate) SC_HANDLE);

impl ScHandle {
    fn new(h: SC_HANDLE, what: &str) -> Result<Self, String> {
        if h.is_null() {
            Err(last_error(what))
        } else {
            Ok(Self(h))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: a valid handle from OpenSCManagerW/OpenServiceW/CreateServiceW, closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Opens the SCM with `access`.
pub(crate) fn open_scm(access: u32) -> Result<ScHandle, String> {
    // SAFETY: null machine and database names select the local active database.
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
    ScHandle::new(h, "OpenSCManagerW")
}

/// Opens service `name` with `access`.
pub(crate) fn open_service(scm: &ScHandle, name: &str, access: u32) -> Result<ScHandle, String> {
    let wname = wide_str(name);
    // SAFETY: valid SCM handle and a NUL-terminated name.
    let h = unsafe { OpenServiceW(scm.0, wname.as_ptr(), access) };
    ScHandle::new(h, &format!("OpenServiceW({name})"))
}

/// The current status of a service (state and process id).
pub(crate) fn query_status(svc: &ScHandle) -> Result<SERVICE_STATUS_PROCESS, String> {
    let mut st = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: valid handle with SERVICE_QUERY_STATUS; the buffer is a SERVICE_STATUS_PROCESS of
    // the size passed.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            std::ptr::addr_of_mut!(st).cast(),
            u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0),
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("QueryServiceStatusEx"));
    }
    Ok(st)
}

/// Starts a service (already running counts as success).
pub(crate) fn start_service(svc: &ScHandle) -> Result<(), String> {
    // SAFETY: valid handle with SERVICE_START; no arguments.
    if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 {
        // SAFETY: reads the calling thread's last error.
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!(
                "StartServiceW: {}",
                std::io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(-1))
            ));
        }
    }
    Ok(())
}

/// Waits until the service reaches `state` (or `timeout` passes).
pub(crate) fn wait_for_state(svc: &ScHandle, state: u32, timeout: Duration) -> bool {
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if query_status(svc).is_ok_and(|s| s.dwCurrentState == state) {
            return true;
        }
        if deadline.is_none_or(|d| Instant::now() >= d) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Writes lost log records and log problems to the Windows Application event log (source
/// [`EVENT_SOURCE`]). The source is not registered with a message file: the viewer shows the
/// text as the event's insertion string.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventLogFallback;

impl EventLogFallback {
    fn report(kind: REPORT_EVENT_TYPE, text: &str) {
        let source = wide_str(EVENT_SOURCE);
        // SAFETY: null server (local machine) and a NUL-terminated source name.
        let h: HANDLE = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
        if h.is_null() {
            // The fallback of the fallback: stderr (lost when no console is attached).
            eprintln!("openav event log unavailable: {text}");
            return;
        }
        let msg = wide_str(text);
        let strings = [msg.as_ptr()];
        // SAFETY: valid event source handle, one NUL-terminated insertion string, no raw data.
        let ok = unsafe {
            ReportEventW(
                h,
                kind,
                0,
                1,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            eprintln!("openav event log write failed: {text}");
        }
        // SAFETY: the handle from RegisterEventSourceW, released once.
        unsafe { DeregisterEventSource(h) };
    }
}

impl Fallback for EventLogFallback {
    fn lost(&self, entry: &Entry, error: &str) {
        Self::report(
            EVENTLOG_ERROR_TYPE,
            &format!(
                "OpenAV could not write a {:?} record ({}: {}) to its event log: {error}",
                entry.severity, entry.kind, entry.detail
            ),
        );
    }

    fn problem(&self, what: &str) {
        Self::report(EVENTLOG_WARNING_TYPE, &format!("OpenAV event log: {what}"));
    }
}

// ---------------------------------------------------------------------------------------------
// Service host
// ---------------------------------------------------------------------------------------------

/// Which of the two services this process is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Service,
    Watchdog,
}

/// What this process runs under the SCM, set before the dispatcher starts.
struct HostArgs {
    name: &'static str,
    mode: Mode,
    data_dir: PathBuf,
}

static HOST: OnceLock<HostArgs> = OnceLock::new();
static CORE: OnceLock<ServiceCore> = OnceLock::new();
/// The SERVICE_STATUS_HANDLE (a pointer value) of this process's service.
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
/// The watchdog service was asked to stop.
static WATCHDOG_STOP: AtomicBool = AtomicBool::new(false);

fn set_status(state: u32, exit: Option<u32>, wait_hint: Duration) {
    let handle = STATUS_HANDLE.load(Ordering::Acquire);
    if handle == 0 {
        return;
    }
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: if exit.is_some() {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            NO_ERROR
        },
        dwServiceSpecificExitCode: exit.unwrap_or(0),
        dwCheckPoint: 0,
        dwWaitHint: u32::try_from(wait_hint.as_millis()).unwrap_or(u32::MAX),
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW for this process's service and
    // is never closed (the SCM owns it); `status` is a valid SERVICE_STATUS.
    unsafe { SetServiceStatus(handle as *mut c_void, &status) };
}

/// The control handler: STOP goes through [`ServiceCore::request_stop`] (which may refuse),
/// SHUTDOWN always stops.
unsafe extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let watchdog = HOST.get().is_some_and(|h| h.mode == Mode::Watchdog);
    let r = catch_unwind(AssertUnwindSafe(|| match control {
        // The watchdog stops when asked; the service notices and starts it again
        // (`tamper.watchdog`, D-172).
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN if watchdog => {
            set_status(SERVICE_STOP_PENDING, None, Duration::from_secs(15));
            WATCHDOG_STOP.store(true, Ordering::Release);
            NO_ERROR
        }
        SERVICE_CONTROL_STOP => {
            if let Some(core) = CORE.get()
                && core.request_stop()
            {
                set_status(SERVICE_STOP_PENDING, None, Duration::from_secs(30));
                core.shutdown();
            } else if CORE.get().is_some() {
                // Refused: the service keeps running and says so.
                set_status(SERVICE_RUNNING, None, Duration::ZERO);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_SHUTDOWN => {
            if let Some(core) = CORE.get() {
                core.record(Entry::new(
                    av_tlog::Severity::Info,
                    "service.stopping",
                    "service",
                    "system shutdown",
                ));
                core.mark_stopped_on_request();
                set_status(SERVICE_STOP_PENDING, None, Duration::from_secs(20));
                core.shutdown();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }));
    r.unwrap_or(ERROR_CALL_NOT_IMPLEMENTED)
}

fn watchdog_body(args: &HostArgs) -> Result<(), String> {
    let image = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let target = WatchdogTarget::new(Endpoint::default_for(&args.data_dir), &args.data_dir, image);
    let mut supervisor = ScmSupervisor::new(SERVICE_NAME);
    set_status(SERVICE_RUNNING, None, Duration::ZERO);
    run_watchdog(
        &target,
        &WatchdogConfig::default(),
        &mut supervisor,
        &|| !WATCHDOG_STOP.load(Ordering::Acquire),
        false,
    );
    Ok(())
}

fn service_body(args: &HostArgs) -> Result<(), String> {
    let mut opts = CoreOptions::for_data_dir(&args.data_dir)?;
    opts.scm_names = Some((SERVICE_NAME.to_string(), WATCHDOG_NAME.to_string()));
    let core = ServiceCore::start(opts)?;
    let _ = CORE.set(core.clone());
    let running = crate::host::run(&core);
    set_status(SERVICE_RUNNING, None, Duration::ZERO);
    while !core.sleep(Duration::from_secs(3600)) {}
    running.stop();
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(args) = HOST.get() else {
            return;
        };
        let wname = wide_str(args.name);
        // SAFETY: NUL-terminated name of the service this process was started for; the handler
        // is a valid `extern "system"` function that never unwinds.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(wname.as_ptr(), Some(control_handler), std::ptr::null())
        };
        if handle.is_null() {
            EventLogFallback::report(
                EVENTLOG_ERROR_TYPE,
                &last_error("RegisterServiceCtrlHandlerExW"),
            );
            return;
        }
        STATUS_HANDLE.store(handle as usize, Ordering::Release);
        set_status(SERVICE_START_PENDING, None, Duration::from_secs(180));
        let body = match args.mode {
            Mode::Service => service_body(args),
            Mode::Watchdog => watchdog_body(args),
        };
        match body {
            Ok(()) => set_status(SERVICE_STOPPED, None, Duration::ZERO),
            Err(e) => {
                EventLogFallback::report(
                    EVENTLOG_ERROR_TYPE,
                    &format!("OpenAV service {} failed: {e}", args.name),
                );
                set_status(SERVICE_STOPPED, Some(1), Duration::ZERO);
            }
        }
    }));
}

/// Hands this process to the SCM as service `name` (blocks until the service has stopped).
fn dispatch(name: &'static str, mode: Mode, data_dir: &Path) -> Result<(), String> {
    HOST.set(HostArgs {
        name,
        mode,
        data_dir: data_dir.to_path_buf(),
    })
    .map_err(|_| "the service host is already set up".to_string())?;
    let mut wname = wide_str(name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: wname.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: a null-terminated table whose name buffer outlives the call (the dispatcher
    // returns only after the service has stopped).
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(last_error(
            "StartServiceCtrlDispatcherW (run `av-service service` only from the SCM)",
        ));
    }
    Ok(())
}

/// The service entry point (`av-service service --data-dir <dir>`, started by the SCM).
///
/// # Errors
/// Not started by the SCM.
pub fn run_service(data_dir: &Path) -> Result<(), String> {
    dispatch(SERVICE_NAME, Mode::Service, data_dir)
}

/// The watchdog service entry point (`av-service watchdog-service --data-dir <dir>`, started
/// by the SCM).
///
/// # Errors
/// Not started by the SCM.
pub fn run_watchdog_service(data_dir: &Path) -> Result<(), String> {
    dispatch(WATCHDOG_NAME, Mode::Watchdog, data_dir)
}

/// Starts service `name` when it is not running (the service keeps its watchdog alive):
/// `Some(problem)` when it had to (or could not), `None` when it runs.
#[must_use]
pub fn ensure_running(name: &str) -> Option<String> {
    let svc = match open_scm(SC_MANAGER_CONNECT)
        .and_then(|scm| open_service(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS))
    {
        Ok(s) => s,
        Err(e) => return Some(format!("service {name} cannot be opened: {e}")),
    };
    let state = match query_status(&svc) {
        Ok(s) => s.dwCurrentState,
        Err(e) => return Some(format!("service {name}: {e}")),
    };
    if state == SERVICE_RUNNING || state == SERVICE_START_PENDING {
        return None;
    }
    let was = if state == SERVICE_STOPPED {
        "stopped"
    } else {
        "stopping or paused"
    };
    if state != SERVICE_STOPPED {
        let _ = wait_for_state(&svc, SERVICE_STOPPED, Duration::from_secs(30));
    }
    Some(match start_service(&svc) {
        Ok(()) => format!("service {name} was {was}; started again"),
        Err(e) => format!("service {name} was {was} and could not be started: {e}"),
    })
}

/// Restarts the service through the SCM; a frozen instance (still running under the last
/// process id the watchdog saw) is terminated first.
#[derive(Debug)]
pub struct ScmSupervisor {
    name: &'static str,
}

impl ScmSupervisor {
    /// A supervisor for service `name`.
    #[must_use]
    pub fn new(name: &'static str) -> Self {
        Self { name }
    }
}

/// Terminates process `pid` (a frozen service instance).
fn terminate(pid: u32) -> Result<(), String> {
    // SAFETY: plain call; the result is checked.
    let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if h.is_null() {
        return Err(last_error("OpenProcess"));
    }
    // SAFETY: valid process handle with PROCESS_TERMINATE.
    let ok = unsafe { TerminateProcess(h, 1) };
    let result = if ok == 0 {
        Err(last_error("TerminateProcess"))
    } else {
        Ok(())
    };
    // SAFETY: the handle from OpenProcess, closed once.
    unsafe { CloseHandle(h) };
    result
}

impl Supervisor for ScmSupervisor {
    fn restart(&mut self, pid: Option<u32>) -> Result<(), String> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let svc = open_service(&scm, self.name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        let status = query_status(&svc)?;
        if status.dwCurrentState != SERVICE_STOPPED
            && let Some(pid) = pid
            && status.dwProcessId == pid
        {
            terminate(pid)?;
        }
        // The SCM's failure actions may already be restarting it: wait until it settles.
        let deadline = Instant::now().checked_add(Duration::from_secs(60));
        loop {
            let s = query_status(&svc)?;
            let settled = s.dwCurrentState == SERVICE_STOPPED
                || (s.dwCurrentState == SERVICE_RUNNING && Some(s.dwProcessId) != pid);
            if settled || deadline.is_none_or(|d| Instant::now() >= d) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        start_service(&svc)
    }
}

// ---------------------------------------------------------------------------------------------
// Installer
// ---------------------------------------------------------------------------------------------

fn quote_arg(s: &OsStr) -> Vec<u16> {
    let mut v = vec![u16::from(b'"')];
    v.extend(s.encode_wide());
    v.push(u16::from(b'"'));
    v
}

fn command_line(exe: &Path, args: &[&OsStr]) -> Vec<u16> {
    let mut line = quote_arg(exe.as_os_str());
    for a in args {
        line.push(u16::from(b' '));
        if a.encode_wide().any(|u| u == u16::from(b' ')) {
            line.extend(quote_arg(a));
        } else {
            line.extend(a.encode_wide());
        }
    }
    line.push(0);
    line
}

fn change_config2<T>(svc: &ScHandle, level: u32, info: &T, what: &str) -> Result<(), String> {
    // SAFETY: valid handle with SERVICE_CHANGE_CONFIG; `info` is the structure documented for
    // `level` and lives for the call.
    if unsafe { ChangeServiceConfig2W(svc.0, level, std::ptr::from_ref(info).cast()) } == 0 {
        return Err(last_error(what));
    }
    Ok(())
}

/// Applies [`SERVICE_SDDL`] to a service.
fn harden(svc: &ScHandle) -> Result<(), String> {
    let sddl = wide_str(SERVICE_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated SDDL; `sd` receives a LocalAlloc'd descriptor freed below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    // SAFETY: valid service handle opened with WRITE_DAC (SERVICE_ALL_ACCESS) and a valid
    // descriptor.
    let ok = unsafe { SetServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd) };
    let result = if ok == 0 {
        Err(last_error("SetServiceObjectSecurity"))
    } else {
        Ok(())
    };
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW; freed once.
    unsafe { LocalFree(sd) };
    result
}

/// Creates service `name` running `exe args…` as LocalSystem, auto-start, restarted by the SCM
/// on failure (also on non-crash failures), with an unrestricted service SID and the hardened
/// DACL.
pub(crate) fn create_service(
    scm: &ScHandle,
    name: &str,
    display: &str,
    description: &str,
    exe: &Path,
    args: &[&OsStr],
) -> Result<ScHandle, String> {
    let wname = wide_str(name);
    let wdisplay = wide_str(display);
    let path = command_line(exe, args);
    // SAFETY: valid SCM handle with SC_MANAGER_CREATE_SERVICE; NUL-terminated strings; null
    // group, tag, dependencies, account (LocalSystem) and password.
    let h = unsafe {
        CreateServiceW(
            scm.0,
            wname.as_ptr(),
            wdisplay.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    let svc = ScHandle::new(h, &format!("CreateServiceW({name})"))?;
    let mut wdesc = wide_str(description);
    change_config2(
        &svc,
        SERVICE_CONFIG_DESCRIPTION,
        &SERVICE_DESCRIPTIONW {
            lpDescription: wdesc.as_mut_ptr(),
        },
        "service description",
    )?;
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 2_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
    ];
    change_config2(
        &svc,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        &SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: u32::try_from(actions.len()).unwrap_or(0),
            lpsaActions: actions.as_mut_ptr(),
        },
        "failure actions",
    )?;
    change_config2(
        &svc,
        SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        &SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: 1,
        },
        "failure actions flag",
    )?;
    change_config2(
        &svc,
        SERVICE_CONFIG_SERVICE_SID_INFO,
        &SERVICE_SID_INFO {
            dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
        },
        "service SID",
    )?;
    harden(&svc)?;
    Ok(svc)
}

/// Writes the initial configuration into a freshly created private data directory.
fn write_config(data_dir: &Path, watch: &[PathBuf], passive: bool) -> Result<(), String> {
    let layout = Layout::new(data_dir);
    layout
        .create()
        .map_err(|e| format!("data directory: {e}"))?;
    let mut config = Config::default();
    config.realtime.roots = watch.to_vec();
    if passive {
        config.response = ResponseMode::Passive;
    }
    let text = config.render()?;
    std::fs::write(layout.config_file(), text).map_err(|e| format!("configuration: {e}"))
}

/// Installs and starts the service (administrator; CLAUDE.md §5: only on the Windows CI runner
/// or in the test VM).
///
/// # Errors
/// Any SCM or file error (a partly installed service is removed again).
pub fn install(data_dir: &Path, watch: &[PathBuf], passive: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let data_dir = std::path::absolute(data_dir).map_err(|e| format!("data directory: {e}"))?;
    write_config(&data_dir, watch, passive)?;
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let undo = |scm: &ScHandle| {
        let _ = remove_service(scm, WATCHDOG_NAME);
        let _ = remove_service(scm, SERVICE_NAME);
    };
    let services = [
        (
            SERVICE_NAME,
            "OpenAV Service",
            "OpenAV antivirus service: real-time protection, self-protection, signed updates.",
            "service",
        ),
        (
            WATCHDOG_NAME,
            "OpenAV Watchdog",
            "Restarts the OpenAV service when it is killed or frozen.",
            "watchdog-service",
        ),
    ];
    let mut handles = Vec::new();
    for (name, display, description, verb) in services {
        let svc = create_service(
            &scm,
            name,
            display,
            description,
            &exe,
            &[
                OsStr::new(verb),
                OsStr::new("--data-dir"),
                data_dir.as_os_str(),
            ],
        )
        .inspect_err(|_| undo(&scm))?;
        handles.push(svc);
    }
    for svc in &handles {
        start_service(svc).inspect_err(|_| undo(&scm))?;
    }
    for (svc, (name, ..)) in handles.iter().zip(services) {
        if !wait_for_state(svc, SERVICE_RUNNING, Duration::from_secs(180)) {
            return Err(format!("service {name} did not reach the running state"));
        }
    }
    Ok(())
}

/// Stops (when running) and deletes service `name`. A missing service is not an error.
pub(crate) fn remove_service(scm: &ScHandle, name: &str) -> Result<(), String> {
    let svc = match open_service(
        scm,
        name,
        SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS,
    ) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };
    if query_status(&svc).is_ok_and(|s| s.dwCurrentState != SERVICE_STOPPED) {
        let mut st = SERVICE_STATUS::default();
        // SAFETY: valid handle with SERVICE_STOP; output buffer.
        unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) };
        if !wait_for_state(&svc, SERVICE_STOPPED, Duration::from_secs(60)) {
            return Err(format!(
                "service {name} did not stop (authorise the stop first: av-cli service authorise-stop)"
            ));
        }
    }
    // SAFETY: valid handle with DELETE.
    if unsafe { DeleteService(svc.0) } == 0 {
        return Err(last_error(&format!("DeleteService({name})")));
    }
    Ok(())
}

/// Stops and removes the service, then the watchdog (administrator). The service's stop must
/// be authorised first (`av-cli service authorise-stop`); it leaves its stop marker, so the
/// watchdog does not restart it while it is being removed.
///
/// # Errors
/// A service does not stop or cannot be deleted.
pub fn uninstall() -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    remove_service(&scm, SERVICE_NAME)?;
    remove_service(&scm, WATCHDOG_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_command_line_is_quoted() {
        let line = command_line(
            Path::new(r"C:\Program Files\OpenAV\av-service.exe"),
            &[
                OsStr::new("service"),
                OsStr::new("--data-dir"),
                OsStr::new(r"C:\Program Data\x"),
            ],
        );
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\Program Files\OpenAV\av-service.exe" service --data-dir "C:\Program Data\x""#
        );
    }

    #[test]
    fn hardened_dacl_parses() {
        let sddl = wide_str(SERVICE_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: as in `harden`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: allocated by the call above.
        unsafe { LocalFree(sd) };
    }
}
