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
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FILE_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_SPECIFIC_ERROR, GetLastError, HANDLE, LocalFree, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, GetSecurityInfo, NO_MULTIPLE_TRUSTEE,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo,
    TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetAce,
    GetTokenInformation, NO_INHERITANCE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WinInteractiveSid,
};
use windows_sys::Win32::System::Antimalware::InstallELAMCertificateInfo;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyValueW, RegSetValueExW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_LAUNCH_PROTECTED, SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW,
    SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT, SERVICE_LAUNCH_PROTECTED_INFO,
    SERVICE_LAUNCH_PROTECTED_NONE, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_SID_INFO,
    SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW,
};

use av_ipc::Endpoint;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, TerminateProcess,
};

use crate::config::{InstallChoices, Layout};
use crate::core::{CoreOptions, ServiceCore};
use crate::host::{Supervisor, WatchdogTarget, run_watchdog};
use crate::install::{Allow, Role, Security, offending};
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
    /// Writes `text` as a warning event.
    pub(crate) fn report_warning(text: &str) {
        Self::report(EVENTLOG_WARNING_TYPE, text);
    }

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

/// Lets interactive users (the desktop app, the tray, an unelevated `av-cli`) open this process
/// with `PROCESS_QUERY_LIMITED_INFORMATION` only, so that their IPC client can read the image of
/// the process serving the pipe and check it is this program (D-168, D-482). The default DACL of
/// a SYSTEM service grants users nothing. That right reads the image name, times and exit code;
/// it cannot read memory, duplicate handles, suspend or terminate.
fn allow_interactive_image_query() -> Result<(), String> {
    // SAFETY: pseudo handle of this process; never closed.
    let process = unsafe { GetCurrentProcess() };
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: valid handle; `dacl` points into `sd`, a LocalAlloc'd descriptor freed below.
    let rc = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != NO_ERROR {
        return Err(format!("GetSecurityInfo(process) failed ({rc})"));
    }
    // SECURITY_MAX_SID_SIZE (68 bytes), 4-byte aligned for a SID.
    let mut sid = [0u32; 17];
    let mut sid_len = u32::try_from(std::mem::size_of_val(&sid)).unwrap_or(0);
    // SAFETY: `sid` is writable for `sid_len` bytes; no domain SID is needed for this SID.
    let made = unsafe {
        CreateWellKnownSid(
            WinInteractiveSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
        )
    };
    if made == 0 {
        let e = last_error("CreateWellKnownSid(Interactive)");
        // SAFETY: allocated by GetSecurityInfo; freed once.
        unsafe { LocalFree(sd) };
        return Err(e);
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: PROCESS_QUERY_LIMITED_INFORMATION,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.as_mut_ptr().cast(),
        },
    };
    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: one valid entry whose SID outlives the call; `dacl` is alive (inside `sd`);
    // `new_dacl` receives a LocalAlloc'd ACL freed below.
    let rc = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
    // SAFETY: allocated by GetSecurityInfo; `dacl` is not used after this.
    unsafe { LocalFree(sd) };
    if rc != NO_ERROR {
        return Err(format!("SetEntriesInAclW failed ({rc})"));
    }
    // SAFETY: valid handle (the pseudo handle has full access to its own process); `new_dacl`
    // is a valid ACL.
    let rc = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null(),
        )
    };
    // SAFETY: allocated by SetEntriesInAclW; freed once.
    unsafe { LocalFree(new_dacl.cast()) };
    if rc != NO_ERROR {
        return Err(format!("SetSecurityInfo(process) failed ({rc})"));
    }
    Ok(())
}

fn service_body(args: &HostArgs) -> Result<(), String> {
    // Before the pipe is served. Without it only elevated clients can verify the service; the
    // service runs on and says so.
    if let Err(e) = allow_interactive_image_query() {
        EventLogFallback::report(
            EVENTLOG_WARNING_TYPE,
            &format!("OpenAV service: standard users' clients cannot verify the service: {e}"),
        );
    }
    let mut opts = CoreOptions::for_data_dir(&args.data_dir)?;
    opts.scm_names = Some((SERVICE_NAME.to_string(), WATCHDOG_NAME.to_string()));
    let core = ServiceCore::start(opts)?;
    let _ = CORE.set(core.clone());
    // Lifted for an authorised stop that may not have happened; armed again for the next start.
    // A failure is recorded by the call and the service runs on.
    let _ = core.set_launch_protection(true);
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

/// The process id of the running service `name` (`None` when it is not running or cannot be
/// queried).
#[must_use]
pub fn service_pid(name: &str) -> Option<u32> {
    let scm = open_scm(SC_MANAGER_CONNECT).ok()?;
    let svc = open_service(&scm, name, SERVICE_QUERY_STATUS).ok()?;
    let s = query_status(&svc).ok()?;
    (s.dwCurrentState == SERVICE_RUNNING && s.dwProcessId != 0).then_some(s.dwProcessId)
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

    fn service_process_exists(&mut self) -> bool {
        // The SCM owns the service's process: it reports `SERVICE_STOPPED` once the process
        // has ended, however it ended. Any other state (start or stop pending, running,
        // paused) has a process. A failed query tells nothing: existing.
        open_scm(SC_MANAGER_CONNECT)
            .and_then(|scm| open_service(&scm, self.name, SERVICE_QUERY_STATUS))
            .and_then(|svc| query_status(&svc))
            .map_or(true, |s| s.dwCurrentState != SERVICE_STOPPED)
    }
}

// ---------------------------------------------------------------------------------------------
// Installer
// ---------------------------------------------------------------------------------------------

/// The SCM command line `exe args…`, NUL-terminated. Every part is quoted by the MSVC `argv`
/// rules (the sandbox launcher's routine): quotes are escaped and a trailing backslash of a
/// quoted argument is doubled, so no argument can run into the next one. A program path with
/// a space is quoted, which the SCM needs to find the program.
fn command_line(exe: &Path, args: &[&OsStr]) -> Vec<u16> {
    let mut line = Vec::new();
    av_sandbox::quote_windows_arg(exe.as_os_str(), &mut line);
    for a in args {
        line.push(u16::from(b' '));
        av_sandbox::quote_windows_arg(a, &mut line);
    }
    line.push(0);
    line
}

// ---------------------------------------------------------------------------------------------
// Who may change the installation (D-231)
// ---------------------------------------------------------------------------------------------

/// A SID as text.
fn sid_text(sid: PSID) -> Result<String, String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is a valid SID inside a buffer the caller keeps alive; `text` receives a
    // LocalAlloc'd, NUL-terminated string that is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return Err(last_error("ConvertSidToStringSidW"));
    }
    let mut units = Vec::new();
    // SID strings are short; the bound keeps the walk finite in any case.
    for i in 0..256usize {
        // SAFETY: the string is NUL-terminated and the loop stops at the terminator, so
        // every read is inside the allocation.
        let c = unsafe { *text.add(i) };
        if c == 0 {
            break;
        }
        units.push(c);
    }
    // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc; freed once.
    unsafe { LocalFree(text.cast()) };
    Ok(String::from_utf16_lossy(&units))
}

/// Owner and access-allowed entries of the file or directory `path`.
fn security_of(path: &Path) -> Result<Security, String> {
    /// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`: both start with the
    /// header, the mask and the SID.
    const ALLOW_TYPES: [u8; 2] = [0, 9];
    const INHERIT_ONLY_ACE: u8 = 0x08;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; group and SACL are not requested (null); `owner`,
    // `dacl` and `sd` are valid out-pointers. `owner` and `dacl` point into `sd`.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        return Err(format!(
            "{}: its security descriptor cannot be read (error {status})",
            path.display()
        ));
    }
    let read = || -> Result<Security, String> {
        if owner.is_null() {
            return Err(format!("{}: no owner", path.display()));
        }
        let owner = sid_text(owner)?;
        if dacl.is_null() {
            return Ok(Security { owner, allow: None });
        }
        // SAFETY: `dacl` is a valid ACL inside the descriptor `sd`, which is alive.
        let count = u32::from(unsafe { (*dacl).AceCount });
        let mut allow = Vec::new();
        for i in 0..count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            // SAFETY: `dacl` is valid and `i` is below its entry count; `ace` is an
            // out-pointer.
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
                return Err(last_error("GetAce"));
            }
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: every entry of an ACL starts with an ACE_HEADER.
            let (kind, flags) = unsafe { ((*ace).Header.AceType, (*ace).Header.AceFlags) };
            if !ALLOW_TYPES.contains(&kind) {
                continue;
            }
            // SAFETY: an entry of one of ALLOW_TYPES has the ACCESS_ALLOWED_ACE layout: the
            // mask follows the header and the SID starts at `SidStart`.
            let (mask, sid) = unsafe { ((*ace).Mask, (&raw mut (*ace).SidStart).cast::<c_void>()) };
            allow.push(Allow {
                sid: sid_text(sid)?,
                mask,
                inherit_only: flags & INHERIT_ONLY_ACE != 0,
            });
        }
        Ok(Security {
            owner,
            allow: Some(allow),
        })
    };
    let result = read();
    // SAFETY: `sd` was allocated by GetNamedSecurityInfoW with LocalAlloc; freed once, after
    // the last use of `owner` and `dacl`.
    unsafe { LocalFree(sd) };
    result
}

/// The user SID of this process's token.
fn own_sid() -> Result<String, String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle of the current process; `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    // 8-byte aligned and far larger than a TOKEN_USER with its SID (at most 68 bytes).
    let mut buf = [0u64; 32];
    let size = u32::try_from(std::mem::size_of_val(&buf)).unwrap_or(0);
    let mut needed = 0u32;
    // SAFETY: `token` is open with TOKEN_QUERY; `buf` is writable for `size` bytes and
    // suitably aligned for TOKEN_USER.
    let ok = unsafe {
        GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut needed)
    };
    let result = if ok == 0 {
        Err(last_error("GetTokenInformation(TokenUser)"))
    } else {
        // SAFETY: the call succeeded, so `buf` starts with a TOKEN_USER whose SID pointer
        // points into `buf`, which is alive.
        sid_text(unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid })
    };
    // SAFETY: a token handle from a successful OpenProcessToken, closed once.
    unsafe { CloseHandle(token) };
    result
}

/// Refuses an installation whose programs someone other than an administrator can change:
/// the program files, their directory and every parent directory are checked
/// ([`crate::install::offending`]).
fn check_install_location(exe: &Path) -> Result<(), String> {
    let installer = own_sid()?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("{}: no directory", exe.display()))?;
    let mut objects: Vec<(PathBuf, Role)> = vec![(exe.to_path_buf(), Role::Program)];
    for name in crate::core::PROGRAMS {
        let p = crate::core::program(dir, name);
        if p.is_file() && p != exe {
            objects.push((p, Role::Program));
        }
    }
    objects.push((dir.to_path_buf(), Role::ProgramDir));
    objects.extend(
        dir.ancestors()
            .skip(1)
            .filter(|a| !a.as_os_str().is_empty())
            .map(|a| (a.to_path_buf(), Role::Ancestor)),
    );
    for (path, role) in objects {
        if let Some(why) = offending(&security_of(&path)?, role, &installer) {
            return Err(format!(
                "refusing to install from {}: {}: {why}. The services run as SYSTEM from this \
                 directory: install from a directory that only administrators can change \
                 (for example below %ProgramFiles%)",
                dir.display(),
                path.display()
            ));
        }
    }
    Ok(())
}

/// The early-launch driver below `%SystemRoot%` whose `MSElamCertInfoID` resource names the
/// service's signer (D-446).
pub const ELAM_DRIVER: &str = r"System32\drivers\openavelam.sys";

/// Registers the signer named by [`ELAM_DRIVER`] with code integrity, so that the service may
/// start as an anti-malware protected process without a reboot.
fn install_elam_certificate() -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    let root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
    let path = Path::new(&root).join(ELAM_DRIVER);
    // Read access shared for reading only, as in Microsoft's ELAM sample. With `File::open`
    // (shares read, write and delete) the call failed with a sharing violation (error 32, full
    // CI run 47520640445); the assumption is that code integrity wants a handle that keeps
    // writers out (D-459).
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(&path)
        .map_err(|e| {
            format!(
                "{}: {e} (install driver\\openavelam.inf first)",
                path.display()
            )
        })?;
    // SAFETY: an open file handle, valid for the call.
    if unsafe { InstallELAMCertificateInfo(file.as_raw_handle()) } == 0 {
        return Err(last_error("InstallELAMCertificateInfo"));
    }
    Ok(())
}

/// Sets the launch protection of service `name`: anti-malware protected process light, or
/// none. Once the service runs protected, only a protected process (the service itself) may
/// change it (D-446).
///
/// # Errors
/// The service cannot be opened or its configuration cannot be changed.
pub fn set_launch_protected(name: &str, protected: bool) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(&scm, name, SERVICE_CHANGE_CONFIG)?;
    launch_protect(&svc, protected)
}

fn launch_protect(svc: &ScHandle, protected: bool) -> Result<(), String> {
    let level = if protected {
        SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT
    } else {
        SERVICE_LAUNCH_PROTECTED_NONE
    };
    change_config2(
        svc,
        SERVICE_CONFIG_LAUNCH_PROTECTED,
        &SERVICE_LAUNCH_PROTECTED_INFO {
            dwLaunchProtected: level,
        },
        "launch protection",
    )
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
fn write_config(data_dir: &Path, choices: &InstallChoices) -> Result<(), String> {
    let layout = Layout::new(data_dir);
    layout
        .create()
        .map_err(|e| format!("data directory: {e}"))?;
    let text = choices.config().render()?;
    std::fs::write(layout.config_file(), text).map_err(|e| format!("configuration: {e}"))
}

/// Installs and starts the service (administrator; CLAUDE.md §5: only on the Windows CI runner
/// or in the test VM).
///
/// # Errors
/// Any SCM or file error (a partly installed service is removed again).
pub fn install(data_dir: &Path, choices: &InstallChoices) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    // Nothing is created before the location is known to be safe (D-231).
    check_install_location(&exe)?;
    let install_dir = exe
        .parent()
        .ok_or_else(|| format!("{}: no directory", exe.display()))?;
    let data_dir = std::path::absolute(data_dir).map_err(|e| format!("data directory: {e}"))?;
    write_config(&data_dir, choices)?;
    crate::install::prepare(&Layout::new(&data_dir), install_dir)?;
    if choices.launch_protected {
        install_elam_certificate()?;
    }
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    // Removes what was created; what cannot be removed is said with the error.
    let undo = |scm: &ScHandle, error: String| -> String {
        let mut message = error;
        for name in [WATCHDOG_NAME, SERVICE_NAME] {
            if let Err(e) = remove_service(scm, name) {
                message.push_str(&format!(
                    "; the partly installed service was not removed: {e}"
                ));
            }
        }
        message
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
        .map_err(|e| undo(&scm, e))?;
        if name == SERVICE_NAME && choices.launch_protected {
            launch_protect(&svc, true).map_err(|e| undo(&scm, e))?;
        }
        handles.push(svc);
    }
    for svc in &handles {
        start_service(svc).map_err(|e| undo(&scm, e))?;
    }
    for (svc, (name, ..)) in handles.iter().zip(services) {
        if !wait_for_state(svc, SERVICE_RUNNING, Duration::from_secs(180)) {
            return Err(undo(
                &scm,
                format!("service {name} did not reach the running state"),
            ));
        }
    }
    // The desktop app (Phase 12 WP E, D-310) or, without it, the lightweight tray (D-302)
    // starts in every session from now on; an installation with neither has no tray.
    let desktop = crate::core::program(install_dir, "av-desktop");
    let tray = crate::core::program(install_dir, "av-tray");
    let line = if desktop.is_file() {
        Some(command_line(&desktop, &[OsStr::new("--background")]))
    } else if tray.is_file() {
        // The data directory lets the tray offer the settings window (D-303).
        Some(command_line(
            &tray,
            &[OsStr::new("--data-dir"), data_dir.as_os_str()],
        ))
    } else {
        None
    };
    if let Some(line) = line {
        set_run_value(HKEY_LOCAL_MACHINE, RUN_KEY, RUN_VALUE, &line).map_err(|e| undo(&scm, e))?;
    }
    Ok(())
}

/// The key whose values Windows starts in every user session at logon.
pub(crate) const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// The tray's value under [`RUN_KEY`] (HKLM).
pub(crate) const RUN_VALUE: &str = "OpenAV Tray";

/// Writes the `REG_SZ` value `name` = `command` (NUL-terminated UTF-16) under `root\key`.
pub(crate) fn set_run_value(
    root: HKEY,
    key: &str,
    name: &str,
    command: &[u16],
) -> Result<(), String> {
    let key_w = wide_str(key);
    let name_w = wide_str(name);
    let bytes = u32::try_from(command.len().saturating_mul(2))
        .map_err(|_| "registry value too long".to_owned())?;
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated key name; out-pointer to a local handle; no class or
    // security attributes.
    let e = unsafe {
        RegCreateKeyExW(
            root,
            key_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if e != NO_ERROR {
        return Err(format!("RegCreateKeyExW({key}) failed ({e})"));
    }
    // SAFETY: an open key with KEY_SET_VALUE; `command` is `bytes` bytes long.
    let e = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            command.as_ptr().cast(),
            bytes,
        )
    };
    // SAFETY: the key opened above, closed once.
    unsafe { RegCloseKey(hkey) };
    if e != NO_ERROR {
        return Err(format!("RegSetValueExW({key}\\{name}) failed ({e})"));
    }
    Ok(())
}

/// Deletes the value `name` under `root\key`; a missing key or value is not an error.
pub(crate) fn delete_run_value(root: HKEY, key: &str, name: &str) -> Result<(), String> {
    let key_w = wide_str(key);
    let name_w = wide_str(name);
    // SAFETY: valid NUL-terminated key and value names.
    let e = unsafe { RegDeleteKeyValueW(root, key_w.as_ptr(), name_w.as_ptr()) };
    if e == NO_ERROR || e == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteKeyValueW({key}\\{name}) failed ({e})"))
    }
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
        let accepted = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) };
        let asked = if accepted == 0 {
            last_error("ControlService(STOP)")
        } else {
            "stop request accepted".to_owned()
        };
        if !wait_for_state(&svc, SERVICE_STOPPED, Duration::from_secs(60)) {
            // What the wait ended on (D-465): the state the service reports and its process.
            let now = query_status(&svc).map_or_else(
                |e| e,
                |s| {
                    format!(
                        "state {}, pid {}, checkpoint {}, wait hint {} ms",
                        s.dwCurrentState, s.dwProcessId, s.dwCheckPoint, s.dwWaitHint
                    )
                },
            );
            return Err(format!(
                "service {name} did not stop within 60 s ({asked}; now: {now}; authorise the stop first: av-cli service authorise-stop)"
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
    // New sessions no longer start the tray; running trays show the service as unreachable.
    delete_run_value(HKEY_LOCAL_MACHINE, RUN_KEY, RUN_VALUE)?;
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    remove_service(&scm, SERVICE_NAME)?;
    remove_service(&scm, WATCHDOG_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tray's `Run` value (Phase 12, D-302) is written and removed; exercised under a
    /// throw-away key of the current user so that the test changes no machine setting.
    #[test]
    fn run_value_is_written_and_removed() {
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegDeleteTreeW, RegGetValueW,
        };
        let parent = format!(r"Software\OpenAV-Test-{}", std::process::id());
        let key = format!(r"{parent}\Run");
        let read = || -> Option<String> {
            let (k, n) = (wide_str(&key), wide_str(RUN_VALUE));
            let mut buf = [0u16; 512];
            let mut size = u32::try_from(std::mem::size_of_val(&buf)).unwrap();
            // SAFETY: valid names; `buf` holds `size` bytes.
            let e = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    k.as_ptr(),
                    n.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            (e == NO_ERROR).then(|| {
                let units = usize::try_from(size).unwrap() / 2;
                String::from_utf16(&buf[..units.saturating_sub(1)]).unwrap()
            })
        };
        let tray = Path::new(r"C:\Program Files\OpenAV\av-tray.exe");
        set_run_value(HKEY_CURRENT_USER, &key, RUN_VALUE, &command_line(tray, &[])).unwrap();
        assert_eq!(
            read().as_deref(),
            Some(r#""C:\Program Files\OpenAV\av-tray.exe""#)
        );
        delete_run_value(HKEY_CURRENT_USER, &key, RUN_VALUE).unwrap();
        assert_eq!(read(), None);
        // Missing value and missing key: not an error.
        delete_run_value(HKEY_CURRENT_USER, &key, RUN_VALUE).unwrap();
        let p = wide_str(&parent);
        // SAFETY: a valid key name under the current user's hive, created by this test.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, p.as_ptr()) };
        delete_run_value(HKEY_CURRENT_USER, &key, RUN_VALUE).unwrap();
    }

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

    /// Quotes and trailing backslashes cannot move an argument boundary: the line the SCM
    /// stores splits back into exactly the arguments given (MSVC `argv` rules).
    #[test]
    fn service_command_line_escapes_quotes_and_trailing_backslashes() {
        let text = |exe: &str, args: &[&str]| {
            let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            let line = command_line(Path::new(exe), &args);
            assert_eq!(line.last(), Some(&0));
            String::from_utf16(&line[..line.len() - 1]).unwrap()
        };
        // A data directory that ends in a backslash: the closing quote stays a quote.
        assert_eq!(
            text(
                r"C:\OpenAV\av-service.exe",
                &["service", "--data-dir", r"C:\Program Data\x\"]
            ),
            r#"C:\OpenAV\av-service.exe service --data-dir "C:\Program Data\x\\""#
        );
        // A quote inside an argument is escaped, not a boundary.
        assert_eq!(
            text(r"C:\a b\s.exe", &[r#"x" --data-dir "C:\evil"#]),
            r#""C:\a b\s.exe" "x\" --data-dir \"C:\evil""#
        );
        // An empty argument stays an argument.
        assert_eq!(text(r"C:\s.exe", &[""]), r#"C:\s.exe """#);
    }

    /// D-231 on real objects: a Windows system program in its directory is acceptable in
    /// every role, a directory that the Users group may modify is refused and the refusal
    /// names the group.
    #[test]
    fn install_location_is_checked_against_real_acls() {
        let me = own_sid().unwrap();
        assert!(me.starts_with("S-1-5-"), "{me}");
        let windows =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
        let system32 = windows.join("System32");
        for (path, role) in [
            (system32.join("cmd.exe"), Role::Program),
            (system32.clone(), Role::ProgramDir),
            (windows, Role::Ancestor),
        ] {
            let security = security_of(&path).unwrap();
            assert!(security.allow.as_ref().is_some_and(|a| !a.is_empty()));
            assert_eq!(
                offending(&security, role, &me),
                None,
                "{path:?}: {security:?}"
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("shared");
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("av-service.exe");
        std::fs::write(&exe, b"not a program").unwrap();
        let out = std::process::Command::new("icacls.exe")
            .arg(&dir)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        for (path, role) in [(&exe, Role::Program), (&dir, Role::ProgramDir)] {
            let why = offending(&security_of(path).unwrap(), role, &me)
                .unwrap_or_else(|| panic!("{path:?} is writable by Users"));
            assert!(why.contains("S-1-5-32-545"), "{why}");
        }
        let refused = check_install_location(&exe).unwrap_err();
        assert!(
            refused.contains("refusing to install") && refused.contains("S-1-5-32-545"),
            "{refused}"
        );
        assert!(security_of(&dir.join("missing")).is_err());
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
