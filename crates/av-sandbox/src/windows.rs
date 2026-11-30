// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! AppContainer + job object + handle list + mitigations (Windows).
//!
//! The child gets the caller's environment plus the profile variables AppContainer process
//! creation needs ([`PROFILE_VARIABLES`]); nothing else is inherited.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
    SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::{Control, SandboxCommand, SandboxPolicy, SandboxedChild};

// winnt.h PROCESS_CREATION_MITIGATION_POLICY_* (not exported by windows-sys).
const HEAP_TERMINATE: u64 = 1 << 12;
const BOTTOM_UP_ASLR: u64 = 1 << 16;
const HIGH_ENTROPY_ASLR: u64 = 1 << 20;
const STRICT_HANDLE_CHECKS: u64 = 1 << 24;
const EXTENSION_POINT_DISABLE: u64 = 1 << 32;
const FONT_DISABLE: u64 = 1 << 48;
const IMAGE_LOAD_NO_REMOTE: u64 = 1 << 52;
const IMAGE_LOAD_NO_LOW_LABEL: u64 = 1 << 56;
const IMAGE_LOAD_PREFER_SYSTEM32: u64 = 1 << 60;
/// The mitigation policy every sandboxed process gets.
pub(crate) const MITIGATIONS: u64 = HEAP_TERMINATE
    | BOTTOM_UP_ASLR
    | HIGH_ENTROPY_ASLR
    | STRICT_HANDLE_CHECKS
    | EXTENSION_POINT_DISABLE
    | FONT_DISABLE
    | IMAGE_LOAD_NO_REMOTE
    | IMAGE_LOAD_NO_LOW_LABEL
    | IMAGE_LOAD_PREFER_SYSTEM32;

/// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS).
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid handle just returned by the OS and owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// An AppContainer SID (freed with `FreeSid`).
struct AppContainerSid(PSID);

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        // SAFETY: returned by CreateAppContainerProfile/DeriveAppContainerSidFromAppContainerName,
        // which document FreeSid as the release function; freed once.
        unsafe { FreeSid(self.0) };
    }
}

fn profile_sid(name: &str) -> io::Result<AppContainerSid> {
    let wname = wide(OsStr::new(name));
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings, no capabilities, `sid` receives an allocation freed by
    // AppContainerSid.
    let hr = unsafe {
        CreateAppContainerProfile(
            wname.as_ptr(),
            wname.as_ptr(),
            wname.as_ptr(),
            std::ptr::null(),
            0,
            &mut sid,
        )
    };
    if hr == HRESULT_ALREADY_EXISTS {
        // SAFETY: as above.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wname.as_ptr(), &mut sid) };
        if hr < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "DeriveAppContainerSidFromAppContainerName failed: 0x{hr:08x}"
            )));
        }
    } else if hr < 0 || sid.is_null() {
        return Err(io::Error::other(format!(
            "CreateAppContainerProfile failed: 0x{hr:08x}"
        )));
    }
    Ok(AppContainerSid(sid))
}

/// Adds an inheritable allow ACE for `sid` with `access` to the DACL of `path`.
fn grant(path: &Path, sid: PSID, access: u32) -> io::Result<()> {
    let wpath = wide(path.as_os_str());
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated path; `old` points into `sd`, which is LocalFree'd below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(-1),
        ));
    }
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.cast(),
        },
    };
    let mut new: *mut ACL = std::ptr::null_mut();
    // SAFETY: one valid entry; `old` is valid while `sd` lives; `new` is LocalFree'd below.
    let rc = unsafe { SetEntriesInAclW(1, &ea, old, &mut new) };
    // The grant is already in place when the merged ACL equals the current one: skip the write
    // (setting a DACL re-propagates inheritable entries to the whole tree on every start).
    let unchanged = rc == 0 && acl_equal(old, new);
    // SAFETY: `sd` was allocated by GetNamedSecurityInfoW; `old` (inside it) is not used after
    // this point.
    unsafe { LocalFree(sd) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(-1),
        ));
    }
    if unchanged {
        // SAFETY: allocated by SetEntriesInAclW; freed once.
        unsafe { LocalFree(new.cast()) };
        return Ok(());
    }
    // SAFETY: NUL-terminated path, a valid ACL from SetEntriesInAclW.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new,
            std::ptr::null(),
        )
    };
    // SAFETY: allocated by SetEntriesInAclW; freed once.
    unsafe { LocalFree(new.cast()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(rc).unwrap_or(-1),
        ));
    }
    Ok(())
}

/// Whether two ACLs are byte-identical (`false` when either is missing).
fn acl_equal(a: *const ACL, b: *const ACL) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    // SAFETY: `a` points to a valid ACL (from GetNamedSecurityInfoW) whose header is readable.
    let la = usize::from(unsafe { (*a).AclSize });
    // SAFETY: as above for `b` (from SetEntriesInAclW).
    let lb = usize::from(unsafe { (*b).AclSize });
    if la != lb {
        return false;
    }
    // SAFETY: `AclSize` is the size of the whole ACL in bytes, so the slice stays inside the
    // allocation, which outlives this function.
    let sa = unsafe { std::slice::from_raw_parts(a.cast::<u8>(), la) };
    // SAFETY: as above for `b`.
    let sb = unsafe { std::slice::from_raw_parts(b.cast::<u8>(), lb) };
    sa == sb
}

/// Quotes one argument by the MSVC `argv` rules (quotes inside are escaped, backslashes before
/// a quote and at the end of a quoted argument are doubled) and appends it to `out`.
pub fn quote(arg: &OsStr, out: &mut Vec<u16>) {
    let units: Vec<u16> = arg.encode_wide().collect();
    let needs = units.is_empty()
        || units
            .iter()
            .any(|&u| u == u16::from(b' ') || u == u16::from(b'\t') || u == u16::from(b'"'));
    if !needs {
        out.extend_from_slice(&units);
        return;
    }
    out.push(u16::from(b'"'));
    let mut backslashes = 0usize;
    for &u in &units {
        if u == u16::from(b'\\') {
            backslashes = backslashes.saturating_add(1);
        } else if u == u16::from(b'"') {
            out.extend(std::iter::repeat_n(
                u16::from(b'\\'),
                backslashes.saturating_mul(2).saturating_add(1),
            ));
            out.push(u);
            backslashes = 0;
            continue;
        } else {
            out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
            backslashes = 0;
        }
        if u != u16::from(b'\\') {
            out.push(u);
        }
    }
    out.extend(std::iter::repeat_n(
        u16::from(b'\\'),
        backslashes.saturating_mul(2),
    ));
    out.push(u16::from(b'"'));
}

fn command_line(cmd: &SandboxCommand) -> Vec<u16> {
    let mut line = Vec::new();
    quote(cmd.program.as_os_str(), &mut line);
    for a in &cmd.args {
        line.push(u16::from(b' '));
        quote(a, &mut line);
    }
    line.push(0);
    line
}

/// Profile variables that process creation for an AppContainer reads from the new process's
/// environment block (it derives the container's own folders, e.g. its `LocalAppData`
/// package directory, from them): without them `CreateProcessW` fails with
/// `ERROR_ENVVAR_NOT_FOUND` (203). They name directories of the calling account, not secrets.
const PROFILE_VARIABLES: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "ALLUSERSPROFILE",
    "ProgramData",
    "PUBLIC",
    "USERNAME",
    "USERDOMAIN",
];

/// The caller's environment plus every [`PROFILE_VARIABLES`] entry it does not set itself, taken
/// from this process (names compare case-insensitively, as Windows does).
fn with_profile_variables(
    env: &[(std::ffi::OsString, std::ffi::OsString)],
    parent: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let mut out = env.to_vec();
    for name in PROFILE_VARIABLES {
        let present = out
            .iter()
            .any(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name));
        if !present && let Some(value) = parent(name) {
            out.push(((*name).into(), value));
        }
    }
    out
}

fn environment_block(env: &[(std::ffi::OsString, std::ffi::OsString)]) -> Vec<u16> {
    let mut pairs: Vec<(String, Vec<u16>)> = env
        .iter()
        .map(|(k, v)| {
            let mut e: Vec<u16> = k.encode_wide().collect();
            e.push(u16::from(b'='));
            e.extend(v.encode_wide());
            (k.to_string_lossy().to_uppercase(), e)
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut block = Vec::new();
    for (_, e) in pairs {
        block.extend(e);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut r: HANDLE = std::ptr::null_mut();
    let mut w: HANDLE = std::ptr::null_mut();
    // SAFETY: output pointers; no security attributes (handles not inheritable by default).
    if unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((owned(r)?, owned(w)?))
}

fn inheritable(h: &OwnedHandle) -> io::Result<()> {
    // SAFETY: valid handle owned by the caller.
    if unsafe { SetHandleInformation(h.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn null_device() -> io::Result<OwnedHandle> {
    let name = wide(OsStr::new("NUL"));
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: NUL-terminated name, valid attributes; the result is checked.
    owned(unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    })
}

fn job(policy: &SandboxPolicy) -> io::Result<OwnedHandle> {
    // SAFETY: anonymous job, default security; the result is checked.
    let job = owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
    // SAFETY: an all-zero JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a valid value (plain data).
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = policy.max_processes.max(1);
    limits.JobMemoryLimit = usize::try_from(policy.memory_limit).unwrap_or(usize::MAX);
    // SAFETY: valid job handle; the struct and its size match the information class.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::addr_of!(limits).cast(),
            u32::try_from(std::mem::size_of_val(&limits)).unwrap_or(0),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    };
    // SAFETY: as above for the UI restriction class.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicUIRestrictions,
            std::ptr::addr_of!(ui).cast(),
            u32::try_from(std::mem::size_of_val(&ui)).unwrap_or(0),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// A process attribute list (deleted on drop).
struct AttributeList {
    buf: Vec<u64>,
}

impl AttributeList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: size query with a null list; fails with ERROR_INSUFFICIENT_BUFFER by design.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; size.div_ceil(8)];
        // SAFETY: `buf` is at least `size` bytes and 8-byte aligned.
        if unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { buf })
    }

    fn ptr(&mut self) -> *mut c_void {
        self.buf.as_mut_ptr().cast()
    }

    /// Adds an attribute; `value` must outlive the CreateProcess call (the list stores the
    /// pointer).
    fn set(&mut self, attribute: u32, value: *const c_void, size: usize) -> io::Result<()> {
        // SAFETY: initialized list; the caller keeps `value` alive until the process is created.
        if unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                usize::try_from(attribute).unwrap_or(0),
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: the list was initialized in `new` and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

/// Names the step of a start that failed: the text of an OS error ("The system cannot find the
/// file specified") does not say which of the objects a start touches was meant.
fn step(what: impl FnOnce() -> String) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{}: {e}", what()))
}

/// One start at a time per process. The first start of a profile creates it
/// (`CreateAppContainerProfile`) and the first process of a container creates the container's
/// named-object directory. Windows does not document what a second thread sees that derives
/// the same profile's SID and creates a process while that is still going on; when three
/// threads started the first process of a new profile at once, one start failed with "file
/// not found". Starts are rare (a worker lives for many scans), so they simply queue.
static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn spawn(cmd: &SandboxCommand, policy: &SandboxPolicy) -> io::Result<SandboxedChild> {
    // A poisoned lock only means another start panicked; the lock guards no data.
    let _starting = STARTING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sid = profile_sid(&policy.profile)?;
    let rx = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    for dir in &policy.read_dirs {
        grant(dir, sid.0, rx).map_err(step(|| {
            format!("granting read access to {}", dir.display())
        }))?;
    }
    for dir in &policy.write_dirs {
        grant(dir, sid.0, rx | FILE_GENERIC_WRITE | DELETE).map_err(step(|| {
            format!("granting write access to {}", dir.display())
        }))?;
    }
    let (child_in, parent_in) = pipe()?;
    let (parent_out, child_out) = pipe()?;
    inheritable(&child_in)?;
    inheritable(&child_out)?;
    let nul = null_device()?;
    let job = job(policy)?;

    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: std::ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let handles: [HANDLE; 3] = [
        child_in.as_raw_handle(),
        child_out.as_raw_handle(),
        nul.as_raw_handle(),
    ];
    let mitigations: u64 = MITIGATIONS;
    let mut attrs = AttributeList::new(3)?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        std::ptr::addr_of_mut!(caps).cast_const().cast(),
        std::mem::size_of::<SECURITY_CAPABILITIES>(),
    )?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        handles.as_ptr().cast(),
        std::mem::size_of_val(&handles),
    )?;
    attrs.set(
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
        std::ptr::addr_of!(mitigations).cast(),
        std::mem::size_of::<u64>(),
    )?;

    // SAFETY: an all-zero STARTUPINFOEXW is a valid starting value (plain data).
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = child_in.as_raw_handle();
    si.StartupInfo.hStdOutput = child_out.as_raw_handle();
    si.StartupInfo.hStdError = nul.as_raw_handle();
    si.lpAttributeList = attrs.ptr();

    let app = wide(cmd.program.as_os_str());
    let mut line = command_line(cmd);
    let env = environment_block(&with_profile_variables(&cmd.env, |n| std::env::var_os(n)));
    let cwd = wide(cmd.current_dir.as_os_str());
    // SAFETY: an all-zero PROCESS_INFORMATION is a valid output buffer.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer is valid for the call (NUL-terminated strings, a mutable command
    // line, a double-NUL-terminated UTF-16 environment block, an initialized attribute list
    // whose referenced values — caps, handles, mitigations — are alive); only the handles in
    // the list are inherited.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr().cast(),
            cwd.as_ptr(),
            std::ptr::addr_of!(si.StartupInfo),
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(step(|| {
            format!(
                "CreateProcessW for {} in AppContainer {} (current directory {})",
                cmd.program.display(),
                policy.profile,
                cmd.current_dir.display()
            )
        })(io::Error::last_os_error()));
    }
    let process = owned(pi.hProcess)?;
    let thread = owned(pi.hThread)?;
    // SAFETY: valid job and process handles; the process is suspended and has run no code.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        let e = io::Error::last_os_error();
        // SAFETY: valid job handle; kills the suspended process (it is not in the job yet:
        // closing `process` would leave it suspended, so terminate it through the handle).
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(process.as_raw_handle(), 1)
        };
        return Err(e);
    }
    // SAFETY: valid thread handle of the suspended main thread.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let e = io::Error::last_os_error();
        // SAFETY: valid job handle.
        unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        return Err(e);
    }
    drop((child_in, child_out, nul, thread, attrs));
    Ok(SandboxedChild {
        stdin: Box::new(File::from(parent_in)),
        stdout: Box::new(File::from(parent_out)),
        control: Box::new(JobChild {
            pid: pi.dwProcessId,
            process,
            job,
        }),
    })
}

/// A process in its job.
#[derive(Debug)]
struct JobChild {
    pid: u32,
    process: OwnedHandle,
    job: OwnedHandle,
}

impl JobChild {
    fn exit_code(&self) -> Option<i64> {
        let mut code = 0u32;
        // SAFETY: valid process handle; output pointer.
        (unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } != 0)
            .then_some(i64::from(code))
    }
}

impl Control for JobChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> Option<i64> {
        // SAFETY: valid process handle; zero timeout.
        (unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } == WAIT_OBJECT_0)
            .then(|| self.exit_code())
            .flatten()
    }

    fn kill(&mut self) {
        // SAFETY: valid job handle; terminates every process of the job.
        unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
    }

    fn wait(&mut self) -> Option<i64> {
        // SAFETY: valid process handle; infinite wait (callers kill first when needed).
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), u32::MAX) };
        self.exit_code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn system32() -> std::path::PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        std::path::PathBuf::from(root).join("System32")
    }

    #[test]
    fn profile_variables_are_added_only_when_missing() {
        let env = vec![
            ("TEMP".into(), "C:\\t".into()),
            ("localappdata".into(), "C:\\mine".into()),
        ];
        let out = with_profile_variables(&env, |n| Some(format!("parent-{n}").into()));
        assert!(out.contains(&("TEMP".into(), "C:\\t".into())));
        // The caller's own value wins (case-insensitive name).
        assert!(out.contains(&("localappdata".into(), "C:\\mine".into())));
        assert!(!out.iter().any(|(k, _)| k == "LOCALAPPDATA"));
        assert!(out.contains(&("USERPROFILE".into(), "parent-USERPROFILE".into())));
        assert_eq!(out.len(), env.len() + PROFILE_VARIABLES.len() - 1);
        // Nothing is invented when the parent does not have a variable either.
        assert_eq!(with_profile_variables(&env, |_| None), env);
        // The block is sorted, NUL-separated and ends with two NULs.
        let block = environment_block(&out);
        assert_eq!(&block[block.len() - 2..], &[0, 0]);
    }

    #[test]
    fn quoting_follows_msvc_rules() {
        let mut out = Vec::new();
        quote(OsStr::new(r#"a "b" c\"#), &mut out);
        assert_eq!(String::from_utf16(&out).unwrap(), r#""a \"b\" c\\""#);
        let mut out = Vec::new();
        quote(OsStr::new("plain"), &mut out);
        assert_eq!(String::from_utf16(&out).unwrap(), "plain");
        let mut out = Vec::new();
        quote(OsStr::new(""), &mut out);
        assert_eq!(String::from_utf16(&out).unwrap(), "\"\"");
    }

    #[test]
    fn appcontainer_child_runs_with_pipes_and_cannot_write_outside_its_grants() {
        let work = tempfile::tempdir().unwrap();
        let allowed = work.path().join("allowed");
        let denied = work.path().join("denied");
        std::fs::create_dir(&allowed).unwrap();
        std::fs::create_dir(&denied).unwrap();
        let policy = SandboxPolicy {
            profile: "OpenAV.SandboxTest".into(),
            memory_limit: 512 * 1024 * 1024,
            max_processes: 4,
            read_dirs: Vec::new(),
            write_dirs: vec![allowed.clone()],
        };
        // No quotes inside the script: cmd.exe does not understand the MSVC `\"` escape. The
        // temporary directory of the runner has no spaces.
        let script = format!(
            "echo ok> {}\\a.txt & echo no> {}\\b.txt & echo done",
            allowed.display(),
            denied.display()
        );
        let cmd = SandboxCommand {
            program: system32().join("cmd.exe"),
            args: vec!["/d".into(), "/c".into(), script.into()],
            env: vec![(
                "SystemRoot".into(),
                std::env::var_os("SystemRoot").unwrap_or_default(),
            )],
            current_dir: allowed.clone(),
        };
        let mut child = spawn(&cmd, &policy).unwrap();
        drop(child.stdin);
        let mut out = String::new();
        child.stdout.read_to_string(&mut out).unwrap();
        child.control.wait();
        assert!(out.contains("done"), "{out}");
        assert!(
            allowed.join("a.txt").exists(),
            "granted directory is writable"
        );
        assert!(!denied.join("b.txt").exists(), "other directories are not");
    }
}
