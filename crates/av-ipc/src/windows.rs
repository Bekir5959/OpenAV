// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Named-pipe transport (Windows).
//!
//! * DACL [`PIPE_SDDL`]: protected (no inheritance), SYSTEM and Administrators full access,
//!   interactive users read/write (the session agent and an unelevated CLI can read status);
//!   everyone else, including network logons, is denied. `PIPE_REJECT_REMOTE_CLIENTS` as well.
//!   Interactive users get an **explicit** mask without `FILE_CREATE_PIPE_INSTANCE`:
//!   the generic write right (`GW`) would include it — it has the
//!   value of `FILE_APPEND_DATA` — and let any interactive user create further server
//!   instances of the service's pipe and answer its clients (D-230). Clients therefore open
//!   the pipe with [`CLIENT_ACCESS`], never with `GENERIC_WRITE`.
//! * The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`: if any process created
//!   the name first, the bind fails (squatting) instead of silently becoming a second instance.
//! * Clients open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so the server
//!   can identify but not impersonate them.
//! * Peer identity: `GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId`, then
//!   `QueryFullProcessImageNameW`, the token's user SID, SYSTEM or an *enabled* Administrators
//!   group (an elevated token), and the session id.
//! * Reads poll `PeekNamedPipe` so a frame is read within a deadline without overlapped I/O.

use std::ffi::{OsString, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, IsWellKnownSid, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY,
    TOKEN_USER, TokenGroups, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_WRITE_DATA, FlushFileBuffers, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe, WaitNamedPipeW,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use crate::{BindError, Endpoint, PeerInfo};

/// The pipe's security descriptor. The interactive-user mask `0x12019b` is
/// `FILE_GENERIC_READ | FILE_GENERIC_WRITE` without `FILE_CREATE_PIPE_INSTANCE` (`0x4`):
/// read/write data, attributes and extended attributes, `READ_CONTROL`, `SYNCHRONIZE`.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";
/// The access a client asks for: read (`GENERIC_READ`) and `FILE_WRITE_DATA`. Not
/// `GENERIC_WRITE`, which asks for `FILE_CREATE_PIPE_INSTANCE` too and is refused to
/// interactive users.
pub const CLIENT_ACCESS: u32 = GENERIC_READ | FILE_WRITE_DATA;
const BUFFER: u32 = 64 * 1024;

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

/// A security descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
#[derive(Debug)]
struct SecurityDescriptor(*mut c_void);

// SAFETY: the descriptor is immutable after creation and only read by CreateNamedPipeW; the
// pointer is owned by this value and freed once in Drop.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: as above; concurrent reads of an immutable descriptor are sound.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl);
        let mut sd: *mut c_void = std::ptr::null_mut();
        // SAFETY: `text` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor that is
        // freed in Drop; the size output is optional (null).
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by the conversion function; freed exactly once.
        unsafe { LocalFree(self.0) };
    }
}

fn owned(h: HANDLE) -> io::Result<OwnedHandle> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a valid handle just returned to us and owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

#[derive(Debug)]
pub(crate) struct Server {
    endpoint: Endpoint,
    name: Vec<u16>,
    sd: SecurityDescriptor,
    pending: Mutex<Option<OwnedHandle>>,
}

impl Server {
    fn create_instance(&self, first: bool) -> io::Result<OwnedHandle> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SAFETY: `name` is NUL-terminated, `sa` and the descriptor it points to outlive the
        // call; the returned handle is checked and owned below.
        let h = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &sa,
            )
        };
        owned(h)
    }

    pub(crate) fn bind(endpoint: &Endpoint) -> Result<Self, BindError> {
        let server = Self {
            endpoint: endpoint.clone(),
            name: wide(&endpoint.0),
            sd: SecurityDescriptor::from_sddl(PIPE_SDDL).map_err(BindError::Io)?,
            pending: Mutex::new(None),
        };
        match server.create_instance(true) {
            Ok(h) => {
                if let Ok(mut p) = server.pending.lock() {
                    *p = Some(h);
                }
                Ok(server)
            }
            Err(e) if e.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() => {
                Err(BindError::Squatted(endpoint.0.clone()))
            }
            Err(e) => Err(BindError::Io(e)),
        }
    }

    pub(crate) fn accept(&self) -> io::Result<Conn> {
        let taken = self
            .pending
            .lock()
            .map_err(|_| io::Error::other("pipe state poisoned"))?
            .take();
        let h = match taken {
            Some(h) => h,
            None => self.create_instance(false)?,
        };
        // SAFETY: `h` is a valid pipe instance handle; no OVERLAPPED (blocking connect).
        let ok = unsafe { ConnectNamedPipe(h.as_raw_handle(), std::ptr::null_mut()) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != i32::try_from(ERROR_PIPE_CONNECTED).ok() {
                return Err(e);
            }
        }
        // Prepare the next instance before handing this one out.
        let next = self.create_instance(false)?;
        if let Ok(mut p) = self.pending.lock() {
            *p = Some(next);
        }
        Ok(Conn {
            file: File::from(h),
            server_side: true,
        })
    }

    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

pub(crate) fn wake(endpoint: &Endpoint) {
    let _ = connect(endpoint, Duration::from_millis(500));
}

pub(crate) fn connect(endpoint: &Endpoint, timeout: Duration) -> io::Result<Conn> {
    let name = wide(&endpoint.0);
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    loop {
        // SAFETY: `name` is NUL-terminated; no security attributes or template; the result is
        // checked by `owned`.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        match owned(h) {
            Ok(h) => {
                return Ok(Conn {
                    file: File::from(h),
                    server_side: false,
                });
            }
            Err(e) if e.raw_os_error() == i32::try_from(ERROR_PIPE_BUSY).ok() => {
                if Instant::now() >= deadline {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                // SAFETY: `name` is NUL-terminated.
                unsafe { WaitNamedPipeW(name.as_ptr(), 500) };
            }
            Err(e) => return Err(e),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Conn {
    file: File,
    server_side: bool,
}

impl Drop for Conn {
    fn drop(&mut self) {
        if self.server_side {
            // SAFETY: valid pipe handle owned by `self.file`; flush lets the client read the
            // response before the instance is disconnected.
            unsafe {
                FlushFileBuffers(self.file.as_raw_handle());
                DisconnectNamedPipe(self.file.as_raw_handle());
            }
        }
    }
}

/// Reads a token information class into an 8-byte aligned buffer.
fn token_info(token: &OwnedHandle, class: i32) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer; `needed` receives the size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 1024 * 1024 {
        return Err(io::Error::last_os_error());
    }
    let words = usize::try_from(needed).unwrap_or(0).div_ceil(8);
    let mut buf = vec![0u64; words];
    let size = u32::try_from(words.saturating_mul(8)).unwrap_or(0);
    // SAFETY: `buf` is writable for `size` bytes and 8-byte aligned.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buf.as_mut_ptr().cast(),
            size,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

fn sid_string(sid: *mut c_void) -> io::Result<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points into a token buffer that is alive; `text` receives a LocalAlloc'd,
    // NUL-terminated string freed below.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut text) };
    if ok == 0 || text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0usize;
    // SAFETY: the string is NUL-terminated; bounded at 256 UTF-16 units (SID strings are short).
    while len < 256 && unsafe { *text.add(len) } != 0 {
        len = len.saturating_add(1);
    }
    // SAFETY: `len` units were just read as initialized.
    let units = unsafe { std::slice::from_raw_parts(text, len) };
    let s = String::from_utf16_lossy(units);
    // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc; freed once.
    unsafe { LocalFree(text.cast()) };
    Ok(s)
}

/// The image of process `pid` and an open query handle to it. Needs only
/// `PROCESS_QUERY_LIMITED_INFORMATION`, which Windows grants for any process, a protected (PPL)
/// one included, so a standard user's client can check the service's image (D-481).
fn process_image(pid: u32) -> io::Result<(OwnedHandle, PathBuf)> {
    // SAFETY: plain call; the handle is checked and owned.
    let process = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    let mut buf = vec![0u16; 32_768];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` is writable for `len` units; `len` receives the length without the NUL.
    let ok = unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let image = PathBuf::from(OsString::from_wide(
        buf.get(..usize::try_from(len).unwrap_or(0))
            .unwrap_or_default(),
    ));
    Ok((process, image))
}

/// What the OS says about process `pid`: its image and its token's user and groups. Opening the
/// token of another user's process (the SYSTEM service from a standard user's client, or a
/// protected service) is refused; the server side uses this for its clients only.
pub(crate) fn process_identity(pid: u32) -> io::Result<PeerInfo> {
    let (process, image) = process_image(pid)?;
    let mut token_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: valid process handle; `token_raw` receives a token handle owned below.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token_raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = owned(token_raw)?;
    let user_buf = token_info(&token, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER (checked size by the API), 8-byte aligned.
    let user_sid = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let user = sid_string(user_sid)?;
    // SAFETY: `user_sid` points into `user_buf`, alive.
    let mut admin = unsafe { IsWellKnownSid(user_sid, WinLocalSystemSid) } != 0;
    if !admin {
        let groups_buf = token_info(&token, TokenGroups)?;
        let groups = groups_buf.as_ptr().cast::<TOKEN_GROUPS>();
        // SAFETY: the buffer holds a TOKEN_GROUPS with `GroupCount` entries laid out after
        // the header (the API wrote them; the buffer is large enough by its own size report).
        let count = unsafe { (*groups).GroupCount };
        // SAFETY: as above; `Groups` is the first element of the variable-length array.
        let first = unsafe {
            std::ptr::addr_of!((*groups).Groups)
                .cast::<windows_sys::Win32::Security::SID_AND_ATTRIBUTES>()
        };
        for i in 0..usize::try_from(count).unwrap_or(0) {
            // SAFETY: `i < GroupCount`, inside the buffer the API filled.
            let g = unsafe { &*first.add(i) };
            // SAFETY: the SID pointer refers into `groups_buf`, alive.
            let is_admins = unsafe { IsWellKnownSid(g.Sid, WinBuiltinAdministratorsSid) } != 0;
            if is_admins && (g.Attributes & u32::try_from(SE_GROUP_ENABLED).unwrap_or(0)) != 0 {
                admin = true;
                break;
            }
        }
    }
    let mut session = 0u32;
    // SAFETY: plain call with an output pointer.
    let session = (unsafe { ProcessIdToSessionId(pid, &mut session) } != 0).then_some(session);
    Ok(PeerInfo {
        pid,
        image,
        user,
        admin,
        session,
    })
}

impl Conn {
    pub(crate) fn peer(&self) -> io::Result<PeerInfo> {
        process_identity(self.peer_pid()?)
    }

    /// The process id and image of the other end, without its token (a client checks the
    /// server's image this way, D-481).
    pub(crate) fn peer_image(&self) -> io::Result<(u32, PathBuf)> {
        let pid = self.peer_pid()?;
        let (_process, image) = process_image(pid)?;
        Ok((pid, image))
    }

    fn peer_pid(&self) -> io::Result<u32> {
        let mut pid = 0u32;
        let h = self.file.as_raw_handle();
        // SAFETY: valid pipe handle; output pointer.
        let ok = unsafe {
            if self.server_side {
                GetNamedPipeClientProcessId(h, &mut pid)
            } else {
                GetNamedPipeServerProcessId(h, &mut pid)
            }
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    pub(crate) fn read_exact_timeout(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut done = 0usize;
        while done < buf.len() {
            let mut avail = 0u32;
            // SAFETY: valid pipe handle; no buffer, only the available byte count.
            let ok = unsafe {
                PeekNamedPipe(
                    self.file.as_raw_handle(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut avail,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if avail == 0 {
                if Instant::now() >= deadline {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            let want = buf
                .len()
                .saturating_sub(done)
                .min(usize::try_from(avail).unwrap_or(0));
            let end = done.saturating_add(want);
            let slot = buf.get_mut(done..end).unwrap_or_default();
            let n = self.file.read(slot)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            done = done.saturating_add(n);
        }
        Ok(())
    }

    pub(crate) fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.file.write_all(buf)
    }

    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }

    pub(crate) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_identity() {
        let me = process_identity(std::process::id()).unwrap();
        assert_eq!(me.image, std::env::current_exe().unwrap());
        assert!(me.user.starts_with("S-1-"));
    }

    /// The client's server check needs the image only (D-481); it matches the full identity's.
    #[test]
    fn own_process_image() {
        let (_process, image) = process_image(std::process::id()).unwrap();
        assert_eq!(image, std::env::current_exe().unwrap());
        assert_eq!(image, process_identity(std::process::id()).unwrap().image);
    }

    /// The allow entries (trustee SID, access mask) in the DACL of the pipe instance `h`, as
    /// the system stored them.
    fn dacl_of(h: HANDLE) -> Vec<(String, u32)> {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce,
        };
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        // SAFETY: `h` is an open pipe handle with READ_CONTROL; owner, group and SACL are not
        // requested (null); `dacl` and `sd` are valid out-pointers. `dacl` points into `sd`.
        let status = unsafe {
            GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(status, 0, "GetSecurityInfo");
        assert!(!dacl.is_null(), "the pipe has a DACL");
        // SAFETY: `dacl` is a valid ACL inside the descriptor `sd`, which is alive.
        let count = u32::from(unsafe { (*dacl).AceCount });
        let mut out = Vec::new();
        for i in 0..count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            // SAFETY: `dacl` is valid and `i` is below its entry count.
            assert_ne!(unsafe { GetAce(dacl, i, &mut ace) }, 0);
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: GetAce returned a pointer to an entry inside the ACL; every entry
            // starts with an ACE_HEADER, and an access-allowed entry (type 0) has the
            // ACCESS_ALLOWED_ACE layout with the SID starting at `SidStart`.
            let (kind, mask, sid) = unsafe {
                (
                    (*ace).Header.AceType,
                    (*ace).Mask,
                    (&raw mut (*ace).SidStart).cast::<c_void>(),
                )
            };
            assert_eq!(kind, 0, "only access-allowed entries");
            out.push((sid_string(sid).unwrap(), mask));
        }
        // SAFETY: `sd` was allocated by GetSecurityInfo with LocalAlloc and is freed once.
        unsafe { LocalFree(sd) };
        out
    }

    /// D-230: nobody but SYSTEM and Administrators may create a further server instance of
    /// the service's pipe. The DACL the system stored on a real instance gives interactive
    /// users read and write of data without `FILE_CREATE_PIPE_INSTANCE`, and what a client
    /// asks for fits into that mask (a client asking for `GENERIC_WRITE` would be refused).
    #[test]
    fn interactive_users_cannot_create_pipe_instances() {
        /// The right to create a further server instance of a pipe.
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0004;
        /// What interactive users get.
        const INTERACTIVE_ACCESS: u32 = 0x0012_019b;
        const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
        const GENERIC_ALL: u32 = 0x1000_0000;
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
        let name = Endpoint(format!(r"\\.\pipe\OpenAV.Test.Acl.{}", std::process::id()));
        let server = Server::bind(&name).unwrap();
        let pending = server.pending.lock().unwrap();
        let entries = dacl_of(pending.as_ref().unwrap().as_raw_handle());
        assert_eq!(entries.len(), 3, "{entries:?}");
        for (sid, mask) in &entries {
            match sid.as_str() {
                // SYSTEM and BUILTIN\Administrators: everything.
                "S-1-5-18" | "S-1-5-32-544" => {
                    assert!(
                        *mask == FILE_ALL_ACCESS || *mask == GENERIC_ALL,
                        "{sid}: {mask:#x}"
                    );
                }
                // INTERACTIVE: read and write, never a new instance.
                "S-1-5-4" => assert_eq!(*mask, INTERACTIVE_ACCESS, "{sid}: {mask:#x}"),
                other => panic!("unexpected trustee {other} ({mask:#x})"),
            }
        }
        assert_eq!(INTERACTIVE_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(
            INTERACTIVE_ACCESS,
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE
        );
        // The generic write right is exactly what must not be granted or asked for.
        assert_ne!(FILE_GENERIC_WRITE & FILE_CREATE_PIPE_INSTANCE, 0);
        let asked = FILE_GENERIC_READ | FILE_WRITE_DATA;
        assert_eq!(CLIENT_ACCESS, GENERIC_READ | FILE_WRITE_DATA);
        assert_eq!(
            asked & !INTERACTIVE_ACCESS,
            0,
            "a client's request is granted"
        );
        assert!(PIPE_SDDL.contains(&format!("(A;;{INTERACTIVE_ACCESS:#x};;;IU)")));
        assert!(!PIPE_SDDL.contains("GW"));
    }

    #[test]
    fn pipe_round_trip_and_squatting() {
        let name = Endpoint(format!(r"\\.\pipe\OpenAV.Test.{}", std::process::id()));
        let server = Server::bind(&name).unwrap();
        // A second server for the same name is refused (first-instance flag).
        assert!(matches!(Server::bind(&name), Err(BindError::Squatted(_))));
        let t = std::thread::spawn({
            let name = name.clone();
            move || {
                let mut c = connect(&name, Duration::from_secs(5)).unwrap();
                let peer = c.peer().unwrap();
                assert_eq!(peer.pid, std::process::id());
                c.write_all(b"ping").unwrap();
                let mut back = [0u8; 4];
                c.read_exact_timeout(&mut back, Duration::from_secs(5))
                    .unwrap();
                assert_eq!(&back, b"pong");
            }
        });
        let mut conn = server.accept().unwrap();
        assert_eq!(conn.peer().unwrap().pid, std::process::id());
        let mut buf = [0u8; 4];
        conn.read_exact_timeout(&mut buf, Duration::from_secs(5))
            .unwrap();
        assert_eq!(&buf, b"ping");
        conn.write_all(b"pong").unwrap();
        t.join().unwrap();
        // Timeout when nothing arrives.
        let t = std::thread::spawn({
            let name = name.clone();
            move || {
                let c = connect(&name, Duration::from_secs(5)).unwrap();
                std::thread::sleep(Duration::from_millis(500));
                drop(c);
            }
        });
        let mut conn = server.accept().unwrap();
        let mut buf = [0u8; 4];
        let e = conn
            .read_exact_timeout(&mut buf, Duration::from_millis(100))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        t.join().unwrap();
    }
}
