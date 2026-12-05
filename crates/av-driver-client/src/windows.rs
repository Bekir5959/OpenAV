// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The real port on Windows: `FilterConnectCommunicationPort` and friends (`fltlib.dll`).
//!
//! The handle is opened for **overlapped** I/O (no `FLT_PORT_FLAG_SYNC_HANDLE`): on a
//! synchronous handle the I/O manager serializes calls per file object, so a thread waiting in
//! `FilterGetMessage` would hold back every `FilterReplyMessage` — a deadlock with the driver
//! waiting for that reply. Microsoft's minifilter `scanner` sample uses the same pattern
//! (overlapped gets, synchronous replies from worker threads).
//!
//! Nothing here loads or starts a driver; without the driver, [`CommPort::connect`] fails with
//! [`PortError::NotFound`].

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    E_ACCESSDENIED, E_HANDLE, E_INVALIDARG, ERROR_ALREADY_EXISTS, ERROR_CONNECTION_COUNT_LIMIT,
    ERROR_FILE_NOT_FOUND, ERROR_FLT_NO_WAITER_FOR_REPLY, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_HANDLE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NO_SYSTEM_RESOURCES,
    ERROR_OPERATION_ABORTED, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING, GetLastError,
    HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_PORT_DISCONNECTED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::InstallableFileSystems::{
    FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER, FilterConnectCommunicationPort, FilterGetMessage,
    FilterLoad, FilterReplyMessage, FilterSendMessage,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::port::{Port, PortError};

/// `HRESULT_FROM_WIN32`.
fn hresult_from_win32(code: u32) -> i32 {
    if code == 0 {
        0
    } else {
        // 0x8007xxxx; the cast reinterprets the bit pattern as the signed HRESULT.
        #[allow(clippy::cast_possible_wrap)]
        let hr = ((code & 0xffff) | 0x8007_0000) as i32;
        hr
    }
}

/// `HRESULT_FROM_NT`.
fn hresult_from_nt(status: NTSTATUS) -> i32 {
    status | 0x1000_0000
}

/// Maps an `HRESULT` from `fltlib`. The driver answers control messages with an `NTSTATUS`
/// (D-210); whether `fltlib` hands it back as `HRESULT_FROM_NT` or converted to a Win32 error
/// is not documented, so both forms are recognized (to be confirmed in the VM).
fn map_hresult(hr: i32) -> PortError {
    if hr == ERROR_FLT_NO_WAITER_FOR_REPLY {
        PortError::NoWaiter
    } else if hr == hresult_from_nt(STATUS_INVALID_PARAMETER) || hr == E_INVALIDARG {
        PortError::Invalid
    } else if hr == hresult_from_nt(STATUS_INSUFFICIENT_RESOURCES)
        || hr == hresult_from_win32(ERROR_NO_SYSTEM_RESOURCES)
    {
        PortError::ResourcesExhausted
    } else if hr == hresult_from_nt(STATUS_PORT_DISCONNECTED) {
        PortError::Disconnected
    } else if hr == E_ACCESSDENIED
        || hr == hresult_from_nt(STATUS_ACCESS_DENIED)
        || hr == hresult_from_win32(ERROR_CONNECTION_COUNT_LIMIT)
    {
        PortError::AccessDenied
    } else if hr == hresult_from_win32(ERROR_FILE_NOT_FOUND)
        || hr == hresult_from_win32(ERROR_PATH_NOT_FOUND)
    {
        PortError::NotFound
    } else if hr == E_HANDLE || hr == hresult_from_win32(ERROR_INVALID_HANDLE) {
        PortError::Disconnected
    } else if hr == hresult_from_win32(ERROR_INSUFFICIENT_BUFFER) {
        PortError::BufferTooSmall
    } else {
        PortError::Os(hr)
    }
}

fn last_error() -> u32 {
    // SAFETY: GetLastError has no preconditions.
    unsafe { GetLastError() }
}

/// A connected communication port.
#[derive(Debug)]
pub struct CommPort {
    handle: OwnedHandle,
}

impl CommPort {
    /// Connects to the driver's port `name` (normally [`av_driver_proto::PORT_NAME`]) without
    /// a connection context. Requires the rights of the port's security descriptor (SYSTEM /
    /// Administrators); the driver accepts one client at a time (D-203).
    pub fn connect(name: &str) -> Result<Self, PortError> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        if wide
            .iter()
            .take(wide.len().saturating_sub(1))
            .any(|&u| u == 0)
        {
            return Err(PortError::NotFound);
        }
        let mut raw: HANDLE = INVALID_HANDLE_VALUE;
        // SAFETY: `wide` is NUL-terminated and outlives the call; no context (null pointer
        // with size 0, as documented); a null security-attributes pointer is allowed (handle
        // not inheritable); `raw` is a valid out-pointer. Options 0 = an overlapped handle
        // (see the module documentation).
        let hr = unsafe {
            FilterConnectCommunicationPort(
                wide.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &raw mut raw,
            )
        };
        if hr < 0 {
            return Err(map_hresult(hr));
        }
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(PortError::Os(hr));
        }
        // SAFETY: on success the call returned a new handle that nobody else owns.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self { handle })
    }

    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }
}

/// The minifilter's service name (`driver/openav.inf`, D-272).
pub const FILTER_SERVICE: &str = "OpenAVFilter";

/// Loads the installed minifilter `service` (`FilterLoad`, as `fltmc load` does). The driver is
/// demand-start (D-206), so nothing loads it at boot; the service calls this before it opens
/// the port. A filter that is already loaded counts as loaded. The caller's token must have
/// `SeLoadDriverPrivilege` enabled.
///
/// # Errors
/// The filter is not installed ([`PortError::NotFound`]), the caller lacks the privilege
/// ([`PortError::AccessDenied`]) or the load fails ([`PortError::Os`] with the `HRESULT`).
pub fn load_filter(service: &str) -> Result<(), PortError> {
    let wide: Vec<u16> = service.encode_utf16().chain(std::iter::once(0)).collect();
    if wide
        .iter()
        .take(wide.len().saturating_sub(1))
        .any(|&u| u == 0)
    {
        return Err(PortError::NotFound);
    }
    // SAFETY: `wide` is NUL-terminated and outlives the call.
    let hr = unsafe { FilterLoad(wide.as_ptr()) };
    if hr >= 0
        || hr == hresult_from_win32(ERROR_ALREADY_EXISTS)
        || hr == hresult_from_win32(ERROR_SERVICE_ALREADY_RUNNING)
    {
        return Ok(());
    }
    Err(map_hresult(hr))
}

/// A manual-reset event closed on drop.
struct Event(OwnedHandle);

impl Event {
    fn new() -> Result<Self, PortError> {
        // SAFETY: null attributes and name are allowed; manual reset, initially not signalled.
        let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(PortError::Os(hresult_from_win32(last_error())));
        }
        // SAFETY: a new event handle owned by nobody else.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }
}

impl Port for CommPort {
    fn get_message(&self, buf: &mut [u8], wait: Duration) -> Result<Option<usize>, PortError> {
        let len = u32::try_from(buf.len()).map_err(|_| PortError::BufferTooSmall)?;
        if buf.len() < std::mem::size_of::<FILTER_MESSAGE_HEADER>() {
            return Err(PortError::BufferTooSmall);
        }
        let event = Event::new()?;
        // SAFETY: OVERLAPPED is plain data; all-zero is its documented initial state.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0.as_raw_handle();
        // SAFETY: `buf` is valid for `len` bytes and `overlapped` lives on this stack frame;
        // both stay valid until the I/O has completed, because every path below that started
        // the I/O waits for its completion (GetOverlappedResult with bWait = TRUE after a
        // cancel) before returning. The pointer cast only names the buffer's type for the
        // callee, which writes bytes; nothing in Rust dereferences it.
        let hr = unsafe {
            FilterGetMessage(
                self.raw(),
                buf.as_mut_ptr().cast::<FILTER_MESSAGE_HEADER>(),
                len,
                &raw mut overlapped,
            )
        };
        if hr < 0 && hr != hresult_from_win32(ERROR_IO_PENDING) {
            // Not started: nothing to wait for.
            return Err(map_hresult(hr));
        }
        let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: a valid event handle.
        let waited = unsafe { WaitForSingleObject(event.0.as_raw_handle(), millis) };
        let mut transferred = 0u32;
        if waited == WAIT_OBJECT_0 {
            // SAFETY: handle and overlapped as above; the event is signalled, so the I/O is
            // complete and bWait = FALSE does not block.
            let ok = unsafe {
                GetOverlappedResult(self.raw(), &raw const overlapped, &raw mut transferred, 0)
            };
            if ok != 0 {
                return Ok(Some(transferred as usize));
            }
            let err = last_error();
            if err != ERROR_IO_INCOMPLETE {
                return Err(map_hresult(hresult_from_win32(err)));
            }
        }
        // Timed out (or the wait failed): cancel, then wait for the I/O to finish so that
        // `buf` and `overlapped` are no longer in use. A message that arrived in between is
        // returned, not lost.
        // SAFETY: handle and overlapped as above.
        unsafe { CancelIoEx(self.raw(), &raw const overlapped) };
        // SAFETY: as above; bWait = TRUE blocks until the cancelled or completed I/O is done.
        let ok = unsafe {
            GetOverlappedResult(self.raw(), &raw const overlapped, &raw mut transferred, 1)
        };
        if ok != 0 {
            return Ok(Some(transferred as usize));
        }
        let err = last_error();
        if err == ERROR_OPERATION_ABORTED && (waited == WAIT_TIMEOUT || waited == WAIT_OBJECT_0) {
            Ok(None)
        } else {
            Err(map_hresult(hresult_from_win32(err)))
        }
    }

    fn reply(&self, buf: &[u8]) -> Result<(), PortError> {
        let len = u32::try_from(buf.len()).map_err(|_| PortError::BufferTooSmall)?;
        if buf.len() < std::mem::size_of::<FILTER_REPLY_HEADER>() {
            return Err(PortError::BufferTooSmall);
        }
        // SAFETY: `buf` is valid for reads of `len` bytes for the duration of the synchronous
        // call; the callee only reads it.
        let hr = unsafe {
            FilterReplyMessage(self.raw(), buf.as_ptr().cast::<FILTER_REPLY_HEADER>(), len)
        };
        if hr < 0 { Err(map_hresult(hr)) } else { Ok(()) }
    }

    fn send(&self, input: &[u8]) -> Result<(), PortError> {
        let in_len = u32::try_from(input.len()).map_err(|_| PortError::BufferTooSmall)?;
        let mut returned = 0u32;
        // SAFETY: `input` is valid for reads of `in_len` bytes for the duration of the
        // synchronous call; no output buffer (null with size 0: the driver never writes the
        // caller's output buffer, D-210); `returned` is a valid out-pointer.
        let hr = unsafe {
            FilterSendMessage(
                self.raw(),
                input.as_ptr().cast::<c_void>(),
                in_len,
                std::ptr::null_mut(),
                0,
                &raw mut returned,
            )
        };
        if hr < 0 { Err(map_hresult(hr)) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_driver_proto::fltmgr::FLT_HEADER_LEN;

    /// The protocol's statement of the Filter Manager headers matches `windows-sys`.
    #[test]
    fn fltmgr_header_layout_matches_windows_sys() {
        assert_eq!(std::mem::size_of::<FILTER_MESSAGE_HEADER>(), FLT_HEADER_LEN);
        assert_eq!(std::mem::size_of::<FILTER_REPLY_HEADER>(), FLT_HEADER_LEN);
        assert_eq!(std::mem::offset_of!(FILTER_MESSAGE_HEADER, ReplyLength), 0);
        assert_eq!(std::mem::offset_of!(FILTER_MESSAGE_HEADER, MessageId), 8);
        assert_eq!(std::mem::offset_of!(FILTER_REPLY_HEADER, Status), 0);
        assert_eq!(std::mem::offset_of!(FILTER_REPLY_HEADER, MessageId), 8);
    }

    /// Without the driver the port does not exist; connecting fails cleanly (this never
    /// loads or installs anything).
    #[test]
    fn connect_without_driver_fails() {
        let err = CommPort::connect("\\OpenAvTestPortThatDoesNotExist")
            .expect_err("no driver is loaded on a test machine");
        assert!(
            matches!(
                err,
                PortError::NotFound | PortError::AccessDenied | PortError::Os(_)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn hresults_map() {
        assert_eq!(hresult_from_win32(5), E_ACCESSDENIED);
        assert_eq!(
            map_hresult(ERROR_FLT_NO_WAITER_FOR_REPLY),
            PortError::NoWaiter
        );
        assert_eq!(map_hresult(hresult_from_win32(2)), PortError::NotFound);
        assert_eq!(
            hresult_from_nt(STATUS_ACCESS_DENIED),
            0xD000_0022_u32 as i32
        );
        assert_eq!(
            map_hresult(hresult_from_nt(STATUS_ACCESS_DENIED)),
            PortError::AccessDenied
        );
        assert_eq!(map_hresult(E_INVALIDARG), PortError::Invalid);
        assert_eq!(
            map_hresult(hresult_from_nt(STATUS_INSUFFICIENT_RESOURCES)),
            PortError::ResourcesExhausted
        );
    }
}
