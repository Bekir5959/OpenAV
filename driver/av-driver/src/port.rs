// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The filter communication port (WP A2, D-203): one client, control messages answered with an
//! NTSTATUS only, statistics sent as a driver→user `Stats` message.
//!
//! The server port `\OpenAvPort` admits SYSTEM and Administrators only
//! (`FltBuildDefaultSecurityDescriptor`) and one connection. The connecting process becomes the
//! client: it is protected (D-204), its own image mappings pass through (T-268), and only it may
//! send control messages. Disconnect resets the mode to `Audit` and clears the protected table.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use av_driver_logic::client::ClientCell;
use av_driver_logic::control::{ControlResult, ControlTargets, acceptable_len, handle};
use av_driver_logic::exchange::relative_timeout_100ns;
use av_driver_logic::inflight::InFlight;
use av_driver_logic::policy::{Mode, ModeCell};
use av_driver_logic::stats::Stats;
use av_driver_proto::{PORT_NAME_UTF16, STATS_LEN, encode_stats};
use av_flt_sys::{
    _FLT_FILTER, _FLT_PORT, _LARGE_INTEGER, _OBJECT_ATTRIBUTES, FltBuildDefaultSecurityDescriptor,
    FltCloseClientPort, FltCloseCommunicationPort, FltCreateCommunicationPort,
    FltFreeSecurityDescriptor, FltSendMessage, NTSTATUS, OPENAV_FLT_PORT_ALL_ACCESS,
    OPENAV_OBJ_CASE_INSENSITIVE, OPENAV_OBJ_KERNEL_HANDLE, OPENAV_STATUS_ACCESS_DENIED,
    OPENAV_STATUS_CONNECTION_COUNT_LIMIT, OPENAV_STATUS_INSUFFICIENT_RESOURCES,
    OPENAV_STATUS_INVALID_PARAMETER, OPENAV_STATUS_IO_TIMEOUT, OPENAV_STATUS_SUCCESS,
    OPENAV_STATUS_TIMEOUT, PFLT_PORT, PULONG, PVOID, PsGetCurrentProcessId, UNICODE_STRING,
};

use crate::filter::nt_success;
use crate::protect::{FROZEN, PROTECTED};
use crate::state;

/// The policy mode (default `Audit`).
pub static MODE: ModeCell = ModeCell::new();
/// The connected client's PID.
pub static CLIENT: ClientCell = ClientCell::new();
/// Decision-path counters.
pub static STATS: Stats = Stats::new();
/// Requests waiting for a verdict.
pub static IN_FLIGHT: InFlight = InFlight::new(av_driver_logic::inflight::MAX_IN_FLIGHT);

/// How long the driver waits for a `Stats` message to be picked up by the client.
const STATS_SEND_TIMEOUT_MS: u32 = 1_000;

/// The server port handle; null when closed.
static SERVER_PORT: AtomicPtr<_FLT_PORT> = AtomicPtr::new(ptr::null_mut());

/// The client port variable. `FltSendMessage` and `FltCloseClientPort` take the *address* of
/// this variable and synchronise on it themselves (the documented pattern of the Filter Manager
/// samples): the close sets it to null under the Filter Manager's lock, a concurrent send then
/// fails with `STATUS_PORT_DISCONNECTED`. Our code writes it only in the connect callback,
/// which the Filter Manager serialises with the close (one connection, `MaxConnections = 1`).
pub struct ClientPort(UnsafeCell<PFLT_PORT>);
// SAFETY: apart from the single plain store in the connect callback (one connection at a time,
// serialised with the disconnect by the Filter Manager), every access goes through the Filter
// Manager APIs that synchronise on the variable (see above).
unsafe impl Sync for ClientPort {}

impl ClientPort {
    /// The address of the variable, for `FltSendMessage`/`FltCloseClientPort`.
    pub fn as_mut_ptr(&self) -> *mut PFLT_PORT {
        self.0.get()
    }
}

/// The connected client's port.
pub static CLIENT_PORT: ClientPort = ClientPort(UnsafeCell::new(ptr::null_mut()));

/// Whether [`CLIENT_PORT`] holds a port that is still to be closed: set by the connect callback
/// after it stored the port, taken by the one [`disconnect_client`] call that closes it.
static CLIENT_PORT_OPEN: AtomicBool = AtomicBool::new(false);

/// Creates the server port. Returns the status of the first failing call.
pub fn create(filter: *mut _FLT_FILTER) -> NTSTATUS {
    let mut descriptor: PVOID = ptr::null_mut();
    // SAFETY: `descriptor` is a valid out pointer; the routine allocates the descriptor, which is
    // freed below on every path.
    let status =
        unsafe { FltBuildDefaultSecurityDescriptor(&mut descriptor, OPENAV_FLT_PORT_ALL_ACCESS) };
    if !nt_success(status) {
        return status;
    }
    let name_bytes = core::mem::size_of_val(&PORT_NAME_UTF16);
    // 22 bytes, always fits a USHORT.
    #[allow(clippy::cast_possible_truncation)]
    let name_len = name_bytes as u16;
    let mut name = UNICODE_STRING {
        Length: name_len,
        MaximumLength: name_len,
        Buffer: PORT_NAME_UTF16.as_ptr().cast_mut(),
    };
    #[allow(clippy::cast_possible_truncation)] // the structure is 48 bytes
    let mut attributes = _OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<_OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: ptr::null_mut(),
        ObjectName: &mut name,
        Attributes: OPENAV_OBJ_KERNEL_HANDLE | OPENAV_OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor,
        SecurityQualityOfService: ptr::null_mut(),
    };
    let mut port: *mut _FLT_PORT = ptr::null_mut();
    // SAFETY: `filter` is the registered filter; `attributes`, `name` and the static name buffer
    // are valid for the call (the port object copies what it keeps); the callbacks have the exact
    // bindgen signatures and stay valid until the port is closed in `close` before unload.
    let status = unsafe {
        FltCreateCommunicationPort(
            filter,
            &mut port,
            &mut attributes,
            ptr::null_mut(),
            Some(connect_notify),
            Some(disconnect_notify),
            Some(message_notify),
            1,
        )
    };
    // SAFETY: the descriptor came from FltBuildDefaultSecurityDescriptor above and is no longer
    // needed (the port object holds its own copy).
    unsafe { FltFreeSecurityDescriptor(descriptor) };
    if nt_success(status) {
        SERVER_PORT.store(port, Ordering::Release);
    }
    status
}

/// Closes the server port (unload, failed load): no new connection is accepted. A client that
/// is already connected stays connected; [`disconnect_client`] closes its port.
pub fn close() {
    let port = SERVER_PORT.swap(ptr::null_mut(), Ordering::AcqRel);
    if !port.is_null() {
        // SAFETY: `port` came from FltCreateCommunicationPort and is closed exactly once.
        unsafe { FltCloseCommunicationPort(port) };
    }
}

/// The current process ID as the logic's `u64`.
pub fn current_pid() -> u64 {
    // SAFETY: plain query, any IRQL.
    let pid = unsafe { PsGetCurrentProcessId() };
    pid.addr() as u64
}

/// `ConnectNotifyCallback`: runs in the connecting process. The connection context is not used
/// (the protocol carries its version in every message header).
unsafe extern "C" fn connect_notify(
    client_port: PFLT_PORT,
    _server_cookie: PVOID,
    _context: PVOID,
    _context_size: u32,
    connection_cookie: *mut PVOID,
) -> NTSTATUS {
    let pid = current_pid();
    if CLIENT.connect(pid).is_err() {
        // Another client is recorded: its port variable is left untouched.
        return OPENAV_STATUS_CONNECTION_COUNT_LIMIT;
    }
    if PROTECTED.insert(pid).is_err() {
        // The table is cleared on every disconnect, so this cannot happen with one client; if it
        // does, refuse the connection rather than run an unprotected client.
        let _ = CLIENT.disconnect();
        return OPENAV_STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: the variable is written only here, after this process became the only client; a
    // decision that sees the client before this store finds a null port, which FltSendMessage
    // reports as a failure (fail-open, counted).
    unsafe { CLIENT_PORT.as_mut_ptr().write(client_port) };
    CLIENT_PORT_OPEN.store(true, Ordering::Release);
    if !connection_cookie.is_null() {
        // SAFETY: non-null out pointer provided by the Filter Manager.
        unsafe { connection_cookie.write(ptr::null_mut()) };
    }
    OPENAV_STATUS_SUCCESS
}

/// Closes the client port, if one is open, and resets the client state (no client, empty
/// protected and frozen tables, default mode). Used by the disconnect callback and by the unload, which must
/// not leave a connected client's port open (D-232). Idempotent by our own state
/// ([`CLIENT_PORT_OPEN`]): only the call that takes the flag closes the port, so
/// `FltCloseClientPort` is never called for a port variable that is null or already closed (the
/// disconnect callback that follows an unload's close finds the flag clear; D-238).
pub fn disconnect_client() {
    // Readable until FltUnregisterFilter has returned (`state`), so also during the unload.
    let filter = state::filter();
    // The variable itself is not read: only the Filter Manager's routines may touch it while a
    // send can be in flight. Without a filter handle the flag is left for a call that has one.
    if !filter.is_null() && CLIENT_PORT_OPEN.swap(false, Ordering::AcqRel) {
        // SAFETY: `filter` is the registered filter (it is cleared only after
        // FltUnregisterFilter returned). The flag was set, so the connect callback stored a
        // client port in the variable, and this call took the flag, so no other call closes
        // that port. The address of the variable is passed as the API requires: the routine
        // closes the port and sets the variable to null under the Filter Manager's
        // synchronisation with FltSendMessage.
        unsafe { FltCloseClientPort(filter, CLIENT_PORT.as_mut_ptr()) };
    }
    let _ = CLIENT.disconnect();
    PROTECTED.clear();
    // The default mode never denies a frozen process; a new client freezes again what it still
    // holds convicted.
    FROZEN.clear();
    MODE.set(Mode::DEFAULT);
}

/// `DisconnectNotifyCallback` (the client closed its handle, or the filter is unloading):
/// closes the client port and resets the client state.
unsafe extern "C" fn disconnect_notify(_connection_cookie: PVOID) {
    disconnect_client();
}

/// `MessageNotifyCallback`: control messages. `input` is a raw user-mode pointer (SEH needed in
/// C): it is captured with `MmCopyMemory`, never dereferenced; `output` is never written.
unsafe extern "C" fn message_notify(
    _port_cookie: PVOID,
    input: PVOID,
    input_len: u32,
    _output: PVOID,
    _output_len: u32,
    returned_len: PULONG,
) -> NTSTATUS {
    if !returned_len.is_null() {
        // SAFETY: the Filter Manager passes its own kernel variable for the returned length.
        unsafe { returned_len.write(0) };
    }
    let sender = current_pid();
    if !CLIENT.is_client(sender) {
        return OPENAV_STATUS_ACCESS_DENIED;
    }
    let len = input_len as usize;
    if !acceptable_len(len) {
        return OPENAV_STATUS_INVALID_PARAMETER;
    }
    let mut captured = match crate::usercopy::capture(input.cast_const().cast::<c_void>(), len, len)
    {
        Ok(captured) => captured,
        Err(status) => return status,
    };
    let targets = ControlTargets {
        client: &CLIENT,
        mode: &MODE,
        protected: &PROTECTED,
        frozen: &FROZEN,
    };
    match handle(captured.bytes(), sender, targets) {
        ControlResult::Done => OPENAV_STATUS_SUCCESS,
        ControlResult::SendStats => send_stats(),
        ControlResult::Invalid => OPENAV_STATUS_INVALID_PARAMETER,
        ControlResult::NotClient => OPENAV_STATUS_ACCESS_DENIED,
        ControlResult::TableFull => OPENAV_STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// Sends a `Stats` message to the client (no reply expected). `STATUS_TIMEOUT` (nobody picked it
/// up in time) is reported as `STATUS_IO_TIMEOUT`, an error code, so the client never mistakes a
/// lost message for a delivered one.
fn send_stats() -> NTSTATUS {
    let filter = state::filter();
    if filter.is_null() {
        return OPENAV_STATUS_INVALID_PARAMETER;
    }
    let wire = STATS
        .snapshot()
        .to_wire(MODE.get(), PROTECTED.len(), FROZEN.len());
    let mut message = [0u8; STATS_LEN];
    let Ok(len) = encode_stats(&mut message, &wire) else {
        return OPENAV_STATUS_INVALID_PARAMETER;
    };
    #[allow(clippy::cast_possible_truncation)] // STATS_LEN = 136
    let len = len as u32;
    let mut timeout = _LARGE_INTEGER {
        QuadPart: relative_timeout_100ns(STATS_SEND_TIMEOUT_MS),
    };
    // SAFETY: `filter` is registered; the client port variable's address is passed as the API
    // requires; `message` is a valid kernel buffer of `len` bytes; no reply buffer; the timeout
    // is a valid relative LARGE_INTEGER. Called at PASSIVE_LEVEL (message-notify callback).
    let status = unsafe {
        FltSendMessage(
            filter,
            CLIENT_PORT.as_mut_ptr(),
            message.as_mut_ptr().cast(),
            len,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut timeout,
        )
    };
    if status == OPENAV_STATUS_TIMEOUT {
        OPENAV_STATUS_IO_TIMEOUT
    } else {
        status
    }
}
