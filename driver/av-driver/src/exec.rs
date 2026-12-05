// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The pre-execution decision (WP A2, D-201, D-202): the pre-operation callback of
//! `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`.
//!
//! For an image section or an executable data section requested from user mode by a process other
//! than the client, the driver builds an `ExecRequest` (requestor, `FileIdInformation` identity,
//! opened NT name),
//! sends it to the client with `FltSendMessage` and a 3 s timeout, and validates the reply. Only a
//! `Block` verdict in `Enforce` mode fails the mapping (`STATUS_ACCESS_DENIED`); every failure
//! allows and is counted. The post-operation of this IRP is never registered (name queries are not
//! allowed there).

use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use av_driver_logic::exchange::{SendStatus, fit_path, outcome, relative_timeout_100ns};
use av_driver_logic::policy::{Action, Mode, SendOutcome, VERDICT_TIMEOUT_MS, apply};
use av_driver_logic::section::{ExecKind, Requestor, SectionSync, exec_kind, pass_through};
use av_driver_proto::{
    EXEC_VERDICT_LEN, ExecFlags, ExecRequest, MAX_EXEC_REQUEST_LEN, WidePath, encode_exec_request,
};
use av_flt_sys::{
    _FILE_ID_INFORMATION, _FILE_INFORMATION_CLASS, _FLT_PREOP_CALLBACK_STATUS,
    _FLT_VOLUME_PROPERTIES, _FS_FILTER_SECTION_SYNC_TYPE, _IO_STATUS_BLOCK,
    _IO_STATUS_BLOCK__bindgen_ty_1, _LARGE_INTEGER, FILE_REMOVABLE_MEDIA, FLT_FILE_NAME_OPENED,
    FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP, FLT_PREOP_CALLBACK_STATUS,
    FltGetFileNameInformation, FltGetRequestorProcess, FltGetRequestorProcessId,
    FltGetVolumeProperties, FltQueryInformationFile, FltReleaseFileNameInformation, FltSendMessage,
    NTSTATUS, OPENAV_KERNEL_MODE, OPENAV_POOL_FLAG_PAGED, OPENAV_STATUS_ACCESS_DENIED,
    OPENAV_STATUS_BUFFER_OVERFLOW, OPENAV_STATUS_PORT_DISCONNECTED, OPENAV_STATUS_TIMEOUT,
    PCFLT_RELATED_OBJECTS, PFLT_CALLBACK_DATA, PFLT_FILE_NAME_INFORMATION, PVOID,
    PsGetProcessCreateTimeQuadPart,
};

use crate::filter::nt_success;
use crate::pool::PoolBuffer;
use crate::port::{CLIENT, CLIENT_PORT, IN_FLIGHT, MODE, STATS};
use crate::state;

/// The System process ID.
const SYSTEM_PID: u64 = 4;

/// Request IDs, unique per driver load.
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Passes an operation down without a post-operation callback.
pub const PASS: FLT_PREOP_CALLBACK_STATUS =
    _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_SUCCESS_NO_CALLBACK;

/// Pre-operation callback for `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`.
pub unsafe extern "C" fn pre_acquire_section(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    _completion_context: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    // Read what is needed through short-lived shared references; no reference to the callback
    // data is held while the raw pointer goes to kernel APIs (no aliasing of a live `&mut`).
    let (sync, kernel_mode) = {
        // SAFETY: the Filter Manager passes valid callback data for the duration of the callback;
        // null is checked by `as_ref`.
        let Some(callback) = (unsafe { data.as_ref() }) else {
            return PASS;
        };
        // SAFETY: as above for the parameter block the callback data points to.
        let Some(iopb) = (unsafe { callback.Iopb.as_ref() }) else {
            return PASS;
        };
        // SAFETY: for this major function the active union member is
        // AcquireForSectionSynchronization.
        let params = unsafe { iopb.Parameters.AcquireForSectionSynchronization };
        (
            SectionSync {
                create_section: params.SyncType
                    == _FS_FILTER_SECTION_SYNC_TYPE::SyncTypeCreateSection,
                page_protection: params.PageProtection,
                allocation_attributes: params.AllocationAttributes,
            },
            callback.RequestorMode == OPENAV_KERNEL_MODE,
        )
    };
    let Some(kind) = exec_kind(sync) else {
        return PASS;
    };
    // SAFETY: `data` is the valid callback data of this operation.
    let pid = u64::from(unsafe { FltGetRequestorProcessId(data) });
    let requestor = Requestor {
        kernel_mode,
        is_client: CLIENT.is_client(pid),
        is_system: pid == SYSTEM_PID,
    };
    if pass_through(requestor) {
        return PASS;
    }

    let mode = MODE.get();
    let result = if mode == Mode::Off {
        SendOutcome::NotSent
    } else {
        ask(data, objects, kind, pid)
    };
    let action = apply(mode, result);
    STATS.record(result, action);
    match action {
        Action::Allow => PASS,
        // `data` was checked for null above.
        Action::Deny => deny(data),
    }
}

/// Completes a pre-operation with `STATUS_ACCESS_DENIED`. `data` must be the valid, non-null
/// callback data of the operation (every caller checks it for null first).
pub fn deny(data: PFLT_CALLBACK_DATA) -> FLT_PREOP_CALLBACK_STATUS {
    // SAFETY: `data` is the valid, non-null callback data of this operation (caller contract);
    // this only computes the field's address.
    let io_status = unsafe { &raw mut (*data).IoStatus };
    // SAFETY: completing the operation with an error status (and no information) is how a
    // pre-operation fails it; the field is valid for writes for the callback's duration.
    unsafe {
        io_status.write(_IO_STATUS_BLOCK {
            __bindgen_anon_1: _IO_STATUS_BLOCK__bindgen_ty_1 {
                Status: OPENAV_STATUS_ACCESS_DENIED,
            },
            Information: 0,
        });
    }
    _FLT_PREOP_CALLBACK_STATUS::FLT_PREOP_COMPLETE
}

/// Builds, sends and evaluates one request.
fn ask(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    kind: ExecKind,
    pid: u64,
) -> SendOutcome {
    let Some(_slot) = IN_FLIGHT.try_enter() else {
        return SendOutcome::Busy;
    };
    if CLIENT.pid().is_none() {
        return SendOutcome::NoClient;
    }
    let filter = state::filter();
    // SAFETY: the Filter Manager passes valid related objects for the operation (null checked).
    let Some(objects) = (unsafe { objects.as_ref() }) else {
        return SendOutcome::Failed;
    };
    if filter.is_null() {
        return SendOutcome::Failed;
    }
    let Some(name) = FileName::query(data) else {
        return SendOutcome::Failed;
    };
    let (path, truncated) = fit_path(name.units());

    let mut flags = match kind {
        ExecKind::Image => ExecFlags::IMAGE,
        ExecKind::ExecutableData => ExecFlags::DATA,
    };
    if truncated {
        flags = flags.union(ExecFlags::PATH_TRUNCATED);
    }
    if is_removable(objects) {
        flags = flags.union(ExecFlags::REMOVABLE);
    }
    let (volume_serial, file_id) = file_identity(objects);
    let request = ExecRequest {
        request_id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
        pid,
        process_create_time: requestor_create_time(data),
        volume_serial,
        file_id,
        flags,
        path: WidePath::Units(path),
    };
    let encoded = encode_request(&request);
    let request_id = request.request_id;
    // Release the name before waiting: it is not needed any more.
    drop(name);
    match encoded {
        Ok((buffer, len)) => exchange(filter, buffer, len, request_id),
        Err(outcome) => outcome,
    }
}

/// Asks the client about a process creation (Phase 13 WP 5, D-441): `creator` creates a process
/// from the image named `image` (`PS_CREATE_NOTIFY_INFO::ImageFileName`). The request carries
/// `IMAGE | PROCESS` and no file identity (the notification has no filter instance to query it
/// with); the client then judges the named file.
pub fn ask_process(creator: u64, image: &[u16]) -> SendOutcome {
    let Some(_slot) = IN_FLIGHT.try_enter() else {
        return SendOutcome::Busy;
    };
    if CLIENT.pid().is_none() {
        return SendOutcome::NoClient;
    }
    let filter = state::filter();
    if filter.is_null() || image.is_empty() {
        return SendOutcome::Failed;
    }
    let (path, truncated) = fit_path(image);
    let mut flags = ExecFlags::IMAGE.union(ExecFlags::PROCESS);
    if truncated {
        flags = flags.union(ExecFlags::PATH_TRUNCATED);
    }
    let request = ExecRequest {
        request_id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
        pid: creator,
        process_create_time: 0,
        volume_serial: 0,
        file_id: [0; 16],
        flags,
        path: WidePath::Units(path),
    };
    match encode_request(&request) {
        Ok((buffer, len)) => exchange(filter, buffer, len, request.request_id),
        Err(outcome) => outcome,
    }
}

/// Encodes `request` into a pool buffer; returns the buffer and the message length.
fn encode_request(request: &ExecRequest<'_>) -> Result<(PoolBuffer, u32), SendOutcome> {
    let Some(mut buffer) = PoolBuffer::new(OPENAV_POOL_FLAG_PAGED, MAX_EXEC_REQUEST_LEN) else {
        return Err(SendOutcome::Failed);
    };
    let Ok(len) = encode_exec_request(buffer.as_mut_slice(), request) else {
        return Err(SendOutcome::Failed);
    };
    let Ok(len) = u32::try_from(len) else {
        return Err(SendOutcome::Failed);
    };
    Ok((buffer, len))
}

/// Sends an encoded request (`len` bytes of `buffer`) to the client and evaluates the reply.
/// The caller holds an in-flight slot.
fn exchange(
    filter: *mut av_flt_sys::_FLT_FILTER,
    mut buffer: PoolBuffer,
    len: u32,
    request_id: u64,
) -> SendOutcome {
    let mut reply = [0u8; EXEC_VERDICT_LEN];
    #[allow(clippy::cast_possible_truncation)] // EXEC_VERDICT_LEN = 32
    let mut reply_len = EXEC_VERDICT_LEN as u32;
    let mut timeout = _LARGE_INTEGER {
        QuadPart: relative_timeout_100ns(VERDICT_TIMEOUT_MS),
    };
    // SAFETY: `filter` is registered (non-null, checked by the callers); the client port
    // variable's address is passed as the API requires (it synchronises with
    // FltCloseClientPort); the request buffer holds `len` valid bytes; the reply buffer and its
    // length describe `reply`; the timeout is a valid relative LARGE_INTEGER (never null, so the
    // wait is bounded). Both callers run at PASSIVE_LEVEL or APC_LEVEL.
    let status = unsafe {
        FltSendMessage(
            filter,
            CLIENT_PORT.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            len,
            reply.as_mut_ptr().cast(),
            &mut reply_len,
            &mut timeout,
        )
    };
    outcome(send_status(status, reply_len), &reply, request_id)
}

/// Maps `FltSendMessage`'s status. `STATUS_TIMEOUT` is a success code and is tested first.
fn send_status(status: NTSTATUS, reply_len: u32) -> SendStatus {
    if status == OPENAV_STATUS_TIMEOUT {
        SendStatus::Timeout
    } else if status == OPENAV_STATUS_PORT_DISCONNECTED {
        SendStatus::Disconnected
    } else if status == av_flt_sys::OPENAV_STATUS_SUCCESS {
        SendStatus::Replied {
            reply_len: reply_len as usize,
        }
    } else {
        SendStatus::Failed
    }
}

/// The opened name of the file, released on drop.
struct FileName(PFLT_FILE_NAME_INFORMATION);

impl FileName {
    /// `FltGetFileNameInformation` with the opened name, allowing the name cache when a file-system
    /// query is not safe here (the routine decides; failure → `None`).
    fn query(data: PFLT_CALLBACK_DATA) -> Option<Self> {
        let mut info: PFLT_FILE_NAME_INFORMATION = ptr::null_mut();
        // SAFETY: `data` is the valid callback data; `info` is a valid out pointer. Allowed in
        // the pre-operation of this IRP (not in its post-operation) at <= APC_LEVEL.
        let status = unsafe {
            FltGetFileNameInformation(
                data,
                FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP,
                &mut info,
            )
        };
        if nt_success(status) && !info.is_null() {
            Some(Self(info))
        } else {
            None
        }
    }

    /// The name's UTF-16 units (empty when the buffer is missing or misaligned).
    fn units(&self) -> &[u16] {
        // SAFETY: `self.0` is a valid name-information structure owned by us until drop.
        let name = unsafe { &(*self.0).Name };
        let units = usize::from(name.Length) / 2;
        if name.Buffer.is_null() || !name.Buffer.is_aligned() || units == 0 {
            return &[];
        }
        // SAFETY: the Filter Manager's name buffer holds `Length` bytes of UTF-16, is aligned
        // (checked) and lives as long as the structure, i.e. as long as `&self`.
        unsafe { core::slice::from_raw_parts(name.Buffer, units) }
    }
}

impl Drop for FileName {
    fn drop(&mut self) {
        // SAFETY: releases the reference taken by FltGetFileNameInformation, exactly once.
        unsafe { FltReleaseFileNameInformation(self.0) };
    }
}

/// Creation time of the requesting process (100 ns since 1601), 0 when unavailable.
fn requestor_create_time(data: PFLT_CALLBACK_DATA) -> u64 {
    // SAFETY: `data` is the valid callback data.
    let process = unsafe { FltGetRequestorProcess(data) };
    if process.is_null() {
        return 0;
    }
    // SAFETY: `process` is the requestor's EPROCESS, referenced for the duration of the I/O.
    let time = unsafe { PsGetProcessCreateTimeQuadPart(process) };
    u64::try_from(time).unwrap_or(0)
}

/// The file's identity (`FileIdInformation`): the volume serial number and the 128-bit file ID
/// (exact on NTFS and ReFS). `(0, [0; 16])` when the query fails — the request is still sent,
/// the service then relies on the name.
fn file_identity(objects: &av_flt_sys::_FLT_RELATED_OBJECTS) -> (u64, [u8; 16]) {
    if objects.Instance.is_null() || objects.FileObject.is_null() {
        return (0, [0; 16]);
    }
    let mut info = _FILE_ID_INFORMATION::default();
    let mut returned: u32 = 0;
    #[allow(clippy::cast_possible_truncation)] // 24 bytes
    let size = core::mem::size_of::<_FILE_ID_INFORMATION>() as u32;
    // SAFETY: instance and file object of this operation (non-null, checked); `info` is a valid
    // buffer of `size` bytes; `returned` is a valid out pointer.
    let status = unsafe {
        FltQueryInformationFile(
            objects.Instance,
            objects.FileObject,
            (&raw mut info).cast(),
            size,
            _FILE_INFORMATION_CLASS::FileIdInformation,
            &mut returned,
        )
    };
    if nt_success(status) && returned as usize == core::mem::size_of::<_FILE_ID_INFORMATION>() {
        (info.VolumeSerialNumber, info.FileId.Identifier)
    } else {
        (0, [0; 16])
    }
}

/// Whether the volume is on removable media (P-4). Unknown → false.
fn is_removable(objects: &av_flt_sys::_FLT_RELATED_OBJECTS) -> bool {
    if objects.Volume.is_null() {
        return false;
    }
    let mut props = _FLT_VOLUME_PROPERTIES::default();
    let mut returned: u32 = 0;
    #[allow(clippy::cast_possible_truncation)] // under 100 bytes
    let size = core::mem::size_of::<_FLT_VOLUME_PROPERTIES>() as u32;
    // SAFETY: the operation's volume (non-null, checked); `props` is a valid buffer of `size`
    // bytes; `returned` is a valid out pointer. STATUS_BUFFER_OVERFLOW fills the fixed part.
    let status = unsafe { FltGetVolumeProperties(objects.Volume, &mut props, size, &mut returned) };
    (nt_success(status) || status == OPENAV_STATUS_BUFFER_OVERFLOW)
        && props.DeviceCharacteristics & FILE_REMOVABLE_MEDIA != 0
}
