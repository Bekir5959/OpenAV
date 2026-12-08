// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Driver entry, Filter Manager registration, instance setup and unload (WP A1).
//!
//! Load: `DriverEntry` registers the filter, creates the communication port, registers handle
//! protection and the process notification, the registry callback, and starts filtering; a failure after registration
//! unregisters it again, so a failed load leaves nothing behind. Unload (`fltmc unload`, `sc stop`)
//! tears down in the reverse order. The registration does **not** set
//! `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP`: the driver must always be unloadable in the
//! test VM (acceptance "clean after uninstall").

use core::ptr;

use av_driver_logic::volume::{DeviceKind, FsKind, should_attach};
use av_flt_sys::{
    _FLT_FILESYSTEM_TYPE, FILE_DEVICE_CD_ROM_FILE_SYSTEM, FILE_DEVICE_DISK_FILE_SYSTEM,
    FILE_DEVICE_NETWORK_FILE_SYSTEM, FLT_FILESYSTEM_TYPE, FLT_FILTER_UNLOAD_FLAGS,
    FLT_INSTANCE_QUERY_TEARDOWN_FLAGS, FLT_INSTANCE_SETUP_FLAGS, FLT_OPERATION_REGISTRATION,
    FLT_REGISTRATION, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, FltRegisterFilter,
    FltStartFiltering, FltUnregisterFilter, NTSTATUS, OPENAV_FLT_REGISTRATION_VERSION,
    OPENAV_IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, OPENAV_IRP_MJ_CREATE,
    OPENAV_IRP_MJ_OPERATION_END, OPENAV_IRP_MJ_SET_INFORMATION, OPENAV_IRP_MJ_WRITE,
    OPENAV_STATUS_FLT_DO_NOT_ATTACH, OPENAV_STATUS_SUCCESS, PCFLT_RELATED_OBJECTS,
    PCUNICODE_STRING, PDRIVER_OBJECT, ULONG,
};

use crate::{exec, freeze, port, protect, registry, state};

/// `NT_SUCCESS` (`ntdef.h`): success and informational codes are non-negative.
pub const fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

/// A registration structure the Filter Manager reads for the lifetime of the filter. Raw pointers
/// make the bindgen types `!Sync`; the wrapper is sound because the data is immutable after
/// compilation and only read (by the Filter Manager).
#[repr(transparent)]
struct Registration(FLT_REGISTRATION);
// SAFETY: immutable static data (function pointers and pointers to other immutable statics),
// never written after compilation; sharing it between threads is a read-only access.
unsafe impl Sync for Registration {}

#[repr(transparent)]
struct Operations<const N: usize>([FLT_OPERATION_REGISTRATION; N]);
// SAFETY: as for `Registration`: immutable, read-only static data.
unsafe impl<const N: usize> Sync for Operations<N> {}

/// Operation callbacks, terminated by `IRP_MJ_OPERATION_END`: the pre-operation of
/// image/executable section creation (D-201) and the frozen-process checks of create, write and
/// set-information (Phase 13 WP 5, D-441). No post-operation (name queries are not allowed
/// there). The create callback never waits and queries nothing (the service's own opens must
/// never wait, T-268); paging writes are skipped at registration.
static OPERATIONS: Operations<5> = Operations([
    FLT_OPERATION_REGISTRATION {
        MajorFunction: OPENAV_IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        Flags: 0,
        PreOperation: Some(exec::pre_acquire_section),
        PostOperation: None,
        Reserved1: ptr::null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: OPENAV_IRP_MJ_CREATE,
        Flags: 0,
        PreOperation: Some(freeze::pre_modify),
        PostOperation: None,
        Reserved1: ptr::null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: OPENAV_IRP_MJ_WRITE,
        Flags: FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
        PreOperation: Some(freeze::pre_modify),
        PostOperation: None,
        Reserved1: ptr::null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: OPENAV_IRP_MJ_SET_INFORMATION,
        Flags: FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
        PreOperation: Some(freeze::pre_modify),
        PostOperation: None,
        Reserved1: ptr::null_mut(),
    },
    FLT_OPERATION_REGISTRATION {
        MajorFunction: OPENAV_IRP_MJ_OPERATION_END,
        Flags: 0,
        PreOperation: None,
        PostOperation: None,
        Reserved1: ptr::null_mut(),
    },
]);

/// The `FLT_REGISTRATION` handed to `FltRegisterFilter`.
static REGISTRATION: Registration = Registration(FLT_REGISTRATION {
    // The structure is a few hundred bytes; the cast cannot truncate (checked below).
    Size: REGISTRATION_SIZE,
    Version: OPENAV_FLT_REGISTRATION_VERSION,
    Flags: 0,
    ContextRegistration: ptr::null(),
    OperationRegistration: OPERATIONS.0.as_ptr(),
    FilterUnloadCallback: Some(filter_unload),
    InstanceSetupCallback: Some(instance_setup),
    InstanceQueryTeardownCallback: Some(instance_query_teardown),
    InstanceTeardownStartCallback: None,
    InstanceTeardownCompleteCallback: None,
    GenerateFileNameCallback: None,
    NormalizeNameComponentCallback: None,
    NormalizeContextCleanupCallback: None,
    TransactionNotificationCallback: None,
    NormalizeNameComponentExCallback: None,
    SectionNotificationCallback: None,
});

const REGISTRATION_SIZE_USIZE: usize = core::mem::size_of::<FLT_REGISTRATION>();
const _: () = assert!(REGISTRATION_SIZE_USIZE <= u16::MAX as usize);
#[allow(clippy::cast_possible_truncation)] // checked by the assertion above
const REGISTRATION_SIZE: u16 = REGISTRATION_SIZE_USIZE as u16;

/// Driver entry point (`/ENTRY:DriverEntry`, set by `wdk-build`).
///
/// # Safety
/// Called once by the I/O manager at `PASSIVE_LEVEL` with a valid driver object.
#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver: PDRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    let mut filter = ptr::null_mut();
    // SAFETY: `driver` is the driver object the I/O manager passed to DriverEntry; REGISTRATION is
    // a static that outlives the filter; `filter` is a valid out pointer on our stack.
    let status = unsafe { FltRegisterFilter(driver, &REGISTRATION.0, &mut filter) };
    if !nt_success(status) {
        return status;
    }
    state::set_filter(filter);

    let status = port::create(filter);
    if !nt_success(status) {
        teardown();
        return status;
    }

    let status = protect::register();
    if !nt_success(status) {
        teardown();
        return status;
    }

    let status = registry::register(driver);
    if !nt_success(status) {
        teardown();
        return status;
    }

    // SAFETY: `filter` was returned by a successful FltRegisterFilter and is not yet unregistered.
    let status = unsafe { FltStartFiltering(filter) };
    if !nt_success(status) {
        teardown();
        return status;
    }
    OPENAV_STATUS_SUCCESS
}

/// Undoes everything `driver_entry` set up, in reverse order; each step is idempotent, so it is
/// used both for a failed load and for unload.
fn teardown() {
    // The port first. Closing the server port only stops new connections; a client that is
    // connected stays connected, so its port is closed explicitly (D-232): no new request is
    // sent, requests already waiting end with STATUS_PORT_DISCONNECTED and allow, and no client
    // port is left to keep the filter from unregistering.
    port::close();
    port::disconnect_client();
    registry::unregister();
    protect::unregister();
    unregister();
}

/// Unregisters the filter if it is registered. `FltUnregisterFilter` waits for outstanding
/// operations and closes every instance, so after it returns no callback of ours runs any more.
/// The handle stays in the driver state until then: callbacks the Filter Manager still runs
/// during the unregistration (the port's disconnect callback) can use it.
fn unregister() {
    let filter = state::claim_unregister();
    if !filter.is_null() {
        // SAFETY: `filter` came from FltRegisterFilter and is unregistered exactly once (the
        // unregistration was claimed atomically, and only the claimant gets the handle).
        unsafe { FltUnregisterFilter(filter) };
        state::clear_filter();
    }
}

/// `FilterUnloadCallback`: always agrees to unload and tears everything down.
unsafe extern "C" fn filter_unload(_flags: FLT_FILTER_UNLOAD_FLAGS) -> NTSTATUS {
    teardown();
    OPENAV_STATUS_SUCCESS
}

/// Maps the Filter Manager's file-system type to the logic's kind.
fn fs_kind(fs: FLT_FILESYSTEM_TYPE) -> FsKind {
    match fs {
        _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_NTFS => FsKind::Ntfs,
        _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_REFS => FsKind::Refs,
        _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_FAT => FsKind::Fat,
        _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_EXFAT => FsKind::ExFat,
        _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_CDFS | _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_UDFS => {
            FsKind::Optical
        }
        _ => FsKind::Other,
    }
}

/// Maps the volume's device type to the logic's kind.
fn device_kind(device_type: ULONG) -> DeviceKind {
    match device_type {
        FILE_DEVICE_DISK_FILE_SYSTEM => DeviceKind::Disk,
        FILE_DEVICE_CD_ROM_FILE_SYSTEM => DeviceKind::CdRom,
        FILE_DEVICE_NETWORK_FILE_SYSTEM => DeviceKind::Network,
        _ => DeviceKind::Other,
    }
}

/// `InstanceSetupCallback`: attach to local volumes only (`av_driver_logic::volume`).
unsafe extern "C" fn instance_setup(
    _objects: PCFLT_RELATED_OBJECTS,
    _flags: FLT_INSTANCE_SETUP_FLAGS,
    volume_device_type: ULONG,
    volume_filesystem_type: FLT_FILESYSTEM_TYPE,
) -> NTSTATUS {
    if should_attach(
        fs_kind(volume_filesystem_type),
        device_kind(volume_device_type),
    ) {
        OPENAV_STATUS_SUCCESS
    } else {
        OPENAV_STATUS_FLT_DO_NOT_ATTACH
    }
}

/// `InstanceQueryTeardownCallback`: manual detach (`fltmc detach`) is always allowed.
unsafe extern "C" fn instance_query_teardown(
    _objects: PCFLT_RELATED_OBJECTS,
    _flags: FLT_INSTANCE_QUERY_TEARDOWN_FLAGS,
) -> NTSTATUS {
    OPENAV_STATUS_SUCCESS
}
