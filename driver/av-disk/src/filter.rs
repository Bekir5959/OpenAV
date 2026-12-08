// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Driver entry, `AddDevice` and the dispatch routines of the disk upper filter (D-444).
//!
//! - `DriverEntry` reads the mode and installs the dispatch table; it cannot fail, because a
//!   class filter that does not load stops every disk from starting.
//! - `AddDevice` attaches one unnamed filter device above the disk's stack. If that fails the
//!   disk starts without the filter (fail open): `AddDevice` still reports success.
//! - Writes and device controls are judged ([`judge`]); every other request, power and Plug and
//!   Play pass straight down. A remove lock keeps the device until the last request has left.
//! - On `IRP_MN_DEVICE_USAGE_NOTIFICATION` for a paging file the filter drops
//!   `DO_POWER_PAGABLE` before the lower drivers see it and never sets it again: a non-pageable
//!   device above a pageable one is allowed, the reverse is not.

use core::ptr;

use av_driver_logic::disk::{
    self, DiskAction, Reason, Requestor, classify_ioctl, classify_write, disk_action,
};
use av_flt_sys::{
    _DEVICE_USAGE_NOTIFICATION_TYPE, _IO_REMOVE_LOCK, FILE_DEVICE_DISK, IoAcquireRemoveLockEx,
    IoAttachDeviceToDeviceStackSafe, IoCreateDevice, IoDeleteDevice, IoDetachDevice,
    IoInitializeRemoveLockEx, IoIs32bitProcess, IoReleaseRemoveLockAndWaitEx,
    IoReleaseRemoveLockEx, IofCallDriver, NTSTATUS, OPENAV_DO_BUFFERED_IO,
    OPENAV_DO_DEVICE_INITIALIZING, OPENAV_DO_DIRECT_IO, OPENAV_DO_POWER_PAGABLE,
    OPENAV_FILE_DEVICE_SECURE_OPEN, OPENAV_IRP_MJ_DEVICE_CONTROL, OPENAV_IRP_MJ_PNP,
    OPENAV_IRP_MJ_POWER, OPENAV_IRP_MJ_WRITE, OPENAV_IRP_MN_DEVICE_USAGE_NOTIFICATION,
    OPENAV_IRP_MN_REMOVE_DEVICE, OPENAV_PASSIVE_LEVEL, OPENAV_STATUS_ACCESS_DENIED,
    OPENAV_STATUS_SUCCESS, OPENAV_USER_MODE, PCUNICODE_STRING, PDEVICE_OBJECT, PDRIVER_OBJECT,
    PIRP, PoCallDriver, PsGetCurrentProcessId, ULONG,
};

use crate::config::{self, Image, NtPath, nt_success};
use crate::irp::{complete, current_irql, current_stack, skip_current};
use crate::log::{self, Entry};

// The decision logic's copies of the WDK values must match the headers.
const _: () = {
    use av_driver_logic::disk::{ioctl, layout};
    use av_flt_sys as k;
    assert!(k::OPENAV_IOCTL_DISK_SET_PARTITION_INFO == ioctl::DISK_SET_PARTITION_INFO);
    assert!(k::OPENAV_IOCTL_DISK_SET_DRIVE_LAYOUT == ioctl::DISK_SET_DRIVE_LAYOUT);
    assert!(k::OPENAV_IOCTL_DISK_SET_PARTITION_INFO_EX == ioctl::DISK_SET_PARTITION_INFO_EX);
    assert!(k::OPENAV_IOCTL_DISK_SET_DRIVE_LAYOUT_EX == ioctl::DISK_SET_DRIVE_LAYOUT_EX);
    assert!(k::OPENAV_IOCTL_DISK_CREATE_DISK == ioctl::DISK_CREATE_DISK);
    assert!(k::OPENAV_IOCTL_DISK_DELETE_DRIVE_LAYOUT == ioctl::DISK_DELETE_DRIVE_LAYOUT);
    assert!(k::OPENAV_IOCTL_SCSI_PASS_THROUGH == ioctl::SCSI_PASS_THROUGH);
    assert!(k::OPENAV_IOCTL_SCSI_PASS_THROUGH_DIRECT == ioctl::SCSI_PASS_THROUGH_DIRECT);
    assert!(k::OPENAV_IOCTL_ATA_PASS_THROUGH == ioctl::ATA_PASS_THROUGH);
    assert!(k::OPENAV_IOCTL_ATA_PASS_THROUGH_DIRECT == ioctl::ATA_PASS_THROUGH_DIRECT);
    assert!(k::OPENAV_IOCTL_SCSI_PASS_THROUGH_EX == ioctl::SCSI_PASS_THROUGH_EX);
    assert!(k::OPENAV_IOCTL_SCSI_PASS_THROUGH_DIRECT_EX == ioctl::SCSI_PASS_THROUGH_DIRECT_EX);
    // Both the buffered and the direct variants share one layout in the logic.
    assert!(k::OPENAV_SPT_CDB_LENGTH as usize == layout::SPT_CDB_LENGTH);
    assert!(k::OPENAV_SPTD_CDB_LENGTH as usize == layout::SPT_CDB_LENGTH);
    assert!(k::OPENAV_SPT32_CDB_LENGTH as usize == layout::SPT_CDB_LENGTH);
    assert!(k::OPENAV_SPTD32_CDB_LENGTH as usize == layout::SPT_CDB_LENGTH);
    assert!(k::OPENAV_SPT_CDB as usize == layout::SPT_CDB);
    assert!(k::OPENAV_SPTD_CDB as usize == layout::SPT_CDB);
    assert!(k::OPENAV_SPT32_CDB as usize == layout::SPT_CDB_32);
    assert!(k::OPENAV_SPTD32_CDB as usize == layout::SPT_CDB_32);
    assert!(k::OPENAV_SPTX_CDB_LENGTH as usize == layout::SPTX_CDB_LENGTH);
    assert!(k::OPENAV_SPTDX_CDB_LENGTH as usize == layout::SPTX_CDB_LENGTH);
    assert!(k::OPENAV_SPTX32_CDB_LENGTH as usize == layout::SPTX_CDB_LENGTH);
    assert!(k::OPENAV_SPTDX32_CDB_LENGTH as usize == layout::SPTX_CDB_LENGTH);
    assert!(k::OPENAV_SPTX_CDB as usize == layout::SPTX_CDB);
    assert!(k::OPENAV_SPTDX_CDB as usize == layout::SPTX_CDB);
    assert!(k::OPENAV_SPTX32_CDB as usize == layout::SPTX_CDB_32);
    assert!(k::OPENAV_SPTDX32_CDB as usize == layout::SPTX_CDB_32);
    assert!(k::OPENAV_APT_FLAGS as usize == layout::ATA_FLAGS);
    assert!(k::OPENAV_APTD_FLAGS as usize == layout::ATA_FLAGS);
    assert!(k::OPENAV_APT32_FLAGS as usize == layout::ATA_FLAGS);
    assert!(k::OPENAV_APTD32_FLAGS as usize == layout::ATA_FLAGS);
    assert!(k::OPENAV_APT_PREVIOUS as usize == layout::ATA_PREVIOUS);
    assert!(k::OPENAV_APTD_PREVIOUS as usize == layout::ATA_PREVIOUS);
    assert!(k::OPENAV_APT32_PREVIOUS as usize == layout::ATA_PREVIOUS_32);
    assert!(k::OPENAV_APTD32_PREVIOUS as usize == layout::ATA_PREVIOUS_32);
    assert!(k::OPENAV_APT_CURRENT as usize == layout::ATA_CURRENT);
    assert!(k::OPENAV_APTD_CURRENT as usize == layout::ATA_CURRENT);
    assert!(k::OPENAV_APT32_CURRENT as usize == layout::ATA_CURRENT_32);
    assert!(k::OPENAV_APTD32_CURRENT as usize == layout::ATA_CURRENT_32);
    assert!(k::OPENAV_ATA_FLAGS_48BIT_COMMAND == layout::ATA_FLAGS_48BIT_COMMAND);
};

/// Pool tag of the remove lock ("OAVd").
const TAG: ULONG = u32::from_le_bytes(*b"OAVd");

/// Size argument of the `Io*RemoveLockEx` routines (the free-build lock).
#[allow(clippy::cast_possible_truncation)] // asserted below
const LOCK_SIZE: ULONG = core::mem::size_of::<_IO_REMOVE_LOCK>() as ULONG;
const _: () = assert!(core::mem::size_of::<_IO_REMOVE_LOCK>() <= u32::MAX as usize);

/// The filter device's extension.
#[repr(C)]
struct Extension {
    /// The device below ours (set by `IoAttachDeviceToDeviceStackSafe` before requests arrive).
    lower: PDEVICE_OBJECT,
    /// Keeps the device until the last request has left (`IRP_MN_REMOVE_DEVICE`).
    lock: _IO_REMOVE_LOCK,
}

#[allow(clippy::cast_possible_truncation)] // asserted below
const EXTENSION_SIZE: ULONG = core::mem::size_of::<Extension>() as ULONG;
const _: () = assert!(core::mem::size_of::<Extension>() <= u32::MAX as usize);

/// Driver entry point (`/ENTRY:DriverEntry`, set by `wdk-build`).
///
/// # Safety
/// Called once by the I/O manager at `PASSIVE_LEVEL` with a valid driver object and service key.
#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver: PDRIVER_OBJECT,
    registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: the service key path DriverEntry received; PASSIVE_LEVEL.
    unsafe { config::load_mode(registry_path) };
    if driver.is_null() {
        return OPENAV_STATUS_SUCCESS;
    }
    // SAFETY: the driver object is valid and exclusively ours during DriverEntry.
    let object = unsafe { &mut *driver };
    for slot in &mut object.MajorFunction {
        *slot = Some(dispatch_pass);
    }
    for (major, routine) in [
        (OPENAV_IRP_MJ_WRITE, dispatch_write as Dispatch),
        (OPENAV_IRP_MJ_DEVICE_CONTROL, dispatch_control),
        (OPENAV_IRP_MJ_PNP, dispatch_pnp),
        (OPENAV_IRP_MJ_POWER, dispatch_power),
    ] {
        if let Some(slot) = object.MajorFunction.get_mut(usize::from(major)) {
            *slot = Some(routine);
        }
    }
    object.DriverUnload = Some(unload);
    if !object.DriverExtension.is_null() {
        // SAFETY: the I/O manager allocates the driver extension with the driver object.
        unsafe { (*object.DriverExtension).AddDevice = Some(add_device) };
    }
    OPENAV_STATUS_SUCCESS
}

type Dispatch = unsafe extern "C" fn(PDEVICE_OBJECT, PIRP) -> NTSTATUS;

/// Nothing to undo: Plug and Play removes every filter device before the driver unloads.
unsafe extern "C" fn unload(_driver: PDRIVER_OBJECT) {}

/// Attaches a filter device above the disk's stack; never fails the disk.
unsafe extern "C" fn add_device(driver: PDRIVER_OBJECT, pdo: PDEVICE_OBJECT) -> NTSTATUS {
    let mut device: PDEVICE_OBJECT = ptr::null_mut();
    // SAFETY: `driver` is our driver object; an unnamed, non-exclusive device; `device` is a
    // valid out pointer.
    let status = unsafe {
        IoCreateDevice(
            driver,
            EXTENSION_SIZE,
            ptr::null_mut(),
            FILE_DEVICE_DISK,
            OPENAV_FILE_DEVICE_SECURE_OPEN,
            0,
            &mut device,
        )
    };
    if !nt_success(status) || device.is_null() {
        return OPENAV_STATUS_SUCCESS;
    }
    // SAFETY: IoCreateDevice allocated a zeroed extension of EXTENSION_SIZE bytes with the
    // device; nobody else uses the device before it is attached.
    let extension = unsafe { (*device).DeviceExtension }.cast::<Extension>();
    // SAFETY: as above.
    let lock = unsafe { lock_of(extension) };
    // SAFETY: the lock lives in the extension for the device's lifetime.
    unsafe { IoInitializeRemoveLockEx(lock, TAG, 0, 0, LOCK_SIZE) };
    // SAFETY: as above.
    let slot = unsafe { ptr::addr_of_mut!((*extension).lower) };
    // SAFETY: both device objects are valid; the Safe variant stores the lower device in the
    // extension before any request can reach our device.
    let status = unsafe { IoAttachDeviceToDeviceStackSafe(device, pdo, slot) };
    // SAFETY: reading back the field the call above wrote.
    let lower = unsafe { (*extension).lower };
    if !nt_success(status) || lower.is_null() {
        // SAFETY: our device, never attached and never seen by anyone else.
        unsafe { IoDeleteDevice(device) };
        return OPENAV_STATUS_SUCCESS;
    }
    // SAFETY: `lower` is the attached-to device, valid while we are attached.
    let below = unsafe { &*lower };
    let (lower_flags, lower_type, lower_characteristics) =
        (below.Flags, below.DeviceType, below.Characteristics);
    // SAFETY: our device; its flags may be changed until DO_DEVICE_INITIALIZING is cleared.
    let ours = unsafe { &mut *device };
    ours.Flags |=
        lower_flags & (OPENAV_DO_DIRECT_IO | OPENAV_DO_BUFFERED_IO | OPENAV_DO_POWER_PAGABLE);
    ours.DeviceType = lower_type;
    ours.Characteristics = lower_characteristics;
    ours.Flags &= !OPENAV_DO_DEVICE_INITIALIZING;
    OPENAV_STATUS_SUCCESS
}

/// The extension of one of our devices.
///
/// # Safety
/// `device` is a filter device created by `add_device`.
unsafe fn extension(device: PDEVICE_OBJECT) -> *mut Extension {
    // SAFETY: the caller passes one of our devices, whose extension is an `Extension`.
    unsafe { (*device).DeviceExtension }.cast::<Extension>()
}

/// The remove lock inside an extension.
///
/// # Safety
/// `extension` is the extension of one of our devices.
unsafe fn lock_of(extension: *mut Extension) -> *mut _IO_REMOVE_LOCK {
    // SAFETY: a place inside a valid extension; no reference is created.
    unsafe { ptr::addr_of_mut!((*extension).lock) }
}

/// Acquires the remove lock for `irp`; on failure completes the IRP and returns its status.
///
/// # Safety
/// `device` is ours and `irp` is a valid IRP our dispatch routine owns.
unsafe fn acquire(device: PDEVICE_OBJECT, irp: PIRP) -> Result<*mut Extension, NTSTATUS> {
    // SAFETY: as documented.
    let extension = unsafe { extension(device) };
    // SAFETY: as documented.
    let lock = unsafe { lock_of(extension) };
    // SAFETY: the lock was initialised in `add_device`; the IRP is the tag; the file name is a
    // static NUL-terminated string.
    let status =
        unsafe { IoAcquireRemoveLockEx(lock, irp.cast(), c"av-disk".as_ptr(), 0, LOCK_SIZE) };
    if nt_success(status) {
        Ok(extension)
    } else {
        // SAFETY: we own the IRP and complete it once.
        Err(unsafe { complete(irp, status) })
    }
}

/// Passes `irp` to the lower device and releases the remove lock.
///
/// # Safety
/// The remove lock is held for `irp` (from [`acquire`]); the IRP is owned by the caller.
unsafe fn pass_down(extension: *mut Extension, irp: PIRP, power: bool) -> NTSTATUS {
    // SAFETY: we own the IRP and hand it to the next driver right after.
    unsafe { skip_current(irp) };
    // SAFETY: the extension of a live device (the remove lock is held).
    let lower = unsafe { (*extension).lower };
    let status = if power {
        // SAFETY: the lower device stays attached while the remove lock is held.
        unsafe { PoCallDriver(lower, irp) }
    } else {
        // SAFETY: as above.
        unsafe { IofCallDriver(lower, irp) }
    };
    // SAFETY: the extension of a live device.
    let lock = unsafe { lock_of(extension) };
    // SAFETY: releases the acquisition made for this IRP.
    unsafe { IoReleaseRemoveLockEx(lock, irp.cast(), LOCK_SIZE) };
    status
}

unsafe extern "C" fn dispatch_pass(device: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    // SAFETY: the I/O manager calls us with our device and an IRP we own.
    match unsafe { acquire(device, irp) } {
        // SAFETY: the lock is held for this IRP.
        Ok(extension) => unsafe { pass_down(extension, irp, false) },
        Err(status) => status,
    }
}

unsafe extern "C" fn dispatch_power(device: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    // SAFETY: as in `dispatch_pass`.
    match unsafe { acquire(device, irp) } {
        // SAFETY: the lock is held for this IRP.
        Ok(extension) => unsafe { pass_down(extension, irp, true) },
        Err(status) => status,
    }
}

unsafe extern "C" fn dispatch_pnp(device: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    // SAFETY: as in `dispatch_pass`.
    let extension = match unsafe { acquire(device, irp) } {
        Ok(extension) => extension,
        Err(status) => return status,
    };
    // SAFETY: we own the IRP.
    let location = unsafe { current_stack(irp) };
    // SAFETY: while we own the IRP its current stack location is ours and valid.
    let stack = unsafe { &*location };
    if stack.MinorFunction == OPENAV_IRP_MN_REMOVE_DEVICE {
        // SAFETY: we own the IRP and pass it on.
        unsafe { skip_current(irp) };
        // SAFETY: the extension of our live device.
        let lower = unsafe { (*extension).lower };
        // SAFETY: the lower device is still attached.
        let status = unsafe { IofCallDriver(lower, irp) };
        // SAFETY: the extension of our live device.
        let lock = unsafe { lock_of(extension) };
        // SAFETY: waits until every other request has released the lock, then releases ours.
        unsafe { IoReleaseRemoveLockAndWaitEx(lock, irp.cast(), LOCK_SIZE) };
        // SAFETY: no request uses the device any more; detach from the device we attached to.
        unsafe { IoDetachDevice(lower) };
        // SAFETY: our device, detached; deleted exactly once.
        unsafe { IoDeleteDevice(device) };
        return status;
    }
    if stack.MinorFunction == OPENAV_IRP_MN_DEVICE_USAGE_NOTIFICATION {
        // SAFETY: the union member that belongs to this minor function.
        let usage = unsafe { stack.Parameters.UsageNotification };
        if usage.InPath != 0 && usage.Type == _DEVICE_USAGE_NOTIFICATION_TYPE::DeviceUsageTypePaging
        {
            // SAFETY: our live device; clearing the flag before the lower drivers see the
            // notification keeps "pageable above non-pageable" from ever happening.
            unsafe { (*device).Flags &= !OPENAV_DO_POWER_PAGABLE };
        }
    }
    // SAFETY: the lock is held for this IRP.
    unsafe { pass_down(extension, irp, false) }
}

/// The transfer type of a control code (its low two bits) for buffered I/O.
const METHOD_BUFFERED: u32 = 0;

unsafe extern "C" fn dispatch_write(device: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    // SAFETY: as in `dispatch_pass`.
    let extension = match unsafe { acquire(device, irp) } {
        Ok(extension) => extension,
        Err(status) => return status,
    };
    // SAFETY: we own the IRP.
    let location = unsafe { current_stack(irp) };
    // SAFETY: while we own the IRP its current stack location is ours and valid.
    let stack = unsafe { &*location };
    // SAFETY: the union member that belongs to IRP_MJ_WRITE.
    let write = unsafe { stack.Parameters.Write };
    // SAFETY: reading the LARGE_INTEGER as one 64-bit value.
    let offset = unsafe { write.ByteOffset.QuadPart };
    // A negative offset (a file-pointer request) never reaches a disk: not judged.
    let reason = u64::try_from(offset)
        .ok()
        .and_then(|offset| classify_write(offset, u64::from(write.Length)));
    let offset = u64::try_from(offset).unwrap_or(0);
    // SAFETY: our device, our IRP.
    unsafe {
        finish(
            device,
            extension,
            irp,
            reason,
            OPENAV_IRP_MJ_WRITE,
            offset,
            0,
        )
    }
}

unsafe extern "C" fn dispatch_control(device: PDEVICE_OBJECT, irp: PIRP) -> NTSTATUS {
    // SAFETY: as in `dispatch_pass`.
    let extension = match unsafe { acquire(device, irp) } {
        Ok(extension) => extension,
        Err(status) => return status,
    };
    // SAFETY: we own the IRP.
    let location = unsafe { current_stack(irp) };
    // SAFETY: while we own the IRP its current stack location is ours and valid.
    let stack = unsafe { &*location };
    // SAFETY: the union member that belongs to IRP_MJ_DEVICE_CONTROL.
    let control = unsafe { stack.Parameters.DeviceIoControl };
    let code = control.IoControlCode;
    // Only user-mode requests are judged (`finish`); a kernel-built IRP's `AssociatedIrp` may
    // hold `MasterIrp`/`IrpCount` instead of a system buffer, so it is passed before the union
    // is read (audit M-3).
    // SAFETY: we own the IRP.
    if unsafe { (*irp).RequestorMode } != OPENAV_USER_MODE {
        // SAFETY: the lock is held for this IRP.
        return unsafe { pass_down(extension, irp, false) };
    }
    // SAFETY: we own the IRP; the field is read only for METHOD_BUFFERED controls (all the logic
    // inspects), whose system buffer holds InputBufferLength bytes of input.
    let associated = unsafe { (*irp).AssociatedIrp };
    let buffered = code & 3 == METHOD_BUFFERED;
    let buffer = if buffered {
        // SAFETY: the union member the I/O manager sets for buffered user-mode controls.
        unsafe { associated.SystemBuffer }.cast::<u8>()
    } else {
        core::ptr::null_mut()
    };
    let length = usize::try_from(control.InputBufferLength).unwrap_or(0);
    let input: &[u8] = if buffer.is_null() || length == 0 {
        &[]
    } else {
        // SAFETY: as above: `length` readable bytes, valid while we own the IRP.
        unsafe { core::slice::from_raw_parts(buffer, length) }
    };
    // SAFETY: we own the IRP and run in the requestor's context for user requests.
    let wow64 = unsafe { IoIs32bitProcess(irp) } != 0;
    let reason = classify_ioctl(code, input, wow64);
    // SAFETY: our device, our IRP.
    unsafe {
        finish(
            device,
            extension,
            irp,
            reason,
            OPENAV_IRP_MJ_DEVICE_CONTROL,
            0,
            code,
        )
    }
}

/// Judges a boot-area change, records it, then denies or passes the IRP.
///
/// # Safety
/// `device` is ours, the remove lock is held for `irp`, which the caller owns.
unsafe fn finish(
    device: PDEVICE_OBJECT,
    extension: *mut Extension,
    irp: PIRP,
    reason: Option<Reason>,
    major: u8,
    offset: u64,
    code: u32,
) -> NTSTATUS {
    if let Some(reason) = reason {
        // SAFETY: we own the IRP.
        let user = unsafe { (*irp).RequestorMode } == OPENAV_USER_MODE;
        if user && judge(device, reason, major, offset, code) == DiskAction::Deny {
            // SAFETY: we own the IRP and complete it once; then release its lock acquisition.
            let status = unsafe { complete(irp, OPENAV_STATUS_ACCESS_DENIED) };
            // SAFETY: the extension of our live device.
            let lock = unsafe { lock_of(extension) };
            // SAFETY: releases the acquisition made for this IRP.
            unsafe { IoReleaseRemoveLockEx(lock, irp.cast(), LOCK_SIZE) };
            return status;
        }
    }
    // SAFETY: the lock is held for this IRP.
    unsafe { pass_down(extension, irp, false) }
}

/// The action for a user-mode boot-area change, recorded when it is not a plain pass.
fn judge(device: PDEVICE_OBJECT, reason: Reason, major: u8, offset: u64, code: u32) -> DiskAction {
    let mode = config::mode();
    // SAFETY: no preconditions; returns the current process's ID.
    let pid = unsafe { PsGetCurrentProcessId() } as u64;
    if current_irql() != OPENAV_PASSIVE_LEVEL {
        // The image and the system root can only be read at PASSIVE_LEVEL.
        let action = disk_action(mode, Some(reason), Requestor::UnknownUser);
        let entry = Entry {
            action,
            reason,
            major,
            pid,
            offset,
            code,
            image: &[],
        };
        log::record(device, &entry);
        return action;
    }
    let image = Image::current();
    let mut scratch = NtPath::new();
    let root = config::system_root(&mut scratch);
    let requestor = match &image {
        Some(image) => Requestor::User {
            image: image.as_slice(),
            system_root: root,
        },
        None => Requestor::UnknownUser,
    };
    let action = disk_action(mode, Some(reason), requestor);
    let entry = Entry {
        action,
        reason,
        major,
        pid,
        offset,
        code,
        image: image.as_ref().map_or(&[], Image::as_slice),
    };
    log::record(device, &entry);
    action
}

// The boot-area size the logic guards is what the driver documents.
const _: () = assert!(disk::BOOT_AREA_BYTES == 1 << 20);
