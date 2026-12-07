// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Driver entry, the boot driver callback and unload.

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use av_driver_logic::elam::{
    Admit, CALLBACK_INITIALIZE_IMAGE, IMAGEFLAGS_FAILED_CODE_INTEGRITY, RecordBudget, record_for,
};
use av_flt_sys::{
    _BDCB_CALLBACK_TYPE, _BDCB_CLASSIFICATION, IoRegisterBootDriverCallback,
    IoUnregisterBootDriverCallback, NTSTATUS, OPENAV_BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY,
    OPENAV_STATUS_SUCCESS, PBDCB_IMAGE_INFORMATION, PCUNICODE_STRING, PDRIVER_OBJECT, PVOID,
    UNICODE_STRING,
};

use crate::log;

const _: () =
    assert!(OPENAV_BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY == IMAGEFLAGS_FAILED_CODE_INTEGRITY);
const _: () = assert!(_BDCB_CALLBACK_TYPE::BdCbInitializeImage as u32 == CALLBACK_INITIALIZE_IMAGE);
const _: () = assert!(_BDCB_CLASSIFICATION::BdCbClassificationUnknownImage as u32 == 0);

/// The registration handle of the boot driver callback (null: not registered).
static CALLBACK: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(ptr::null_mut());
/// Our driver object, the I/O object of the log records.
static DRIVER: AtomicPtr<av_flt_sys::_DRIVER_OBJECT> = AtomicPtr::new(ptr::null_mut());
static BUDGET: RecordBudget = RecordBudget::new();

/// `DriverEntry`: registers the boot driver callback. Never fails: an early-launch driver that
/// cannot register simply reports nothing.
///
/// # Safety
/// Called once by the I/O manager at `PASSIVE_LEVEL` with a valid driver object.
#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver: PDRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    if driver.is_null() {
        return OPENAV_STATUS_SUCCESS;
    }
    DRIVER.store(driver, Ordering::Release);
    // SAFETY: the driver object is valid and exclusively ours during DriverEntry.
    let object = unsafe { &mut *driver };
    object.DriverUnload = Some(unload);
    // SAFETY: PASSIVE_LEVEL; the callback stays valid until it is unregistered in `unload`.
    let handle = unsafe { IoRegisterBootDriverCallback(Some(boot_driver), ptr::null_mut()) };
    CALLBACK.store(handle, Ordering::Release);
    OPENAV_STATUS_SUCCESS
}

/// Unregisters the callback (the kernel unloads early-launch drivers after boot initialisation).
unsafe extern "C" fn unload(_driver: PDRIVER_OBJECT) {
    let handle = CALLBACK.swap(ptr::null_mut(), Ordering::AcqRel);
    if !handle.is_null() {
        // SAFETY: the handle IoRegisterBootDriverCallback returned, unregistered exactly once.
        unsafe { IoUnregisterBootDriverCallback(handle) };
    }
}

/// The boot driver callback: answers *unknown* and records the image.
unsafe extern "C" fn boot_driver(
    _context: PVOID,
    callback_type: _BDCB_CALLBACK_TYPE::Type,
    info: PBDCB_IMAGE_INFORMATION,
) {
    if callback_type != _BDCB_CALLBACK_TYPE::BdCbInitializeImage || info.is_null() {
        return;
    }
    // SAFETY: for BdCbInitializeImage the kernel passes a valid, writable image information
    // block that lives for the duration of the call.
    let info = unsafe { &mut *info };
    let record = record_for(info.ImageFlags);
    info.Classification = record.classification as _BDCB_CLASSIFICATION::Type;
    let admit = BUDGET.admit();
    if admit == Admit::No {
        return;
    }
    // SAFETY: the kernel's counted string, valid for this call.
    let name = unsafe { units(&info.ImageName) };
    // SAFETY: as above.
    let publisher = unsafe { units(&info.CertificatePublisher) };
    log::record(
        DRIVER.load(Ordering::Acquire),
        &log::Entry {
            record,
            flags: info.ImageFlags,
            sequence: BUDGET.used(),
            last: admit == Admit::Last,
            name,
            publisher,
        },
    );
}

/// The UTF-16 units of `text` (empty when it has no buffer).
///
/// # Safety
/// `text` is a counted string whose buffer, when not null, holds `Length` readable bytes for the
/// lifetime of the returned slice.
unsafe fn units(text: &UNICODE_STRING) -> &[u16] {
    if text.Buffer.is_null() {
        return &[];
    }
    // SAFETY: as documented; Length is in bytes.
    unsafe { core::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2) }
}
