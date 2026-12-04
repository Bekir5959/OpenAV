// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The registry callback (Phase 13 WP 5, D-441): `CmRegisterCallbackEx` with a pre-notification
//! for every operation that changes a key. The key's full name decides
//! (`av_driver_logic::registry`): the service keys are protected (denied in `Enforce` mode
//! while the client is connected), autostart and Defender policy keys are counted.
//!
//! Every handled `REG_*_INFORMATION` structure starts with `PVOID Object`, the key object the
//! operation targets; its name comes from `CmCallbackGetKeyObjectIDEx` and is released with
//! `CmCallbackReleaseKeyObjectIDEx`. Creating a key is not handled: `REG_CREATE_KEY_INFORMATION`
//! names the new key relative to a root object, and a new subkey under a service key changes
//! nothing the service control manager reads (T-479).

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use av_driver_logic::policy::Mode;
use av_driver_logic::registry::{Changer, RegistryAction, classify, registry_action};
use av_flt_sys::{
    _LARGE_INTEGER, _REG_NOTIFY_CLASS, CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx,
    CmRegisterCallbackEx, CmUnRegisterCallback, ExGetPreviousMode, NTSTATUS, OPENAV_KERNEL_MODE,
    OPENAV_STATUS_ACCESS_DENIED, OPENAV_STATUS_SUCCESS, PCUNICODE_STRING, PDRIVER_OBJECT, PVOID,
    PsGetCurrentProcessId, UNICODE_STRING,
};

use crate::filter::nt_success;
use crate::port::{CLIENT, MODE, STATS};
use crate::protect::ALTITUDE;

/// The registration cookie (`LARGE_INTEGER::QuadPart`), valid while [`REGISTERED`] is set.
static COOKIE: AtomicI64 = AtomicI64::new(0);

/// Whether the callback is registered.
static REGISTERED: AtomicBool = AtomicBool::new(false);

/// Registers the registry callback for `driver`.
pub fn register(driver: PDRIVER_OBJECT) -> NTSTATUS {
    let altitude_bytes = core::mem::size_of_val(&ALTITUDE);
    // A 16-byte constant; it always fits a USHORT.
    #[allow(clippy::cast_possible_truncation)]
    let altitude_len = altitude_bytes as u16;
    let altitude = UNICODE_STRING {
        Length: altitude_len,
        MaximumLength: altitude_len,
        Buffer: ALTITUDE.as_ptr().cast_mut(),
    };
    let mut cookie = _LARGE_INTEGER { QuadPart: 0 };
    // SAFETY: `registry_callback` has the EX_CALLBACK_FUNCTION signature and stays valid until it
    // is unregistered in `unregister` (before the image can unload); `altitude` and its static
    // buffer are valid for the call (the configuration manager copies the altitude); `driver` is
    // the driver object passed to DriverEntry; `cookie` is a valid out pointer; Reserved is null.
    let status = unsafe {
        CmRegisterCallbackEx(
            Some(registry_callback),
            &altitude,
            driver.cast(),
            ptr::null_mut(),
            &mut cookie,
            ptr::null_mut(),
        )
    };
    if nt_success(status) {
        // SAFETY: a LARGE_INTEGER is a plain 64-bit integer; QuadPart covers all of it.
        COOKIE.store(unsafe { cookie.QuadPart }, Ordering::Release);
        REGISTERED.store(true, Ordering::Release);
    }
    status
}

/// Unregisters the callback (at most once). `CmUnRegisterCallback` waits for callbacks in
/// progress, so none runs after it returns.
pub fn unregister() {
    if REGISTERED.swap(false, Ordering::AcqRel) {
        let cookie = _LARGE_INTEGER {
            QuadPart: COOKIE.load(Ordering::Acquire),
        };
        // SAFETY: the cookie came from a successful CmRegisterCallbackEx and is unregistered once
        // (the flag was swapped out atomically). Its status is ignored deliberately: it fails
        // only for an unknown cookie, which the flag rules out.
        let _ = unsafe { CmUnRegisterCallback(cookie) };
    }
}

/// Whether the notification class is the pre-notification of a change this module handles.
fn is_change(class: usize) -> bool {
    [
        _REG_NOTIFY_CLASS::RegNtPreDeleteKey,
        _REG_NOTIFY_CLASS::RegNtPreSetValueKey,
        _REG_NOTIFY_CLASS::RegNtPreDeleteValueKey,
        _REG_NOTIFY_CLASS::RegNtPreSetInformationKey,
        _REG_NOTIFY_CLASS::RegNtPreRenameKey,
        _REG_NOTIFY_CLASS::RegNtPreSetKeySecurity,
        _REG_NOTIFY_CLASS::RegNtPreRestoreKey,
        _REG_NOTIFY_CLASS::RegNtPreReplaceKey,
    ]
    .into_iter()
    .any(|handled| usize::try_from(handled).is_ok_and(|handled| handled == class))
}

/// The key name of a registry object, released on drop.
struct KeyName(PCUNICODE_STRING);

impl KeyName {
    fn query(object: PVOID) -> Option<Self> {
        let mut cookie = _LARGE_INTEGER {
            QuadPart: COOKIE.load(Ordering::Acquire),
        };
        let mut name: PCUNICODE_STRING = ptr::null();
        // SAFETY: called from the registered callback with its cookie and the key object of the
        // current operation; no object ID is requested (null); `name` is a valid out pointer;
        // Flags must be 0.
        let status = unsafe {
            CmCallbackGetKeyObjectIDEx(&mut cookie, object, ptr::null_mut(), &mut name, 0)
        };
        (nt_success(status) && !name.is_null()).then_some(Self(name))
    }

    /// The name's UTF-16 units (empty when the buffer is missing or misaligned).
    fn units(&self) -> &[u16] {
        // SAFETY: `self.0` is a valid name returned by CmCallbackGetKeyObjectIDEx, owned by us
        // until it is released in drop.
        let name = unsafe { &*self.0 };
        let units = usize::from(name.Length) / 2;
        if name.Buffer.is_null() || !name.Buffer.is_aligned() || units == 0 {
            return &[];
        }
        // SAFETY: the buffer holds `Length` bytes of UTF-16, is aligned (checked) and lives as
        // long as the name, i.e. as long as `&self`.
        unsafe { core::slice::from_raw_parts(name.Buffer, units) }
    }
}

impl Drop for KeyName {
    fn drop(&mut self) {
        // SAFETY: releases the name returned by CmCallbackGetKeyObjectIDEx, exactly once.
        unsafe { CmCallbackReleaseKeyObjectIDEx(self.0) };
    }
}

/// `EX_CALLBACK_FUNCTION`: `argument1` is the `REG_NOTIFY_CLASS`, `argument2` the operation's
/// information structure. Runs at `PASSIVE_LEVEL` in the context of the changing thread.
unsafe extern "C" fn registry_callback(
    _context: PVOID,
    argument1: PVOID,
    argument2: PVOID,
) -> NTSTATUS {
    if argument2.is_null() || !is_change(argument1.addr()) {
        return OPENAV_STATUS_SUCCESS;
    }
    let mode = MODE.get();
    if mode == Mode::Off {
        return OPENAV_STATUS_SUCCESS;
    }
    // SAFETY: every handled REG_*_INFORMATION structure starts with `PVOID Object`; `argument2`
    // is non-null (checked) and valid for the duration of the callback.
    let object = unsafe { argument2.cast::<PVOID>().read() };
    if object.is_null() {
        return OPENAV_STATUS_SUCCESS;
    }
    let Some(name) = KeyName::query(object) else {
        return OPENAV_STATUS_SUCCESS;
    };
    let class = classify(name.units());
    drop(name);
    // SAFETY: plain queries of the current thread's previous mode and process ID.
    let kernel_mode = unsafe { ExGetPreviousMode() } == OPENAV_KERNEL_MODE;
    // SAFETY: as above.
    let pid = unsafe { PsGetCurrentProcessId() }.addr() as u64;
    let changer = Changer {
        kernel_mode,
        is_client: CLIENT.is_client(pid),
    };
    let action = registry_action(mode, class, changer, CLIENT.pid().is_some());
    STATS.record_registry(action);
    if action == RegistryAction::Deny {
        OPENAV_STATUS_ACCESS_DENIED
    } else {
        OPENAV_STATUS_SUCCESS
    }
}
