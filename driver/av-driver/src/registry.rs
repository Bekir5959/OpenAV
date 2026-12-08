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
//!
//! One change of a protected key stays allowed while the client is connected: the service
//! control manager's write of the service's `LaunchProtected` value
//! (`av_driver_logic::registry::launch_protection_change`, audit I-1, D-450).

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use av_driver_logic::policy::Mode;
use av_driver_logic::registry::{
    Changer, KeyClass, RegistryAction, ValueChange, classify, launch_protection_change,
    registry_action,
};
use av_flt_sys::{
    _LARGE_INTEGER, _REG_DELETE_VALUE_KEY_INFORMATION, _REG_NOTIFY_CLASS,
    _REG_SET_VALUE_KEY_INFORMATION, CmCallbackGetKeyObjectIDEx, CmCallbackReleaseKeyObjectIDEx,
    CmRegisterCallbackEx, CmUnRegisterCallback, ExGetPreviousMode, IoGetCurrentProcess, NTSTATUS,
    OPENAV_KERNEL_MODE, OPENAV_REG_DWORD, OPENAV_STATUS_ACCESS_DENIED, OPENAV_STATUS_SUCCESS,
    ObfDereferenceObject, PCUNICODE_STRING, PDRIVER_OBJECT, PEPROCESS, PVOID,
    PsGetCurrentProcessId, PsIsProtectedProcessLight, PsLookupProcessByProcessId, UNICODE_STRING,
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
        // until it is released in drop, i.e. for as long as `&self`.
        unsafe { string_units(self.0) }
    }
}

/// The UTF-16 units of a counted string (empty when the string or its buffer is missing or
/// misaligned).
///
/// # Safety
/// `string` is null or points to a valid `UNICODE_STRING` whose buffer holds `Length` bytes, both
/// valid for `'a`.
unsafe fn string_units<'a>(string: PCUNICODE_STRING) -> &'a [u16] {
    if string.is_null() {
        return &[];
    }
    // SAFETY: non-null (checked) and valid by the caller's contract.
    let string = unsafe { &*string };
    let units = usize::from(string.Length) / 2;
    if string.Buffer.is_null() || !string.Buffer.is_aligned() || units == 0 {
        return &[];
    }
    // SAFETY: the buffer holds `Length` bytes of UTF-16, is aligned (checked) and valid for `'a`
    // by the caller's contract.
    unsafe { core::slice::from_raw_parts(string.Buffer, units) }
}

/// Whether the notification class `class` is `wanted`.
fn is_class<T: TryInto<usize>>(class: usize, wanted: T) -> bool {
    wanted.try_into().is_ok_and(|wanted| wanted == class)
}

/// Whether the current process is a protected process (light), as the service control manager
/// is.
fn caller_protected() -> bool {
    // SAFETY: a plain query; the current process object stays valid while its thread runs here.
    let process = unsafe { IoGetCurrentProcess() };
    // SAFETY: `process` is the valid current process object.
    unsafe { PsIsProtectedProcessLight(process) != 0 }
}

/// Whether the connected client runs as a protected process (light), i.e. the service is launch
/// protected.
fn client_protected() -> bool {
    let Some(pid) = CLIENT.pid().and_then(|pid| usize::try_from(pid).ok()) else {
        return false;
    };
    let mut process: PEPROCESS = ptr::null_mut();
    // SAFETY: a process ID is passed as a HANDLE-sized value; `process` is a valid out pointer.
    // An ID that no longer names a process fails the call.
    let status =
        unsafe { PsLookupProcessByProcessId(ptr::without_provenance_mut(pid), &mut process) };
    if !nt_success(status) || process.is_null() {
        return false;
    }
    // SAFETY: `process` is the referenced process object the lookup returned.
    let protected = unsafe { PsIsProtectedProcessLight(process) } != 0;
    // SAFETY: releases the one reference the lookup took. The returned count is not needed.
    let _ = unsafe { ObfDereferenceObject(process.cast()) };
    protected
}

/// Whether the change is the service control manager's write of the service's launch protection
/// (`launch_protection_change`). `key` is the name of the changed key.
///
/// # Safety
/// `info` is the non-null information structure the configuration manager passed for the
/// notification class `class`.
unsafe fn scm_launch_protection(class: usize, info: PVOID, key: &[u16]) -> bool {
    let change = if is_class(class, _REG_NOTIFY_CLASS::RegNtPreSetValueKey) {
        // SAFETY: for this class `info` points to a REG_SET_VALUE_KEY_INFORMATION that is valid
        // for the duration of the callback.
        let info = unsafe { &*info.cast::<_REG_SET_VALUE_KEY_INFORMATION>() };
        // The data is read only from a kernel buffer: since Windows 8 the configuration manager
        // hands the callback a captured copy of a user-mode caller's data. An address in the
        // user half (never seen on a supported Windows) is not read, and the change is not
        // recognised.
        let captured = info.Data.addr() > usize::MAX / 2;
        let dword = (info.Type == OPENAV_REG_DWORD && info.DataSize >= 4 && captured).then(|| {
            // SAFETY: a kernel buffer (checked) of `DataSize` >= 4 readable bytes, valid for the
            // callback; read without an alignment requirement.
            unsafe { info.Data.cast::<u32>().read_unaligned() }
        });
        ValueChange::Set {
            // SAFETY: `ValueName` is null or a valid counted string for the callback.
            name: unsafe { string_units(info.ValueName) },
            dword,
        }
    } else if is_class(class, _REG_NOTIFY_CLASS::RegNtPreDeleteValueKey) {
        // SAFETY: for this class `info` points to a REG_DELETE_VALUE_KEY_INFORMATION that is
        // valid for the duration of the callback.
        let info = unsafe { &*info.cast::<_REG_DELETE_VALUE_KEY_INFORMATION>() };
        ValueChange::Delete {
            // SAFETY: `ValueName` is null or a valid counted string for the callback.
            name: unsafe { string_units(info.ValueName) },
        }
    } else {
        return false;
    };
    // The client lookup only matters for a recognised write by a protected caller.
    let caller = caller_protected();
    launch_protection_change(key, change, caller, caller && client_protected())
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
    // SAFETY: plain queries of the current thread's previous mode and process ID.
    let kernel_mode = unsafe { ExGetPreviousMode() } == OPENAV_KERNEL_MODE;
    let launch_protection = class == KeyClass::Protected
        && !kernel_mode
        // SAFETY: `argument2` is the non-null (checked) information structure of the
        // notification class `argument1`.
        && unsafe { scm_launch_protection(argument1.addr(), argument2, name.units()) };
    drop(name);
    // SAFETY: as above.
    let pid = unsafe { PsGetCurrentProcessId() }.addr() as u64;
    let changer = Changer {
        kernel_mode,
        is_client: CLIENT.is_client(pid),
        launch_protection,
    };
    let action = registry_action(mode, class, changer, CLIENT.pid().is_some());
    STATS.record_registry(action);
    if action == RegistryAction::Deny {
        OPENAV_STATUS_ACCESS_DENIED
    } else {
        OPENAV_STATUS_SUCCESS
    }
}
