// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Handle protection (WP A3, D-204): object-manager callbacks that strip dangerous rights from
//! handles other processes open to a protected process or its threads, and the process-exit
//! notification that removes exited PIDs from the protected table.
//!
//! Limits (T-262): an administrator can still unload the filter, and kernel-mode code is not
//! restricted at all; this protects against user-mode termination, suspension, injection and
//! handle theft, not against an attacker with kernel access.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use av_driver_logic::access::{ObjectKind, Opener, filter_access};
use av_driver_logic::protected::ProtectedPids;
use av_flt_sys::{
    __imp_PsProcessType, __imp_PsThreadType, _OB_CALLBACK_REGISTRATION, _OB_PREOP_CALLBACK_STATUS,
    HANDLE, NTSTATUS, OB_OPERATION_HANDLE_CREATE, OB_OPERATION_HANDLE_DUPLICATE,
    OB_OPERATION_REGISTRATION, OB_PREOP_CALLBACK_STATUS, OPENAV_OB_FLT_REGISTRATION_VERSION,
    OPENAV_STATUS_SUCCESS, ObRegisterCallbacks, ObUnRegisterCallbacks, PEPROCESS,
    POB_PRE_OPERATION_INFORMATION, PPS_CREATE_NOTIFY_INFO, PVOID, PsGetCurrentProcessId,
    PsGetProcessId, PsGetThreadProcessId, PsSetCreateProcessNotifyRoutineEx, UNICODE_STRING,
};

use crate::filter::nt_success;

/// The protected processes: the connected client and the PIDs it registers.
pub static PROTECTED: ProtectedPids = ProtectedPids::new();

/// Handle returned by `ObRegisterCallbacks`; null when not registered.
static OB_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// Whether the process notification routine is registered.
static NOTIFY_REGISTERED: AtomicBool = AtomicBool::new(false);

/// The object-callback altitude, UTF-16 "328010" (the filter's test altitude, D-206).
static ALTITUDE: [u16; 6] = [
    b'3' as u16,
    b'2' as u16,
    b'8' as u16,
    b'0' as u16,
    b'1' as u16,
    b'0' as u16,
];

/// A process ID as the kernel's `HANDLE`, widened to the logic's `u64`.
fn pid_of(handle: HANDLE) -> u64 {
    handle.addr() as u64
}

/// `*__imp_PsProcessType` / `*__imp_PsThreadType`: the values of the kernel's `PsProcessType` /
/// `PsThreadType` variables (see av-flt-sys), which `OB_OPERATION_REGISTRATION::ObjectType` takes.
fn object_type_variable(kind: ObjectKind) -> *mut av_flt_sys::POBJECT_TYPE {
    let variable_address = match kind {
        // SAFETY: reading an extern static that names an import-address-table slot; the loader
        // filled it before DriverEntry ran and it is never written afterwards.
        ObjectKind::Process => unsafe { __imp_PsProcessType },
        // SAFETY: as above, for the thread type's slot.
        ObjectKind::Thread => unsafe { __imp_PsThreadType },
    };
    // SAFETY: the slot holds the address of an ntoskrnl global (`PsProcessType`/`PsThreadType`)
    // that exists for the lifetime of the system and is initialised before any driver loads.
    unsafe { variable_address.read() }
}

/// `**__imp_PsProcessType` / `**__imp_PsThreadType`: the object type itself, as the object manager
/// reports it in `OB_PRE_OPERATION_INFORMATION::ObjectType`.
fn object_type(kind: ObjectKind) -> av_flt_sys::POBJECT_TYPE {
    let variable_value = object_type_variable(kind);
    // SAFETY: the variable's value points to the kernel's object-type pointer for processes or
    // threads, valid for the lifetime of the system.
    unsafe { variable_value.read() }
}

/// Registers the object callbacks and the process notification. On failure everything that was
/// registered is unregistered again and the status is returned.
pub fn register() -> NTSTATUS {
    let mut operations = [
        OB_OPERATION_REGISTRATION {
            ObjectType: object_type_variable(ObjectKind::Process),
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(pre_handle_operation),
            PostOperation: None,
        },
        OB_OPERATION_REGISTRATION {
            ObjectType: object_type_variable(ObjectKind::Thread),
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(pre_handle_operation),
            PostOperation: None,
        },
    ];
    let altitude_bytes = core::mem::size_of_val(&ALTITUDE);
    // A 12-byte constant; it always fits a USHORT.
    #[allow(clippy::cast_possible_truncation)]
    let altitude_len = altitude_bytes as u16;
    let mut registration = _OB_CALLBACK_REGISTRATION {
        Version: OPENAV_OB_FLT_REGISTRATION_VERSION,
        // Two entries in `operations`.
        OperationRegistrationCount: 2,
        Altitude: UNICODE_STRING {
            Length: altitude_len,
            MaximumLength: altitude_len,
            Buffer: ALTITUDE.as_ptr().cast_mut(),
        },
        RegistrationContext: ptr::null_mut(),
        OperationRegistration: operations.as_mut_ptr(),
    };
    let mut handle: PVOID = ptr::null_mut();
    // SAFETY: `registration` and `operations` are valid for the duration of the call (the object
    // manager copies them); the altitude buffer is a static; `handle` is a valid out pointer.
    // The image is linked with /INTEGRITYCHECK as the API requires.
    let status = unsafe { ObRegisterCallbacks(&mut registration, &mut handle) };
    if !nt_success(status) {
        return status;
    }
    OB_HANDLE.store(handle, Ordering::Release);

    // SAFETY: `process_notify` has the exact PCREATE_PROCESS_NOTIFY_ROUTINE_EX signature and
    // stays valid until it is removed in `unregister` (before the image can unload).
    let status = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 0) };
    if !nt_success(status) {
        unregister();
        return status;
    }
    NOTIFY_REGISTERED.store(true, Ordering::Release);
    OPENAV_STATUS_SUCCESS
}

/// Removes the process notification and the object callbacks (each at most once) and clears the
/// table. After this returns, neither callback runs any more (both removal APIs wait for
/// callbacks in progress).
pub fn unregister() {
    if NOTIFY_REGISTERED.swap(false, Ordering::AcqRel) {
        // SAFETY: removes the routine registered in `register`; with Remove = TRUE the call waits
        // for running notifications. Its status is ignored deliberately: it fails only when the
        // routine is not registered, which the flag rules out.
        let _ = unsafe { PsSetCreateProcessNotifyRoutineEx(Some(process_notify), 1) };
    }
    let handle = OB_HANDLE.swap(ptr::null_mut(), Ordering::AcqRel);
    if !handle.is_null() {
        // SAFETY: `handle` came from a successful ObRegisterCallbacks and is unregistered once
        // (swapped out atomically).
        unsafe { ObUnRegisterCallbacks(handle) };
    }
    PROTECTED.clear();
}

/// Object pre-operation callback for process and thread handles.
unsafe extern "C" fn pre_handle_operation(
    _context: PVOID,
    info: POB_PRE_OPERATION_INFORMATION,
) -> OB_PREOP_CALLBACK_STATUS {
    // SAFETY: the object manager passes a valid, exclusive pointer for the duration of the
    // callback; null is checked by `as_mut`.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    };
    if PROTECTED.is_empty() || info.Object.is_null() || info.Parameters.is_null() {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    }

    let (kind, target_pid) = if info.ObjectType == object_type(ObjectKind::Process) {
        // SAFETY: for the process type, `Object` is the target EPROCESS (non-null, checked).
        let pid = unsafe { PsGetProcessId(info.Object.cast()) };
        (ObjectKind::Process, pid_of(pid))
    } else if info.ObjectType == object_type(ObjectKind::Thread) {
        // SAFETY: for the thread type, `Object` is the target ETHREAD (non-null, checked).
        let pid = unsafe { PsGetThreadProcessId(info.Object.cast()) };
        (ObjectKind::Thread, pid_of(pid))
    } else {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    };

    // SAFETY: plain query of the current process ID, any IRQL.
    let current_pid = pid_of(unsafe { PsGetCurrentProcessId() });
    // SAFETY: reading a bit of the flags union filled by the object manager.
    let kernel_handle = unsafe { info.__bindgen_anon_1.__bindgen_anon_1.KernelHandle() } != 0;
    let opener = Opener {
        kernel_handle,
        same_process: current_pid == target_pid,
        target_protected: PROTECTED.contains(target_pid),
    };

    // SAFETY: `Parameters` is non-null (checked) and points to the union member matching
    // `Operation`; both members start with the in/out `DesiredAccess` field.
    let parameters = unsafe { &mut *info.Parameters };
    if info.Operation == OB_OPERATION_HANDLE_CREATE {
        // SAFETY: the create member is the active one for OB_OPERATION_HANDLE_CREATE.
        let create = unsafe { &mut parameters.CreateHandleInformation };
        create.DesiredAccess = filter_access(kind, opener, create.DesiredAccess);
    } else if info.Operation == OB_OPERATION_HANDLE_DUPLICATE {
        // SAFETY: the duplicate member is the active one for OB_OPERATION_HANDLE_DUPLICATE.
        let duplicate = unsafe { &mut parameters.DuplicateHandleInformation };
        duplicate.DesiredAccess = filter_access(kind, opener, duplicate.DesiredAccess);
    }
    _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS
}

/// Process creation/exit notification: an exiting process leaves the protected table before its
/// PID can be reused (T-271).
unsafe extern "C" fn process_notify(
    _process: PEPROCESS,
    process_id: HANDLE,
    create_info: PPS_CREATE_NOTIFY_INFO,
) {
    if create_info.is_null() {
        // Exit notification. A PID that was not protected is simply not found.
        let _ = PROTECTED.remove(pid_of(process_id));
    }
}

// The rights the logic crate strips must match the kernel headers where they define them.
const _: () = {
    use av_driver_logic::access as a;
    assert!(a::PROCESS_DUP_HANDLE == av_flt_sys::OPENAV_PROCESS_DUP_HANDLE);
    assert!(a::THREAD_TERMINATE == av_flt_sys::OPENAV_THREAD_TERMINATE);
    assert!(a::THREAD_SUSPEND_RESUME == av_flt_sys::OPENAV_THREAD_SUSPEND_RESUME);
    assert!(a::THREAD_SET_CONTEXT == av_flt_sys::OPENAV_THREAD_SET_CONTEXT);
    assert!(a::THREAD_SET_INFORMATION == av_flt_sys::OPENAV_THREAD_SET_INFORMATION);
    assert!(a::THREAD_SET_LIMITED_INFORMATION == av_flt_sys::OPENAV_THREAD_SET_LIMITED_INFORMATION);
};
