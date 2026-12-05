// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! File operations of frozen processes (Phase 13 WP 5, D-441): the pre-operation callbacks of
//! `IRP_MJ_CREATE`, `IRP_MJ_WRITE` and `IRP_MJ_SET_INFORMATION`.
//!
//! The callbacks never wait and never query names: with no process frozen they return after one
//! pass over the (empty) table, so the service's own opens are never delayed (T-268). For a
//! user-mode, non-paging request of a frozen process the decision is
//! `av_driver_logic::frozen` (deny modifying operations in `Enforce` mode); paging I/O and
//! kernel-mode requests always pass (the cache manager's writes of data already written must
//! never fail).

use av_driver_logic::frozen::{create_modifies, frozen_action};
use av_driver_logic::policy::Action;
use av_flt_sys::{
    FLT_PREOP_CALLBACK_STATUS, FltGetRequestorProcessId, OPENAV_IRP_MJ_CREATE,
    OPENAV_IRP_MJ_SET_INFORMATION, OPENAV_IRP_MJ_WRITE, OPENAV_IRP_PAGING_IO,
    OPENAV_IRP_SYNCHRONOUS_PAGING_IO, OPENAV_KERNEL_MODE, PCFLT_RELATED_OBJECTS,
    PFLT_CALLBACK_DATA, PVOID,
};

use crate::exec::{PASS, deny};
use crate::port::{MODE, STATS};
use crate::protect::FROZEN;

/// Pre-operation callback for `IRP_MJ_CREATE`, `IRP_MJ_WRITE` and `IRP_MJ_SET_INFORMATION`.
pub unsafe extern "C" fn pre_modify(
    data: PFLT_CALLBACK_DATA,
    _objects: PCFLT_RELATED_OBJECTS,
    _completion_context: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    if FROZEN.is_empty() {
        return PASS;
    }
    // Read what is needed through short-lived shared references (as in `exec`).
    let modifies = {
        // SAFETY: the Filter Manager passes valid callback data for the duration of the callback;
        // null is checked by `as_ref`.
        let Some(callback) = (unsafe { data.as_ref() }) else {
            return PASS;
        };
        // SAFETY: as above for the parameter block the callback data points to.
        let Some(iopb) = (unsafe { callback.Iopb.as_ref() }) else {
            return PASS;
        };
        if callback.RequestorMode == OPENAV_KERNEL_MODE
            || iopb.IrpFlags & (OPENAV_IRP_PAGING_IO | OPENAV_IRP_SYNCHRONOUS_PAGING_IO) != 0
        {
            return PASS;
        }
        let major = iopb.MajorFunction;
        if major == OPENAV_IRP_MJ_CREATE {
            // SAFETY: for IRP_MJ_CREATE the active union member is `Create`.
            let create = unsafe { iopb.Parameters.Create };
            // SAFETY: the I/O manager passes a valid security context with every create request;
            // null is checked by `as_ref`.
            let desired_access = unsafe { create.SecurityContext.as_ref() }
                .map_or(0, |context| context.DesiredAccess);
            create_modifies(desired_access, create.Options)
        } else {
            major == OPENAV_IRP_MJ_WRITE || major == OPENAV_IRP_MJ_SET_INFORMATION
        }
    };
    if !modifies {
        return PASS;
    }
    // SAFETY: `data` is the valid callback data of this operation.
    let pid = u64::from(unsafe { FltGetRequestorProcessId(data) });
    match frozen_action(MODE.get(), FROZEN.contains(pid)) {
        Action::Allow => PASS,
        Action::Deny => {
            STATS.record_frozen_denied();
            // `data` was checked for null above.
            deny(data)
        }
    }
}

// The rights and create values the logic crate tests must match the kernel headers.
const _: () = {
    use av_driver_logic::frozen as f;
    assert!(f::FILE_WRITE_DATA == av_flt_sys::OPENAV_FILE_WRITE_DATA);
    assert!(f::FILE_APPEND_DATA == av_flt_sys::OPENAV_FILE_APPEND_DATA);
    assert!(f::FILE_WRITE_EA == av_flt_sys::OPENAV_FILE_WRITE_EA);
    assert!(f::FILE_WRITE_ATTRIBUTES == av_flt_sys::OPENAV_FILE_WRITE_ATTRIBUTES);
    assert!(f::DELETE == av_flt_sys::OPENAV_DELETE);
    assert!(f::WRITE_DAC == av_flt_sys::OPENAV_WRITE_DAC);
    assert!(f::WRITE_OWNER == av_flt_sys::OPENAV_WRITE_OWNER);
    assert!(f::MAXIMUM_ALLOWED == av_flt_sys::OPENAV_MAXIMUM_ALLOWED);
    assert!(f::GENERIC_ALL == av_flt_sys::OPENAV_GENERIC_ALL);
    assert!(f::GENERIC_WRITE == av_flt_sys::OPENAV_GENERIC_WRITE);
    assert!(f::FILE_OPEN == av_flt_sys::OPENAV_FILE_OPEN);
    assert!(f::FILE_DELETE_ON_CLOSE == av_flt_sys::OPENAV_FILE_DELETE_ON_CLOSE);
};
