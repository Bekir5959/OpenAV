// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The driver's global state: fixed-size statics, atomics only (no locks that could be held across
//! a wait, no allocation).

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use av_flt_sys::_FLT_FILTER;

/// The Filter Manager handle returned by `FltRegisterFilter`; null before registration and after
/// `FltUnregisterFilter` has returned. It stays readable **while** the filter is unregistered:
/// the Filter Manager runs the port's disconnect callback during the unregistration, and that
/// callback needs the handle to close the client port (D-232).
static FILTER: AtomicPtr<_FLT_FILTER> = AtomicPtr::new(ptr::null_mut());

/// Whether the one unregistration was claimed.
static UNREGISTER_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Stores the filter handle after a successful registration.
pub fn set_filter(filter: *mut _FLT_FILTER) {
    FILTER.store(filter, Ordering::Release);
}

/// The filter handle, or null before registration and after the unregistration has finished.
pub fn filter() -> *mut _FLT_FILTER {
    FILTER.load(Ordering::Acquire)
}

/// Claims the unregistration: the first caller gets the filter handle (null when the filter was
/// never registered), every later caller gets null, so the filter is unregistered once. The
/// handle stays readable through [`filter`] until [`clear_filter`].
pub fn claim_unregister() -> *mut _FLT_FILTER {
    if UNREGISTER_CLAIMED.swap(true, Ordering::AcqRel) {
        ptr::null_mut()
    } else {
        filter()
    }
}

/// Forgets the filter handle, after `FltUnregisterFilter` has returned.
pub fn clear_filter() {
    FILTER.store(ptr::null_mut(), Ordering::Release);
}
