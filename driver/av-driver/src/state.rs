// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The driver's global state: fixed-size statics, atomics only (no locks that could be held across
//! a wait, no allocation).

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use av_flt_sys::_FLT_FILTER;

/// The Filter Manager handle returned by `FltRegisterFilter`; null before registration and after
/// unregistration.
static FILTER: AtomicPtr<_FLT_FILTER> = AtomicPtr::new(ptr::null_mut());

/// Stores the filter handle after a successful registration.
pub fn set_filter(filter: *mut _FLT_FILTER) {
    FILTER.store(filter, Ordering::Release);
}

/// The filter handle, or null after unregistration.
pub fn filter() -> *mut _FLT_FILTER {
    FILTER.load(Ordering::Acquire)
}

/// Takes the filter handle out (unload); later calls return null, so it is unregistered once.
pub fn take_filter() -> *mut _FLT_FILTER {
    FILTER.swap(ptr::null_mut(), Ordering::AcqRel)
}
