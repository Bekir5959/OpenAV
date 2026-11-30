// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A fixed-size, zero-initialised pool buffer that frees itself (D-200 (d)).
//!
//! The driver has no heap allocator. Where a kernel API needs a buffer that is too large for the
//! kernel stack (a request with a path) or must be non-paged (`MmCopyMemory`'s target), one
//! bounded buffer per operation is taken from pool with the project tag and released on every
//! path by `Drop`. The size is a compile-time constant of the caller; no size comes from input.

use core::ptr::NonNull;

use av_flt_sys::{ExAllocatePool2, ExFreePoolWithTag};

/// Pool tag "OAVb" (read little-endian in pool dumps as `bVAO`; tools show it as "OAVb").
pub const POOL_TAG: u32 = u32::from_le_bytes(*b"OAVb");

/// One pool allocation of `len` bytes.
#[derive(Debug)]
pub struct PoolBuffer {
    ptr: NonNull<u8>,
    len: usize,
}

impl PoolBuffer {
    /// Allocates `len` zeroed bytes with the given `POOL_FLAG_*` flags; `None` when the pool is
    /// exhausted (the caller fails open and counts it).
    pub fn new(flags: u64, len: usize) -> Option<Self> {
        if len == 0 {
            return None;
        }
        // SAFETY: plain allocation call at IRQL <= DISPATCH_LEVEL (callers run at PASSIVE or
        // APC_LEVEL); ExAllocatePool2 zero-initialises unless POOL_FLAG_UNINITIALIZED is given,
        // which no caller passes.
        let raw = unsafe { ExAllocatePool2(flags, len as u64, POOL_TAG) };
        NonNull::new(raw.cast::<u8>()).map(|ptr| Self { ptr, len })
    }

    /// The whole buffer.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` points to `len` initialised (zeroed) bytes owned exclusively by `self`
        // until `drop`; the `&mut self` borrow prevents aliasing.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Raw pointer for kernel APIs that write into the buffer.
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for PoolBuffer {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from ExAllocatePool2 with POOL_TAG and is freed exactly once here.
        unsafe { ExFreePoolWithTag(self.ptr.as_ptr().cast(), POOL_TAG) };
    }
}
