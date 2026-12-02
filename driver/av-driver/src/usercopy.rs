// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Capturing a user-mode buffer without structured exception handling (D-203).
//!
//! The Filter Manager hands `MessageNotifyCallback` raw, unlocked user-mode pointers that C code
//! must only touch inside `try/except`. Rust has no SEH, so the driver never dereferences them:
//! `MmCopyMemory` with `MM_COPY_MEMORY_VIRTUAL` copies from the current process's user address
//! space into a non-paged kernel buffer and, as documented, returns an error instead of crashing
//! when the memory is invalid or is unmapped concurrently. Everything is decoded from that copy.
//!
//! `MmCopyMemory` reads any virtual address, also a kernel one. The Filter Manager is expected
//! to have probed the client's buffer, but nothing here relies on it: [`capture`] first checks
//! that the whole range lies in user space (`av_driver_logic::userbuf`, D-232) and refuses
//! anything else, so kernel memory is never read and decoded as a control message.

use core::ffi::c_void;

use av_flt_sys::{
    _MM_COPY_ADDRESS, _MM_COPY_ADDRESS__bindgen_ty_1, MmCopyMemory, NTSTATUS,
    OPENAV_MM_COPY_MEMORY_VIRTUAL, OPENAV_POOL_FLAG_NON_PAGED, OPENAV_STATUS_INVALID_PARAMETER,
};

use av_driver_logic::userbuf::is_user_range;

use crate::filter::nt_success;
use crate::pool::PoolBuffer;

/// A captured kernel copy of a user buffer.
#[derive(Debug)]
pub struct Captured {
    buffer: PoolBuffer,
    len: usize,
}

impl Captured {
    /// The captured bytes.
    pub fn bytes(&mut self) -> &[u8] {
        let len = self.len;
        self.buffer.as_mut_slice().get(..len).unwrap_or(&[])
    }
}

/// Copies `len` bytes from the user address `source` into a fresh non-paged buffer of
/// `max_len` bytes.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` for a null source, an empty or oversized length, or a range that
/// is not entirely in user space (checked before anything is read); the status of
/// `MmCopyMemory` when the memory cannot be read completely (a partial copy is never used);
/// `STATUS_INSUFFICIENT_RESOURCES` when no pool is left.
pub fn capture(source: *const c_void, len: usize, max_len: usize) -> Result<Captured, NTSTATUS> {
    if source.is_null() || len == 0 || len > max_len {
        return Err(OPENAV_STATUS_INVALID_PARAMETER);
    }
    // The range must be user space, whatever the caller of the callback checked.
    if !is_user_range(source.addr() as u64, len as u64) {
        return Err(OPENAV_STATUS_INVALID_PARAMETER);
    }
    let Some(mut buffer) = PoolBuffer::new(OPENAV_POOL_FLAG_NON_PAGED, max_len) else {
        return Err(av_flt_sys::OPENAV_STATUS_INSUFFICIENT_RESOURCES);
    };
    let address = _MM_COPY_ADDRESS {
        __bindgen_anon_1: _MM_COPY_ADDRESS__bindgen_ty_1 {
            VirtualAddress: source.cast_mut(),
        },
    };
    let mut copied: u64 = 0;
    // SAFETY: the target is a non-paged buffer of `max_len >= len` bytes owned by us; the source
    // range was checked above to lie entirely in user space, in the current process (the callback
    // runs in the sender's context), and MmCopyMemory reads it without faulting the kernel
    // (documented); IRQL is PASSIVE_LEVEL.
    let status = unsafe {
        MmCopyMemory(
            buffer.as_mut_ptr().cast(),
            address,
            len as u64,
            OPENAV_MM_COPY_MEMORY_VIRTUAL,
            &mut copied,
        )
    };
    if !nt_success(status) {
        return Err(status);
    }
    if copied != len as u64 {
        return Err(OPENAV_STATUS_INVALID_PARAMETER);
    }
    Ok(Captured { buffer, len })
}
