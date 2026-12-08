// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Runtime pieces a `no_std` kernel image needs: the panic handler and linker symbols that the
//! precompiled `core` library references (D-200).
//!
//! Panics are denied by the workspace lints; the handler exists so that a missed one is a
//! diagnosable bug check with our own code instead of undefined behaviour. Nothing ever unwinds:
//! the profile sets `panic = "abort"`, so no panic can cross the FFI boundary into the kernel.

use core::panic::PanicInfo;

/// Bug-check code for a Rust panic in the OpenAV ELAM driver ("OAVE").
pub const OPENAV_PANIC_BUGCHECK: u32 = u32::from_be_bytes(*b"OAVE");

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // Parameter 1: the source line, so the crash dump points at the panic site.
    let line = info.location().map_or(0, |l| u64::from(l.line()));
    // SAFETY: KeBugCheckEx may be called at any IRQL and never returns; the parameters are plain
    // integers. Stopping the machine is the only sound reaction to a broken kernel invariant.
    unsafe { av_flt_sys::KeBugCheckEx(OPENAV_PANIC_BUGCHECK, line, 0, 0, 0) }
}

/// The MSVC linker requires `_fltused` when LLVM sees floating-point types in the IR; the driver
/// performs no floating-point arithmetic.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Referenced by the unwind tables of the precompiled `core`; never called because nothing
/// unwinds (`panic = "abort"`). Each stub returns a distinct value so the linker cannot fold them.
#[unsafe(no_mangle)]
pub extern "system" fn __CxxFrameHandler3() -> i32 {
    0
}

/// See [`__CxxFrameHandler3`].
#[unsafe(no_mangle)]
pub extern "system" fn __CxxFrameHandler4() -> i32 {
    1
}

/// See [`__CxxFrameHandler3`].
#[unsafe(no_mangle)]
pub extern "system" fn __GSHandlerCheck_EH4() -> i32 {
    2
}
