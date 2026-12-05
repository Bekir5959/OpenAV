// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The `wdm.h` inline helpers bindgen cannot generate (`IoGetCurrentIrpStackLocation`,
//! `IoSkipCurrentIrpStackLocation`, `IoCompleteRequest`, `KeGetCurrentIrql`), written against the
//! generated structures.

use av_flt_sys::{_IO_STACK_LOCATION, IofCompleteRequest, KIRQL, NTSTATUS, PIRP};

/// `IO_NO_INCREMENT`: no priority boost for a request completed here.
const IO_NO_INCREMENT: i8 = 0;

/// `IoGetCurrentIrpStackLocation`.
///
/// # Safety
/// `irp` is a valid IRP owned by the caller's dispatch routine.
pub unsafe fn current_stack(irp: PIRP) -> *mut _IO_STACK_LOCATION {
    // SAFETY: the caller guarantees a valid IRP it owns.
    let irp = unsafe { &*irp };
    // SAFETY: `Tail.Overlay` is the member of the tail union in use while a driver owns the IRP.
    let overlay = unsafe { &irp.Tail.Overlay };
    // SAFETY: while a driver owns an IRP the I/O manager keeps `CurrentStackLocation` (written for
    // every IRP it dispatches) pointing at that driver's stack location.
    unsafe {
        overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation
    }
}

/// `IoSkipCurrentIrpStackLocation`: the next driver gets the current stack location unchanged.
///
/// # Safety
/// `irp` is a valid IRP owned by the caller, which passes it to the next-lower driver right after.
pub unsafe fn skip_current(irp: PIRP) {
    // SAFETY: as documented.
    let location = unsafe { current_stack(irp) };
    // SAFETY: the caller owns the valid IRP.
    let irp = unsafe { &mut *irp };
    // Undoes the decrement the next `IofCallDriver` makes, exactly as the WDK macro does.
    irp.CurrentLocation = irp.CurrentLocation.wrapping_add(1);
    // SAFETY: `Tail.Overlay` is the member in use while a driver owns the IRP.
    let overlay = unsafe { &mut irp.Tail.Overlay };
    // The stack location pointer moves back by one entry, which `IofCallDriver` moves forward
    // again (the macro's pointer arithmetic, never dereferenced here); writing a union member is
    // safe.
    overlay
        .__bindgen_anon_2
        .__bindgen_anon_1
        .CurrentStackLocation = location.wrapping_add(1);
}

/// `IoCompleteRequest` with `status` and no information.
///
/// # Safety
/// `irp` is a valid IRP owned by the caller, which gives up ownership with this call.
pub unsafe fn complete(irp: PIRP, status: NTSTATUS) -> NTSTATUS {
    {
        // SAFETY: the caller owns the valid IRP; the status block is written before completion.
        let owned = unsafe { &mut *irp };
        owned.IoStatus.__bindgen_anon_1.Status = status;
        owned.IoStatus.Information = 0;
    }
    // SAFETY: the caller owns the IRP and completes it exactly once; it is not touched again.
    unsafe { IofCompleteRequest(irp, IO_NO_INCREMENT) };
    status
}

/// `KeGetCurrentIrql` (on x64 the IRQL is the CR8 register).
pub fn current_irql() -> KIRQL {
    let cr8: u64;
    // SAFETY: reading CR8 is allowed in kernel mode at any IRQL, has no side effects and touches
    // no memory; this is what the WDK's inline `KeGetCurrentIrql` does.
    unsafe {
        core::arch::asm!("mov {}, cr8", out(reg) cr8, options(nomem, nostack, preserves_flags))
    };
    // The IRQL is 0..=15.
    u8::try_from(cr8 & 0x0F).unwrap_or(u8::MAX)
}
