// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! OpenAV disk upper filter (Phase 13 WP 6, D-444). **Test-signing VM and disposable CI runner
//! only.**
//!
//! A WDM filter driver registered as an upper filter of the disk class: Plug and Play attaches it
//! to every disk's device stack, above the partition manager. It inspects the writes and the
//! partition-table and pass-through I/O controls that programs send to `\\.\PhysicalDriveN`, and
//! hands them to the host-tested decision logic in `av_driver_logic::disk`. Everything else, and
//! every request that cannot be inspected, is passed down unchanged (fail open).
//!
//! FFI rules (CLAUDE.md §5): every routine the I/O manager calls is `unsafe extern "C"` with the
//! exact bindgen signature; every pointer handed in is checked for null before use; every buffer
//! is used only within the length passed alongside it; every `NTSTATUS` is checked. Nothing
//! unwinds (`panic = "abort"`, [`rt`]). No heap of its own: the only allocation is the image name
//! the kernel returns, freed in the same call.
// `cargo clippy --all-targets` also checks this crate as a test crate, which links `std` and its
// panic handler; the kernel runtime is for the driver image only (as in `av-driver`).
#![cfg_attr(not(test), no_std)]

mod config;
mod filter;
mod irp;
mod log;
#[cfg(not(test))]
mod rt;

pub use filter::driver_entry;

// The controls and layouts of audit M-1 (D-451), checked against the WDK headers like the ones
// in `filter`.
const _: () = {
    use av_driver_logic::disk::{ioctl, layout};
    use av_flt_sys as k;
    assert!(k::OPENAV_IOCTL_DISK_GROW_PARTITION == ioctl::DISK_GROW_PARTITION);
    assert!(k::OPENAV_IOCTL_STORAGE_PROTOCOL_COMMAND == ioctl::STORAGE_PROTOCOL_COMMAND);
    assert!(
        k::OPENAV_IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES
            == ioctl::STORAGE_MANAGE_DATA_SET_ATTRIBUTES
    );
    assert!(k::OPENAV_IOCTL_STORAGE_REINITIALIZE_MEDIA == ioctl::STORAGE_REINITIALIZE_MEDIA);
    assert!(k::OPENAV_SPC_PROTOCOL_TYPE as usize == layout::SPC_PROTOCOL_TYPE);
    assert!(k::OPENAV_SPC_COMMAND_SPECIFIC as usize == layout::SPC_COMMAND_SPECIFIC);
    assert!(k::OPENAV_SPC_COMMAND as usize == layout::SPC_COMMAND);
    assert!(k::OPENAV_PROTOCOL_TYPE_NVME == layout::PROTOCOL_TYPE_NVME);
    assert!(k::OPENAV_NVME_ADMIN_COMMAND == layout::NVME_ADMIN_COMMAND);
    assert!(k::OPENAV_NVME_NVM_COMMAND == layout::NVME_NVM_COMMAND);
    assert!(k::OPENAV_DSM_ACTION as usize == layout::DSM_ACTION);
    assert!(k::OPENAV_DSM_FLAGS as usize == layout::DSM_FLAGS);
    assert!(k::OPENAV_DSM_RANGES_OFFSET as usize == layout::DSM_RANGES_OFFSET);
    assert!(k::OPENAV_DSM_RANGES_LENGTH as usize == layout::DSM_RANGES_LENGTH);
    assert!(k::OPENAV_DSM_RANGE as usize == layout::DSM_RANGE);
    assert!(k::OPENAV_DSM_RANGE_LENGTH_IN_BYTES == 8);
    assert!(k::OPENAV_DSM_ACTION_NON_DESTRUCTIVE == layout::DSM_ACTION_NON_DESTRUCTIVE);
    assert!(k::OPENAV_DSM_FLAG_ENTIRE_DATA_SET_RANGE == layout::DSM_FLAG_ENTIRE_DATA_SET_RANGE);
};
