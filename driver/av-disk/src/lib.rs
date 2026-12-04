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
