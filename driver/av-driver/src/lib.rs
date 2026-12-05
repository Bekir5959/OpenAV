// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! OpenAV file-system minifilter (Phase 10, `docs/PHASE10_PLAN.md`). **Test-signing VM only.**
//!
//! A WDM driver registered with the Filter Manager. This crate only translates between kernel
//! structures and the host-tested decision logic in `av_driver_logic`; every decision (which
//! volumes, which operations, what to do on failure) lives there.
//!
//! FFI rules (CLAUDE.md §5): every callback is `unsafe extern "C"` with the exact bindgen
//! signature; every pointer the kernel hands in is checked for null before use; every buffer is
//! used only within the length passed alongside it; every `NTSTATUS` is checked. Nothing unwinds
//! (`panic = "abort"`, [`rt`]). No heap: the driver keeps its state in fixed statics.
// `cargo clippy --all-targets` also checks this crate as a test crate, which links `std` and its
// panic handler; the kernel runtime (no_std, own panic handler, linker stubs) is for the driver
// image only, as in windows-drivers-rs' `wdk-panic`.
#![cfg_attr(not(test), no_std)]

mod exec;
mod filter;
mod freeze;
mod pool;
mod port;
mod protect;
mod registry;
#[cfg(not(test))]
mod rt;
mod state;
mod usercopy;

pub use filter::driver_entry;
