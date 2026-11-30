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
#![no_std]

mod exec;
mod filter;
mod pool;
mod port;
mod protect;
mod rt;
mod state;
mod usercopy;

pub use filter::driver_entry;
