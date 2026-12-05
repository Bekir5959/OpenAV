// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! OpenAV early-launch anti-malware driver `openavelam.sys` (Phase 13 WP 7, D-446).
//! **Test-signing VM and disposable CI runner only.**
//!
//! Two jobs:
//! 1. At boot the loader starts it before every other boot-start driver; it registers a boot
//!    driver callback, answers *unknown* for every boot driver (so it can never keep Windows from
//!    starting) and writes one System log record per boot driver (source `OpenAVElam`, event 3,
//!    or 4 for an image that failed code integrity). Decisions in `av_driver_logic::elam`.
//! 2. Its `MSElamCertInfoID` resource (written by `build.rs`) names the certificate that signs
//!    `av-service.exe`; `InstallELAMCertificateInfo` on this file lets the service run as an
//!    anti-malware protected process light (PPL), which administrators cannot terminate.
//!
//! FFI rules (CLAUDE.md §5): the callbacks are `unsafe extern "C"` with the bindgen signatures;
//! every pointer the kernel hands in is checked for null and every string is read only within
//! its stated length; nothing unwinds (`panic = "abort"`, [`rt`]); no allocation of its own.
// `cargo clippy --all-targets` also checks this crate as a test crate, which links `std` and its
// panic handler; the kernel runtime is for the driver image only (as in `av-driver`).
#![cfg_attr(not(test), no_std)]

mod entry;
mod log;
#[cfg(not(test))]
mod rt;

pub use entry::driver_entry;
