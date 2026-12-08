// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Local detonation in Windows Sandbox (`docs/WSB_PLAN.md`, D-420..).
//!
//! The file is executed inside a disposable Windows Sandbox on the user's own PC; our ETW sensor
//! and behaviour engine record what it does there (`av-cli wsb-record`), and the host maps the
//! bounded result to `Detonation` signals with the CAPE mapping's rules (D-185).
//!
//! - [`config`]: the `.wsb` file (networking off by default, read-only input, writable output,
//!   vGPU and clipboard off, logon command).
//! - [`job`]: what the host asks the recorder to do.
//! - [`record`]: the in-sandbox recorder's accumulator (events and alerts in, bounded result out).
//! - [`result`]: the result schema and its strict, bounded parser (hostile input).
//! - [`signals`]: result → `Detonation` signals (cap 60, never decisive, never benign).

pub mod config;
pub mod host;
pub mod job;
pub mod record;
pub mod result;
pub mod runner;
pub mod signals;
