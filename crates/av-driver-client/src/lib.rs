// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! User-mode client of the OpenAV minifilter driver (Phase 10, `docs/PHASE10_PLAN.md` WP B2).
//!
//! * [`port`]: the [`Port`] transport trait (`FilterGetMessage` / `FilterReplyMessage` /
//!   `FilterSendMessage`), implemented by `windows::CommPort` on Windows and by
//!   [`mock::MockPort`] everywhere (a scripted stand-in driver with a reply timeout, so all of
//!   this runs and is tested without loading a driver).
//! * [`dispatch`]: the [`Dispatcher`] turns driver requests into scan requests for a
//!   [`ScanService`] (the integration hook for the service, WP B3) and answers every request
//!   exactly once, before the driver's timeout, with `Allow` when the scan is not done in time,
//!   failed or the service is overloaded (fail open, D-202).
//! * [`client`]: control messages (mode, protected PIDs, statistics).
//!
//! The messages themselves are defined in `av-driver-proto`, which the driver compiles too.
//! Nothing in this crate loads, installs or starts a driver.

// Crate handles untrusted input (IPC requests and configuration, driver messages): use `get`
// instead of slice indexing (D-258).
#![deny(clippy::indexing_slicing)]

pub mod client;
pub mod dispatch;
pub mod mock;
pub mod port;
#[cfg(windows)]
pub mod windows;

pub use client::ControlError;
pub use dispatch::{
    Answer, Dispatcher, DispatcherConfig, Fallback, Incident, MetricsSnapshot, ScanOutcome,
    ScanRequest, ScanService, StartError,
};
pub use port::{Port, PortError};
