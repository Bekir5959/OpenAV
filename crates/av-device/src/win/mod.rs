// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows sensors. Everything that touches Win32 lives here; parsing and decisions are in the
//! platform-neutral modules of the crate.

pub mod arrival;
pub mod dirwatch;
mod io;
pub mod usn_sensor;
