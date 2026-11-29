// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows service: orchestration, sensors, decision and response, watchdog interface.
//!
//! Windows-specific; on other platforms the binary only prints a message and exits with status 1.

#[cfg(windows)]
fn main() {}

#[cfg(not(windows))]
fn main() {
    eprintln!("This program only runs on Windows.");
    std::process::exit(1);
}
