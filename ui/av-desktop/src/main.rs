// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-desktop`: the OpenAV desktop app (Phase 12 WP E, D-305). Windows only (D-304).
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    app::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("av-desktop needs Windows; use av-agent to relay the service's alarms here");
    std::process::ExitCode::from(4)
}
