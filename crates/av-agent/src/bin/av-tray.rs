// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-tray`: the OpenAV notification-area icon (Phase 12 WP B, D-301, D-302).
//!
//! ```text
//! av-tray [--data-dir DIR] [--endpoint E] [--server FILE] [--interval-secs N]
//! av-tray --settings --data-dir DIR
//! ```
//!
//! Started in every session by the installer's `Run` value. It connects to the service with the
//! agent role (read-only), verifies the server before every request, shows the service's health
//! as an icon, its warnings and alarms as notifications, and offers recent alerts, pausing
//! notifications, the settings window (when `--data-dir` is known), the about box and exit in
//! its menu. One instance per session: a second start exits at once. `--settings` shows the
//! settings window instead (the tray starts it elevated through a UAC prompt; D-303). Exit codes: 0 after the user exits it or when another instance runs, 1 when the
//! window cannot be created, 3 on usage errors, 4 outside Windows (use `av-agent` there).
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "av-tray",
    version,
    about = "OpenAV tray: the service's health and alarms in the notification area"
)]
struct Cli {
    /// The service's data directory (locates the IPC socket outside Windows).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// The IPC endpoint instead of the default.
    #[arg(long)]
    endpoint: Option<String>,
    /// The program that must be serving the endpoint (default: av-service next to av-tray).
    #[arg(long)]
    server: Option<PathBuf>,
    /// Seconds between polls (1..=3600).
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=3600))]
    interval_secs: u64,
    /// Show the settings window for the service of `--data-dir` (run elevated).
    #[arg(long, requires = "data_dir")]
    settings: bool,
}

#[cfg(windows)]
fn main() -> ExitCode {
    use av_agent::tray;
    // Without a console, usage errors and help are shown in a message box.
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let help = matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            tray::message_box(&e.to_string(), "OpenAV tray", !help);
            return if help {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            };
        }
    };
    if cli.settings {
        let Some(dir) = cli.data_dir.as_deref() else {
            return ExitCode::from(3);
        };
        return match av_agent::settings_win::run(dir) {
            Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            Err(e) => {
                tray::message_box(&av_agent::escape(&e), "OpenAV settings", true);
                ExitCode::from(1)
            }
        };
    }
    let target = match av_agent::resolve(
        cli.data_dir.as_deref(),
        cli.endpoint.as_deref(),
        cli.server.as_deref(),
    ) {
        Ok(t) => t,
        Err(e) => {
            tray::message_box(&av_agent::escape(&e), "OpenAV tray", true);
            return ExitCode::from(3);
        }
    };
    match tray::run(
        &target,
        std::time::Duration::from_secs(cli.interval_secs),
        cli.data_dir,
    ) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(code)) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            tray::message_box(&av_agent::escape(&e), "OpenAV tray", true);
            ExitCode::from(1)
        }
    }
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    // Parse anyway so that `--help` and `--version` work and usage errors exit 3.
    if let Err(e) = Cli::try_parse() {
        let code = if e.use_stderr() { 3 } else { 0 };
        let _ = e.print();
        return ExitCode::from(code);
    }
    eprintln!("av-tray needs Windows; use av-agent to relay the service's alarms here");
    ExitCode::from(4)
}
