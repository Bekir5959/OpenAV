// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-rar-worker`: one RAR session over stdin/stdout (`av-rar-proto` frames), then exit.
//!
//! Usage: `av-rar-worker [--spool-dir DIR]`. With `--spool-dir` the private spool file is
//! created in `DIR` (the client's private, per-worker directory, D-89), otherwise in the
//! temporary directory. Any other argument is refused before a session starts.
//!
//! Exit status 0 after a complete session, 2 when the client broke the protocol or a pipe
//! failed, 64 for invalid arguments. Nothing but protocol frames is ever written to stdout;
//! stderr is not used.

use std::path::PathBuf;
use std::process::ExitCode;

/// Exit status for invalid arguments (`EX_USAGE`).
const USAGE: u8 = 64;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let spool_dir = match (args.next(), args.next(), args.next()) {
        (None, _, _) => None,
        (Some(flag), Some(dir), None) if flag == "--spool-dir" => Some(PathBuf::from(dir)),
        _ => return ExitCode::from(USAGE),
    };
    let input = std::io::stdin().lock();
    let output = std::io::stdout().lock();
    match av_rar_worker::serve_in(input, output, spool_dir.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(2),
    }
}
