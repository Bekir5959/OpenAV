// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-rar-worker`: one RAR session over stdin/stdout (`av-rar-proto` frames), then exit.
//!
//! Exit status 0 after a complete session, 2 when the client broke the protocol or a pipe
//! failed. Nothing but protocol frames is ever written to stdout; stderr is not used.

use std::process::ExitCode;

fn main() -> ExitCode {
    let input = std::io::stdin().lock();
    let output = std::io::stdout().lock();
    match av_rar_worker::serve(input, output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(2),
    }
}
