// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-emu-worker`: one emulation over its standard input/output (`av-emu-proto` frames), then
//! exit.
//!
//! Usage: `av-emu-worker` (no arguments; any argument is refused before a session starts).
//! First the standard handles are isolated (the protocol keeps private duplicates; the process's
//! own standard input, output and error go to the null device), so nothing but protocol frames
//! ever reaches the client.
//!
//! Exit status 0 after a complete session, 2 when the client broke the protocol or a pipe
//! failed, 3 when the standard handles could not be isolated (nothing is sent then), 64 for
//! invalid arguments.

use std::io::BufReader;
use std::process::ExitCode;

/// Exit status for invalid arguments (`EX_USAGE`).
const USAGE: u8 = 64;
/// Exit status when the standard handles could not be isolated.
const NO_ISOLATION: u8 = 3;

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some() {
        return ExitCode::from(USAGE);
    }
    let Ok(pipes) = av_emu_worker::isolate_stdio() else {
        return ExitCode::from(NO_ISOLATION);
    };
    // libmwemu panics are contained and reported as `Failed`; the default hook would only
    // write to the (now null) standard error.
    std::panic::set_hook(Box::new(|_| {}));
    match av_emu_worker::serve(BufReader::new(pipes.input), pipes.output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(2),
    }
}
