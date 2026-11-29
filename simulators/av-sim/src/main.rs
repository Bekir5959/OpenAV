// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-sim`: harmless behaviour simulators (never shipped). See the library docs and
//! `simulators/README.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let inv = match av_sim::parse_args(std::env::args().skip(1)) {
        Ok(inv) => inv,
        Err(e) => {
            eprintln!("av-sim: {e}\n{}", av_sim::USAGE);
            return ExitCode::from(2);
        }
    };
    match av_sim::run(&inv) {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("av-sim: {e}");
            ExitCode::from(1)
        }
    }
}
