// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-sim`: harmless behaviour simulators (never shipped). See the library docs and
//! `simulators/README.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ransom-sim") {
        return match av_sim::ransom::parse_args(args.into_iter().skip(1)) {
            Ok(o) => match av_sim::ransom::run(&o) {
                Ok(report) => {
                    println!("{report}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("av-sim: {e}");
                    ExitCode::from(1)
                }
            },
            Err(e) => {
                eprintln!("av-sim: {e}\n{}", av_sim::ransom::USAGE);
                ExitCode::from(2)
            }
        };
    }
    if args.first().map(String::as_str) == Some("remediation-sim") {
        return match av_sim::remediation::parse_args(args.into_iter().skip(1)) {
            Ok(o) => match av_sim::remediation::run(&o) {
                Ok(report) => {
                    println!("{report}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("av-sim: {e}");
                    ExitCode::from(1)
                }
            },
            Err(e) => {
                eprintln!("av-sim: {e}\n{}", av_sim::remediation::USAGE);
                ExitCode::from(2)
            }
        };
    }
    let inv = match av_sim::parse_args(args) {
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
