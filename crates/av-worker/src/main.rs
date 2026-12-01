// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-worker serve [--definitions <set directory>] [--profile exec]`: the low-privilege
//! parsing worker
//! (Phase 9 WP D). Speaks the `av_worker::proto` frames on stdin/stdout; started by the service
//! through `av-sandbox`, never by users.
//!
//! Exit codes: 0 session ended normally, 2 the engine could not be built, 64 bad arguments,
//! 65 protocol or pipe error.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // `--profile exec` (the driver dispatcher's fast profile, Phase 9.5 WP C) comes last.
    let (args, exec) = match args.as_slice() {
        [rest @ .., flag, value] if flag == "--profile" && value == "exec" => (rest, true),
        all => (all, false),
    };
    let set = match args {
        [cmd] if cmd == "serve" => None,
        [cmd, flag, dir] if cmd == "serve" && flag == "--definitions" => Some(PathBuf::from(dir)),
        _ => {
            eprintln!("usage: av-worker serve [--definitions <set directory>] [--profile exec]");
            return ExitCode::from(64);
        }
    };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let engine = match av_worker::engine::build_engine(set.as_deref(), exec) {
        Ok(e) => e,
        Err(e) => {
            let failed = av_worker::proto::Response::Failed { id: 0, message: e };
            if let Ok(body) = av_worker::proto::encode_response(&failed) {
                let _ = av_worker::proto::write_frame(&mut output, &body);
            }
            return ExitCode::from(2);
        }
    };
    match av_worker::serve(&engine, &mut input, &mut output) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("av-worker: {e}");
            ExitCode::from(65)
        }
    }
}
