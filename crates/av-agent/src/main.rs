// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-agent`: the per-session agent (Phase 9 WP J, D-179).
//!
//! ```text
//! av-agent [--data-dir DIR] [--endpoint E] [--server FILE] [--interval-secs N] [--for-secs N]
//!          [--since N] [--format human|jsonl]
//! ```
//!
//! Connects to the service with the agent role (read-only), verifies the server first, and
//! relays new warning and alarm records to its session as lines on standard output (the
//! notification UI is Phase 12). Exit codes: 0 after `--for-secs`, 3 on usage errors.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use av_agent::{Event, RelayOptions, escape, event_json, event_line, relay, resolve};
use clap::{Parser, ValueEnum};

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    /// One readable line per event.
    Human,
    /// One JSON object per event.
    Jsonl,
}

#[derive(Parser)]
#[command(
    name = "av-agent",
    version,
    about = "OpenAV session agent: relays the service's alarms to this session"
)]
struct Cli {
    /// The service's data directory (locates the IPC socket outside Windows).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// The IPC endpoint instead of the default.
    #[arg(long)]
    endpoint: Option<String>,
    /// The program that must be serving the endpoint (default: av-service next to av-agent).
    #[arg(long)]
    server: Option<PathBuf>,
    /// Seconds between polls (1..=3600).
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=3600))]
    interval_secs: u64,
    /// Stop after this many seconds (default: run until terminated).
    #[arg(long)]
    for_secs: Option<u64>,
    /// Relay records after this sequence number (default: only new ones).
    #[arg(long)]
    since: Option<u64>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    format: Format,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let target = match resolve(
        cli.data_dir.as_deref(),
        cli.endpoint.as_deref(),
        cli.server.as_deref(),
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {}", escape(&e));
            return ExitCode::from(3);
        }
    };
    let opts = RelayOptions {
        interval: Duration::from_secs(cli.interval_secs),
        duration: cli.for_secs.map(Duration::from_secs),
        since: cli.since,
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut sink = |e: Event| {
        let line = match cli.format {
            Format::Human => event_line(&e),
            Format::Jsonl => event_json(&e),
        };
        // A closed stdout must not stop the relay of the next alarm; report it on stderr.
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            eprintln!("{line}");
        }
    };
    relay(&target, &opts, &mut sink, &|| false);
    ExitCode::SUCCESS
}
