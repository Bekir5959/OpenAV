// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-service`: the OpenAV service, its watchdog and their installer (Phase 9).
//!
//! ```text
//! av-service run --data-dir <dir>                 console mode (development, tests)
//! av-service ctl --data-dir <dir> status|ping|alarms [--since N]
//! av-service watchdog --data-dir <dir> --supervise [--interval S]   development watchdog
//! av-service service --data-dir <dir>             (Windows, started by the SCM)
//! av-service watchdog-service --data-dir <dir>    (Windows, started by the SCM)
//! av-service install --data-dir <dir> [--watch <root>]... [--protect <dir>]... [--driver
//!     [--enforce] [--block-suspicious]] [--passive]   (Windows, admin)
//! av-service uninstall                            (Windows, admin; authorise the stop first)
//! ```
//!
//! Installing services happens only on the Windows CI runner or in the test VM (CLAUDE.md §5).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use av_ipc::{Endpoint, Request};
use av_service::host::{self, WatchdogTarget};
use av_service::watchdog::WatchdogConfig;
use av_service::{CoreOptions, ServiceCore};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "av-service", about = "OpenAV service, watchdog and installer")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Runs the service in the foreground (development and tests).
    Run {
        /// The private data directory.
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Read-only requests to a running service (status, ping, alarms).
    Ctl {
        /// The data directory of the service.
        #[arg(long)]
        data_dir: PathBuf,
        /// `status`, `ping` or `alarms`.
        what: String,
        /// For `alarms`: records after this sequence number.
        #[arg(long, default_value_t = 0)]
        since: u64,
    },
    /// Runs the watchdog in the foreground. With `--supervise` it starts `av-service run` as a
    /// child and restarts it when it dies or freezes (development mode); without it, on
    /// Windows, it restarts the installed service through the SCM.
    Watchdog {
        /// The data directory of the service.
        #[arg(long)]
        data_dir: PathBuf,
        /// Start and supervise the service as a child process.
        #[arg(long)]
        supervise: bool,
        /// Seconds between probes (also a probe's answer deadline).
        #[arg(long, default_value_t = 5)]
        interval: u64,
        /// Consecutive failed or progress-less probes before a restart.
        #[arg(long, default_value_t = 3)]
        misses: u32,
        /// Seconds a starting service may take to answer its first probe.
        #[arg(long, default_value_t = 180)]
        start_grace: u64,
    },
    /// Windows: the watchdog service entry point used by the SCM.
    WatchdogService {
        /// The data directory of the service.
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Windows: the service entry point used by the SCM.
    Service {
        /// The data directory.
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Windows: installs and starts the service and the watchdog (administrator).
    Install {
        /// The data directory (created private).
        #[arg(long)]
        data_dir: PathBuf,
        /// Real-time roots.
        #[arg(long = "watch")]
        watch: Vec<PathBuf>,
        /// Folders the ransomware guard protects (turns the guard on).
        #[arg(long = "protect")]
        protect: Vec<PathBuf>,
        /// Connect to the minifilter driver (audit mode unless `--enforce`).
        #[arg(long)]
        driver: bool,
        /// Driver enforce mode (with `--driver`).
        #[arg(long)]
        enforce: bool,
        /// Block suspicious images too (with `--driver`).
        #[arg(long)]
        block_suspicious: bool,
        /// Passive response mode instead of the P-VK-1 policy.
        #[arg(long)]
        passive: bool,
        /// Run the service as an anti-malware protected process (needs the early-launch driver
        /// openavelam.sys that names the service's signer; D-446).
        #[arg(long)]
        launch_protected: bool,
    },
    /// Windows: stops and removes both services (administrator; authorise the stop first with
    /// `av-cli service authorise-stop`).
    Uninstall,
}

fn own_image() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("own path: {e}"))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Run { data_dir } => {
            let core = ServiceCore::start(CoreOptions::for_data_dir(&data_dir)?)?;
            let running = host::run(&core);
            eprintln!("ready: service running (pid {})", std::process::id());
            while !core.sleep(std::time::Duration::from_secs(3600)) {}
            running.stop();
            Ok(())
        }
        Cmd::Ctl {
            data_dir,
            what,
            since,
        } => {
            let request = match what.as_str() {
                "status" => Request::Status,
                "ping" => Request::Ping,
                "alarms" => Request::Alarms { since, max: 256 },
                other => return Err(format!("unknown request {other}")),
            };
            let reply = av_ipc::call(
                &Endpoint::default_for(&data_dir),
                Some(&own_image()?),
                &request,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Cmd::Watchdog {
            data_dir,
            supervise,
            interval,
            misses,
            start_grace,
        } => {
            let image = own_image()?;
            let cfg = WatchdogConfig {
                interval: Duration::from_secs(interval.clamp(1, 3600)),
                misses: misses.clamp(1, 100),
                start_grace: Duration::from_secs(start_grace.min(3600)),
            };
            let target =
                WatchdogTarget::new(Endpoint::default_for(&data_dir), &data_dir, image.clone());
            if supervise {
                let mut sup = host::ChildSupervisor::start(
                    image,
                    vec!["run".into(), "--data-dir".into(), data_dir.into_os_string()],
                )?;
                if let Some(pid) = sup.pid() {
                    eprintln!("ready: watchdog supervising the service (pid {pid})");
                }
                host::run_watchdog(&target, &cfg, &mut sup, &|| true, true);
                Ok(())
            } else {
                scm_watchdog(&target, &cfg)
            }
        }
        Cmd::WatchdogService { data_dir } => watchdog_service_main(&data_dir),
        Cmd::Service { data_dir } => service_main(&data_dir),
        Cmd::Install {
            data_dir,
            watch,
            protect,
            driver,
            enforce,
            block_suspicious,
            passive,
            launch_protected,
        } => install(
            &data_dir,
            &av_service::config::InstallChoices {
                watch,
                protect,
                driver,
                enforce,
                block_suspicious,
                passive,
                launch_protected,
            },
        ),
        Cmd::Uninstall => uninstall(),
    }
}

#[cfg(windows)]
fn scm_watchdog(target: &WatchdogTarget, cfg: &WatchdogConfig) -> Result<(), String> {
    let mut sup =
        av_service::platform::win::ScmSupervisor::new(av_service::platform::win::SERVICE_NAME);
    host::run_watchdog(target, cfg, &mut sup, &|| true, false);
    Ok(())
}

#[cfg(windows)]
fn watchdog_service_main(data_dir: &Path) -> Result<(), String> {
    av_service::platform::win::run_watchdog_service(data_dir)
}

#[cfg(windows)]
fn service_main(data_dir: &Path) -> Result<(), String> {
    av_service::platform::win::run_service(data_dir)
}

#[cfg(windows)]
fn install(data_dir: &Path, choices: &av_service::config::InstallChoices) -> Result<(), String> {
    av_service::platform::win::install(data_dir, choices)
}

#[cfg(windows)]
fn uninstall() -> Result<(), String> {
    av_service::platform::win::uninstall()
}

#[cfg(not(windows))]
fn scm_watchdog(_: &WatchdogTarget, _: &WatchdogConfig) -> Result<(), String> {
    Err("without --supervise the watchdog restarts the service through the Windows SCM".into())
}

#[cfg(not(windows))]
fn watchdog_service_main(_: &Path) -> Result<(), String> {
    Err("the SCM watchdog mode exists only on Windows; use `watchdog --supervise`".into())
}

#[cfg(not(windows))]
fn service_main(_: &Path) -> Result<(), String> {
    Err("the SCM service mode exists only on Windows; use `run`".into())
}

#[cfg(not(windows))]
fn install(_: &Path, _: &av_service::config::InstallChoices) -> Result<(), String> {
    Err("installing a service is supported only on Windows".into())
}

#[cfg(not(windows))]
fn uninstall() -> Result<(), String> {
    Err("installing a service is supported only on Windows".into())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
