// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Starts and stops the service's loops; runs the watchdog loop (D-172).

use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::Duration;

use av_ipc::{Endpoint, Request, Response};
use av_tlog::{Entry, Severity};

use crate::core::ServiceCore;
use crate::realtime::Realtime;
use crate::watchdog::{Decision, Probe, WatchdogConfig, WatchdogState};

/// A named loop of the service.
type Loop = (&'static str, fn(&ServiceCore));

/// The running loops of a service.
#[derive(Debug)]
pub struct Running {
    core: ServiceCore,
    threads: Vec<JoinHandle<()>>,
    realtime: Option<Realtime>,
}

/// Starts the IPC server, the heartbeat, the integrity monitor, the watchdog guard (Windows)
/// and real-time protection.
#[must_use]
pub fn run(core: &ServiceCore) -> Running {
    let mut threads = Vec::new();
    let loops: [Loop; 3] = [
        ("av-service-ipc-accept", ServiceCore::serve_ipc),
        ("av-service-heartbeat", ServiceCore::run_heartbeat),
        ("av-service-monitor", ServiceCore::run_monitor),
    ];
    for (name, f) in loops {
        let c = core.clone();
        match std::thread::Builder::new()
            .name(name.into())
            .spawn(move || f(&c))
        {
            Ok(t) => threads.push(t),
            Err(e) => core.alarm("service.thread_failed", &format!("{name}: {e}")),
        }
    }
    // The service keeps its watchdog alive in turn (Windows; the names come from the SCM host).
    let watchdog_name = core
        .options()
        .scm_names
        .as_ref()
        .map(|(_, w)| w.clone())
        .filter(|w| !w.is_empty());
    if let Some(name) = watchdog_name {
        let c = core.clone();
        match std::thread::Builder::new()
            .name("av-service-watchdog-guard".into())
            .spawn(move || guard_watchdog(&c, &name))
        {
            Ok(t) => threads.push(t),
            Err(e) => core.alarm("service.thread_failed", &format!("watchdog guard: {e}")),
        }
    }
    let realtime = match Realtime::start(core) {
        Ok(r) => r,
        Err(e) => {
            core.alarm(
                "realtime.unavailable",
                &format!("real-time protection could not start: {e}"),
            );
            None
        }
    };
    Running {
        core: core.clone(),
        threads,
        realtime,
    }
}

/// Time between checks of the watchdog service.
pub const WATCHDOG_GUARD_INTERVAL: Duration = Duration::from_secs(10);

/// Checks that the watchdog service `name` runs until shutdown; a stopped watchdog is a
/// `tamper.watchdog` alarm and is started again (D-172).
pub fn guard_watchdog(core: &ServiceCore, name: &str) {
    while !core.sleep(WATCHDOG_GUARD_INTERVAL) {
        if let Some(problem) = crate::platform::ensure_running(name) {
            core.alarm("tamper.watchdog", &problem);
        }
    }
}

impl Running {
    /// Stops every loop and records `service.stopped`.
    pub fn stop(self) {
        self.core.shutdown();
        if let Some(rt) = self.realtime {
            rt.stop(&self.core);
        }
        for t in self.threads {
            let _ = t.join();
        }
        self.core.record(Entry::new(
            Severity::Info,
            "service.stopped",
            "service",
            "service stopped",
        ));
    }

    /// The core.
    #[must_use]
    pub fn core(&self) -> &ServiceCore {
        &self.core
    }
}

/// Restarts the supervised service.
pub trait Supervisor {
    /// Restarts it (`pid`: the last process id seen, to terminate a frozen instance first).
    ///
    /// # Errors
    /// Why it could not be restarted.
    fn restart(&mut self, pid: Option<u32>) -> Result<(), String>;
}

/// How the watchdog reaches and judges the service.
#[derive(Debug, Clone)]
pub struct WatchdogTarget {
    /// The service's IPC endpoint.
    pub endpoint: Endpoint,
    /// The image the serving process must run (the server is verified before every probe).
    pub service_image: PathBuf,
    /// The service's stop marker ([`crate::core::STOP_MARKER`] in its `run/` directory).
    pub stop_marker: PathBuf,
}

impl WatchdogTarget {
    /// The target for the service with data directory `data_dir` running `service_image`.
    #[must_use]
    pub fn new(endpoint: Endpoint, data_dir: &Path, service_image: PathBuf) -> Self {
        Self {
            endpoint,
            service_image,
            stop_marker: crate::config::Layout::new(data_dir)
                .run_dir()
                .join(crate::core::STOP_MARKER),
        }
    }

    /// One probe (the answer deadline is `timeout`).
    #[must_use]
    pub fn probe(&self, timeout: Duration) -> Probe {
        match av_ipc::call_with_timeout(
            &self.endpoint,
            Some(&self.service_image),
            &Request::Ping,
            timeout,
        ) {
            Ok(Response::Pong { progress, pid }) => Probe::Alive { progress, pid },
            // Another process answered on the endpoint: tampering, not a dead service.
            Err(av_ipc::CallError::WrongServer(detail)) => Probe::WrongServer { detail },
            _ => Probe::NoAnswer {
                stopped_on_request: self.stop_marker.is_file(),
            },
        }
    }

    fn deliver(&self, kind: &str, detail: &str, timeout: Duration) -> bool {
        matches!(
            av_ipc::call_with_timeout(
                &self.endpoint,
                Some(&self.service_image),
                &Request::ReportAlarm {
                    kind: kind.to_string(),
                    detail: detail.to_string(),
                },
                timeout,
            ),
            Ok(Response::Done { .. })
        )
    }
}

/// Runs the watchdog while `keep_running()` holds. With `exit_on_requested_stop` it returns
/// once the service stopped on request (development mode); otherwise it keeps watching (the
/// SCM watchdog: the service may be started again later). Returns the number of restarts.
pub fn run_watchdog(
    target: &WatchdogTarget,
    cfg: &WatchdogConfig,
    supervisor: &mut dyn Supervisor,
    keep_running: &dyn Fn() -> bool,
    exit_on_requested_stop: bool,
) -> u64 {
    let mut state = WatchdogState::default();
    let timeout = cfg.interval.max(Duration::from_secs(1));
    let mut announced = None;
    while keep_running() {
        let probe = target.probe(timeout);
        if let Probe::WrongServer { detail } = &probe {
            eprintln!(
                "openav watchdog: the service's endpoint was answered by another process \
                 ({detail})"
            );
        }
        match state.observe(probe.clone(), cfg) {
            Decision::Healthy(queued) => {
                if let Probe::Alive { pid, .. } = probe
                    && announced != Some(pid)
                {
                    eprintln!("openav watchdog: the service answers (pid {pid})");
                    announced = Some(pid);
                }
                for (kind, detail) in queued {
                    if !target.deliver(&kind, &detail, timeout) {
                        state.queue(&kind, detail);
                    }
                }
            }
            Decision::Wait => {}
            Decision::Restart { pid } => {
                eprintln!("openav watchdog: the service is dead or frozen; restarting it");
                if let Err(e) = supervisor.restart(pid) {
                    eprintln!("openav watchdog: restart failed: {e}");
                    state.queue("service.restart_failed", format!("restart failed: {e}"));
                }
            }
            Decision::StoppedOnRequest if exit_on_requested_stop => return state.restarts,
            Decision::StoppedOnRequest => {}
        }
        std::thread::sleep(cfg.interval);
    }
    state.restarts
}

/// The development supervisor: runs `av-service run …` as a child and respawns it.
#[derive(Debug)]
pub struct ChildSupervisor {
    program: PathBuf,
    args: Vec<std::ffi::OsString>,
    child: Option<std::process::Child>,
}

impl ChildSupervisor {
    /// A supervisor for `program args…` (started immediately).
    ///
    /// # Errors
    /// The first start fails.
    pub fn start(program: PathBuf, args: Vec<std::ffi::OsString>) -> Result<Self, String> {
        let mut s = Self {
            program,
            args,
            child: None,
        };
        s.spawn()?;
        Ok(s)
    }

    /// The current child's process id.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(std::process::Child::id)
    }

    fn spawn(&mut self) -> Result<(), String> {
        let child = std::process::Command::new(&self.program)
            .args(&self.args)
            .stdin(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.program.display()))?;
        self.child = Some(child);
        Ok(())
    }

    fn end_child(&mut self) {
        if let Some(mut c) = self.child.take() {
            // Already gone (killed) or frozen: kill (SIGKILL also ends a stopped process) and
            // reap; errors mean it had already exited.
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Supervisor for ChildSupervisor {
    fn restart(&mut self, _pid: Option<u32>) -> Result<(), String> {
        self.end_child();
        self.spawn()
    }
}

impl Drop for ChildSupervisor {
    fn drop(&mut self) {
        self.end_child();
    }
}
