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
use crate::watchdog::{Decision, Probe, ServiceProcess, WatchdogConfig, WatchdogState};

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
    // The ransomware guard and behaviour engine (Phase 9.5 WP A).
    if core.config().guard.enabled {
        match core.supervise(
            "guard",
            Some(crate::guard::GUARD_STALL),
            crate::guard::run_hub,
        ) {
            Ok(t) => threads.push(t),
            Err(e) => core.alarm("service.thread_failed", &format!("guard: {e}")),
        }
        if core.config().guard.memory_scan {
            match core.supervise(
                "memscan",
                Some(crate::memscan::MEMSCAN_STALL),
                crate::memscan::run_memscan,
            ) {
                Ok(t) => threads.push(t),
                Err(e) => core.alarm("service.thread_failed", &format!("memscan: {e}")),
            }
        }
    } else {
        core.components()
            .register("guard", None)
            .set(crate::components::State::Disabled(
                "off in the configuration".into(),
            ));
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

    /// Whether the service's process exists right now (running, starting, stopping or
    /// frozen), asked of whatever owns the process — never of the IPC endpoint. `true` when
    /// it cannot be determined: the answer decides whether a probe answered by another
    /// process may lead to a restart, and a service that may be healthy is not restarted for
    /// that (D-230, D-235).
    fn service_process_exists(&mut self) -> bool;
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

    /// One probe (the answer deadline is `timeout`). `service_process_exists` is asked only
    /// when another process answered on the endpoint.
    #[must_use]
    pub fn probe(
        &self,
        timeout: Duration,
        service_process_exists: &mut dyn FnMut() -> bool,
    ) -> Probe {
        match av_ipc::call_with_timeout(
            &self.endpoint,
            Some(&self.service_image),
            &Request::Ping,
            timeout,
        ) {
            Ok(Response::Pong { progress, pid }) => Probe::Alive { progress, pid },
            // Another process answered on the endpoint: tampering. Whether the service is
            // dead as well is the supervisor's knowledge, not the endpoint's.
            Err(av_ipc::CallError::WrongServer(detail)) => Probe::WrongServer {
                detail,
                service: if service_process_exists() {
                    ServiceProcess::Running
                } else {
                    ServiceProcess::Gone {
                        stopped_on_request: self.stop_marker.is_file(),
                    }
                },
            },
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
        let probe = target.probe(timeout, &mut || supervisor.service_process_exists());
        if let Probe::WrongServer { detail, service } = &probe {
            let text = format!(
                "openav watchdog: the service's endpoint was answered by another process \
                 ({detail}); the service's process {}",
                match service {
                    ServiceProcess::Running => "exists",
                    ServiceProcess::Gone { .. } => "is gone",
                }
            );
            eprintln!("{text}");
            // The queued alarm reaches the service's log only once the service answers, which
            // the other process may prevent for good: the first probe of an episode is also
            // written where it survives without the service.
            if state.wrong_server_unreported() {
                crate::platform::report_alarm(&text);
            }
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

    fn service_process_exists(&mut self) -> bool {
        // `Ok(None)`: the child has not exited (a frozen child counts as existing). An error
        // tells nothing: existing.
        self.child
            .as_mut()
            .is_some_and(|c| !matches!(c.try_wait(), Ok(Some(_))))
    }
}

impl Drop for ChildSupervisor {
    fn drop(&mut self) {
        self.end_child();
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::cell::Cell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A supervisor whose service "process" exists or not as the test says; a restart brings
    /// it into existence (it still cannot serve the name another process holds).
    struct Fake {
        exists: bool,
        restarts: u32,
    }

    impl Supervisor for Fake {
        fn restart(&mut self, _pid: Option<u32>) -> Result<(), String> {
            self.restarts += 1;
            self.exists = true;
            Ok(())
        }

        fn service_process_exists(&mut self) -> bool {
            self.exists
        }
    }

    /// D-235 against a real endpoint: this test process serves the service's endpoint, and
    /// the watchdog expects another image there, so every probe is refused as a wrong server.
    /// With the service's process gone the watchdog restarts it (once: afterwards the process
    /// exists); with the process existing it never does.
    #[test]
    fn a_squatted_endpoint_does_not_keep_a_dead_service_down() {
        let tmp = tempfile::tempdir().unwrap();
        let endpoint = Endpoint(tmp.path().join("ipc.sock").display().to_string());
        let server = av_ipc::Server::bind(&endpoint).unwrap();
        let waker = server.waker();
        let stop = Arc::new(AtomicBool::new(false));
        let accepting = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    drop(server.accept());
                }
            })
        };
        let target = WatchdogTarget::new(endpoint, tmp.path(), PathBuf::from("/bin/sh"));
        assert!(matches!(
            target.probe(Duration::from_secs(5), &mut || true),
            Probe::WrongServer {
                service: ServiceProcess::Running,
                ..
            }
        ));
        let cfg = WatchdogConfig {
            interval: Duration::from_millis(1),
            misses: 2,
            start_grace: Duration::ZERO,
        };
        let run = |exists: bool| {
            let mut sup = Fake {
                exists,
                restarts: 0,
            };
            let probes = Cell::new(0_u32);
            let keep = || {
                probes.set(probes.get() + 1);
                probes.get() <= 20
            };
            let decided = run_watchdog(&target, &cfg, &mut sup, &keep, false);
            assert_eq!(decided, u64::from(sup.restarts));
            sup.restarts
        };
        assert_eq!(run(false), 1, "the dead service is restarted");
        assert_eq!(run(true), 0, "an existing service is left alone");
        stop.store(true, Ordering::Release);
        waker.wake();
        accepting.join().unwrap();
    }
}
