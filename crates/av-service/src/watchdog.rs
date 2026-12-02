// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The watchdog's decisions (Phase 9 WP F, D-172).
//!
//! The watchdog pings the service over IPC and requires **progress** (the heartbeat counter
//! grows every second while the service's event log can be locked), not mere liveness: a
//! process kept suspended (EDR-Freeze, THREAT_MODEL T-01) answers nothing, a deadlocked one
//! answers with the same counter. Dead or frozen for [`WatchdogConfig::misses`] consecutive
//! probes → restart (the SCM on Windows, a respawn of the supervised child in development
//! mode) and a `service.restarted` alarm. Alarms are queued while the service is down and
//! delivered with `report_alarm` once it answers again, so they land in the service's
//! tamper-evident log. A service that stopped on request (it wrote its stop marker) is left
//! stopped.
//!
//! A probe that reaches **another process** on the service's endpoint (the client refuses to
//! talk to it) is not a missing answer: counting it would let whoever answers there have a
//! healthy service killed and restarted. It raises the alarm `tamper.ipc_server` once per
//! episode, and the supervisor is asked whether the service's process exists
//! ([`ServiceProcess`]): while it does, the miss counter is left alone (D-230); when it does
//! not, the name is served by someone else *because* the service is gone, and the probe counts
//! like an unanswered one, so the service is restarted (D-235).

use std::time::Duration;

/// Watchdog timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogConfig {
    /// Time between probes (also the answer deadline of one probe).
    pub interval: Duration,
    /// Consecutive failed or progress-less probes before the service counts as dead/frozen.
    pub misses: u32,
    /// How long a service that is starting (at the watchdog's start and after each restart)
    /// may take to answer its first probe: it builds its parsing engine before it serves IPC,
    /// which takes seconds (minutes on a loaded machine). The SCM's start wait hint is 180 s.
    pub start_grace: Duration,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            misses: 3,
            start_grace: Duration::from_secs(180),
        }
    }
}

impl WatchdogConfig {
    /// Unanswered probes tolerated while the service starts (at least `misses`).
    #[must_use]
    pub fn start_misses(&self) -> u32 {
        let interval = self.interval.as_millis().max(1);
        let probes = self.start_grace.as_millis().div_ceil(interval);
        u32::try_from(probes).unwrap_or(u32::MAX).max(self.misses)
    }
}

/// One probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// Answered with this progress counter and process id.
    Alive {
        /// Progress counter.
        progress: u64,
        /// Service process id.
        pid: u32,
    },
    /// No (valid) answer.
    NoAnswer {
        /// The service left its stop marker (an authorised stop or a system shutdown).
        stopped_on_request: bool,
    },
    /// The endpoint was served by a process that is not the service.
    WrongServer {
        /// Which process (pid and image, as the client saw it).
        detail: String,
        /// What the supervisor knows about the service's own process.
        service: ServiceProcess,
    },
}

/// Whether the supervised service's process exists, as its supervisor sees it (the SCM's
/// service state on Windows, the supervised child in development mode) — not as the IPC
/// endpoint suggests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceProcess {
    /// It exists (running, starting or stopping), or the supervisor could not tell: a service
    /// that may be healthy is never restarted for another process's answer.
    Running,
    /// It does not exist.
    Gone {
        /// The service left its stop marker (an authorised stop or a system shutdown).
        stopped_on_request: bool,
    },
}

/// What the watchdog decided after a probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Healthy; deliver these queued alarms (kind, detail) now.
    Healthy(Vec<(String, String)>),
    /// Not yet decided (a miss below the threshold).
    Wait,
    /// Restart the service (the alarm is queued for delivery); `pid` is the last process id
    /// seen, so a frozen instance can be terminated first.
    Restart {
        /// Last process id seen.
        pid: Option<u32>,
    },
    /// The service stopped on request: leave it stopped.
    StoppedOnRequest,
}

/// Most queued alarms (later ones are summarised in the last entry, never dropped silently).
pub const MAX_QUEUED: usize = 64;

/// The watchdog's memory between probes.
#[derive(Debug, Clone, Default)]
pub struct WatchdogState {
    last_progress: Option<u64>,
    last_pid: Option<u32>,
    misses: u32,
    queued: Vec<(String, String)>,
    /// This watchdog restarted the service: the next process id change is its own doing.
    restart_pending: bool,
    /// The service was seen stopped on request: a new process id afterwards is a normal start.
    stopped_on_request: bool,
    /// The service has answered since the watchdog started or last restarted it.
    answered: bool,
    /// A wrong server was already reported in this episode (until the service answers).
    wrong_server_reported: bool,
    /// Restarts decided.
    pub restarts: u64,
}

impl WatchdogState {
    /// Queues an alarm for delivery once the service answers.
    pub fn queue(&mut self, kind: &str, detail: String) {
        if self.queued.len() >= MAX_QUEUED {
            if let Some(last) = self.queued.last_mut()
                && !last.1.ends_with(MORE)
            {
                last.1.push_str(MORE);
            }
            return;
        }
        self.queued.push((kind.to_string(), detail));
    }

    /// Alarms waiting for delivery.
    #[must_use]
    pub fn queued(&self) -> &[(String, String)] {
        &self.queued
    }

    fn restart(&mut self, why: String) -> Decision {
        self.misses = 0;
        self.restarts = self.restarts.saturating_add(1);
        self.queue("service.restarted", why);
        self.last_progress = None;
        self.restart_pending = true;
        self.answered = false;
        Decision::Restart { pid: self.last_pid }
    }

    /// Feeds one probe result.
    pub fn observe(&mut self, probe: Probe, cfg: &WatchdogConfig) -> Decision {
        match probe {
            Probe::Alive { progress, pid } => {
                // A new process without a requested stop and without our restart: the service
                // ended and something else (the SCM failure actions) started it again.
                if let Some(old) = self.last_pid
                    && old != pid
                    && !self.restart_pending
                    && !self.stopped_on_request
                {
                    self.queue(
                        "service.restarted",
                        format!(
                            "the service process changed from pid {old} to pid {pid} without a \
                             requested stop: it ended (killed or crashed) and was restarted"
                        ),
                    );
                }
                self.restart_pending = false;
                self.stopped_on_request = false;
                self.answered = true;
                self.wrong_server_reported = false;
                let advanced =
                    self.last_progress.is_none_or(|p| progress != p) || self.last_pid != Some(pid);
                self.last_progress = Some(progress);
                self.last_pid = Some(pid);
                if advanced {
                    self.misses = 0;
                    return Decision::Healthy(std::mem::take(&mut self.queued));
                }
                self.misses = self.misses.saturating_add(1);
                if self.misses >= cfg.misses {
                    return self.restart(format!(
                        "the service (pid {pid}) answered without progress {} times: frozen; \
                             terminated and restarted",
                        cfg.misses
                    ));
                }
                Decision::Wait
            }
            // Not an answer of the service. While the service's process exists this is not its
            // silence either: never a reason to kill and restart it. When the process is gone,
            // the service is as dead as with no answer at all. Reported once per episode.
            Probe::WrongServer { detail, service } => {
                if !self.wrong_server_reported {
                    self.wrong_server_reported = true;
                    let state = match service {
                        ServiceProcess::Running => {
                            "the service's process exists and is not restarted for it"
                        }
                        ServiceProcess::Gone { .. } => "the service's process is gone",
                    };
                    self.queue(
                        "tamper.ipc_server",
                        format!(
                            "a process that is not the service answered on the service's IPC \
                             endpoint ({detail}); {state}"
                        ),
                    );
                }
                match service {
                    ServiceProcess::Running => Decision::Wait,
                    ServiceProcess::Gone { stopped_on_request } => {
                        self.silent(stopped_on_request, cfg)
                    }
                }
            }
            Probe::NoAnswer { stopped_on_request } => self.silent(stopped_on_request, cfg),
        }
    }

    /// The first probe of a wrong-server episode is still to be reported.
    #[must_use]
    pub fn wrong_server_unreported(&self) -> bool {
        !self.wrong_server_reported
    }

    /// No answer of the service (nothing answered, or another process answered while the
    /// service's process is gone).
    fn silent(&mut self, stopped_on_request: bool, cfg: &WatchdogConfig) -> Decision {
        if stopped_on_request {
            self.misses = 0;
            self.stopped_on_request = true;
            return Decision::StoppedOnRequest;
        }
        self.misses = self.misses.saturating_add(1);
        // A starting service gets the start grace before it counts as dead.
        let limit = if self.answered {
            cfg.misses
        } else {
            cfg.start_misses()
        };
        if self.misses >= limit {
            let pid = self
                .last_pid
                .map_or_else(|| "unknown".to_string(), |p| p.to_string());
            return self.restart(format!(
                "the service (last pid {pid}) did not answer {limit} probes: killed, \
                 frozen, stopped without authorisation or not starting; restarted"
            ));
        }
        Decision::Wait
    }
}

const MORE: &str = " (and more alarms while the service was down)";

#[cfg(test)]
mod tests {
    use super::*;

    fn alive(progress: u64) -> Probe {
        Probe::Alive { progress, pid: 10 }
    }

    const DOWN: Probe = Probe::NoAnswer {
        stopped_on_request: false,
    };

    fn cfg() -> WatchdogConfig {
        WatchdogConfig {
            interval: Duration::from_millis(1),
            misses: 2,
            start_grace: Duration::ZERO,
        }
    }

    #[test]
    fn a_starting_service_gets_the_start_grace() {
        let cfg = WatchdogConfig {
            interval: Duration::from_secs(5),
            misses: 3,
            start_grace: Duration::from_secs(60),
        };
        assert_eq!(cfg.start_misses(), 12);
        let mut s = WatchdogState::default();
        for _ in 0..11 {
            assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        }
        assert_eq!(s.observe(DOWN, &cfg), Decision::Restart { pid: None });
        // After the restart the new instance gets the grace again; once it answered, the
        // normal limit applies.
        for _ in 0..11 {
            assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        }
        assert!(matches!(s.observe(alive(1), &cfg), Decision::Healthy(_)));
        assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        assert_eq!(s.observe(DOWN, &cfg), Decision::Restart { pid: Some(10) });
        let quick = WatchdogConfig {
            start_grace: Duration::ZERO,
            ..cfg
        };
        assert_eq!(quick.start_misses(), 3);
    }

    #[test]
    fn progress_resets_misses_and_a_freeze_restarts() {
        let cfg = cfg();
        let mut s = WatchdogState::default();
        assert_eq!(s.observe(alive(1), &cfg), Decision::Healthy(Vec::new()));
        assert_eq!(s.observe(alive(2), &cfg), Decision::Healthy(Vec::new()));
        assert_eq!(s.observe(alive(2), &cfg), Decision::Wait);
        assert_eq!(
            s.observe(alive(2), &cfg),
            Decision::Restart { pid: Some(10) }
        );
        assert_eq!(s.restarts, 1);
        // After the restart the queued alarm is delivered with the first healthy answer.
        match s.observe(alive(1), &cfg) {
            Decision::Healthy(q) => {
                assert_eq!(q.len(), 1);
                assert_eq!(q[0].0, "service.restarted");
                assert!(q[0].1.contains("frozen"));
            }
            other => panic!("{other:?}"),
        }
        assert!(s.queued().is_empty());
    }

    #[test]
    fn a_dead_service_restarts_but_a_requested_stop_is_respected() {
        let cfg = cfg();
        let mut s = WatchdogState::default();
        s.observe(alive(1), &cfg);
        assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        assert_eq!(s.observe(DOWN, &cfg), Decision::Restart { pid: Some(10) });
        assert!(s.queued()[0].1.contains("did not answer"));
        let mut s = WatchdogState::default();
        s.observe(alive(1), &cfg);
        for _ in 0..5 {
            assert_eq!(
                s.observe(
                    Probe::NoAnswer {
                        stopped_on_request: true
                    },
                    &cfg
                ),
                Decision::StoppedOnRequest
            );
        }
        assert_eq!(s.restarts, 0);
        // A new process id counts as progress (a restart by the SCM).
        let mut s = WatchdogState::default();
        s.observe(alive(5), &cfg);
        assert!(matches!(
            s.observe(
                Probe::Alive {
                    progress: 5,
                    pid: 11
                },
                &cfg
            ),
            Decision::Healthy(_)
        ));
    }

    /// D-230: probes that land on another process's server instance are a tamper alarm, never
    /// misses — however many there are, the healthy service is not restarted; real misses
    /// still count, and the alarm is delivered once the service answers.
    #[test]
    fn a_wrong_server_is_an_alarm_not_a_dead_service() {
        let cfg = cfg();
        let rogue = || Probe::WrongServer {
            detail: "pid 4242 runs C:\\Users\\a\\rogue.exe".to_string(),
            service: ServiceProcess::Running,
        };
        let mut s = WatchdogState::default();
        assert!(matches!(s.observe(alive(1), &cfg), Decision::Healthy(_)));
        for _ in 0..50 {
            assert_eq!(s.observe(rogue(), &cfg), Decision::Wait);
        }
        assert_eq!(s.restarts, 0, "never restarted for a wrong server");
        assert_eq!(s.queued().len(), 1, "reported once per episode");
        assert_eq!(s.queued()[0].0, "tamper.ipc_server");
        assert!(s.queued()[0].1.contains("pid 4242"));
        // The service answers between rogue probes: healthy, alarm delivered.
        match s.observe(alive(2), &cfg) {
            Decision::Healthy(q) => assert_eq!(q.len(), 1),
            other => panic!("{other:?}"),
        }
        // A new episode is reported again.
        assert_eq!(s.observe(rogue(), &cfg), Decision::Wait);
        assert_eq!(s.queued().len(), 1);
        // Real silence still counts, also with wrong-server probes in between (they neither
        // add a miss nor forgive one).
        assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        assert_eq!(s.observe(rogue(), &cfg), Decision::Wait);
        assert_eq!(s.observe(DOWN, &cfg), Decision::Restart { pid: Some(10) });
    }

    /// D-235: when the service's process is gone, a process that answers on its endpoint does
    /// not keep the watchdog from restarting it — the probes count like unanswered ones (the
    /// start grace and a requested stop are respected as for silence), and the tamper alarm is
    /// raised all the same.
    #[test]
    fn a_wrong_server_with_the_service_gone_restarts_it() {
        let cfg = cfg();
        let rogue = |service| Probe::WrongServer {
            detail: "pid 4242 runs C:\\Users\\a\\rogue.exe".to_string(),
            service,
        };
        let gone = ServiceProcess::Gone {
            stopped_on_request: false,
        };
        let mut s = WatchdogState::default();
        assert!(matches!(s.observe(alive(1), &cfg), Decision::Healthy(_)));
        assert!(s.wrong_server_unreported());
        assert_eq!(s.observe(rogue(gone), &cfg), Decision::Wait);
        assert!(!s.wrong_server_unreported());
        assert_eq!(
            s.observe(rogue(gone), &cfg),
            Decision::Restart { pid: Some(10) }
        );
        assert_eq!(s.restarts, 1);
        let kinds: Vec<&str> = s.queued().iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kinds, ["tamper.ipc_server", "service.restarted"]);
        assert!(s.queued()[0].1.contains("is gone"), "{:?}", s.queued());
        // The restarted service exists but cannot serve the squatted name: it is left alone
        // (it reports the squat itself and keeps trying to bind).
        for _ in 0..50 {
            assert_eq!(
                s.observe(rogue(ServiceProcess::Running), &cfg),
                Decision::Wait
            );
        }
        assert_eq!(s.restarts, 1);
        // It dies again: restarted again, after the start grace of a service that never
        // answered (zero here, so the normal limit).
        assert_eq!(s.observe(rogue(gone), &cfg), Decision::Wait);
        assert_eq!(
            s.observe(rogue(gone), &cfg),
            Decision::Restart { pid: Some(10) }
        );
        // Mixed with plain silence the misses add up.
        let mut s = WatchdogState::default();
        s.observe(alive(1), &cfg);
        assert_eq!(s.observe(DOWN, &cfg), Decision::Wait);
        assert_eq!(
            s.observe(rogue(gone), &cfg),
            Decision::Restart { pid: Some(10) }
        );
        // A service that stopped on request stays stopped, whoever answers on its name.
        let mut s = WatchdogState::default();
        s.observe(alive(1), &cfg);
        for _ in 0..5 {
            assert_eq!(
                s.observe(
                    rogue(ServiceProcess::Gone {
                        stopped_on_request: true
                    }),
                    &cfg
                ),
                Decision::StoppedOnRequest
            );
        }
        assert_eq!(s.restarts, 0);
        assert_eq!(s.queued().len(), 1);
        assert_eq!(s.queued()[0].0, "tamper.ipc_server");
    }

    #[test]
    fn the_queue_is_bounded_but_never_silent() {
        let mut s = WatchdogState::default();
        for i in 0..100 {
            s.queue("k", format!("{i}"));
        }
        assert_eq!(s.queued().len(), MAX_QUEUED);
        assert!(s.queued().last().unwrap().1.ends_with(MORE));
        assert_eq!(s.queued().last().unwrap().1.matches("and more").count(), 1);
    }
}
