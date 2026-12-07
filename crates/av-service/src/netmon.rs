// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The network monitor hosted by the service (Phase 12 WP F2, D-321): the passive
//! `av-cli net watch` pipeline (`av_cli::net::run_watch`: connections and DNS queries per
//! process from ETW, matched against the indicator lists) as the supervised component
//! `network`, off by default (`network.enabled`). Lists come from `<data>/net-lists/*.txt`;
//! without lists it watches but finds nothing. Every list hit is a `net.finding` record
//! (an alarm when the process's network decision is Malicious, a warning otherwise) with the
//! process, what matched and the indicator; facts (TLS, DNS) are not recorded. No packet
//! capture and no containment here: the guard's "block network" switch is the response
//! (D-309).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use av_cli::net::{WatchOptions, WatchProgress, WatchRecord};
use av_core::Verdict;
use av_net::analyze::Record;
use av_net::monitor::NetFinding;
use av_tlog::{Entry, Severity};

use crate::components::{Component, State};
use crate::core::ServiceCore;

/// The packet capture the service's monitor does not run (no `--tls`).
type NoCapture = fn(
    &mut dyn FnMut(av_net::capture::CapturedFrame) -> bool,
    &AtomicBool,
) -> Result<av_net::capture::CaptureStats, String>;

/// The ETW session of the service's monitor (the command line's `net watch` uses its own).
pub const SESSION: &str = "OpenAV-Net-Service";

/// The record of one list hit.
#[must_use]
pub fn finding_entry(f: &NetFinding) -> Entry {
    let malicious = f.decision.verdict == Verdict::Malicious;
    let process = f.process.map_or_else(
        || "an unattributed connection".to_owned(),
        |p| format!("process {}", p.pid),
    );
    Entry::new(
        if malicious {
            Severity::Alarm
        } else {
            Severity::Warning
        },
        "net.finding",
        "network",
        &format!(
            "{process} matched {} ({}: {})",
            f.indicator.id, f.matched, f.value
        ),
    )
    .field("pid", f.process.map_or(0, |p| p.pid))
    .field("matched", f.matched)
    .field("value", &f.value)
    .field("indicator", &f.indicator.id)
    .field("list", &f.indicator.list)
    .field("score", f.decision.score)
    .field(
        "verdict",
        match f.decision.verdict {
            Verdict::Malicious => "malicious",
            Verdict::Suspicious => "suspicious",
            Verdict::Clean => "clean",
        },
    )
}

/// One run of the `network` component.
///
/// # Errors
/// The monitor's own failure (the supervisor restarts it with back-off).
pub fn run_netmon(core: &ServiceCore, component: &Component) -> Result<(), String> {
    let epoch = core.config_epoch();
    if !core.config().network.enabled {
        component.set(State::Disabled("off in the configuration".into()));
        core.wait_reconfigured(epoch);
        return Ok(());
    }
    if !cfg!(windows) {
        component.set(State::Disabled(
            "the network monitor exists on Windows only".into(),
        ));
        core.wait_reconfigured(epoch);
        return Ok(());
    }
    let dir = core.layout().net_lists_dir();
    let lists = if dir.is_dir() {
        av_cli::net::load_lists(Some(&dir)).map_err(|e| format!("indicator lists: {e}"))?
    } else {
        av_cli::net::load_lists(None)?
    };
    let opts = WatchOptions {
        lists,
        for_secs: None,
        events: false,
        attribution_wait: Duration::from_secs(5),
    };
    let stop = AtomicBool::new(false);
    let progress = WatchProgress::default();
    component.set(State::Running);
    std::thread::scope(|scope| {
        // Stops the monitor at shutdown or a configuration change.
        scope.spawn(|| {
            while !core.must_stop(epoch) && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
            }
            stop.store(true, Ordering::SeqCst);
        });
        let sensor = |cfg: &av_behavior::etw::EtwConfig,
                      sink: &mut dyn FnMut(av_behavior::event::Event) -> bool,
                      stop: &AtomicBool| {
            let mut own = cfg.clone();
            own.session_name = SESSION.to_owned();
            av_cli::behave::platform_sensor(&own, sink, stop)
        };
        let no_capture: Option<NoCapture> = None;
        let result =
            av_cli::net::run_watch(opts, sensor, no_capture, None, &stop, &progress, &mut |r| {
                component.progress();
                if let WatchRecord::Net(Record::Finding(f)) = r {
                    core.record(finding_entry(f));
                }
            });
        stop.store(true, Ordering::SeqCst);
        match result {
            // Ended by a stop: the supervisor starts it again with the new configuration.
            Ok(_) if core.must_stop(epoch) => Ok(()),
            Ok(s) => Err(format!(
                "the network monitor ended ({} findings)",
                s.findings
            )),
            Err(e) => Err(format!("network monitor: {e}")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_core::{Decision, Signal, SignalSource};
    use av_net::intel::{Indicator, IndicatorKind};
    use av_net::monitor::ProcessRef;

    fn finding(verdict: Verdict, process: Option<ProcessRef>) -> NetFinding {
        NetFinding {
            process,
            matched: "dns_query",
            value: "c2.example".into(),
            indicator: Indicator {
                id: "NET-TEST-DOMAIN".into(),
                kind: IndicatorKind::Domain,
                value: "c2.example".into(),
                score: 50,
                list: "test.txt".into(),
            },
            signal: Signal::suspicious(
                SignalSource::Network,
                50,
                80,
                "NET-TEST-DOMAIN",
                "list hit",
            ),
            decision: Decision {
                verdict,
                score: 50,
                reasons: vec!["NET-TEST-DOMAIN".into()],
            },
        }
    }

    #[test]
    fn a_finding_is_a_warning_or_an_alarm_with_what_matched() {
        let e = finding_entry(&finding(
            Verdict::Suspicious,
            Some(ProcessRef {
                pid: 4242,
                start_time: 1,
            }),
        ));
        assert_eq!(
            (e.severity, e.kind.as_str()),
            (Severity::Warning, "net.finding")
        );
        assert!(
            e.detail
                .contains("process 4242 matched NET-TEST-DOMAIN (dns_query: c2.example)"),
            "{}",
            e.detail
        );
        let alarm = finding_entry(&finding(Verdict::Malicious, None));
        assert_eq!(alarm.severity, Severity::Alarm);
        assert!(alarm.detail.starts_with("an unattributed connection"));
    }
}
