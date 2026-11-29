// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli behave`: live behaviour monitoring (Phase 4, `docs/PHASE4_PLAN.md`).
//!
//! Runs the ETW sensor (`av_behavior::win`, Windows only, needs an elevated administrator),
//! feeds every normalized event to the behaviour [`Engine`] and reports alerts. Passive: alerts
//! only, no process is touched. The sensor is passed in, so the event → engine → record flow is
//! the same for tests (synthetic sensor) and the real ETW sensor.
//!
//! Exit codes ([`BehaveSummary::exit_code`]): 2 a Malicious decision, 1 a Suspicious one, 3 if
//! events were lost or state was evicted (the view is incomplete) and nothing worse was found,
//! else 0.

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use av_behavior::builtin::builtin_rules;
use av_behavior::{
    Alert, DeviceMap, Engine, EngineConfig, EtwConfig, EtwError, EtwStats, Event, Metrics, RuleSet,
};
use av_core::Verdict;
use serde::Serialize;

/// Options of one `behave` run.
#[derive(Debug, Clone, Default)]
pub struct BehaveOptions {
    /// Behaviour rule directory (`*.toml`); `None` = the built-in pack.
    pub rules_dir: Option<std::path::PathBuf>,
    /// Stop after this many seconds.
    pub for_secs: Option<u64>,
}

/// One output record.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum BehaveRecord<'a> {
    /// A rule hit.
    Alert(&'a Alert),
    /// A normalized event (only with `--events`).
    Event(&'a Event),
}

/// Summary of a run.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct BehaveSummary {
    /// Alerts raised.
    pub alerts: u64,
    /// Alerts whose process decision was Suspicious.
    pub suspicious: u64,
    /// Alerts whose process decision was Malicious.
    pub malicious: u64,
    /// Sensor statistics.
    pub sensor: EtwStats,
    /// Engine counters.
    pub engine: Metrics,
}

impl BehaveSummary {
    /// Whether events were lost or engine state was evicted.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        let e = &self.engine;
        self.sensor.lost_any()
            || e.lost_notices > 0
            || e.tree_evictions > 0
            || e.partial_evictions > 0
            || e.score_evictions > 0
    }

    /// 2 malicious, 1 suspicious, 3 incomplete, else 0.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.malicious > 0 {
            2
        } else if self.suspicious > 0 {
            1
        } else if self.incomplete() {
            3
        } else {
            0
        }
    }
}

/// Loads behaviour rules from `dir`, or the built-in pack.
///
/// # Errors
/// Invalid rules or I/O errors, as a message.
pub fn load_rules(dir: Option<&Path>) -> Result<RuleSet, String> {
    match dir {
        Some(d) => RuleSet::load_dir(d).map_err(|e| e.to_string()),
        None => builtin_rules().map_err(|e| e.to_string()),
    }
}

/// Runs `sensor` and the engine until the sensor returns.
///
/// # Errors
/// Engine construction or sensor failures, as a message.
pub fn run_behave<S>(
    opts: &BehaveOptions,
    devices: DeviceMap,
    sensor: S,
    stop: &AtomicBool,
    emit_events: bool,
    on_record: &mut dyn FnMut(BehaveRecord<'_>),
) -> Result<BehaveSummary, String>
where
    S: FnOnce(&EtwConfig, &mut dyn FnMut(Event) -> bool, &AtomicBool) -> Result<EtwStats, EtwError>,
{
    let rules = load_rules(opts.rules_dir.as_deref())?;
    let mut engine =
        Engine::new(rules, EngineConfig::default(), devices).map_err(|e| e.to_string())?;
    let cfg = EtwConfig {
        max_duration: opts.for_secs.map(Duration::from_secs),
        ..EtwConfig::default()
    };
    let (mut alerts, mut suspicious, mut malicious) = (0u64, 0u64, 0u64);
    let stats = sensor(
        &cfg,
        &mut |event| {
            if emit_events {
                on_record(BehaveRecord::Event(&event));
            }
            for alert in engine.process(&event) {
                alerts = alerts.saturating_add(1);
                match alert.decision.verdict {
                    Verdict::Malicious => malicious = malicious.saturating_add(1),
                    Verdict::Suspicious => suspicious = suspicious.saturating_add(1),
                    Verdict::Clean => {}
                }
                on_record(BehaveRecord::Alert(&alert));
            }
            true
        },
        stop,
    )
    .map_err(|e| e.to_string())?;
    Ok(BehaveSummary {
        alerts,
        suspicious,
        malicious,
        sensor: stats,
        engine: engine.metrics(),
    })
}

/// The platform sensor: the ETW consumer on Windows, a clear error elsewhere.
///
/// # Errors
/// [`EtwError::Unsupported`] outside Windows; sensor errors on Windows.
pub fn platform_sensor(
    cfg: &EtwConfig,
    sink: &mut dyn FnMut(Event) -> bool,
    stop: &AtomicBool,
) -> Result<EtwStats, EtwError> {
    #[cfg(windows)]
    {
        av_behavior::win::run_etw_sensor(cfg, sink, stop)
    }
    #[cfg(not(windows))]
    {
        let _ = (cfg, sink, stop);
        Err(EtwError::Unsupported)
    }
}

/// The stop flag for `behave`: on Windows, the flag set by a Ctrl+C / Ctrl+Break console
/// handler (so the sessions are stopped and the summary printed); `fallback` elsewhere or if the
/// handler cannot be installed (reported on stderr; Ctrl+C then ends the process).
#[must_use]
pub fn platform_stop_flag(fallback: &AtomicBool) -> &AtomicBool {
    #[cfg(windows)]
    {
        match av_behavior::win::ctrl_c_stop_flag() {
            Ok(flag) => flag,
            Err(e) => {
                eprintln!("warning: Ctrl+C will not stop the sensor cleanly: {e}");
                fallback
            }
        }
    }
    #[cfg(not(windows))]
    {
        fallback
    }
}

/// NT device → drive letter map for path normalization (empty outside Windows).
#[must_use]
pub fn platform_devices() -> DeviceMap {
    #[cfg(windows)]
    {
        av_behavior::win::device_map()
    }
    #[cfg(not(windows))]
    {
        DeviceMap::new()
    }
}

/// One human-readable alert line (strings escaped by the caller's `display_safe`).
#[must_use]
pub fn alert_line(a: &Alert) -> String {
    format!(
        "ALERT {} [{:?} score {}] pid {} {} — {} (ATT&CK {})",
        a.rule_id,
        a.decision.verdict,
        a.decision.score,
        a.subject.pid,
        a.subject_image.as_deref().unwrap_or("?"),
        a.rule_name,
        a.signal.attack.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_behavior::{EventKind, EventSource, ProcessKey};

    fn start(pid: u32, parent: u32, image: &str, cl: &str, t: u64) -> Event {
        Event {
            time: t,
            process: ProcessKey { pid, start_time: t },
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent: ProcessKey {
                    pid: parent,
                    start_time: 1,
                },
                image: image.to_owned(),
                command_line: cl.to_owned(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: EventSource::Synthetic,
        }
    }

    fn fake(
        events: Vec<Event>,
        stats: EtwStats,
    ) -> impl FnOnce(&EtwConfig, &mut dyn FnMut(Event) -> bool, &AtomicBool) -> Result<EtwStats, EtwError>
    {
        move |cfg, sink, _stop| {
            assert_eq!(cfg.max_duration, Some(Duration::from_secs(5)));
            for e in events {
                if !sink(e) {
                    break;
                }
            }
            Ok(stats)
        }
    }

    #[test]
    fn alerts_and_events_flow_and_exit_codes() {
        let opts = BehaveOptions {
            rules_dir: None,
            for_secs: Some(5),
        };
        let events = vec![
            start(10, 1, r"C:\Office\WINWORD.EXE", "winword", 1),
            start(
                11,
                10,
                r"C:\Windows\System32\cmd.exe",
                "cmd /c echo av-sim",
                2,
            ),
        ];
        let mut lines = Vec::new();
        let stop = AtomicBool::new(false);
        let s = run_behave(
            &opts,
            DeviceMap::new(),
            fake(events, EtwStats::default()),
            &stop,
            true,
            &mut |r| {
                lines.push(serde_json::to_string(&r).unwrap());
            },
        )
        .unwrap();
        assert_eq!((s.alerts, s.suspicious, s.malicious), (1, 1, 0));
        assert_eq!(s.exit_code(), 1);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].starts_with(r#"{"record":"event""#), "{}", lines[0]);
        assert!(lines[2].starts_with(r#"{"record":"alert""#) && lines[2].contains("B-0001"));
    }

    #[test]
    fn lost_events_make_an_otherwise_clean_run_exit_3() {
        let opts = BehaveOptions {
            rules_dir: None,
            for_secs: Some(5),
        };
        let stats = EtwStats {
            queue_full: 2,
            ..EtwStats::default()
        };
        let stop = AtomicBool::new(false);
        let s = run_behave(
            &opts,
            DeviceMap::new(),
            fake(Vec::new(), stats),
            &stop,
            false,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(s.exit_code(), 3);
        let s = run_behave(
            &opts,
            DeviceMap::new(),
            fake(Vec::new(), EtwStats::default()),
            &stop,
            false,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(s.exit_code(), 0);
    }

    #[test]
    fn rules_dir_and_platform_sensor() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/behavior");
        assert_eq!(
            load_rules(Some(&repo)).unwrap().len(),
            load_rules(None).unwrap().len()
        );
        assert!(load_rules(Some(Path::new("/nonexistent-av-dir"))).is_err());
        #[cfg(not(windows))]
        {
            let stop = AtomicBool::new(false);
            let err = platform_sensor(&EtwConfig::default(), &mut |_| true, &stop).unwrap_err();
            assert!(err.to_string().contains("Windows only"));
        }
    }
}
