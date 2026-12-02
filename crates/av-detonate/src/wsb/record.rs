// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The in-sandbox recorder's accumulator (D-423): behaviour events and alerts in, a bounded
//! [`WsbResult`] out.
//!
//! The tracked set is the started sample's process and every descendant (by reported parent or
//! real creator). File, registry and network events are kept for tracked processes only;
//! behaviour alerts are kept for every process except the recorder itself, marked `in_tree` when
//! the subject is tracked. Every list is capped at the result's limits and strings are cut with
//! [`fit`], with totals counted past the caps, so an honest result always passes the host's
//! parser. Platform-independent: the Windows sensor and launcher live in `av-cli wsb-record`.

use std::collections::HashSet;

use av_behavior::{Alert, Event, EventKind};
use av_core::Verdict;

use crate::report::is_attack_id;
use crate::wsb::job::Job;
use crate::wsb::result::{
    AlertRecord, AlertVerdict, FileOp, FileRecord, MAX_ALERT_ATTACK, MAX_ALERT_SCORE, MAX_ALERTS,
    MAX_COMMAND_LINE, MAX_FILES, MAX_NETWORK, MAX_PATH_TEXT, MAX_PROCESSES, MAX_REGISTRY,
    MAX_SHORT_TEXT, NetworkOp, NetworkRecord, ProcessRecord, RegistryOp, RegistryRecord,
    SensorRecord, WsbResult, fit, is_rule_id,
};

/// Process starts remembered while the sample's pid is not known yet.
const PENDING_STARTS: usize = 64;

/// Accumulates one run.
#[derive(Debug)]
pub struct Recorder {
    result: WsbResult,
    recorder_pid: u32,
    tracked: HashSet<u32>,
    /// Untracked process starts seen before the sample's pid was known (bounded).
    pending: Vec<Event>,
}

fn push_capped<T>(list: &mut Vec<T>, total: &mut u64, cap: usize, item: impl FnOnce() -> T) {
    *total = total.saturating_add(1);
    if list.len() < cap {
        list.push(item());
    }
}

fn file(r: &mut WsbResult, op: FileOp, pid: u32, path: &str, to: Option<&str>) {
    push_capped(&mut r.files, &mut r.files_total, MAX_FILES, || FileRecord {
        op,
        pid,
        path: fit(path, MAX_PATH_TEXT),
        to: to.map(|t| fit(t, MAX_PATH_TEXT)),
    });
}

fn registry(r: &mut WsbResult, op: RegistryOp, pid: u32, key: &str, value: Option<&str>) {
    push_capped(&mut r.registry, &mut r.registry_total, MAX_REGISTRY, || {
        RegistryRecord {
            op,
            pid,
            key: fit(key, MAX_PATH_TEXT),
            value: value.map(|v| fit(v, MAX_SHORT_TEXT)),
        }
    });
}

impl Recorder {
    /// A recorder for `job`; `recorder_pid` is the recorder's own process (its alerts are
    /// ignored).
    #[must_use]
    pub fn new(job: &Job, recorder_pid: u32) -> Self {
        Self {
            result: WsbResult::empty(&job.sha256, job.run_secs),
            recorder_pid,
            tracked: HashSet::new(),
            pending: Vec::new(),
        }
    }

    /// The sample was started as process `pid`.
    pub fn sample_started(&mut self, pid: u32) {
        self.result.started = true;
        self.result.start_error = None;
        self.result.sample_pid = Some(pid);
        self.tracked.insert(pid);
        for e in std::mem::take(&mut self.pending) {
            self.observe(&e);
        }
    }

    /// The sample could not be started.
    pub fn sample_failed(&mut self, error: &str) {
        if !self.result.started {
            self.result.start_error = Some(fit(error, MAX_SHORT_TEXT));
        }
    }

    /// Whether `pid` belongs to the sample's tree.
    #[must_use]
    pub fn is_tracked(&self, pid: u32) -> bool {
        self.tracked.contains(&pid)
    }

    /// One normalized event.
    pub fn observe(&mut self, e: &Event) {
        let pid = e.process.pid;
        let r = &mut self.result;
        match &e.kind {
            EventKind::ProcessStart {
                parent,
                image,
                command_line,
                creator,
                ..
            } => {
                let is_sample = r.sample_pid == Some(pid);
                let child = self.tracked.contains(&parent.pid)
                    || creator.is_some_and(|c| self.tracked.contains(&c.pid));
                if is_sample || child {
                    self.tracked.insert(pid);
                    push_capped(
                        &mut r.processes,
                        &mut r.processes_total,
                        MAX_PROCESSES,
                        || ProcessRecord {
                            pid,
                            parent_pid: parent.pid,
                            image: fit(image, MAX_PATH_TEXT),
                            command_line: fit(command_line, MAX_COMMAND_LINE),
                            exit_code: None,
                        },
                    );
                } else {
                    // A reused pid that is no longer the tracked process.
                    self.tracked.remove(&pid);
                    if r.sample_pid.is_none() && pid != self.recorder_pid {
                        if self.pending.len() >= PENDING_STARTS {
                            self.pending.remove(0);
                        }
                        self.pending.push(e.clone());
                    }
                }
            }
            _ if !self.tracked.contains(&pid) => {}
            EventKind::ProcessStop { exit_code } => {
                if let Some(p) = r.processes.iter_mut().rev().find(|p| p.pid == pid) {
                    p.exit_code = *exit_code;
                }
            }
            EventKind::ImageLoad { .. } | EventKind::Lost { .. } => {}
            EventKind::FileCreate { path } => file(r, FileOp::Create, pid, path, None),
            EventKind::FileWrite { path } => file(r, FileOp::Write, pid, path, None),
            EventKind::FileDelete { path } => file(r, FileOp::Delete, pid, path, None),
            EventKind::FileRename { from, to } => {
                file(r, FileOp::Rename, pid, from, Some(to));
            }
            EventKind::RegistryCreateKey { key } => {
                registry(r, RegistryOp::CreateKey, pid, key, None);
            }
            EventKind::RegistrySetValue { key, value, .. } => {
                registry(r, RegistryOp::SetValue, pid, key, Some(value));
            }
            EventKind::RegistryDelete { key, value } => {
                registry(r, RegistryOp::Delete, pid, key, value.as_deref());
            }
            EventKind::NetworkConnect { remote, .. } => {
                push_capped(&mut r.network, &mut r.network_total, MAX_NETWORK, || {
                    NetworkRecord {
                        op: NetworkOp::Connect,
                        pid,
                        remote: Some(remote.to_string()),
                        name: None,
                    }
                });
            }
            EventKind::DnsQuery { name } => {
                push_capped(&mut r.network, &mut r.network_total, MAX_NETWORK, || {
                    NetworkRecord {
                        op: NetworkOp::Dns,
                        pid,
                        remote: None,
                        name: Some(fit(name, MAX_SHORT_TEXT)),
                    }
                });
            }
        }
        if let EventKind::Lost { count, .. } = &e.kind {
            r.sensor.lost = r.sensor.lost.saturating_add((*count).max(1));
        }
    }

    /// One behaviour alert (the recorder's own are ignored).
    pub fn alert(&mut self, a: &Alert) {
        let pid = a.subject.pid;
        if pid == self.recorder_pid {
            return;
        }
        let in_tree = self.tracked.contains(&pid);
        let r = &mut self.result;
        push_capped(&mut r.alerts, &mut r.alerts_total, MAX_ALERTS, || {
            let rule_id = if is_rule_id(&a.rule_id) {
                a.rule_id.clone()
            } else {
                "INVALID-RULE-ID".to_string()
            };
            AlertRecord {
                rule_id,
                rule_name: fit(&a.rule_name, MAX_SHORT_TEXT),
                pid,
                image: a.subject_image.as_deref().map(|i| fit(i, MAX_PATH_TEXT)),
                in_tree,
                score: u16::try_from(a.signal.score.clamp(0, i32::from(MAX_ALERT_SCORE)))
                    .unwrap_or(0),
                verdict: match a.decision.verdict {
                    Verdict::Clean => AlertVerdict::Clean,
                    Verdict::Suspicious => AlertVerdict::Suspicious,
                    Verdict::Malicious => AlertVerdict::Malicious,
                },
                attack: a
                    .signal
                    .attack
                    .iter()
                    .filter(|t| is_attack_id(t))
                    .take(MAX_ALERT_ATTACK)
                    .cloned()
                    .collect(),
            }
        });
    }

    /// The sensor ended: events consumed, events lost, whether the view is incomplete, and an
    /// error if it failed.
    pub fn sensor_done(&mut self, events: u64, lost: u64, incomplete: bool, error: Option<&str>) {
        let s = &mut self.result.sensor;
        *s = SensorRecord {
            events,
            lost: s.lost.saturating_add(lost),
            incomplete: s.incomplete || incomplete,
        };
        if let Some(e) = error {
            self.result.sensor_error = Some(fit(e, MAX_SHORT_TEXT));
        }
    }

    /// The finished result. A sample that was never started and has no recorded reason gets
    /// one, so the result is always consistent.
    #[must_use]
    pub fn finish(mut self) -> WsbResult {
        if !self.result.started && self.result.start_error.is_none() {
            self.result.start_error = Some("the sample was not started".to_string());
        }
        self.result
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use av_behavior::{EventSource, ProcessKey, Transport};
    use av_core::{Decision, Signal, SignalSource};

    use super::*;
    use crate::wsb::result::parse_result;

    const H: &str = "ab00000000000000000000000000000000000000000000000000000000000001";

    fn job() -> Job {
        Job::new("exe", H, 60).unwrap()
    }

    fn key(pid: u32) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: u64::from(pid),
        }
    }

    fn ev(pid: u32, kind: EventKind) -> Event {
        Event {
            time: 1,
            process: key(pid),
            thread_id: None,
            kind,
            source: EventSource::Synthetic,
        }
    }

    fn start(pid: u32, parent: u32, image: &str) -> Event {
        ev(
            pid,
            EventKind::ProcessStart {
                parent: key(parent),
                image: image.into(),
                command_line: format!("{image} --x"),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
        )
    }

    fn alert(pid: u32, rule: &str, score: u16) -> Alert {
        Alert {
            rule_id: rule.into(),
            rule_name: "rule".into(),
            time: 1,
            subject: key(pid),
            subject_image: Some("x.exe".into()),
            subject_incomplete: false,
            matched: vec![],
            matched_truncated: false,
            signal: Signal::suspicious(SignalSource::Behavior, 80, score, rule, "r")
                .with_attack(["T1547.001".to_string(), "bogus".to_string()]),
            score_reduced: None,
            decision: Decision {
                verdict: Verdict::Suspicious,
                score: 40,
                reasons: vec![],
            },
        }
    }

    fn roundtrip(r: &WsbResult) -> WsbResult {
        parse_result(serde_json::to_string(r).unwrap().as_bytes(), 1 << 24).unwrap()
    }

    #[test]
    fn tree_events_and_alerts() {
        let mut rec = Recorder::new(&job(), 10);
        rec.observe(&start(500, 4, "noise.exe"));
        rec.sample_started(100);
        rec.observe(&start(100, 10, r"C:\OpenAV\run\sample.exe"));
        rec.observe(&start(101, 100, "child.exe"));
        rec.observe(&start(102, 101, "grandchild.exe"));
        rec.observe(&start(103, 500, "unrelated.exe"));
        rec.observe(&ev(
            101,
            EventKind::FileWrite {
                path: "C:\\a".into(),
            },
        ));
        rec.observe(&ev(
            102,
            EventKind::FileRename {
                from: "C:\\a".into(),
                to: "C:\\a.locked".into(),
            },
        ));
        rec.observe(&ev(
            500,
            EventKind::FileDelete {
                path: "C:\\b".into(),
            },
        ));
        rec.observe(&ev(
            101,
            EventKind::RegistrySetValue {
                key: "HKCU\\Run".into(),
                value: "x".into(),
                data_preview: None,
            },
        ));
        let remote: SocketAddr = "192.0.2.1:443".parse().unwrap();
        rec.observe(&ev(
            102,
            EventKind::NetworkConnect {
                transport: Transport::Tcp,
                local: "10.0.0.2:5000".parse().unwrap(),
                remote,
            },
        ));
        rec.observe(&ev(
            102,
            EventKind::DnsQuery {
                name: "example.invalid".into(),
            },
        ));
        rec.observe(&ev(101, EventKind::ProcessStop { exit_code: Some(7) }));
        rec.alert(&alert(102, "B-0003", 30));
        rec.alert(&alert(500, "B-0004", 30));
        rec.alert(&alert(10, "B-0005", 30));
        rec.sensor_done(99, 0, false, None);
        let r = rec.finish();
        assert!(r.started && r.sample_pid == Some(100) && r.start_error.is_none());
        let pids: Vec<u32> = r.processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, [100, 101, 102]);
        assert_eq!(r.processes[1].exit_code, Some(7));
        assert_eq!(r.files.len(), 2);
        assert_eq!(r.files[1].to.as_deref(), Some("C:\\a.locked"));
        assert_eq!(r.registry[0].value.as_deref(), Some("x"));
        assert_eq!(r.network[0].remote.as_deref(), Some("192.0.2.1:443"));
        assert_eq!(r.network[1].name.as_deref(), Some("example.invalid"));
        assert_eq!(r.alerts.len(), 2, "the recorder's own alert is dropped");
        assert!(r.alerts[0].in_tree && !r.alerts[1].in_tree);
        assert_eq!(r.alerts[0].attack, ["T1547.001"]);
        assert_eq!(r.sensor.events, 99);
        assert_eq!(roundtrip(&r), r);
    }

    #[test]
    fn sample_start_seen_before_the_pid_is_known() {
        let mut rec = Recorder::new(&job(), 10);
        rec.observe(&start(100, 10, "sample.exe"));
        rec.sample_started(100);
        rec.observe(&start(101, 100, "child.exe"));
        let r = rec.finish();
        assert_eq!(r.processes.len(), 2);
    }

    #[test]
    fn caps_count_totals_and_cut_strings() {
        let mut rec = Recorder::new(&job(), 10);
        rec.sample_started(100);
        rec.observe(&start(100, 10, &"i".repeat(5000)));
        for i in 0..(MAX_FILES + 10) {
            rec.observe(&ev(
                100,
                EventKind::FileCreate {
                    path: format!("C:\\{i}{}", "é".repeat(400)),
                },
            ));
        }
        for _ in 0..(MAX_ALERTS + 3) {
            rec.alert(&alert(100, "B-0001", 5000));
        }
        rec.observe(&ev(
            100,
            EventKind::Lost {
                count: 0,
                reason: "x".into(),
            },
        ));
        rec.sensor_done(1, 2, false, Some("stopped"));
        let r = rec.finish();
        assert_eq!(r.files.len(), MAX_FILES);
        assert_eq!(r.files_total, (MAX_FILES + 10) as u64);
        assert_eq!(r.alerts.len(), MAX_ALERTS);
        assert_eq!(r.alerts[0].score, MAX_ALERT_SCORE);
        assert!(r.files.iter().all(|f| f.path.len() <= MAX_PATH_TEXT));
        assert!(r.processes[0].image.len() <= MAX_PATH_TEXT);
        assert_eq!(r.sensor.lost, 3);
        assert!(r.incomplete());
        assert_eq!(roundtrip(&r), r);
    }

    #[test]
    fn not_started_is_always_explained() {
        let r = Recorder::new(&job(), 10).finish();
        assert!(!r.started && r.start_error.is_some());
        assert_eq!(roundtrip(&r), r);
        let mut rec = Recorder::new(&job(), 10);
        rec.sample_failed("access denied");
        let r = rec.finish();
        assert_eq!(r.start_error.as_deref(), Some("access denied"));
        assert_eq!(roundtrip(&r), r);
    }
}
