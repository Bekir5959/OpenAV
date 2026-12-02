// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The network monitor (WP B, D-403): matches attributed observations against the indicator
//! lists and keeps a bounded per-process `Network` decision.
//!
//! Each (process, indicator id) pair is reported once while it is in the process's window. State
//! is bounded: at most [`MonitorLimits::max_processes`] processes (the oldest is evicted,
//! counted) and a window of [`MonitorLimits::max_findings_per_process`] findings per process.
//! A new indicator is always reported: when the window is full its oldest finding leaves the
//! decision and the dedup memory (counted as suppressed), so no number of earlier hits can
//! silence a later one (audit A-4, D-287). Observations without a process (an offline capture,
//! traffic nobody could attribute) form one subject with the same window: it ages out like
//! any other, so it cannot be filled once and stay silent. Passive: the monitor only reports.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};

use av_core::{Decision, Policy, Signal, SignalSource, decide};
use serde::Serialize;

use crate::intel::{Indicator, IndicatorKind, IndicatorSet};

/// A process as the sensors identify it (PID + creation time; a reused PID is another process).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct ProcessRef {
    /// Process id.
    pub pid: u32,
    /// Creation time (100-ns ticks since 1601), 0 if unknown.
    pub start_time: u64,
}

/// One network fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "observation", rename_all = "snake_case")]
pub enum Observation {
    /// An outgoing connection attempt.
    Connect {
        /// Remote endpoint.
        remote: SocketAddr,
    },
    /// A DNS query.
    DnsQuery {
        /// Queried name.
        name: String,
    },
    /// A DNS answer: the owner and CNAME target names and the answer addresses.
    DnsAnswer {
        /// Names in the answer (owner names and CNAME targets).
        names: Vec<String>,
        /// A / AAAA addresses.
        addrs: Vec<IpAddr>,
    },
    /// A TLS ClientHello.
    TlsHello {
        /// Server name (SNI), if any.
        server_name: Option<String>,
        /// JA3 MD5.
        ja3: String,
        /// JA4 fingerprint.
        ja4: String,
    },
}

/// A list hit.
#[derive(Debug, Clone, Serialize)]
pub struct NetFinding {
    /// The process, if the observation was attributed.
    pub process: Option<ProcessRef>,
    /// What matched: `connect`, `dns_query`, `dns_answer`, `tls_sni`, `ja3` or `ja4`.
    pub matched: &'static str,
    /// The observed value that matched (address, name or fingerprint).
    pub value: String,
    /// The list entry.
    pub indicator: Indicator,
    /// The signal added to the process.
    pub signal: Signal,
    /// The process's `Network` decision after this finding.
    pub decision: Decision,
}

/// State bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorLimits {
    /// Processes with state.
    pub max_processes: usize,
    /// Findings in a process's window (decision and dedup memory; at least one).
    pub max_findings_per_process: usize,
}

impl Default for MonitorLimits {
    fn default() -> Self {
        Self {
            max_processes: 4096,
            max_findings_per_process: 64,
        }
    }
}

/// Counters (all saturating).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct MonitorStats {
    /// Observations processed.
    pub observations: u64,
    /// Findings reported.
    pub findings: u64,
    /// Earlier findings dropped from a process's full window to make room for a new one
    /// (they were reported; they no longer count in the decision and may be reported again).
    pub suppressed: u64,
    /// Process states evicted to stay within the limit (their dedup memory is lost).
    pub evicted_processes: u64,
}

#[derive(Debug, Default)]
struct ProcState {
    seen: HashSet<String>,
    /// The window's indicator ids, oldest first (parallel to `signals`).
    ids: VecDeque<String>,
    signals: Vec<Signal>,
}

/// The monitor.
#[derive(Debug)]
pub struct NetMonitor {
    set: IndicatorSet,
    limits: MonitorLimits,
    policy: Policy,
    procs: HashMap<Option<ProcessRef>, ProcState>,
    order: VecDeque<Option<ProcessRef>>,
    stats: MonitorStats,
}

impl NetMonitor {
    /// A monitor over `set`.
    #[must_use]
    pub fn new(set: IndicatorSet, limits: MonitorLimits) -> Self {
        Self {
            set,
            limits,
            policy: Policy::default(),
            procs: HashMap::new(),
            order: VecDeque::new(),
            stats: MonitorStats::default(),
        }
    }

    /// The indicator set.
    #[must_use]
    pub fn indicators(&self) -> &IndicatorSet {
        &self.set
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> MonitorStats {
        self.stats
    }

    /// Drops the state of an ended process.
    pub fn forget(&mut self, process: ProcessRef) {
        let key = Some(process);
        if self.procs.remove(&key).is_some() {
            self.order.retain(|k| *k != key);
        }
    }

    /// Matches one observation; returns the new findings.
    pub fn observe(&mut self, process: Option<ProcessRef>, obs: &Observation) -> Vec<NetFinding> {
        self.stats.observations = self.stats.observations.saturating_add(1);
        let mut hits: Vec<(&'static str, String, Indicator)> = Vec::new();
        let mut add = |what: &'static str, value: &str, found: Vec<&Indicator>| {
            for i in found {
                hits.push((what, value.to_owned(), i.clone()));
            }
        };
        match obs {
            Observation::Connect { remote } => {
                add(
                    "connect",
                    &remote.to_string(),
                    self.set.match_ip(remote.ip()),
                );
            }
            Observation::DnsQuery { name } => {
                add("dns_query", name, self.set.match_domain(name));
            }
            Observation::DnsAnswer { names, addrs } => {
                for n in names {
                    add("dns_answer", n, self.set.match_domain(n));
                }
                for a in addrs {
                    add("dns_answer", &a.to_string(), self.set.match_ip(*a));
                }
            }
            Observation::TlsHello {
                server_name,
                ja3,
                ja4,
            } => {
                if let Some(n) = server_name {
                    add("tls_sni", n, self.set.match_domain(n));
                }
                add(
                    "ja3",
                    ja3,
                    self.set.match_fingerprint(IndicatorKind::Ja3, ja3),
                );
                add(
                    "ja4",
                    ja4,
                    self.set.match_fingerprint(IndicatorKind::Ja4, ja4),
                );
            }
        }
        if hits.is_empty() {
            return Vec::new();
        }
        self.touch(process);
        let window = self.limits.max_findings_per_process.max(1);
        let mut out = Vec::new();
        for (matched, value, indicator) in hits {
            let Some(state) = self.procs.get_mut(&process) else {
                break;
            };
            if state.seen.contains(&indicator.id) {
                continue;
            }
            // A full window gives up its oldest finding; the new one is always reported.
            while state.signals.len() >= window {
                state.signals.remove(0);
                if let Some(old) = state.ids.pop_front() {
                    state.seen.remove(&old);
                }
                self.stats.suppressed = self.stats.suppressed.saturating_add(1);
            }
            state.seen.insert(indicator.id.clone());
            state.ids.push_back(indicator.id.clone());
            let signal = make_signal(matched, &value, &indicator);
            state.signals.push(signal.clone());
            let decision = decide(&state.signals, &self.policy);
            self.stats.findings = self.stats.findings.saturating_add(1);
            out.push(NetFinding {
                process,
                matched,
                value,
                indicator,
                signal,
                decision,
            });
        }
        out
    }

    /// Ensures state for `process`, evicting the oldest state when full.
    fn touch(&mut self, process: Option<ProcessRef>) {
        if self.procs.contains_key(&process) {
            return;
        }
        while self.procs.len() >= self.limits.max_processes.max(1) {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if self.procs.remove(&old).is_some() {
                self.stats.evicted_processes = self.stats.evicted_processes.saturating_add(1);
            }
        }
        self.procs.insert(process, ProcState::default());
        self.order.push_back(process);
    }
}

fn make_signal(matched: &str, value: &str, i: &Indicator) -> Signal {
    let attack = match (matched, i.kind) {
        ("dns_query" | "dns_answer", IndicatorKind::Domain | IndicatorKind::DomainSuffix) => {
            "T1071.004"
        }
        ("tls_sni", _) => "T1071.001",
        (_, IndicatorKind::Ja3 | IndicatorKind::Ja4) => "T1573",
        _ => "T1071",
    };
    let what = match matched {
        "connect" => "connection to",
        "dns_query" => "DNS query for",
        "dns_answer" => "DNS answer with",
        "tls_sni" => "TLS server name",
        "ja3" => "TLS client JA3",
        _ => "TLS client JA4",
    };
    Signal::suspicious(
        SignalSource::Network,
        60,
        u16::from(i.score),
        i.id.clone(),
        format!(
            "{what} {value} matches {} {} (list {})",
            i.kind.as_str(),
            i.value,
            i.list
        ),
    )
    .with_attack([attack])
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_core::Verdict;

    use super::*;

    fn monitor(limits: MonitorLimits) -> NetMonitor {
        let mut set = IndicatorSet::new();
        set.load_str(
            "t.txt",
            "cidr 192.0.2.0/24 NET-C2 60\n\
             domain c2.example NET-DOM 40\n\
             domain-suffix bad.example NET-ZONE 30\n\
             ja3 ada70206e40642a3e4461f35503241d5 NET-JA3 20\n\
             ja4 t13d1516h2_8daaf6152771_e5627efa2ab1 NET-JA4 25\n",
        )
        .unwrap();
        NetMonitor::new(set, limits)
    }

    const P: Option<ProcessRef> = Some(ProcessRef {
        pid: 42,
        start_time: 7,
    });

    fn connect(ip: &str) -> Observation {
        Observation::Connect {
            remote: SocketAddr::new(ip.parse().unwrap(), 443),
        }
    }

    #[test]
    fn every_kind_reaches_suspicious_at_most_and_is_reported_once() {
        let mut m = monitor(MonitorLimits::default());
        assert!(m.observe(P, &connect("203.0.113.1")).is_empty());
        let f = m.observe(P, &connect("192.0.2.9"));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].matched, "connect");
        assert_eq!(f[0].value, "192.0.2.9:443");
        assert_eq!(f[0].signal.source, SignalSource::Network);
        assert_eq!(f[0].signal.attack, ["T1071"]);
        assert_eq!(f[0].decision.verdict, Verdict::Suspicious);
        assert!(
            m.observe(P, &connect("192.0.2.10")).is_empty(),
            "same indicator"
        );
        let q = m.observe(
            P,
            &Observation::DnsQuery {
                name: "C2.example.".into(),
            },
        );
        assert_eq!(q[0].signal.attack, ["T1071.004"]);
        let t = m.observe(
            P,
            &Observation::TlsHello {
                server_name: Some("x.bad.example".into()),
                ja3: "ada70206e40642a3e4461f35503241d5".into(),
                ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1".into(),
            },
        );
        let got: Vec<&str> = t.iter().map(|f| f.matched).collect();
        assert_eq!(got, ["tls_sni", "ja3", "ja4"]);
        // Every indicator at once: the Network cap keeps it Suspicious (60), never Malicious.
        let last = t.last().unwrap();
        assert_eq!(
            (last.decision.verdict, last.decision.score),
            (Verdict::Suspicious, 60)
        );
        // Another process gets its own findings.
        let other = Some(ProcessRef {
            pid: 42,
            start_time: 8,
        });
        assert_eq!(m.observe(other, &connect("192.0.2.9")).len(), 1);
        assert_eq!(m.stats().findings, 6);
    }

    #[test]
    fn dns_answers_match_names_and_addresses() {
        let mut m = monitor(MonitorLimits::default());
        let f = m.observe(
            None,
            &Observation::DnsAnswer {
                names: vec!["www.good.example".into(), "edge.bad.example".into()],
                addrs: vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            },
        );
        let ids: Vec<&str> = f.iter().map(|f| f.indicator.id.as_str()).collect();
        assert_eq!(ids, ["NET-ZONE", "NET-C2"]);
        assert!(f.iter().all(|f| f.process.is_none()));
    }

    #[test]
    fn state_is_bounded_and_counted() {
        let mut m = monitor(MonitorLimits {
            max_processes: 2,
            max_findings_per_process: 1,
        });
        let p = |pid| Some(ProcessRef { pid, start_time: 1 });
        assert_eq!(m.observe(p(1), &connect("192.0.2.1")).len(), 1);
        // Second indicator for the same process: reported; the first leaves the window of one
        // and is counted (audit A-4, D-287: a full window never silences a new indicator).
        let q = Observation::DnsQuery {
            name: "c2.example".into(),
        };
        let second = m.observe(p(1), &q);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].indicator.id, "NET-DOM");
        assert_eq!(m.stats().suppressed, 1);
        m.observe(p(2), &q);
        m.observe(p(3), &q);
        assert_eq!(m.stats().evicted_processes, 1);
        // Process 1 was evicted: its dedup memory is gone, so it is reported again.
        assert_eq!(m.observe(p(1), &connect("192.0.2.1")).len(), 1);
        // forget() drops a process without counting an eviction.
        m.forget(ProcessRef {
            pid: 1,
            start_time: 1,
        });
        assert_eq!(m.stats().evicted_processes, 2);
        assert_eq!(m.observe(p(1), &connect("192.0.2.1")).len(), 1);
    }

    fn many_domains(n: usize) -> NetMonitor {
        let mut set = IndicatorSet::new();
        let text: String = (0..n)
            .map(|i| format!("domain h{i}.example NET-H{i} 10\n"))
            .collect();
        set.load_str("many.txt", &text).unwrap();
        NetMonitor::new(set, MonitorLimits::default())
    }

    fn query(i: usize) -> Observation {
        Observation::DnsQuery {
            name: format!("h{i}.example"),
        }
    }

    #[test]
    fn the_sixty_fifth_distinct_indicator_is_still_reported() {
        let mut m = many_domains(70);
        for i in 0..70 {
            let found = m.observe(P, &query(i));
            assert_eq!(found.len(), 1, "indicator {i}");
            assert_eq!(found[0].indicator.id, format!("NET-H{i}"));
        }
        assert_eq!(m.stats().findings, 70);
        assert_eq!(m.stats().suppressed, 6);
        // Inside the window a pair is still reported once.
        assert!(m.observe(P, &query(69)).is_empty());
        let state = &m.procs[&P];
        assert_eq!(
            (state.signals.len(), state.ids.len(), state.seen.len()),
            (64, 64, 64)
        );
    }

    #[test]
    fn the_unattributed_subject_never_goes_quiet() {
        let mut m = many_domains(70);
        for i in 0..70 {
            assert_eq!(m.observe(None, &query(i)).len(), 1, "indicator {i}");
        }
        // A recent indicator is reported once; one that left the window is a finding again.
        assert!(m.observe(None, &query(69)).is_empty());
        assert_eq!(m.observe(None, &query(0)).len(), 1);
        assert_eq!(m.procs[&None].signals.len(), 64);
        assert_eq!(m.stats().suppressed, 7);
    }
}
