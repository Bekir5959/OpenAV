// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Frames → flow events → monitor observations → report records (WP C, used by `av-cli net
//! pcap` and by the live capture of `av-cli net watch --tls`).
//!
//! Records carry only derived facts: endpoints, SNI, ALPN, JA3/JA4, DNS names and addresses,
//! and list findings — never payload bytes.

use std::net::{IpAddr, SocketAddr};

use serde::Serialize;

use crate::dns::RData;
use crate::flow::{FlowEvent, FlowStats, FlowTracker};
use crate::monitor::{MonitorStats, NetFinding, NetMonitor, Observation, ProcessRef};

/// A TLS ClientHello fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsRecord {
    /// Client endpoint.
    pub client: SocketAddr,
    /// Server endpoint.
    pub server: SocketAddr,
    /// Attributed process, if known.
    pub process: Option<ProcessRef>,
    /// SNI.
    pub server_name: Option<String>,
    /// ALPN protocols (lossy UTF-8, at most 8).
    pub alpn: Vec<String>,
    /// JA3 MD5.
    pub ja3: String,
    /// JA3 string.
    pub ja3_string: String,
    /// JA4.
    pub ja4: String,
}

/// A DNS fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsRecord {
    /// Client (querier) endpoint.
    pub client: SocketAddr,
    /// Server endpoint.
    pub server: SocketAddr,
    /// Attributed process, if known.
    pub process: Option<ProcessRef>,
    /// A response (else a query).
    pub response: bool,
    /// Response code.
    pub rcode: u8,
    /// Question names.
    pub questions: Vec<String>,
    /// Answer owner names and CNAME targets (de-duplicated, in order).
    pub answer_names: Vec<String>,
    /// Answer addresses.
    pub answer_addrs: Vec<IpAddr>,
}

/// One output record.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum Record {
    /// A TLS ClientHello.
    Tls(TlsRecord),
    /// A DNS query or response.
    Dns(DnsRecord),
    /// A list hit.
    Finding(Box<NetFinding>),
}

/// Combined counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct AnalysisStats {
    /// Flow tracker counters.
    pub flows: FlowStats,
    /// Monitor counters.
    pub monitor: MonitorStats,
}

/// The pipeline.
#[derive(Debug)]
pub struct Analyzer {
    tracker: FlowTracker,
    monitor: NetMonitor,
}

impl Analyzer {
    /// A pipeline from a tracker and a monitor.
    #[must_use]
    pub fn new(tracker: FlowTracker, monitor: NetMonitor) -> Self {
        Self { tracker, monitor }
    }

    /// Drops the monitor state of an ended process.
    pub fn forget(&mut self, process: ProcessRef) {
        self.monitor.forget(process);
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> AnalysisStats {
        AnalysisStats {
            flows: self.tracker.stats(),
            monitor: self.monitor.stats(),
        }
    }

    /// Flows still waiting for bytes.
    #[must_use]
    pub fn open_flows(&self) -> usize {
        self.tracker.open_flows()
    }

    /// Processes one frame. `attribute(client, server)` names the process that owns the
    /// client endpoint, if the caller knows it.
    pub fn frame(
        &mut self,
        link: u32,
        data: &[u8],
        attribute: &mut dyn FnMut(SocketAddr, SocketAddr) -> Option<ProcessRef>,
        out: &mut Vec<Record>,
    ) {
        let mut events = Vec::new();
        self.flow_events(link, data, &mut events);
        for ev in events {
            let (client, server) = ev.endpoints();
            let process = attribute(client, server);
            self.event(ev, process, out);
        }
    }

    /// Decodes one frame into flow events only (for callers that attribute them later).
    pub fn flow_events(&mut self, link: u32, data: &[u8], events: &mut Vec<FlowEvent>) {
        self.tracker.frame(link, data, events);
    }

    /// Turns one flow event of `process` into records and findings.
    pub fn event(&mut self, ev: FlowEvent, process: Option<ProcessRef>, out: &mut Vec<Record>) {
        match ev {
            FlowEvent::TcpConnect { server, .. } => {
                self.observe(process, &Observation::Connect { remote: server }, out);
            }
            FlowEvent::TlsHello {
                client,
                server,
                hello,
                fingerprints,
            } => {
                let alpn = hello
                    .alpn
                    .iter()
                    .take(8)
                    .map(|a| {
                        String::from_utf8_lossy(a)
                            .chars()
                            .filter(|c| !c.is_control())
                            .collect()
                    })
                    .collect();
                out.push(Record::Tls(TlsRecord {
                    client,
                    server,
                    process,
                    server_name: hello.server_name.clone(),
                    alpn,
                    ja3: fingerprints.ja3.clone(),
                    ja3_string: fingerprints.ja3_string,
                    ja4: fingerprints.ja4.clone(),
                }));
                self.observe(
                    process,
                    &Observation::TlsHello {
                        server_name: hello.server_name.clone(),
                        ja3: fingerprints.ja3,
                        ja4: fingerprints.ja4,
                    },
                    out,
                );
            }
            ev @ FlowEvent::Dns { .. } => {
                let (client, server) = ev.endpoints();
                let FlowEvent::Dns { message, .. } = ev else {
                    return;
                };
                let mut answer_names: Vec<String> = Vec::new();
                let mut answer_addrs = Vec::new();
                for a in &message.answers {
                    let mut push = |n: &String| {
                        if !answer_names.contains(n) {
                            answer_names.push(n.clone());
                        }
                    };
                    push(&a.name);
                    match &a.data {
                        RData::A(v4) => answer_addrs.push(IpAddr::V4(*v4)),
                        RData::Aaaa(v6) => answer_addrs.push(IpAddr::V6(*v6)),
                        RData::Cname(c) => push(c),
                    }
                }
                let questions: Vec<String> =
                    message.questions.iter().map(|q| q.name.clone()).collect();
                out.push(Record::Dns(DnsRecord {
                    client,
                    server,
                    process,
                    response: message.response,
                    rcode: message.rcode,
                    questions: questions.clone(),
                    answer_names: answer_names.clone(),
                    answer_addrs: answer_addrs.clone(),
                }));
                if message.response {
                    self.observe(
                        process,
                        &Observation::DnsAnswer {
                            names: answer_names,
                            addrs: answer_addrs,
                        },
                        out,
                    );
                } else {
                    for name in questions {
                        self.observe(process, &Observation::DnsQuery { name }, out);
                    }
                }
            }
        }
    }

    /// Matches an observation from another sensor (ETW connect / DNS events) and records the
    /// findings.
    pub fn observe_external(
        &mut self,
        process: Option<ProcessRef>,
        obs: &Observation,
        out: &mut Vec<Record>,
    ) {
        self.observe(process, obs, out);
    }

    fn observe(&mut self, p: Option<ProcessRef>, obs: &Observation, out: &mut Vec<Record>) {
        for f in self.monitor.observe(p, obs) {
            out.push(Record::Finding(Box::new(f)));
        }
    }
}
