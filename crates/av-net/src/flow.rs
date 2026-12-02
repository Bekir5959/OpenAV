// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Flow tracking over decoded packets (WP C): TLS ClientHellos from the first bytes of every TCP
//! flow (any port) and DNS messages over UDP port 53.
//!
//! TCP: only the client-to-server direction that starts a flow is reassembled, and only until a
//! ClientHello is complete or the flow is known not to carry one. Segments are placed by
//! sequence number (wrapping arithmetic); overlaps and retransmissions are trimmed, segments
//! ahead of the next expected byte wait in a bounded list, clipped to the window. Per flow at
//! most [`FlowLimits::max_flow_bytes`] are held, reassembled and waiting bytes together (audit
//! A-5, D-288; [`FlowTracker::buffered_bytes`]); at most [`FlowLimits::max_flows`] flows have
//! state (the oldest is evicted, counted). A finished flow keeps a small tombstone so that its
//! later segments are not mistaken for the start of a new flow. No payload is kept after a flow
//! is decided.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use serde::Serialize;

use crate::dns::{DnsMessage, parse_message};
use crate::fingerprint::{Fingerprints, fingerprints};
use crate::packet::{Decoded, Packet, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, Transport, decode};
use crate::tls::{ClientHello, TlsError, looks_like_tls, parse_client_hello};

/// Bounds of the tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowLimits {
    /// Flows with state (open or tombstoned).
    pub max_flows: usize,
    /// Bytes held per flow while waiting for a ClientHello (reassembled plus out of order).
    pub max_flow_bytes: usize,
    /// Out-of-order segments held per flow.
    pub max_pending_segments: usize,
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            max_flows: 4096,
            // A 16 KiB handshake plus record headers.
            max_flow_bytes: 20 * 1024,
            max_pending_segments: 16,
        }
    }
}

/// Counters (saturating).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FlowStats {
    /// Frames handed to the tracker.
    pub frames: u64,
    /// Frames that were not IP/TCP/UDP.
    pub unsupported: u64,
    /// Malformed frames.
    pub malformed: u64,
    /// IP fragments skipped (not reassembled).
    pub fragments_skipped: u64,
    /// TCP flows seen.
    pub tcp_flows: u64,
    /// ClientHellos found.
    pub tls_hellos: u64,
    /// Flows whose first bytes were not TLS.
    pub not_tls: u64,
    /// Flows with a malformed or over-long ClientHello.
    pub tls_malformed: u64,
    /// Flows given up because the buffer or pending-segment limit was reached.
    pub tls_gave_up: u64,
    /// Flows evicted to stay within the flow limit.
    pub flows_evicted: u64,
    /// DNS messages parsed.
    pub dns_messages: u64,
    /// UDP port 53 payloads that did not parse.
    pub dns_malformed: u64,
}

/// Something the tracker found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum FlowEvent {
    /// A new TCP flow (its first SYN or, when the handshake was not captured, its first data;
    /// data from a lower port to an ephemeral one is taken as the server's and waits for the
    /// client's, so a mid-stream capture names the server by its service port).
    TcpConnect {
        /// Client endpoint.
        client: SocketAddr,
        /// Server endpoint.
        server: SocketAddr,
    },
    /// A complete ClientHello at the start of a TCP flow.
    TlsHello {
        /// Client endpoint.
        client: SocketAddr,
        /// Server endpoint.
        server: SocketAddr,
        /// The parsed hello (boxed: it is much larger than a DNS event).
        hello: Box<ClientHello>,
        /// JA3 / JA4.
        fingerprints: Fingerprints,
    },
    /// A DNS message over UDP port 53.
    Dns {
        /// Sender.
        src: SocketAddr,
        /// Receiver.
        dst: SocketAddr,
        /// The message.
        message: DnsMessage,
    },
}

impl FlowEvent {
    /// `(client, server)`: for DNS the querier is the client (the receiver of a response).
    #[must_use]
    pub fn endpoints(&self) -> (SocketAddr, SocketAddr) {
        match self {
            Self::TcpConnect { client, server } | Self::TlsHello { client, server, .. } => {
                (*client, *server)
            }
            Self::Dns { src, dst, message } => {
                if message.response {
                    (*dst, *src)
                } else {
                    (*src, *dst)
                }
            }
        }
    }
}

/// Lowest port of the ephemeral ranges in use (Linux 32768–60999, Windows 49152–65535).
const EPHEMERAL_PORTS: u16 = 32_768;

#[derive(Debug)]
enum State {
    Open {
        /// Sequence number of the next expected byte; `None` until the first payload.
        next: Option<u32>,
        buf: Vec<u8>,
        pending: Vec<(u32, Vec<u8>)>,
    },
    Done,
}

/// The tracker.
#[derive(Debug, Default)]
pub struct FlowTracker {
    limits: FlowLimits,
    flows: HashMap<(SocketAddr, SocketAddr), State>,
    order: VecDeque<(SocketAddr, SocketAddr)>,
    stats: FlowStats,
}

impl FlowTracker {
    /// A tracker with `limits`.
    #[must_use]
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> FlowStats {
        self.stats
    }

    /// Flows with state.
    #[must_use]
    pub fn flows(&self) -> usize {
        self.flows.len()
    }

    /// Decodes and processes one captured frame.
    pub fn frame(&mut self, link: u32, data: &[u8], out: &mut Vec<FlowEvent>) {
        self.stats.frames = self.stats.frames.saturating_add(1);
        match decode(link, data) {
            Decoded::Packet(p) => self.packet(&p, out),
            Decoded::Fragment => {
                self.stats.fragments_skipped = self.stats.fragments_skipped.saturating_add(1);
            }
            Decoded::Unsupported => {
                self.stats.unsupported = self.stats.unsupported.saturating_add(1)
            }
            Decoded::Malformed(_) => self.stats.malformed = self.stats.malformed.saturating_add(1),
        }
    }

    /// Processes one decoded packet.
    pub fn packet(&mut self, p: &Packet<'_>, out: &mut Vec<FlowEvent>) {
        match p.transport {
            Transport::Udp {
                sport,
                dport,
                payload,
            } => {
                if sport == 53 || dport == 53 {
                    match parse_message(payload) {
                        Ok(message) => {
                            self.stats.dns_messages = self.stats.dns_messages.saturating_add(1);
                            out.push(FlowEvent::Dns {
                                src: SocketAddr::new(p.src, sport),
                                dst: SocketAddr::new(p.dst, dport),
                                message,
                            });
                        }
                        Err(_) => {
                            self.stats.dns_malformed = self.stats.dns_malformed.saturating_add(1);
                        }
                    }
                }
            }
            Transport::Tcp {
                sport,
                dport,
                seq,
                flags,
                payload,
            } => {
                let key = (SocketAddr::new(p.src, sport), SocketAddr::new(p.dst, dport));
                self.tcp(key, seq, flags, payload, out);
            }
        }
    }

    fn tcp(
        &mut self,
        key: (SocketAddr, SocketAddr),
        seq: u32,
        flags: u8,
        payload: &[u8],
        out: &mut Vec<FlowEvent>,
    ) {
        let reverse = (key.1, key.0);
        let syn_only = flags & TCP_SYN != 0 && flags & TCP_ACK == 0;
        if syn_only && matches!(self.flows.get(&key), Some(State::Done)) {
            // A new connection on the same four-tuple (the client reused its port): track it
            // from the start again instead of ignoring it as part of the finished flow.
            self.flows.remove(&key);
            self.order.retain(|k| *k != key);
        }
        if !self.flows.contains_key(&key) {
            // The server's direction of a tracked flow, a SYN-ACK, or a pure ACK/FIN/RST of an
            // unknown flow: not the start of a client flow.
            if self.flows.contains_key(&reverse) || !(syn_only || !payload.is_empty()) {
                return;
            }
            // Data without a captured handshake sent from a lower port to an ephemeral one is
            // taken as the server's, so it does not start a flow the wrong way round (audit
            // B-14). The client's next segment starts it.
            if !syn_only && key.0.port() < key.1.port() && key.1.port() >= EPHEMERAL_PORTS {
                return;
            }
            self.insert(key);
            out.push(FlowEvent::TcpConnect {
                client: key.0,
                server: key.1,
            });
        }
        let limits = self.limits;
        let Some(state) = self.flows.get_mut(&key) else {
            return;
        };
        let State::Open { next, buf, pending } = state else {
            return;
        };
        if flags & TCP_SYN != 0 {
            *next = Some(seq.wrapping_add(1));
        }
        if !payload.is_empty() {
            let expected = *next.get_or_insert(seq);
            if !place(seq, payload, expected, buf, next, pending, limits) {
                self.stats.tls_gave_up = self.stats.tls_gave_up.saturating_add(1);
                *state = State::Done;
                return;
            }
        }
        let decided = if buf.is_empty() {
            None
        } else if !looks_like_tls(buf) {
            self.stats.not_tls = self.stats.not_tls.saturating_add(1);
            Some(())
        } else {
            match parse_client_hello(buf) {
                Ok(hello) => {
                    self.stats.tls_hellos = self.stats.tls_hellos.saturating_add(1);
                    let fingerprints = fingerprints(&hello);
                    out.push(FlowEvent::TlsHello {
                        client: key.0,
                        server: key.1,
                        hello: Box::new(hello),
                        fingerprints,
                    });
                    Some(())
                }
                Err(TlsError::Incomplete) => {
                    if buf.len() >= limits.max_flow_bytes {
                        self.stats.tls_gave_up = self.stats.tls_gave_up.saturating_add(1);
                        Some(())
                    } else {
                        None
                    }
                }
                Err(TlsError::NotTls) => {
                    self.stats.not_tls = self.stats.not_tls.saturating_add(1);
                    Some(())
                }
                Err(TlsError::Malformed(_)) => {
                    self.stats.tls_malformed = self.stats.tls_malformed.saturating_add(1);
                    Some(())
                }
            }
        };
        if decided.is_some() {
            *state = State::Done;
        } else if flags & (TCP_FIN | TCP_RST) != 0 {
            // Ended before a decision: nothing more will come.
            self.flows.remove(&key);
            self.order.retain(|k| *k != key);
        }
    }

    fn insert(&mut self, key: (SocketAddr, SocketAddr)) {
        while self.flows.len() >= self.limits.max_flows.max(1) {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(State::Open { .. }) = self.flows.remove(&old) {
                self.stats.flows_evicted = self.stats.flows_evicted.saturating_add(1);
            }
        }
        self.stats.tcp_flows = self.stats.tcp_flows.saturating_add(1);
        self.flows.insert(
            key,
            State::Open {
                next: None,
                buf: Vec::new(),
                pending: Vec::new(),
            },
        );
        self.order.push_back(key);
    }

    /// Payload bytes held right now, reassembled and out of order, over all flows: never more
    /// than `max_flows * max_flow_bytes` between frames.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.flows
            .values()
            .map(|s| match s {
                State::Open { buf, pending, .. } => pending
                    .iter()
                    .fold(buf.len(), |n, (_, d)| n.saturating_add(d.len())),
                State::Done => 0,
            })
            .fold(0usize, usize::saturating_add)
    }

    /// Flows still waiting for more bytes (an analysis that ends now is incomplete for them).
    #[must_use]
    pub fn open_flows(&self) -> usize {
        self.flows
            .values()
            .filter(|s| matches!(s, State::Open { buf, .. } if !buf.is_empty()))
            .count()
    }
}

/// Places a segment; returns `false` when a limit forces the flow to be given up.
fn place(
    seq: u32,
    payload: &[u8],
    expected: u32,
    buf: &mut Vec<u8>,
    next: &mut Option<u32>,
    pending: &mut Vec<(u32, Vec<u8>)>,
    limits: FlowLimits,
) -> bool {
    // Signed distance of the segment start from the next expected byte.
    let ahead = i64::from(seq.wrapping_sub(expected).cast_signed());
    let held = |pending: &[(u32, Vec<u8>)]| {
        pending
            .iter()
            .fold(0usize, |n, (_, d)| n.saturating_add(d.len()))
    };
    if ahead > 0 {
        let ahead = usize::try_from(ahead).unwrap_or(usize::MAX);
        // What the flow may still take; bytes past it can never be used.
        let room = limits.max_flow_bytes.saturating_sub(buf.len());
        let keep = payload.len().min(room.saturating_sub(ahead));
        if pending.len() >= limits.max_pending_segments
            || ahead >= room
            || held(pending).saturating_add(keep) > room
        {
            return false;
        }
        pending.push((seq, payload.get(..keep).unwrap_or(payload).to_vec()));
        return true;
    }
    append(seq, payload, buf, next);
    // Drain segments that became contiguous.
    loop {
        let Some(at) = *next else {
            return true;
        };
        let Some(i) = pending
            .iter()
            .position(|(s, _)| s.wrapping_sub(at).cast_signed() <= 0)
        else {
            // What still waits must fit next to what was reassembled (a flow that is over
            // the limit with nothing waiting is decided by the caller).
            return pending.is_empty()
                || buf.len().saturating_add(held(pending)) <= limits.max_flow_bytes;
        };
        let (s, data) = pending.swap_remove(i);
        append(s, &data, buf, next);
        if buf.len() > limits.max_flow_bytes {
            return true;
        }
    }
}

/// Appends the part of a segment that is new (at or after `next`).
fn append(seq: u32, payload: &[u8], buf: &mut Vec<u8>, next: &mut Option<u32>) {
    let Some(at) = *next else {
        return;
    };
    let behind = at.wrapping_sub(seq);
    let skip = usize::try_from(behind).unwrap_or(usize::MAX);
    if let Some(new) = payload.get(skip..)
        && !new.is_empty()
    {
        buf.extend_from_slice(new);
        let n = u32::try_from(new.len()).unwrap_or(u32::MAX);
        *next = Some(at.wrapping_add(n));
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_testkit::net::{HelloBuilder, dns_query, ipv4, ipv4_tcp, sni, udp_datagram};

    use super::*;
    use crate::tls::EXT_SERVER_NAME;

    const C: [u8; 4] = [10, 0, 0, 5];
    const S: [u8; 4] = [192, 0, 2, 80];

    fn hello() -> Vec<u8> {
        HelloBuilder {
            version: 0x0303,
            ciphers: vec![0x1301, 0x1302],
            extensions: vec![(EXT_SERVER_NAME, sni("c2.example"))],
        }
        .records(16_384)
    }

    fn seg(seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        ipv4_tcp(C, S, 49_000, 8443, seq, flags, data)
    }

    fn run(t: &mut FlowTracker, frames: &[Vec<u8>]) -> Vec<FlowEvent> {
        let mut out = Vec::new();
        for f in frames {
            t.frame(228, f, &mut out);
        }
        out
    }

    #[test]
    fn hello_split_reordered_and_retransmitted() {
        let h = hello();
        let (a, b) = h.split_at(30);
        let isn = 0xffff_fff0u32; // wraps inside the flow
        let frames = vec![
            seg(isn, TCP_SYN, &[]),
            ipv4_tcp(S, C, 8443, 49_000, 5, TCP_SYN | TCP_ACK, &[]),
            seg(isn.wrapping_add(1 + 30), TCP_ACK, b), // second half first
            seg(isn.wrapping_add(1), TCP_ACK, &a[..10]),
            seg(isn.wrapping_add(1), TCP_ACK, a), // retransmission overlapping the first 10
        ];
        let mut t = FlowTracker::new(FlowLimits::default());
        let ev = run(&mut t, &frames);
        assert_eq!(ev.len(), 2);
        assert!(matches!(ev[0], FlowEvent::TcpConnect { .. }));
        let FlowEvent::TlsHello {
            client,
            server,
            hello,
            ..
        } = &ev[1]
        else {
            panic!()
        };
        assert_eq!(client.to_string(), "10.0.0.5:49000");
        assert_eq!(server.to_string(), "192.0.2.80:8443");
        assert_eq!(hello.server_name.as_deref(), Some("c2.example"));
        assert_eq!(t.stats().tls_hellos, 1);
        // Later data of the decided flow produces nothing and keeps no buffer.
        assert!(
            run(
                &mut t,
                &[seg(isn.wrapping_add(1 + h.len() as u32), TCP_ACK, &h)]
            )
            .is_empty()
        );
        assert_eq!(t.open_flows(), 0);
    }

    #[test]
    fn non_tls_and_mid_stream_flows_are_decided_quickly() {
        let mut t = FlowTracker::new(FlowLimits::default());
        let ev = run(&mut t, &[seg(1, TCP_ACK, b"GET / HTTP/1.1\r\n")]);
        assert!(matches!(ev.as_slice(), [FlowEvent::TcpConnect { .. }]));
        // A SYN-ACK or a bare ACK of an unknown flow does not start a flow.
        let ev = run(
            &mut t,
            &[
                ipv4_tcp(S, C, 443, 40_000, 9, TCP_SYN | TCP_ACK, &[]),
                ipv4_tcp(S, C, 443, 40_001, 9, TCP_ACK, &[]),
            ],
        );
        assert!(ev.is_empty());
        assert_eq!(t.stats().not_tls, 1);
        assert_eq!(t.open_flows(), 0);
    }

    #[test]
    fn limits_give_up_and_evict() {
        let limits = FlowLimits {
            max_flows: 2,
            max_flow_bytes: 64,
            max_pending_segments: 1,
        };
        let mut t = FlowTracker::new(limits);
        // A ClientHello larger than the per-flow buffer.
        let big = HelloBuilder {
            version: 0x0303,
            ciphers: vec![0x1301; 100],
            extensions: vec![],
        }
        .records(16_384);
        // Its first 70 bytes: still incomplete, but past the 64-byte buffer limit.
        run(&mut t, &[seg(1, TCP_ACK, &big[..70])]);
        assert_eq!(t.stats().tls_gave_up, 1);
        assert_eq!(t.stats().tls_hellos, 0);
        // Too many pending segments.
        let mk = |sport: u16, seq: u32, d: &[u8]| ipv4_tcp(C, S, sport, 443, seq, TCP_ACK, d);
        let h = hello();
        run(
            &mut t,
            &[
                mk(2, 100, &h[..5]),
                mk(2, 120, &h[5..6]),
                mk(2, 130, &h[6..7]),
            ],
        );
        assert_eq!(t.stats().tls_gave_up, 2);
        // Eviction of open flows.
        run(
            &mut t,
            &[mk(3, 1, &h[..5]), mk(4, 1, &h[..5]), mk(5, 1, &h[..5])],
        );
        assert!(t.stats().flows_evicted >= 1);
        assert!(t.flows() <= 2);
    }

    /// Audit A-5 (D-288): segments ahead of the expected byte are bounded in bytes, not only
    /// in number.
    #[test]
    fn out_of_order_bytes_are_bounded_per_flow() {
        let limits = FlowLimits {
            max_flows: 8,
            max_flow_bytes: 4096,
            max_pending_segments: 16,
        };
        let mut t = FlowTracker::new(limits);
        let mut out = Vec::new();
        t.frame(228, &seg(1000, TCP_SYN, &[]), &mut out);
        let filler = [0x16u8; 1400];
        let mut most = 0;
        // Sixteen segments, each a few bytes ahead of the expected one (1001), never contiguous.
        for i in 0..16u32 {
            t.frame(228, &seg(1002 + i, TCP_ACK, &filler), &mut out);
            most = most.max(t.buffered_bytes());
            assert!(
                t.buffered_bytes() <= limits.max_flow_bytes,
                "{} bytes held after segment {i}",
                t.buffered_bytes()
            );
        }
        assert!(most > 0, "segments in the window do wait");
        assert_eq!(t.stats().tls_gave_up, 1);
        assert_eq!(
            t.buffered_bytes(),
            0,
            "a flow that was given up holds nothing"
        );
        // A segment reaching past the window is clipped to it.
        let mut t = FlowTracker::new(limits);
        t.frame(228, &seg(1000, TCP_SYN, &[]), &mut out);
        t.frame(228, &seg(1001 + 4000, TCP_ACK, &filler), &mut out);
        assert_eq!(t.buffered_bytes(), 96);
    }

    /// Audit B-13: a new SYN on a four-tuple whose earlier flow is finished starts a new flow
    /// (connect event, and the new connection's ClientHello is parsed).
    #[test]
    fn a_new_syn_on_a_finished_flow_starts_tracking_again() {
        let h = hello();
        let mut t = FlowTracker::new(FlowLimits::default());
        let first = run(&mut t, &[seg(100, TCP_SYN, &[]), seg(101, TCP_ACK, &h)]);
        assert_eq!(first.len(), 2, "connect and hello of the first connection");
        // Data after the decision on the finished flow is ignored, as before.
        assert!(run(&mut t, &[seg(101 + 500, TCP_ACK, &h)]).is_empty());
        let again = run(&mut t, &[seg(9_000, TCP_SYN, &[]), seg(9_001, TCP_ACK, &h)]);
        assert!(
            matches!(
                again.as_slice(),
                [FlowEvent::TcpConnect { .. }, FlowEvent::TlsHello { .. }]
            ),
            "{again:?}"
        );
        assert_eq!(t.stats().tcp_flows, 2);
        assert_eq!(t.stats().tls_hellos, 2);
    }

    /// Audit B-14: in a capture that starts mid-stream, the server's data arriving first does not
    /// make the server the client; the flow starts with the client's next segment.
    #[test]
    fn a_mid_stream_capture_names_the_server_by_its_port() {
        let h = hello();
        let mut t = FlowTracker::new(FlowLimits::default());
        let inbound = ipv4_tcp(S, C, 8443, 49_000, 77, TCP_ACK, &h);
        assert!(
            run(&mut t, &[inbound]).is_empty(),
            "server data alone starts nothing"
        );
        let ev = run(&mut t, &[seg(5_000, TCP_ACK, &h)]);
        let [
            FlowEvent::TcpConnect { client, server },
            FlowEvent::TlsHello { .. },
        ] = ev.as_slice()
        else {
            panic!("{ev:?}")
        };
        assert_eq!(server.port(), 8443);
        assert_eq!(client.port(), 49_000);
    }

    #[test]
    fn dns_over_udp() {
        let udp = udp_datagram(0xd000, 53, &dns_query(3, "c2.example"));
        let mut t = FlowTracker::new(FlowLimits::default());
        let ev = run(&mut t, &[ipv4(C, [192, 0, 2, 53], 17, &udp)]);
        let [FlowEvent::Dns { dst, message, .. }] = ev.as_slice() else {
            panic!()
        };
        assert_eq!(dst.port(), 53);
        assert_eq!(message.questions[0].name, "c2.example");
        // Garbage on port 53 is counted.
        let mut bad = udp.clone();
        bad.truncate(10);
        bad[4..6].copy_from_slice(&10u16.to_be_bytes());
        run(&mut t, &[ipv4(C, [192, 0, 2, 53], 17, &bad)]);
        assert_eq!(t.stats().dns_malformed, 1);
    }

    #[test]
    fn fin_before_a_decision_drops_the_flow() {
        let mut t = FlowTracker::new(FlowLimits::default());
        let h = hello();
        run(
            &mut t,
            &[seg(1, TCP_ACK, &h[..10]), seg(11, TCP_ACK | TCP_FIN, &[])],
        );
        assert_eq!(t.flows(), 0);
    }
}
