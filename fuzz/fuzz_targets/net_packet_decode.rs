// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_net::packet::decode` for every supported link type over one arbitrary
//! frame, and the flow tracker over a sequence of frames cut from the input (first byte picks
//! the link type, then 2-byte length-prefixed frames). Payload slices always lie inside the
//! frame; the tracker never exceeds its flow limit or its byte bound; decoding is deterministic.
#![no_main]

use av_net::flow::{FlowLimits, FlowTracker};
use av_net::packet::{Decoded, Transport, decode};
use libfuzzer_sys::fuzz_target;

const LINKS: [u32; 9] = [0, 1, 12, 14, 101, 108, 113, 228, 229];

fuzz_target!(|data: &[u8]| {
    for link in LINKS {
        let d = decode(link, data);
        assert_eq!(decode(link, data), d);
        if let Decoded::Packet(p) = d {
            let payload = match p.transport {
                Transport::Tcp { payload, .. } | Transport::Udp { payload, .. } => payload,
            };
            assert!(payload.len() <= data.len());
        }
    }
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let link = LINKS[usize::from(first) % LINKS.len()];
    let limits = FlowLimits {
        max_flows: 4,
        max_flow_bytes: 2048,
        max_pending_segments: 4,
    };
    let mut tracker = FlowTracker::new(limits);
    let mut out = Vec::new();
    while let [hi, lo, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*hi, *lo])).min(tail.len());
        let (frame, next) = tail.split_at(n);
        tracker.frame(link, frame, &mut out);
        assert!(tracker.flows() <= limits.max_flows);
        assert!(tracker.buffered_bytes() <= limits.max_flows * limits.max_flow_bytes);
        out.clear();
        rest = next;
    }
});
