// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the NDIS capture fragment assembler (`av_net::capture::Assembler`) over a
//! sequence of arbitrary events (8-byte keywords, 2-byte length, user data), with every
//! assembled frame decoded by the flow tracker. Never panics; frames never exceed `MAX_FRAME`;
//! partial packets never hold more than `MAX_ADAPTERS * MAX_FRAME` bytes (D-298); the counters
//! add up.
#![no_main]

use av_net::capture::{Assembler, MAX_ADAPTERS, MAX_FRAME};
use av_net::flow::{FlowLimits, FlowTracker};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut asm = Assembler::new();
    let mut tracker = FlowTracker::new(FlowLimits {
        max_flows: 4,
        max_flow_bytes: 2048,
        max_pending_segments: 4,
    });
    let mut out = Vec::new();
    let mut rest = data;
    let mut events = 0u64;
    let mut frames = 0u64;
    while let [k0, k1, k2, k3, k4, k5, k6, k7, l0, l1, tail @ ..] = rest {
        let kw = u64::from_le_bytes([*k0, *k1, *k2, *k3, *k4, *k5, *k6, *k7]);
        let n = usize::from(u16::from_le_bytes([*l0, *l1])).min(tail.len());
        let (user, next) = tail.split_at(n);
        events += 1;
        if let Some((link, frame)) = asm.push(kw, user) {
            frames += 1;
            assert!(frame.len() <= MAX_FRAME);
            tracker.frame(link, &frame, &mut out);
            out.clear();
        }
        assert!(asm.held_bytes() <= MAX_ADAPTERS * MAX_FRAME);
        rest = next;
    }
    let s = asm.stats();
    assert_eq!(s.frames, frames);
    assert_eq!(s.fragments + s.malformed_events, events);
});
