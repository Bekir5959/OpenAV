// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the whole offline pipeline of `av-cli net pcap` — `PcapReader` over arbitrary
//! bytes, every frame through the flow tracker, the monitor (with a small indicator set) and the
//! record builder. Never panics, never reads past its limits, frames respect `MAX_CAPTURED`,
//! and the state stays within the configured bounds.
#![no_main]

use av_net::analyze::Analyzer;
use av_net::flow::{FlowLimits, FlowTracker};
use av_net::intel::IndicatorSet;
use av_net::monitor::{MonitorLimits, NetMonitor};
use av_net::pcap::{MAX_CAPTURED, PcapReader};
use libfuzzer_sys::fuzz_target;

const LISTS: &str = "cidr 0.0.0.0/0 NET-ALL4 1\ncidr ::/0 NET-ALL6 1\n\
                     domain-suffix example NET-EX 1\n";

fuzz_target!(|data: &[u8]| {
    let Ok(mut reader) = PcapReader::new(data) else {
        return;
    };
    let mut set = IndicatorSet::new();
    set.load_str("fuzz", LISTS).unwrap();
    let limits = FlowLimits {
        max_flows: 8,
        max_flow_bytes: 4096,
        max_pending_segments: 4,
    };
    let mut analyzer = Analyzer::new(
        FlowTracker::new(limits),
        NetMonitor::new(set, MonitorLimits { max_processes: 4, max_findings_per_process: 4 }),
    );
    let mut records = Vec::new();
    let mut attribute = |_, _| None;
    // Bounded by the input: every frame consumes at least its header bytes.
    while let Ok(Some(frame)) = reader.next_frame() {
        assert!(frame.data.len() <= MAX_CAPTURED);
        analyzer.frame(frame.link, &frame.data, &mut attribute, &mut records);
        records.clear();
    }
    let stats = analyzer.stats();
    assert!(stats.monitor.findings <= stats.monitor.observations.saturating_mul(8));
    assert!(analyzer.open_flows() <= limits.max_flows);
});
