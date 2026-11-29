// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_rar_worker::walk_container` (the UnRAR wrapper, D-19/D-80) on arbitrary
//! containers. Byte 0 drives the client's answers (when to send `Stop`/`Halt`) and the
//! dictionary limit; the rest is the container (RAR inputs reach the vendored C++ parser through
//! the private spool file).
//!
//! Invariants: no panic, the walk terminates, every frame is encodable within the protocol caps
//! and in a valid order (data only inside an entry, every entry ends exactly once, consecutive
//! indexes), no entry exceeds the entry limit, the total never exceeds the total limit, at most
//! `max_entries` entries are announced, and `Unscanned` never comes with entries.
#![no_main]

use std::io;
use std::time::Duration;

use av_rar_proto::{DoneStatus, EntryEnd, FromWorker, Message, Next, Open};
use av_rar_worker::{Channel, walk_container};
use libfuzzer_sys::fuzz_target;

const MAX_TOTAL: u64 = 4 << 20;
const MAX_ENTRY: u64 = 1 << 20;
const MAX_ENTRIES: u64 = 64;

#[derive(Default)]
struct Checker {
    in_entry: bool,
    entry_bytes: u64,
    total: u64,
    entries: u64,
    delivered: u64,
    stop_after: u64,
    halt: bool,
}

impl Channel for Checker {
    fn send(&mut self, frame: &FromWorker) -> io::Result<()> {
        frame.encode().expect("frame within the protocol caps");
        match frame {
            FromWorker::Entry(e) => {
                assert!(!self.in_entry, "entry inside an entry");
                assert_eq!(e.index, self.entries, "consecutive indexes");
                self.entries += 1;
                assert!(self.entries <= MAX_ENTRIES, "more entries than allowed");
                self.in_entry = true;
                self.entry_bytes = 0;
            }
            FromWorker::Data(d) => {
                assert!(self.in_entry, "data outside an entry");
                self.entry_bytes += d.len() as u64;
                self.total += d.len() as u64;
                assert!(self.entry_bytes <= MAX_ENTRY, "entry limit exceeded");
                assert!(self.total <= MAX_TOTAL, "total limit exceeded");
            }
            FromWorker::EntryEnd(end) => {
                assert!(self.in_entry, "entry end outside an entry");
                if matches!(end, EntryEnd::Skipped) {
                    assert_eq!(self.entry_bytes, 0, "data for a skipped entry");
                }
                self.in_entry = false;
            }
            FromWorker::Event(_) => {}
            FromWorker::HelloAck { .. } | FromWorker::Done(_) => {
                panic!("not a walk frame: {frame:?}")
            }
        }
        Ok(())
    }

    fn next(&mut self) -> io::Result<Next> {
        assert!(!self.in_entry, "answer requested inside an entry");
        self.delivered += 1;
        Ok(
            if self.stop_after != 0 && self.delivered >= self.stop_after {
                if self.halt { Next::Halt } else { Next::Stop }
            } else {
                Next::Continue
            },
        )
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, container)) = data.split_first() else {
        return;
    };
    let open = Open {
        max_total: MAX_TOTAL,
        max_entry: MAX_ENTRY,
        max_entries: MAX_ENTRIES,
        max_ratio: 200,
        ratio_floor: 64 << 10,
        deadline_ms: Some(Duration::from_secs(5).as_millis() as u64),
        max_dict_kb: if control & 0x80 != 0 { 128 } else { 64 * 1024 },
        container_len: container.len() as u64,
    };
    let mut checker = Checker {
        stop_after: u64::from(control & 0x07),
        halt: control & 0x08 != 0,
        ..Checker::default()
    };
    let done = walk_container(container, &open, &mut checker).expect("in-memory channel");
    assert!(!checker.in_entry, "unfinished entry");
    if done.status == DoneStatus::Unscanned {
        assert_eq!(checker.entries, 0, "unscanned with entries");
    }
});
