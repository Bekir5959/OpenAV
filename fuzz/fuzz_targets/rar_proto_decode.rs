// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the scanner side of the RAR worker protocol (D-80).
//!
//! 1. `av_rar_proto` frame decoding in both directions: never panics, and every frame that
//!    decodes re-encodes to exactly the same bytes (one encoding per message).
//! 2. `av_scan::archive::walk_with` with a replayed "worker" whose output is the input (byte 0
//!    selects: raw bytes; a valid `HelloAck` followed by raw bytes; or a `HelloAck` followed by
//!    frames generated from the input), i.e. a hostile worker: never panics, never exceeds the
//!    budget, terminates, keeps the walk invariants of `archive_walk`, and removes the worker's
//!    private spool directory (D-89).
//!
//! No UnRAR code is linked here: the worker is replaced by the replayed byte stream.
#![no_main]

use std::cell::Cell;
use std::io::{self, Cursor};
use std::sync::Arc;
use std::time::Duration;

use av_core::{Budget, ScanLimits, ScanStatus};
use av_rar_proto::{
    Done, DoneStatus, Entry, EntryEnd, Event, EventKind, FromWorker, Limit, Message, ToWorker,
    VERSION, split_frame,
};
use av_scan::archive::{
    Flow, RarWorker, RarWorkerLauncher, WorkerConnection, WorkerControl, walk_with,
};
use av_scan::filetype::FileType;
use libfuzzer_sys::fuzz_target;

/// A worker whose whole output is fixed in advance; records the spool directory it was given.
#[derive(Debug)]
struct Replay(Vec<u8>, std::sync::Mutex<Option<std::path::PathBuf>>);

struct NoProcess;

impl WorkerControl for NoProcess {
    fn try_wait(&mut self) -> Option<String> {
        Some("replayed".to_owned())
    }
    fn kill(&mut self) {}
    fn wait(&mut self) -> String {
        "replayed".to_owned()
    }
}

impl RarWorkerLauncher for Replay {
    fn launch(&self, spool_dir: &std::path::Path) -> io::Result<WorkerConnection> {
        // D-89: the client created the private spool directory before the launch.
        assert!(spool_dir.is_dir(), "no spool directory");
        *self.1.lock().unwrap() = Some(spool_dir.to_path_buf());
        Ok(WorkerConnection {
            to_worker: Box::new(io::sink()),
            from_worker: Box::new(Cursor::new(self.0.clone())),
            control: Box::new(NoProcess),
        })
    }
}

/// Every frame in `data` that decodes must re-encode to the same bytes.
fn check_decoding(mut data: &[u8]) {
    while let Ok(Some((ty, payload, used))) = split_frame(data) {
        let frame = &data[..used];
        if let Ok(msg) = FromWorker::decode(ty, payload) {
            assert_eq!(
                msg.encode().unwrap(),
                frame,
                "non-canonical FromWorker frame"
            );
        }
        if let Ok(msg) = ToWorker::decode(ty, payload) {
            assert_eq!(msg.encode().unwrap(), frame, "non-canonical ToWorker frame");
        }
        data = &data[used..];
    }
}

fn hello_ack() -> Vec<u8> {
    FromWorker::HelloAck {
        version: VERSION,
        worker_version: "fuzz".to_owned(),
    }
    .encode()
    .unwrap()
}

/// Turns input bytes into mostly well-formed worker frames.
fn generated(data: &[u8]) -> Vec<u8> {
    let mut out = hello_ack();
    let mut bytes = data.iter().copied();
    let mut index = 0u64;
    while let Some(op) = bytes.next() {
        let arg = bytes.next().unwrap_or(0);
        let limit = [
            None,
            Some(Limit::TotalBytes),
            Some(Limit::EntrySize),
            Some(Limit::Entries),
            Some(Limit::Ratio),
            Some(Limit::Deadline),
        ][usize::from(arg % 6)];
        let frame = match op % 8 {
            0 => {
                let f = FromWorker::Entry(Entry {
                    index: if arg & 0x80 == 0 {
                        index
                    } else {
                        u64::from(arg)
                    },
                    name: vec![b'a'.wrapping_add(arg % 26); usize::from(arg % 9)],
                    is_dir: arg & 1 != 0,
                    encrypted: arg & 2 != 0,
                    split_before: false,
                    split_after: arg & 4 != 0,
                    compressed_size: (arg & 8 != 0).then_some(u64::from(arg)),
                });
                index = index.wrapping_add(1);
                f
            }
            1 => FromWorker::Data(vec![arg; usize::from(arg).saturating_mul(97).max(1)]),
            2 => FromWorker::EntryEnd(EntryEnd::Skipped),
            3 => FromWorker::EntryEnd(EntryEnd::Delivered {
                declared_size: (arg & 1 != 0).then_some(u64::from(arg)),
                hit: limit,
                error: (arg & 2 != 0).then(|| "damaged\n\u{202e}".to_owned()),
            }),
            4 => FromWorker::Event(Event {
                kind: match arg % 6 {
                    0 => EventKind::Unscanned,
                    1 => EventKind::Incomplete,
                    2 => EventKind::Limit(limit.unwrap_or(Limit::Ratio)),
                    3 => EventKind::Encrypted,
                    4 => EventKind::Malformed,
                    _ => EventKind::Unsupported,
                },
                detail: "x".repeat(usize::from(arg % 32)),
            }),
            5 => FromWorker::Done(Done {
                status: [
                    DoneStatus::Complete,
                    DoneStatus::Partial,
                    DoneStatus::Unscanned,
                ][usize::from(arg % 3)],
                entries_remained: arg & 4 != 0,
                reopens: u32::from(arg),
                lock_wait_ms: u64::from(arg),
            }),
            6 => {
                out.push(arg);
                continue;
            }
            _ => FromWorker::HelloAck {
                version: u32::from(arg),
                worker_version: String::new(),
            },
        };
        out.extend(frame.encode().unwrap());
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    check_decoding(rest);

    let output = match mode % 3 {
        0 => rest.to_vec(),
        1 => {
            let mut out = hello_ack();
            out.extend_from_slice(rest);
            out
        }
        _ => generated(rest),
    };
    let limits = ScanLimits {
        max_file_size: 1 << 20,
        max_total_unpacked: 256 << 10,
        max_entry_size: 64 << 10,
        max_depth: 2,
        max_entries: 16,
        max_ratio: 200,
        ratio_floor: 64 << 10,
        max_duration: Duration::from_secs(5),
    };
    let (max_total, max_entry, max_entries) = (
        limits.max_total_unpacked,
        limits.max_entry_size,
        limits.max_entries,
    );
    let replay = Arc::new(Replay(output, std::sync::Mutex::new(None)));
    let worker = RarWorker::Launcher(replay.clone());
    let mut budget = Budget::new(limits);
    let calls = Cell::new(0u64);
    let stop_after = u64::from(mode >> 4);
    let outcome = walk_with(
        FileType::Rar5,
        b"Rar!\x1a\x07\x01\x00 container bytes are only forwarded",
        None,
        &mut budget,
        &worker,
        &mut |meta, read, _budget| {
            calls.set(calls.get() + 1);
            assert!(!meta.is_dir && !meta.encrypted);
            assert!(
                read.data.len() as u64 <= max_entry,
                "entry exceeds the limit"
            );
            if stop_after != 0 && calls.get() >= stop_after {
                Flow::Stop
            } else {
                Flow::Continue
            }
        },
    );
    // D-89: the worker's private spool directory never outlives the walk.
    let spool = replay
        .1
        .lock()
        .unwrap()
        .clone()
        .expect("the worker was launched");
    assert!(!spool.exists(), "spool directory left behind");
    assert!(budget.unpacked() <= max_total, "total budget exceeded");
    assert!(calls.get() <= max_entries, "more entries than the limit");
    assert!(
        budget.entries() <= max_entries + 1,
        "entries charged past the limit"
    );
    if matches!(outcome.status, ScanStatus::Unscanned { .. }) {
        assert_eq!(calls.get(), 0, "unscanned container delivered entries");
    }
    assert!(
        outcome.status.reasons().len() <= 17,
        "status reasons are not capped"
    );
    if mode % 3 == 2 {
        // Generated frames carry clean names; worker text (details, entry errors) must arrive
        // without control or bidi characters.
        for reason in outcome.status.reasons() {
            assert!(
                !reason.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "unclean reason {reason:?}"
            );
        }
    }
    for (i, s) in outcome.signals.iter().enumerate() {
        assert!(
            s.id.starts_with("ARCHIVE-") || s.id.starts_with("LIMIT-"),
            "unexpected signal id {}",
            s.id
        );
        assert!(s.score > 0);
        assert!(outcome.signals[..i].iter().all(|o| o.id != s.id));
    }
});
