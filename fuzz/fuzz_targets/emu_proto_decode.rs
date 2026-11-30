// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the scanner side of the emulation worker protocol (Phase 6.5 WP A/B, D-102,
//! D-103).
//!
//! 1. `av_emu_proto` frame decoding in both directions: never panics, and every frame that
//!    decodes re-encodes to exactly the same bytes (one encoding per message), including the
//!    optional start address of a `Request` (Phase 6.5 WP E, D-117).
//! 2. `av_scan::emu::emulate` with a replayed "worker" whose output is the input (byte 0
//!    selects: raw bytes; a valid `HelloAck` followed by raw bytes; or a `HelloAck` followed by
//!    frames generated from the input), i.e. a hostile worker: never panics, terminates, never
//!    returns more trace entries, dumps, dump bytes or events than the request allowed, never
//!    reports `Complete` unless the worker said the sample ended, and cleans worker text.
//!
//! No emulator is linked here: the worker is replaced by the replayed byte stream.
#![no_main]

use std::io::{self, Cursor};
use std::sync::Arc;

use av_core::ScanStatus;
use av_emu_proto::{
    ApiCall, Arch, Budget, Done, DumpStart, Event, FromWorker, Limits, MAX_EVENTS, Message,
    SampleKind, Status, ToWorker, Unsupported, VERSION, split_frame,
};
use av_scan::archive::{WorkerConnection, WorkerControl};
use av_scan::emu::{EmuRequest, EmuWorker, EmuWorkerLauncher, emulate};
use libfuzzer_sys::fuzz_target;

/// A worker whose whole output is fixed in advance.
#[derive(Debug)]
struct Replay(Vec<u8>);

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

impl EmuWorkerLauncher for Replay {
    fn launch(&self) -> io::Result<WorkerConnection> {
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
        worker_version: "fuzz\u{202e}".to_owned(),
    }
    .encode()
    .unwrap()
}

fn pick<T: Copy>(all: &[T], arg: u8) -> T {
    all[usize::from(arg) % all.len()]
}

/// Turns input bytes into mostly well-formed worker frames.
fn generated(data: &[u8]) -> Vec<u8> {
    let mut out = hello_ack();
    let mut bytes = data.iter().copied();
    while let Some(op) = bytes.next() {
        let arg = bytes.next().unwrap_or(0);
        let frame = match op % 8 {
            0 => FromWorker::Event(match arg % 5 {
                0 => Event::WriteExecute {
                    address: u64::from(arg) << 12,
                    size: u64::from(arg),
                },
                1 => Event::SelfModification {
                    address: u64::from(arg),
                    size: 1,
                },
                2 => Event::Exception {
                    address: 0,
                    code: u32::from(arg),
                },
                3 => Event::Unsupported {
                    what: pick(Unsupported::ALL, arg),
                    address: u64::from(arg),
                    name: "api\n\u{202e}".repeat(usize::from(arg % 8)),
                },
                _ => Event::BudgetExhausted(pick(Budget::ALL, arg)),
            }),
            1 => FromWorker::ApiCall(ApiCall {
                caller: u64::from(arg),
                name: format!("k32!f{arg}\u{1b}"),
            }),
            2 => FromWorker::DumpStart(DumpStart {
                address: u64::from(arg) << 16,
                len: u64::from(arg).saturating_mul(53).max(1),
            }),
            3 => FromWorker::DumpData(vec![arg; usize::from(arg).saturating_mul(31).max(1)]),
            4 => FromWorker::Done(Done {
                status: pick(Status::ALL, arg),
                instructions: u64::from(arg).saturating_mul(1000),
                detail: "x\r".repeat(usize::from(arg % 16)),
            }),
            5 => {
                // A burst of identical events, to reach the event cap.
                for _ in 0..usize::from(arg).saturating_mul(32) {
                    out.extend(
                        FromWorker::Event(Event::Exception {
                            address: 1,
                            code: 1,
                        })
                        .encode()
                        .unwrap(),
                    );
                }
                continue;
            }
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

fn clean(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}'))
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
    let limits = Limits {
        max_instructions: 100_000,
        max_wall_ms: 5_000,
        max_memory: 16 << 20,
        max_dumps: u32::from(mode >> 4),
        max_dump_bytes: 64 << 10,
        max_trace: u32::from(mode >> 2 & 3) * 4,
    };
    let request = EmuRequest {
        kind: SampleKind::Code,
        arch: Arch::X86,
        limits,
        // Phase 6.5 WP E: the optional start address (an offset inside the two-byte sample).
        start_rva: (mode & 0x40 != 0).then_some(u32::from(mode & 1)),
    };
    let worker = EmuWorker::Launcher(Arc::new(Replay(output)));
    let outcome = emulate(&worker, b"\x90\xc3", &request);

    assert!(
        outcome.trace.len() <= limits.max_trace as usize,
        "trace limit"
    );
    assert!(
        outcome.dumps.len() <= limits.max_dumps as usize,
        "dump limit"
    );
    let dump_bytes: usize = outcome.dumps.iter().map(|d| d.data.len()).sum();
    assert!(
        dump_bytes as u64 <= limits.max_dump_bytes,
        "dump byte limit"
    );
    assert!(outcome.dumps.iter().all(|d| !d.data.is_empty()));
    assert!(outcome.events.len() <= MAX_EVENTS as usize, "event limit");
    assert!(
        outcome
            .instructions
            .is_none_or(|n| n <= limits.max_instructions),
        "instruction limit"
    );
    assert!(
        outcome.status.reasons().len() <= av_scan::emu::MAX_REASONS + 1,
        "reasons are not capped"
    );
    assert!(
        !matches!(outcome.status, ScanStatus::Unscanned { .. }),
        "emulation is never Unscanned"
    );
    if outcome.status == ScanStatus::Complete {
        assert_eq!(
            outcome.final_status,
            Some(Status::Exited),
            "complete without exit"
        );
        assert!(
            !outcome
                .events
                .iter()
                .any(|e| matches!(e, Event::BudgetExhausted(_) | Event::Unsupported { .. })),
            "complete despite a budget or unsupported event"
        );
    }
    // Worker text never reaches the outcome uncleaned.
    assert!(outcome.worker_version.as_deref().is_none_or(clean));
    assert!(outcome.trace.iter().all(|c| clean(&c.name)));
    for event in &outcome.events {
        if let Event::Unsupported { name, .. } = event {
            assert!(clean(name), "unclean name {name:?}");
        }
    }
    for reason in outcome.status.reasons() {
        // Reasons may quote the replayed worker's exit description, never its raw text.
        assert!(clean(reason), "unclean reason {reason:?}");
    }
});
