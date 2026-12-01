// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tests of the emulation client against scripted, in-process workers: unavailable, crashing,
//! hanging and hostile workers, and the mapping of facts to the outcome (D-103).

#![allow(clippy::cast_possible_truncation, clippy::arithmetic_side_effects)]

use std::io::{BufReader, PipeReader, PipeWriter};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use av_emu_proto::{Done, MAGIC, MAX_DUMP_BYTES, MAX_TRACE};

use super::*;
use crate::archive::WorkerControl;

type Script = fn(&mut FakeWorker);

/// An in-process stand-in for the worker program: a thread speaking the protocol over
/// `std::io::pipe`s, following a script. Killing it makes [`FakeWorker::hang`] return, after
/// which its pipe ends close (like a killed process's).
#[derive(Debug)]
struct Scripted(Script);

struct FakeWorker {
    input: BufReader<PipeReader>,
    output: PipeWriter,
    killed: Arc<AtomicBool>,
    /// What the client sent: request and sample (filled by [`FakeWorker::accept`]).
    received: Option<(Request, Vec<u8>)>,
}

impl FakeWorker {
    fn recv(&mut self) -> Option<ToWorker> {
        read_message(&mut self.input).ok()
    }

    fn send(&mut self, msg: FromWorker) {
        let _ = write_message(&mut self.output, &msg);
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        let _ = Write::write_all(&mut self.output, bytes);
    }

    fn hello(&mut self) -> bool {
        let Some(ToWorker::Hello { .. }) = self.recv() else {
            return false;
        };
        self.send(FromWorker::HelloAck {
            version: VERSION,
            worker_version: "fake\u{1b}[31m".to_owned(),
        });
        true
    }

    /// Handshake, request and sample.
    fn accept(&mut self) -> bool {
        if !self.hello() {
            return false;
        }
        let Some(ToWorker::Request(request)) = self.recv() else {
            return false;
        };
        let mut sample = Vec::new();
        loop {
            match self.recv() {
                Some(ToWorker::Data(chunk)) => sample.extend_from_slice(&chunk),
                Some(ToWorker::End) => break,
                _ => return false,
            }
        }
        self.received = Some((request, sample));
        true
    }

    fn hang(&self) {
        while !self.killed.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn dump(&mut self, address: u64, data: &[u8]) {
        self.send(FromWorker::DumpStart(DumpStart {
            address,
            len: u64::try_from(data.len()).unwrap(),
        }));
        for chunk in data.chunks(MAX_DATA) {
            self.send(FromWorker::DumpData(chunk.to_vec()));
        }
    }

    fn done(&mut self, status: EmuStatus, instructions: u64) {
        self.send(FromWorker::Done(Done {
            status,
            instructions,
            detail: String::new(),
        }));
    }

    /// Echoes what it received as facts, so tests can check the request and sample arrived
    /// intact: the sample comes back as a dump at its length, the limits as trace names.
    fn echo(&mut self) {
        let (request, sample) = self.received.clone().unwrap();
        self.send(FromWorker::ApiCall(ApiCall {
            caller: request.sample_len,
            name: format!(
                "{:?}/{:?}/{}/{}/{}/{}/{}/{}",
                request.kind,
                request.arch,
                request.limits.max_instructions,
                request.limits.max_wall_ms,
                request.limits.max_memory,
                request.limits.max_dumps,
                request.limits.max_dump_bytes,
                request.limits.max_trace
            ),
        }));
        self.dump(0x1000, &sample);
    }
}

struct FakeControl {
    killed: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WorkerControl for FakeControl {
    fn try_wait(&mut self) -> Option<String> {
        self.handle
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
            .then(|| self.wait())
    }

    fn kill(&mut self) {
        self.killed.store(true, Ordering::SeqCst);
    }

    fn wait(&mut self) -> String {
        match self.handle.take().map(JoinHandle::join) {
            Some(Err(_)) => "fake worker panicked".to_owned(),
            _ => "fake worker ended".to_owned(),
        }
    }
}

impl EmuWorkerLauncher for Scripted {
    fn launch(&self) -> io::Result<WorkerConnection> {
        self.launch_with(false)
    }
}

impl Scripted {
    /// Starts the fake worker; with `accept` it takes the handshake, the request and the
    /// sample before the script runs.
    fn launch_with(&self, accept: bool) -> io::Result<WorkerConnection> {
        let (to_worker_r, to_worker_w) = std::io::pipe()?;
        let (from_worker_r, from_worker_w) = std::io::pipe()?;
        let killed = Arc::new(AtomicBool::new(false));
        let script = self.0;
        let flag = Arc::clone(&killed);
        let handle = std::thread::spawn(move || {
            let mut fake = FakeWorker {
                input: BufReader::new(to_worker_r),
                output: from_worker_w,
                killed: flag,
                received: None,
            };
            if accept {
                assert!(fake.accept());
            }
            script(&mut fake);
        });
        Ok(WorkerConnection {
            to_worker: Box::new(to_worker_w),
            from_worker: Box::new(from_worker_r),
            control: Box::new(FakeControl {
                killed,
                handle: Some(handle),
            }),
        })
    }
}

/// Like [`Scripted`], but the handshake, the request and the sample are accepted before the
/// script runs.
#[derive(Debug)]
struct Accepting(Script);

impl EmuWorkerLauncher for Accepting {
    fn launch(&self) -> io::Result<WorkerConnection> {
        Scripted(self.0).launch_with(true)
    }
}

/// A launcher that cannot start anything.
#[derive(Debug)]
struct Refusing;

impl EmuWorkerLauncher for Refusing {
    fn launch(&self) -> io::Result<WorkerConnection> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
    }
}

fn limits() -> EmuLimits {
    EmuLimits {
        max_instructions: 1_000_000,
        max_wall_ms: 5_000,
        max_memory: 64 << 20,
        max_dumps: 4,
        max_dump_bytes: 4 << 20,
        max_trace: 8,
    }
}

fn request() -> EmuRequest {
    EmuRequest {
        kind: SampleKind::Code,
        arch: Arch::X64,
        limits: limits(),
        start_rva: None,
    }
}

fn run_with(script: Script, request: &EmuRequest) -> EmuOutcome {
    emulate(
        &EmuWorker::Launcher(Arc::new(Scripted(script))),
        b"\x90\x90\xc3",
        request,
    )
}

fn run(script: Script) -> EmuOutcome {
    run_with(script, &request())
}

fn reasons(outcome: &EmuOutcome) -> Vec<String> {
    match &outcome.status {
        ScanStatus::Partial { reasons } => reasons.clone(),
        other => panic!("expected Partial, got {other:?}"),
    }
}

fn has_reason(outcome: &EmuOutcome, needle: &str) -> bool {
    reasons(outcome).iter().any(|r| r.contains(needle))
}

// ---------------------------------------------------------------------------------------------
// Never silent: no worker
// ---------------------------------------------------------------------------------------------

#[test]
fn no_worker_is_partial_never_complete() {
    let outcome = emulate(
        &EmuWorker::Unavailable("not installed".to_owned()),
        b"\xc3",
        &request(),
    );
    assert_eq!(
        reasons(&outcome),
        ["emulation unavailable: not installed".to_owned()]
    );
    assert!(outcome.events.is_empty() && outcome.dumps.is_empty());
    assert_eq!(outcome.final_status, None);

    let refused = emulate(
        &EmuWorker::Launcher(Arc::new(Refusing)),
        b"\xc3",
        &request(),
    );
    assert!(has_reason(
        &refused,
        "emulation unavailable: cannot start the worker: denied"
    ));
}

#[test]
fn missing_program_is_partial() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join(EMU_WORKER_NAME);
    let outcome = emulate(&EmuWorker::Program(missing), b"\xc3", &request());
    assert!(has_reason(&outcome, "emulation unavailable: cannot start"));
    // A relative path is never searched on PATH.
    let relative = emulate(
        &EmuWorker::Program(PathBuf::from(EMU_WORKER_NAME)),
        b"\xc3",
        &request(),
    );
    assert!(has_reason(&relative, "never searched on PATH"));
    // The default location next to the test executable holds no worker (none is built yet).
    let default = emulate(&EmuWorker::default(), b"\xc3", &request());
    assert!(has_reason(&default, "emulation unavailable"));
}

#[test]
fn worker_locations() {
    match EmuWorker::beside_current_exe() {
        EmuWorker::Program(path) => {
            assert!(path.is_absolute());
            assert_eq!(
                path.file_name().and_then(|n| n.to_str()),
                Some(format!("{EMU_WORKER_NAME}{}", std::env::consts::EXE_SUFFIX).as_str())
            );
            assert_eq!(path.parent(), std::env::current_exe().unwrap().parent());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(EmuWorker::default(), EmuWorker::beside_current_exe());
    assert_ne!(
        EmuWorker::Unavailable("a".into()),
        EmuWorker::Program("a".into())
    );
}

#[test]
fn invalid_requests_never_start_a_worker() {
    // `Refusing` would add its own reason if it were asked.
    let worker = EmuWorker::Launcher(Arc::new(Refusing));
    let empty = emulate(&worker, b"", &request());
    assert_eq!(
        reasons(&empty),
        ["emulation skipped: the object is empty".to_owned()]
    );
    let huge = vec![0u8; usize::try_from(MAX_SAMPLE).unwrap() + 1];
    let too_large = emulate(&worker, &huge, &request());
    assert_eq!(reasons(&too_large).len(), 1);
    assert!(has_reason(
        &too_large,
        "emulation skipped: the object is larger"
    ));
    let mut bad = request();
    bad.limits.max_trace = MAX_TRACE + 1;
    let invalid = emulate(&worker, b"\xc3", &bad);
    assert_eq!(reasons(&invalid).len(), 1);
    assert!(has_reason(&invalid, "invalid request"));
}

#[test]
fn failed_handshakes_are_unavailable() {
    let silent = run(|w| {
        let _ = w.recv();
    });
    assert!(has_reason(
        &silent,
        "emulation unavailable: handshake failed"
    ));
    let wrong_version = run(|w| {
        let _ = w.recv();
        w.send(FromWorker::HelloAck {
            version: VERSION + 1,
            worker_version: String::new(),
        });
    });
    assert!(has_reason(
        &wrong_version,
        &format!("protocol version {} is not supported", VERSION + 1)
    ));
    let garbage = run(|w| {
        let _ = w.recv();
        w.send_raw(b"this is not a frame at all");
    });
    assert!(has_reason(
        &garbage,
        "emulation unavailable: handshake failed"
    ));
    let wrong_frame = run(|w| {
        let _ = w.recv();
        w.done(EmuStatus::Exited, 0);
    });
    assert!(has_reason(&wrong_frame, "unexpected frame"));
}

// ---------------------------------------------------------------------------------------------
// Facts and their mapping
// ---------------------------------------------------------------------------------------------

#[test]
fn a_complete_emulation_delivers_every_fact() {
    let outcome = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Event(EmuEvent::WriteExecute {
            address: 0x2000_0000,
            size: 0x1000,
        }));
        w.send(FromWorker::Event(EmuEvent::Exception {
            address: 0x40_1000,
            code: 0xC000_0005,
        }));
        w.echo();
        w.send(FromWorker::ApiCall(ApiCall {
            caller: 0x40_1234,
            name: "kernel32!VirtualAlloc\u{202e}".to_owned(),
        }));
        // A dump larger than one frame.
        let big: Vec<u8> = (0..MAX_DATA + 5).map(|i| (i % 251) as u8).collect();
        w.dump(0x2000_0000, &big);
        w.done(EmuStatus::Exited, 1234);
    });
    assert_eq!(outcome.status, ScanStatus::Complete, "{outcome:?}");
    assert!(outcome.is_complete());
    assert_eq!(outcome.worker_version.as_deref(), Some("fake?[31m"));
    assert_eq!(
        outcome.write_execute().collect::<Vec<_>>(),
        [(0x2000_0000, 0x1000)]
    );
    assert_eq!(outcome.events.len(), 2);
    assert_eq!(outcome.final_status, Some(EmuStatus::Exited));
    assert_eq!(outcome.instructions, Some(1234));
    // The request and the sample arrived intact.
    assert_eq!(outcome.trace[0].caller, 3);
    assert_eq!(
        outcome.trace[0].name,
        "Code/X64/1000000/5000/67108864/4/4194304/8"
    );
    assert_eq!(outcome.trace[1].name, "kernel32!VirtualAlloc?");
    assert_eq!(outcome.dumps.len(), 2);
    assert_eq!(outcome.dumps[0].address, 0x1000);
    assert_eq!(outcome.dumps[0].data, b"\x90\x90\xc3");
    assert_eq!(outcome.dumps[1].address, 0x2000_0000);
    assert_eq!(outcome.dumps[1].data.len(), MAX_DATA + 5);
    assert_eq!(
        outcome.dumps[1].data[MAX_DATA + 4],
        ((MAX_DATA + 4) % 251) as u8
    );
}

#[test]
fn a_large_sample_travels_in_chunks() {
    let sample: Vec<u8> = (0..2 * MAX_DATA + 17).map(|i| (i % 253) as u8).collect();
    let mut req = request();
    req.limits.max_dump_bytes = 8 << 20;
    let outcome = emulate(
        &EmuWorker::Launcher(Arc::new(Scripted(|w| {
            assert!(w.accept());
            w.echo();
            w.done(EmuStatus::Exited, 1);
        }))),
        &sample,
        &req,
    );
    assert!(outcome.is_complete(), "{outcome:?}");
    assert_eq!(outcome.dumps[0].data, sample);
}

/// Phase 6.5 WP E (D-117): the start address travels in the request; an offset outside raw
/// code is refused before any worker is started.
#[test]
fn the_start_address_reaches_the_worker() {
    let mut req = request();
    req.start_rva = Some(2);
    let outcome = emulate(
        &EmuWorker::Launcher(Arc::new(Scripted(|w| {
            assert!(w.accept());
            let (request, _) = w.received.clone().unwrap();
            w.send(FromWorker::ApiCall(ApiCall {
                caller: u64::from(request.start_rva.unwrap_or(u32::MAX)),
                name: "start".to_owned(),
            }));
            w.done(EmuStatus::Exited, 1);
        }))),
        b"\x90\x90\xc3",
        &req,
    );
    assert!(outcome.is_complete(), "{outcome:?}");
    assert_eq!(outcome.trace[0].caller, 2);
    req.start_rva = Some(3);
    let refused = emulate(
        &EmuWorker::Launcher(Arc::new(Refusing)),
        b"\x90\x90\xc3",
        &req,
    );
    assert_eq!(
        reasons(&refused),
        ["emulation unavailable: invalid request: field out of range: start offset".to_owned()]
    );
}

#[test]
fn every_exhausted_budget_is_partial_with_its_reason() {
    for (script, budget) in [
        (
            (|w: &mut FakeWorker| {
                assert!(w.accept());
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::Instructions,
                )));
                w.done(EmuStatus::BudgetExhausted, 1_000_000);
            }) as Script,
            EmuBudget::Instructions,
        ),
        (
            |w| {
                assert!(w.accept());
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::Time,
                )));
                w.done(EmuStatus::BudgetExhausted, 10);
            },
            EmuBudget::Time,
        ),
        (
            |w| {
                assert!(w.accept());
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::Memory,
                )));
                w.done(EmuStatus::BudgetExhausted, 10);
            },
            EmuBudget::Memory,
        ),
        (
            // The dump cap does not stop the emulation; the outcome is still Partial.
            |w| {
                assert!(w.accept());
                w.dump(0x1000, b"MZ");
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::Dumps,
                )));
                w.done(EmuStatus::Exited, 10);
            },
            EmuBudget::Dumps,
        ),
        (
            |w| {
                assert!(w.accept());
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::DumpBytes,
                )));
                w.done(EmuStatus::Exited, 10);
            },
            EmuBudget::DumpBytes,
        ),
        (
            |w| {
                assert!(w.accept());
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::Trace,
                )));
                w.done(EmuStatus::Exited, 10);
            },
            EmuBudget::Trace,
        ),
        (
            |w| {
                assert!(w.accept());
                w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                    EmuBudget::Events,
                )));
                w.done(EmuStatus::Exited, 10);
            },
            EmuBudget::Events,
        ),
    ] {
        let outcome = run(script);
        assert_eq!(
            reasons(&outcome),
            [format!("emulation budget exhausted: {budget}")],
            "{budget:?}"
        );
    }
    // A budget status without its event still gives a reason.
    let bare = run(|w| {
        assert!(w.accept());
        w.done(EmuStatus::BudgetExhausted, 1);
    });
    assert_eq!(reasons(&bare), ["emulation budget exhausted".to_owned()]);
}

#[test]
fn unsupported_faulted_and_failed_are_partial() {
    let unsupported = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Event(EmuEvent::Unsupported {
            what: EmuUnsupported::Api,
            address: 0x40_1000,
            name: "ntdll!NtFoo\n".to_owned(),
        }));
        w.send(FromWorker::Event(EmuEvent::Unsupported {
            what: EmuUnsupported::MissingFile,
            address: 0,
            name: String::new(),
        }));
        w.done(EmuStatus::Unsupported, 5);
    });
    assert_eq!(
        reasons(&unsupported),
        [
            "emulation hit an unsupported API: ntdll!NtFoo?".to_owned(),
            "emulation hit an unsupported missing file".to_owned()
        ]
    );
    // Even when the emulator went on and the sample ended.
    let skipped = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Event(EmuEvent::Unsupported {
            what: EmuUnsupported::Instruction,
            address: 0x40_1000,
            name: "vpgatherdd".to_owned(),
        }));
        w.done(EmuStatus::Exited, 5);
    });
    assert_eq!(
        reasons(&skipped),
        ["emulation hit an unsupported instruction: vpgatherdd".to_owned()]
    );
    let bare = run(|w| {
        assert!(w.accept());
        w.done(EmuStatus::Unsupported, 5);
    });
    assert_eq!(
        reasons(&bare),
        ["emulation stopped at something unsupported".to_owned()]
    );
    let faulted = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Event(EmuEvent::Exception {
            address: 0,
            code: 0xC000_0005,
        }));
        w.done(EmuStatus::Faulted, 5);
    });
    assert_eq!(
        reasons(&faulted),
        ["emulation stopped at an unhandled exception".to_owned()]
    );
    let failed = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Done(Done {
            status: EmuStatus::Failed,
            instructions: 0,
            detail: "panic caught\u{1b}".to_owned(),
        }));
    });
    assert_eq!(
        reasons(&failed),
        ["emulation failed: panic caught?".to_owned()]
    );
    let failed_bare = run(|w| {
        assert!(w.accept());
        w.done(EmuStatus::Failed, 0);
    });
    assert_eq!(reasons(&failed_bare), ["emulation failed".to_owned()]);
}

// ---------------------------------------------------------------------------------------------
// Handover to the unpacked program (D-253)
// ---------------------------------------------------------------------------------------------

/// Start and length of the region the scripted sample "unpacks" and runs.
const UNPACKED: (u64, usize) = (0x5000, 64);

impl FakeWorker {
    /// The write → execute fact of the unpacked region (`size` bytes long, as reported).
    fn unpacked(&mut self, size: u64) {
        self.send(FromWorker::Event(EmuEvent::WriteExecute {
            address: UNPACKED.0 + 8,
            size,
        }));
    }

    /// An unimplemented API called by the instruction at `address`.
    fn api_stop(&mut self, address: u64) {
        self.send(FromWorker::Event(EmuEvent::Unsupported {
            what: EmuUnsupported::Api,
            address,
            name: "RtlFlsGetValue2".to_owned(),
        }));
    }

    /// The dump of the whole unpacked region: one repeated byte (no program content).
    fn unpacked_dump(&mut self) {
        self.dump(UNPACKED.0, &[0x90; UNPACKED.1]);
    }

    /// The dump of the whole unpacked region with content that looks like a program.
    fn unpacked_program_dump(&mut self) {
        self.dump(UNPACKED.0, &program_like(UNPACKED.1, 0));
    }
}

/// A deterministic byte stream (xorshift64) for dump contents.
fn stream(len: usize, seed: u64) -> impl Iterator<Item = u8> {
    let mut x = seed | 1;
    std::iter::repeat_with(move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    })
    .take(len)
}

/// `len` bytes in the entropy range of code and its tables (64 byte values: 6 bits per byte).
fn program_like(len: usize, seed: u64) -> Vec<u8> {
    stream(len, 0x9e37_79b9_7f4a_7c15 ^ seed)
        .map(|b| b & 0x3f)
        .collect()
}

/// `len` bytes that look like packed or encrypted data (close to 8 bits per byte).
fn packed_like(len: usize) -> Vec<u8> {
    stream(len, 0x0123_4567_89ab_cdef).collect()
}

#[test]
fn a_run_stopped_by_the_unpacked_program_calling_an_api_handed_over() {
    let outcome = run(|w| {
        assert!(w.accept());
        // The stub patches and runs one byte of itself first (as UPX does).
        w.send(FromWorker::Event(EmuEvent::WriteExecute {
            address: 0x9000,
            size: 1,
        }));
        w.send(FromWorker::Event(EmuEvent::SelfModification {
            address: 0x9000,
            size: 1,
        }));
        w.unpacked(64);
        w.api_stop(0x5010);
        w.api_stop(0x503f);
        w.dump(0x9000, &[0xfc]);
        w.unpacked_program_dump();
        w.done(EmuStatus::Unsupported, 10);
    });
    assert_eq!(
        reasons(&outcome),
        ["emulation hit an unsupported API: RtlFlsGetValue2".to_owned()]
    );
    assert!(!outcome.is_complete());
    // The unpacked code is at least as large as the sample: the program, not a stub.
    assert!(outcome.handed_over(3));
    assert!(outcome.handed_over(64));
    assert!(!outcome.handed_over(65));
}

#[test]
fn other_stops_never_count_as_a_handover() {
    let cases: [(&str, Script); 12] = [
        ("the call is made behind the dump", |w| {
            w.unpacked(64);
            w.api_stop(0x5040);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("the call is made in front of the dump", |w| {
            w.unpacked(64);
            w.api_stop(0x4fff);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("a second call comes from outside the dump", |w| {
            w.unpacked(64);
            w.api_stop(0x5010);
            w.api_stop(0x40_1000);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("the call has no known call site", |w| {
            w.unpacked(64);
            w.api_stop(0);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("nothing unsupported was reported", |w| {
            w.unpacked(64);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("an unsupported instruction as well", |w| {
            w.unpacked(64);
            w.api_stop(0x5010);
            w.send(FromWorker::Event(EmuEvent::Unsupported {
                what: EmuUnsupported::Instruction,
                address: 0x5020,
                name: "vpgatherdd".to_owned(),
            }));
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("a budget ran out as well", |w| {
            w.unpacked(64);
            w.api_stop(0x5010);
            w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                EmuBudget::Trace,
            )));
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("the run ended at the instruction budget", |w| {
            w.unpacked(64);
            w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                EmuBudget::Instructions,
            )));
            w.unpacked_program_dump();
            w.done(EmuStatus::BudgetExhausted, 10);
        }),
        ("the run faulted after the call", |w| {
            w.unpacked(64);
            w.api_stop(0x5010);
            w.unpacked_program_dump();
            w.done(EmuStatus::Faulted, 10);
        }),
        ("the dump is shorter than the region that ran", |w| {
            w.unpacked(65);
            w.api_stop(0x5010);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("the dumped bytes were written but never run", |w| {
            w.send(FromWorker::Event(EmuEvent::WriteExecute {
                address: 0x7000,
                size: 64,
            }));
            w.api_stop(0x5010);
            w.unpacked_program_dump();
            w.done(EmuStatus::Unsupported, 10);
        }),
        ("there is no dump", |w| {
            w.unpacked(64);
            w.api_stop(0x5010);
            w.done(EmuStatus::Unsupported, 10);
        }),
    ];
    for (what, script) in cases {
        // Every script starts with the handshake, the request and the sample.
        let outcome = emulate(
            &EmuWorker::Launcher(Arc::new(Accepting(script))),
            b"\x90\x90\xc3",
            &request(),
        );
        assert!(!outcome.is_complete(), "{what}");
        assert!(!outcome.handed_over(3), "{what}: {outcome:?}");
    }
    // A run that ended by itself is complete; it needs no handover and is none.
    let exited = run(|w| {
        assert!(w.accept());
        w.unpacked(64);
        w.unpacked_dump();
        w.done(EmuStatus::Exited, 10);
    });
    assert!(exited.is_complete());
    assert!(!exited.handed_over(3));
    // A worker that broke the protocol after its `Done`-like facts never hands over.
    let violation = run(|w| {
        assert!(w.accept());
        w.unpacked(64);
        w.api_stop(0x5010);
        w.unpacked_dump();
        w.send(FromWorker::HelloAck {
            version: VERSION,
            worker_version: String::new(),
        });
    });
    assert!(has_reason(&violation, "protocol violation"));
    assert!(!violation.handed_over(3));
}

/// Audit H-1 (D-254): the size of the dump alone does not make it the unpacked program. A
/// stub that pads its decoy up to the size of the file — with zeros, with one repeated byte,
/// or with a copy of data that is still packed — and calls an unimplemented API from there
/// satisfied "at least as large as the sample" at no cost. Only bytes in blocks that look like
/// a program count towards that size.
#[test]
fn a_padded_stub_never_counts_as_a_handover() {
    const AT: u64 = 0x1_4000_1000;
    const LEN: usize = 0x6000;
    const REST: usize = LEN - PROGRAM_BLOCK;
    /// What the region holds.
    type Content = fn() -> Vec<u8>;
    /// A run whose one region is `LEN` bytes of `content`, with the stop called from it.
    fn padded(content: Content) -> EmuOutcome {
        let data = content();
        assert_eq!(data.len(), LEN);
        let mut outcome = EmuOutcome::new();
        outcome.events = vec![
            EmuEvent::WriteExecute {
                address: AT + 0x10,
                size: LEN as u64,
            },
            EmuEvent::Unsupported {
                what: EmuUnsupported::Api,
                address: AT + 0x20,
                name: "RtlFlsGetValue2".to_owned(),
            },
        ];
        outcome.dumps = vec![EmuDump { address: AT, data }];
        outcome.final_status = Some(EmuStatus::Unsupported);
        outcome.apply_final_status("");
        outcome
    }
    /// A harmless decoy of one block in front of `padding`.
    fn decoy_then(padding: Vec<u8>) -> Vec<u8> {
        let mut data = program_like(PROGRAM_BLOCK, 1);
        data.extend(padding);
        data
    }
    // The program: every block counts, so a sample of up to LEN bytes handed over.
    let program = padded(|| program_like(LEN, 2));
    assert_eq!(program_bytes(&program.dumps[0].data), LEN);
    assert!(program.handed_over(LEN));
    assert!(!program.handed_over(LEN + 1));
    // The paddings: the dump is as large as before, at most the decoy block counts.
    let paddings: [(&str, Content); 5] = [
        ("zeros", || decoy_then(vec![0; REST])),
        ("one repeated byte", || decoy_then(vec![0xcc; REST])),
        ("still-packed data", || decoy_then(packed_like(REST))),
        ("zeros with a few bytes set", || {
            let mut padding = vec![0; REST];
            for (i, byte) in padding.iter_mut().enumerate().step_by(16) {
                *byte = (i / 16) as u8;
            }
            decoy_then(padding)
        }),
        ("packed data from the first byte", || packed_like(LEN)),
    ];
    for (what, content) in paddings {
        let outcome = padded(content);
        assert_eq!(outcome.dumps[0].data.len(), LEN, "{what}");
        let counted = program_bytes(&outcome.dumps[0].data);
        assert!(counted <= PROGRAM_BLOCK, "{what}: {counted}");
        // Under the size rule alone every one of these handed over for a LEN-byte sample.
        assert!(!outcome.handed_over(LEN), "{what}");
        assert!(!outcome.handed_over(PROGRAM_BLOCK + 1), "{what}");
    }
}

/// The content check of D-254: which blocks count as a program, and the pinned thresholds.
#[test]
fn program_bytes_counts_only_blocks_that_look_like_a_program() {
    assert_eq!(Entropy::new(3.0), Some(PROGRAM_ENTROPY_MIN));
    assert_eq!(Entropy::new(7.2), Some(PROGRAM_ENTROPY_MAX));
    assert_eq!(PROGRAM_BLOCK, 4096);
    assert_eq!(program_bytes(&[]), 0);
    assert_eq!(program_bytes(&vec![0; 3 * PROGRAM_BLOCK]), 0);
    assert_eq!(program_bytes(&packed_like(3 * PROGRAM_BLOCK)), 0);
    assert_eq!(
        program_bytes(&program_like(3 * PROGRAM_BLOCK + 100, 3)),
        3 * PROGRAM_BLOCK + 100
    );
    // Text counts as well; each block is judged on its own.
    let text: Vec<u8> = b"the unpacked program: nothing to see here\n"
        .iter()
        .copied()
        .cycle()
        .take(2 * PROGRAM_BLOCK)
        .collect();
    assert_eq!(program_bytes(&text), 2 * PROGRAM_BLOCK);
    let mut mixed = program_like(PROGRAM_BLOCK, 4);
    mixed.extend(vec![0; PROGRAM_BLOCK]);
    mixed.extend(packed_like(PROGRAM_BLOCK));
    mixed.extend(program_like(10, 5));
    assert_eq!(program_bytes(&mixed), PROGRAM_BLOCK + 10);
}

/// Audit H-2 (D-254): a write → execute region must come with its whole dump. A sample that
/// keeps part of what it ran out of the dump (memory the worker could not read to the end of
/// the region) no longer leaves a run that "ended by itself" complete on a clean prefix.
#[test]
fn a_region_that_ran_without_its_whole_dump_is_partial() {
    const SHORT: &str = "emulation dump shorter than the region that ran at 0x5008";
    // The dump is one byte shorter than the region.
    let short = run(|w| {
        assert!(w.accept());
        w.unpacked(65);
        w.unpacked_dump();
        w.done(EmuStatus::Exited, 10);
    });
    assert_eq!(reasons(&short), [SHORT.to_owned()]);
    assert!(!short.is_complete());
    assert_eq!(short.dumps.len(), 1);
    // No dump at all (nothing of the region could be read).
    let missing = run(|w| {
        assert!(w.accept());
        w.unpacked(64);
        w.done(EmuStatus::Exited, 10);
    });
    assert_eq!(reasons(&missing), [SHORT.to_owned()]);
    // A dump of the right size that does not hold the executed address.
    let elsewhere = run(|w| {
        assert!(w.accept());
        w.unpacked(64);
        w.dump(0x7000, &[0x90; 64]);
        w.done(EmuStatus::Exited, 10);
    });
    assert_eq!(reasons(&elsewhere), [SHORT.to_owned()]);
    // Two regions, one whole and one cut: the cut one is named.
    let one_of_two = run(|w| {
        assert!(w.accept());
        w.unpacked(64);
        w.send(FromWorker::Event(EmuEvent::WriteExecute {
            address: 0x9000,
            size: 0x2000,
        }));
        w.unpacked_dump();
        w.dump(0x9000, &[0x90; 0x1000]);
        w.done(EmuStatus::Exited, 10);
    });
    assert_eq!(
        reasons(&one_of_two),
        ["emulation dump shorter than the region that ran at 0x9000".to_owned()]
    );
    // The whole region: complete.
    let whole = run(|w| {
        assert!(w.accept());
        w.unpacked(64);
        w.unpacked_dump();
        w.done(EmuStatus::Exited, 10);
    });
    assert!(whole.is_complete(), "{whole:?}");
    // A dump cut by the dump budget keeps its budget reason and gets no second one.
    let budget = run(|w| {
        assert!(w.accept());
        w.unpacked(65);
        w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
            EmuBudget::DumpBytes,
        )));
        w.unpacked_dump();
        w.done(EmuStatus::Exited, 10);
    });
    assert_eq!(
        reasons(&budget),
        ["emulation budget exhausted: dump size limit".to_owned()]
    );
}

#[test]
fn reasons_are_deduplicated_and_bounded() {
    let outcome = run(|w| {
        assert!(w.accept());
        for i in 0..100 {
            w.send(FromWorker::Event(EmuEvent::Unsupported {
                what: EmuUnsupported::Api,
                address: 0,
                name: format!("api{}", i % 50),
            }));
            w.send(FromWorker::Event(EmuEvent::Unsupported {
                what: EmuUnsupported::Api,
                address: 0,
                name: "same".to_owned(),
            }));
        }
        w.done(EmuStatus::Unsupported, 1);
    });
    let reasons = reasons(&outcome);
    assert_eq!(reasons.len(), MAX_REASONS + 1);
    assert_eq!(reasons[MAX_REASONS], "further emulation reasons omitted");
    assert_eq!(outcome.events.len(), 200);
}

// ---------------------------------------------------------------------------------------------
// Crashing and hanging workers
// ---------------------------------------------------------------------------------------------

#[test]
fn a_worker_that_dies_is_partial_and_keeps_earlier_facts() {
    let outcome = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Event(EmuEvent::WriteExecute {
            address: 0x1000,
            size: 16,
        }));
        // Ends without `Done`, as a crashed process would.
    });
    assert!(has_reason(&outcome, "emulation worker ended unexpectedly"));
    assert_eq!(outcome.write_execute().count(), 1);
    assert_eq!(outcome.final_status, None);
    // Dying inside a frame.
    let torn = run(|w| {
        assert!(w.accept());
        let frame = FromWorker::Event(EmuEvent::WriteExecute {
            address: 1,
            size: 1,
        })
        .encode()
        .unwrap();
        w.send_raw(&frame[..frame.len() - 3]);
    });
    assert!(has_reason(&torn, "emulation worker ended unexpectedly"));
    // Dying while the sample is sent.
    let early = run(|w| {
        let _ = w.hello();
    });
    assert!(
        has_reason(&early, "emulation worker ended unexpectedly")
            || has_reason(&early, "failed while receiving the sample"),
        "{early:?}"
    );
}

#[test]
fn a_hung_worker_is_killed_at_the_deadline() {
    let mut req = request();
    req.limits.max_wall_ms = 50;
    let start = Instant::now();
    let outcome = run_with(
        |w| {
            assert!(w.accept());
            w.send(FromWorker::Event(EmuEvent::WriteExecute {
                address: 0x1000,
                size: 16,
            }));
            w.hang();
        },
        &req,
    );
    let elapsed = start.elapsed();
    assert!(
        has_reason(&outcome, "emulation budget exhausted: time limit"),
        "{outcome:?}"
    );
    assert!(has_reason(&outcome, "worker stopped at the deadline"));
    assert_eq!(outcome.write_execute().count(), 1);
    assert!(
        elapsed >= Duration::from_millis(50) + EMU_GRACE,
        "{elapsed:?}"
    );
    assert!(elapsed < Duration::from_millis(50) + EMU_GRACE + Duration::from_secs(5));
    // Hanging before the handshake.
    let start = Instant::now();
    let silent = run_with(|w| w.hang(), &req);
    assert!(has_reason(&silent, "emulation unavailable"), "{silent:?}");
    assert!(start.elapsed() < Duration::from_millis(50) + EMU_GRACE + Duration::from_secs(5));
}

// ---------------------------------------------------------------------------------------------
// Hostile workers
// ---------------------------------------------------------------------------------------------

fn violation(script: Script, needle: &str) {
    let outcome = run(script);
    let all = reasons(&outcome);
    assert!(
        all.iter()
            .any(|r| r.starts_with("emulation worker protocol violation") && r.contains(needle)),
        "{needle}: {all:?}"
    );
}

#[test]
fn hostile_workers_are_protocol_violations() {
    violation(
        |w| {
            assert!(w.accept());
            w.hello_again();
        },
        "a second handshake",
    );
    violation(
        |w| {
            assert!(w.accept());
            for i in 0..9 {
                w.send(FromWorker::ApiCall(ApiCall {
                    caller: i,
                    name: "a".to_owned(),
                }));
            }
            w.done(EmuStatus::Exited, 1);
        },
        "more API trace entries than the limit",
    );
    violation(
        |w| {
            assert!(w.accept());
            for i in 0..5 {
                w.dump(i, b"x");
            }
            w.done(EmuStatus::Exited, 1);
        },
        "more dumps than the limit",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send(FromWorker::DumpStart(DumpStart {
                address: 0,
                len: (4 << 20) + 1,
            }));
        },
        "dumps larger than the limit",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.dump(0, &[1; 3 << 20]);
            w.dump(0, &[2; (1 << 20) + 1]);
        },
        "dumps larger than the limit",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send(FromWorker::DumpData(vec![1]));
        },
        "dump data outside a dump",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send(FromWorker::DumpStart(DumpStart { address: 0, len: 2 }));
            w.send(FromWorker::DumpData(vec![1, 2, 3]));
        },
        "more dump data than announced",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send(FromWorker::DumpStart(DumpStart { address: 0, len: 2 }));
            w.send(FromWorker::DumpData(vec![1]));
            w.done(EmuStatus::Exited, 1);
        },
        "a frame inside a dump",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send(FromWorker::DumpStart(DumpStart { address: 0, len: 2 }));
            w.send(FromWorker::Event(EmuEvent::BudgetExhausted(
                EmuBudget::Time,
            )));
        },
        "a frame inside a dump",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.done(EmuStatus::Exited, 1_000_001);
        },
        "more instructions than the limit",
    );
    violation(
        |w| {
            assert!(w.accept());
            for _ in 0..=MAX_EVENTS {
                w.send(FromWorker::Event(EmuEvent::Exception {
                    address: 0,
                    code: 0,
                }));
            }
            w.done(EmuStatus::Exited, 1);
        },
        "more events than the protocol allows",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send_raw(b"AVE1\x82\x01\x00\x00\x00\x09");
        },
        "malformed frame",
    );
    violation(
        |w| {
            assert!(w.accept());
            w.send_raw(b"AVR1\x86\x00\x00\x00\x00");
        },
        "bad frame magic",
    );
    violation(
        |w| {
            assert!(w.accept());
            let mut long = MAGIC.to_vec();
            long.push(0x85);
            long.extend_from_slice(&u32::MAX.to_le_bytes());
            w.send_raw(&long);
        },
        "above the limit",
    );
}

#[test]
fn a_violation_keeps_earlier_facts_and_never_completes() {
    let outcome = run(|w| {
        assert!(w.accept());
        w.dump(0x1000, b"first");
        w.send(FromWorker::DumpData(vec![1]));
        w.done(EmuStatus::Exited, 1);
    });
    assert!(!outcome.is_complete());
    assert_eq!(outcome.dumps.len(), 1);
    assert_eq!(outcome.final_status, None);
}

#[test]
fn the_dump_byte_cap_of_the_protocol_bounds_any_request() {
    let mut req = request();
    req.limits.max_dump_bytes = MAX_DUMP_BYTES;
    req.limits.max_dumps = 1;
    let outcome = run_with(
        |w| {
            assert!(w.accept());
            // Announces the protocol's largest dump, then sends less and ends.
            w.send(FromWorker::DumpStart(DumpStart {
                address: 0,
                len: MAX_DUMP_BYTES,
            }));
            w.send(FromWorker::DumpData(vec![0; 16]));
        },
        &req,
    );
    // The claim alone allocates nothing; the worker's end is reported.
    assert!(has_reason(&outcome, "emulation worker ended unexpectedly"));
    assert!(outcome.dumps.is_empty());
}

impl FakeWorker {
    fn hello_again(&mut self) {
        self.send(FromWorker::HelloAck {
            version: VERSION,
            worker_version: String::new(),
        });
    }
}

#[test]
fn worker_text_in_events_is_cleaned() {
    let outcome = run(|w| {
        assert!(w.accept());
        w.send(FromWorker::Event(EmuEvent::Unsupported {
            what: EmuUnsupported::Api,
            address: 1,
            name: "x\u{202E}exe.txt".to_owned(),
        }));
        w.done(EmuStatus::Exited, 1);
    });
    assert_eq!(
        outcome.events,
        [EmuEvent::Unsupported {
            what: EmuUnsupported::Api,
            address: 1,
            name: "x?exe.txt".to_owned()
        }]
    );
}
