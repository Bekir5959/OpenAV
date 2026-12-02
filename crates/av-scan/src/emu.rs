// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Emulation through a separate emulator worker program (Phase 6.5 WP B, docs/PHASE6_5_PLAN.md,
//! D-102, D-103).
//!
//! No emulator is linked into this crate. [`emulate`] starts one worker process per sample, sends
//! the sample and its limits over the worker's stdin (`av-emu-proto` frames, "sample in, facts
//! out") and collects what comes back over its stdout: events (write → execute,
//! self-modification, exceptions, unsupported instructions or APIs, exhausted budgets), a bounded
//! API trace, bounded memory dumps and the final status. The worker reports facts; [`emulate`]
//! never turns them into signals or verdicts. The engine's emulation stage (Phase 6.5 WP C,
//! D-110) does, with the `EMU-*` signal constructors of this module, and scans every dump as an
//! `<emu-dump:0x…>` child object.
//!
//! Everything the worker sends is treated as hostile:
//! - **Double enforcement.** Every limit the worker can be checked against is checked here again:
//!   more events than [`av_emu_proto::MAX_EVENTS`], more trace entries, dumps or
//!   dump bytes than the request allowed, more instructions than the instruction limit, a dump
//!   whose data does not add up to its announced length, any frame inside a dump, a second
//!   handshake or an undecodable frame is a **protocol violation**: the worker is killed and the
//!   outcome is `Partial` ("emulation worker protocol violation: …"). Facts received before the
//!   violation are kept (each was checked on its own; a worker can always hide behaviour, it can
//!   never exceed the limits, hang the scanner or inject a verdict).
//! - **Deadline.** A watchdog kills the worker once the request's wall-clock limit plus
//!   [`EMU_GRACE`] has passed; blocked reads and writes then fail and the outcome is `Partial`
//!   with the time limit as reason.
//! - **Never silent.** No worker (not configured, missing, not startable, wrong handshake) →
//!   `Partial` "emulation unavailable: …"; a worker that dies → `Partial` with its exit status;
//!   a budget that ran out, something unsupported, an unhandled exception, a failed emulator or
//!   a region that ran without its whole dump (D-254) → `Partial` with the reason. `Complete`
//!   means the worker reported that the sample ended by itself with nothing unsupported and no
//!   budget exhausted.
//! - Text from the worker (names, details, version) is bounded by the protocol and control and
//!   bidirectional-formatting characters are replaced before it reaches a report.
//!
//! The program is located by [`EmuWorker`]: by default `av-emu-worker` next to the scanner
//! executable, never through `PATH` or an environment variable. Under the service (Phase 9) the
//! worker is started through an [`EmuWorkerLauncher`] provided by `av-sandbox`. The worker
//! receives only bytes over its pipe: no path, no file handle, no scratch directory (the
//! protocol needs none; one is added here, private and removed on every path as for the RAR
//! worker (D-89), if a worker ever needs one).

use std::fmt;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use av_core::{Entropy, ScanStatus};
pub use av_emu_proto::{
    ApiCall, Arch, Budget as EmuBudget, Event as EmuEvent, Limits as EmuLimits, SampleKind,
    Status as EmuStatus, Unsupported as EmuUnsupported,
};
use av_emu_proto::{
    DumpStart, FromWorker, MAX_DATA, MAX_EVENTS, MAX_SAMPLE, Message, ProtoError, Request,
    ToWorker, VERSION, read_message, write_message,
};

use crate::archive::{
    ChildControl, KillOnDrop, SharedControl, Watchdog, WorkerConnection, clean, kill, wait_for_exit,
};

/// File name of the worker program (plus the platform's executable suffix).
pub const EMU_WORKER_NAME: &str = "av-emu-worker";

/// Time the worker gets after its wall-clock limit (to start, receive the sample and send its
/// dumps and final status) before it is killed.
pub const EMU_GRACE: Duration = Duration::from_secs(2);

/// Most distinct reasons recorded in one outcome; the rest are counted in a last reason.
pub const MAX_REASONS: usize = 32;

/// Execution reached memory the sample wrote itself during emulation (Phase 6.5 WP C, D-110).
/// Source `Emulation`, **Info** (0 points, D-112): every unpacker (UPX included) writes its
/// payload and then runs it, and the stage only emulates objects whose PE analysis already
/// reported packing, so write → execute repeats that evidence instead of adding to it. It
/// explains where the `<emu-dump:0x…>` children come from; the verdict comes from scanning them.
pub const EMU_WX_EXEC_ID: &str = "EMU-WX-EXEC";
/// Info (Phase 6.5 WP C, D-110, H-14): emulation dumped what the sample wrote and then ran,
/// and every dump scanned `Clean` and complete; when every emulation of the object also ended
/// by itself (no budget, unsupported API, fault or run that could not start, D-246) or handed
/// over to the program it unpacked ([`EmuOutcome::handed_over`], D-253), the packer indicators
/// of the PE analysis are capped together at [`UNPACKED_CLEAN_PACKER_CAP`] points. Never lowers
/// a signal of another source and never turns a Malicious or Suspicious child into anything
/// else.
pub const EMU_UNPACKED_CLEAN_ID: &str = "EMU-UNPACKED-CLEAN";
/// Most points the PE packer indicators ([`crate::pe::PACKER_SECTION_ID`],
/// [`crate::pe::HIGH_ENTROPY_CODE_ID`], [`crate::pe::FEW_IMPORTS_ID`],
/// [`crate::pe::WX_SECTION_ID`], [`crate::pe::ENTRY_OUTSIDE_ID`]) contribute together once
/// [`EMU_UNPACKED_CLEAN_ID`] applies.
pub const UNPACKED_CLEAN_PACKER_CAP: u16 = 10;

/// File-infector self-decryption (Phase 6.5 WP E, H-13, D-118): the emulation started at a
/// file-infector candidate ([`crate::pe::infector`]: the entry point in the last section of an
/// unpacked-looking host, or a host `call`/`jmp rel32` into it) executed memory it had written
/// itself, i.e. the appended code decrypted and ran a body. Source `Emulation`, **Suspicious**,
/// confidence [`VIRUS_SELF_DECRYPT_CONFIDENCE`], [`VIRUS_SELF_DECRYPT_SCORE`] points (the
/// `Emulation` cap of 40 makes it Suspicious alone, never Malicious; the source is not
/// decisive). The decrypted body is a `<emu-dump:0x…>` child: a signature there convicts the
/// file through the child.
pub const VIRUS_SELF_DECRYPT_ID: &str = "VIRUS-SELF-DECRYPT";
/// Points of [`VIRUS_SELF_DECRYPT_ID`] (the `Suspicious` threshold).
pub const VIRUS_SELF_DECRYPT_SCORE: u16 = 40;
/// Confidence of [`VIRUS_SELF_DECRYPT_ID`] (high: both the structural hook and the run-time
/// write → execute must hold).
pub const VIRUS_SELF_DECRYPT_CONFIDENCE: u8 = 80;

/// `VIRUS-SELF-DECRYPT` for the candidate described by `hook` (from
/// [`crate::pe::infector::InfectorScan::describe`]) whose emulation executed `regions`
/// self-written regions, the first one at `first`.
#[must_use]
pub fn virus_self_decrypt_signal(hook: &str, regions: usize, first: u64) -> av_core::Signal {
    av_core::Signal::suspicious(
        av_core::SignalSource::Emulation,
        VIRUS_SELF_DECRYPT_CONFIDENCE,
        VIRUS_SELF_DECRYPT_SCORE,
        VIRUS_SELF_DECRYPT_ID,
        format!(
            "emulated from a file-infector candidate ({hook}), the code executed {regions} \
             memory region(s) it had written itself (first at 0x{first:X}): appended code that \
             decrypts and runs a body"
        ),
    )
    .with_attack(["T1554", "T1027.013", "T1140"])
}

/// `EMU-WX-EXEC` for `regions` write → execute regions, the first one executed at `first`.
#[must_use]
pub fn wx_exec_signal(regions: usize, first: u64) -> av_core::Signal {
    av_core::Signal::info(
        av_core::SignalSource::Emulation,
        EMU_WX_EXEC_ID,
        format!(
            "emulation executed {regions} memory region(s) the sample had written itself (first \
             at 0x{first:X}); legitimate packers do this too"
        ),
    )
    .with_attack(["T1027.002", "T1140"])
}

/// Block size of the content check of [`EmuOutcome::handed_over`] (one page).
pub const PROGRAM_BLOCK: usize = 4096;
/// A block of a dump below this Shannon entropy holds no program: zeros, one repeated byte,
/// or a few bytes set in an otherwise empty page. Code, its tables and its strings lie above
/// it (D-254).
pub const PROGRAM_ENTROPY_MIN: Entropy = Entropy::threshold(3.0);
/// A block of a dump above this Shannon entropy is still packed or encrypted data: the
/// threshold of [`crate::pe::HIGH_ENTROPY_CODE_ID`], the indicator the cap would lower.
pub const PROGRAM_ENTROPY_MAX: Entropy = crate::pe::CODE_ENTROPY_THRESHOLD;

/// The bytes of `data` that lie in blocks which look like a program (D-254): `data` is cut
/// into blocks of [`PROGRAM_BLOCK`] bytes, and a block counts when its Shannon entropy is
/// within [`PROGRAM_ENTROPY_MIN`] `..=` [`PROGRAM_ENTROPY_MAX`]. Blank filler and data that
/// is still packed count nothing.
///
/// This recognises what is plainly *not* an unpacked program; it cannot prove that the rest
/// is one (bytes a stub computes, or copies from other code, pass).
#[must_use]
pub fn program_bytes(data: &[u8]) -> usize {
    data.chunks(PROGRAM_BLOCK)
        .filter(|block| {
            let entropy = Entropy::of(block);
            entropy >= PROGRAM_ENTROPY_MIN && entropy <= PROGRAM_ENTROPY_MAX
        })
        .map(<[u8]>::len)
        .sum()
}

/// What the emulations of one object showed about its unpacking: whether clean dumps may lower
/// the packer indicators (D-246, D-253).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unpacking {
    /// Every emulation that was due ran and ended by itself.
    Complete,
    /// Every emulation that was due ran, and each one that did not end by itself handed over
    /// to the program it unpacked ([`EmuOutcome::handed_over`]).
    HandedOver,
    /// Anything else: a run was cut, stopped elsewhere, failed or did not start.
    Incomplete,
}

impl Unpacking {
    /// Whether clean dumps cap the packer indicators.
    #[must_use]
    pub fn caps_packer_indicators(self) -> bool {
        self != Self::Incomplete
    }
}

/// `EMU-UNPACKED-CLEAN` for `dumps` dumps that all scanned clean. `unpacking` says what the
/// emulations of the object showed; the packer indicators are capped only when it
/// [`Unpacking::caps_packer_indicators`] (D-246, D-253).
#[must_use]
pub fn unpacked_clean_signal(dumps: usize, unpacking: Unpacking) -> av_core::Signal {
    let capped =
        format!("the packer indicators count at most {UNPACKED_CLEAN_PACKER_CAP} points together");
    let effect = match unpacking {
        Unpacking::Complete => capped,
        Unpacking::HandedOver => format!(
            "the emulation stopped only at an API the emulator does not implement, called by \
             the unpacked program itself, so {capped}"
        ),
        Unpacking::Incomplete => {
            "the emulation did not complete, so the packer indicators keep their points".to_owned()
        }
    };
    av_core::Signal::info(
        av_core::SignalSource::Emulation,
        EMU_UNPACKED_CLEAN_ID,
        format!(
            "all {dumps} memory dump(s) of what the sample unpacked and ran during emulation \
             scanned clean; {effect}"
        ),
    )
}

/// Where the emulator worker comes from.
#[derive(Clone)]
pub enum EmuWorker {
    /// Start this program as a plain child process. The path must be absolute; it is never
    /// searched on `PATH`.
    Program(PathBuf),
    /// Start the worker through an embedder's launcher (the Phase 9 sandbox hook; tests).
    Launcher(Arc<dyn EmuWorkerLauncher>),
    /// No worker: every emulation is `Partial` with this reason.
    Unavailable(String),
}

impl EmuWorker {
    /// The program next to the running executable (`av-emu-worker[.exe]` in its directory).
    #[must_use]
    pub fn beside_current_exe() -> Self {
        match std::env::current_exe() {
            Ok(exe) => match exe.parent() {
                Some(dir) => Self::Program(
                    dir.join(format!("{EMU_WORKER_NAME}{}", std::env::consts::EXE_SUFFIX)),
                ),
                None => Self::Unavailable("the scanner's own directory is unknown".to_owned()),
            },
            Err(e) => Self::Unavailable(format!("the scanner's own path is unknown: {e}")),
        }
    }
}

impl Default for EmuWorker {
    fn default() -> Self {
        Self::beside_current_exe()
    }
}

impl fmt::Debug for EmuWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(path) => f.debug_tuple("Program").field(path).finish(),
            Self::Launcher(launcher) => f.debug_tuple("Launcher").field(launcher).finish(),
            Self::Unavailable(reason) => f.debug_tuple("Unavailable").field(reason).finish(),
        }
    }
}

impl PartialEq for EmuWorker {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Program(a), Self::Program(b)) => a == b,
            (Self::Launcher(a), Self::Launcher(b)) => {
                std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
            }
            (Self::Unavailable(a), Self::Unavailable(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for EmuWorker {}

/// Starts an emulator worker and hands back its pipes. Implemented by the sandbox launcher
/// (Phase 9) and by tests; [`EmuWorker::Program`] uses a plain child process.
pub trait EmuWorkerLauncher: Send + Sync + fmt::Debug {
    /// Starts one worker for one emulation.
    ///
    /// # Errors
    /// When the worker cannot be started (the outcome is then `Partial`, "emulation
    /// unavailable").
    fn launch(&self) -> io::Result<WorkerConnection>;
}

fn launch_program(path: &Path) -> io::Result<WorkerConnection> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is not absolute (the worker is never searched on PATH)",
        ));
    }
    let mut child = Command::new(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    match (child.stdin.take(), child.stdout.take()) {
        (Some(to_worker), Some(from_worker)) => Ok(WorkerConnection {
            to_worker: Box::new(to_worker),
            from_worker: Box::new(from_worker),
            control: Box::new(ChildControl(child)),
        }),
        _ => {
            let mut control = ChildControl(child);
            crate::archive::WorkerControl::kill(&mut control);
            let _ = crate::archive::WorkerControl::wait(&mut control);
            Err(io::Error::other("the worker's pipes were not created"))
        }
    }
}

/// What to emulate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmuRequest {
    /// What the sample is.
    pub kind: SampleKind,
    /// Architecture hint.
    pub arch: Arch,
    /// The limits (enforced by the worker and re-checked here).
    pub limits: EmuLimits,
    /// Where the emulation starts (Phase 6.5 WP E, D-117): `None` is the image's entry point
    /// (or the first byte of raw code); otherwise an RVA inside the image (an offset into raw
    /// code), validated by the worker.
    pub start_rva: Option<u32>,
}

/// One memory dump received from the worker.
#[derive(Clone, PartialEq, Eq)]
pub struct EmuDump {
    /// Emulated address of the first byte.
    pub address: u64,
    /// The bytes.
    pub data: Vec<u8>,
}

impl EmuDump {
    /// Whether this dump holds the address `executed` and at least `size` bytes: the whole
    /// write → execute region the worker reported there.
    fn covers(&self, executed: u64, size: u64) -> bool {
        let len = u64::try_from(self.data.len()).unwrap_or(u64::MAX);
        executed >= self.address && executed < self.address.saturating_add(len) && len >= size
    }
}

impl fmt::Debug for EmuDump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmuDump")
            .field("address", &format_args!("0x{:X}", self.address))
            .field("len", &self.data.len())
            .finish()
    }
}

/// What one emulation produced: facts, never a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmuOutcome {
    /// `Complete` only when the worker reported that the sample ended by itself with nothing
    /// unsupported and no budget exhausted, and every region it wrote and then ran was dumped
    /// whole (D-254); otherwise `Partial` with the reasons (never
    /// `Unscanned`: emulation is one stage of an object that is scanned anyway).
    pub status: ScanStatus,
    /// The worker's version string (cleaned), once the handshake succeeded.
    pub worker_version: Option<String>,
    /// Events in the order received (names cleaned).
    pub events: Vec<EmuEvent>,
    /// API trace in the order received (names cleaned).
    pub trace: Vec<ApiCall>,
    /// Complete dumps in the order received.
    pub dumps: Vec<EmuDump>,
    /// How the worker said the emulation ended, if it got that far.
    pub final_status: Option<EmuStatus>,
    /// Instructions executed, as reported by the worker.
    pub instructions: Option<u64>,
}

impl EmuOutcome {
    fn new() -> Self {
        Self {
            status: ScanStatus::Complete,
            worker_version: None,
            events: Vec::new(),
            trace: Vec::new(),
            dumps: Vec::new(),
            final_status: None,
            instructions: None,
        }
    }

    fn partial(&mut self, reason: String) {
        if self.status == ScanStatus::Complete {
            self.status = ScanStatus::Partial {
                reasons: Vec::new(),
            };
        }
        let (ScanStatus::Partial { reasons } | ScanStatus::Unscanned { reasons }) =
            &mut self.status
        else {
            return;
        };
        if reasons.contains(&reason) {
            return;
        }
        match reasons.len() {
            n if n < MAX_REASONS => reasons.push(reason),
            n if n == MAX_REASONS => reasons.push("further emulation reasons omitted".to_owned()),
            _ => {}
        }
    }

    /// Whether the emulation completed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.status == ScanStatus::Complete
    }

    /// The write → execute events: `(first executed address, region size)`.
    pub fn write_execute(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.events.iter().filter_map(|e| match e {
            EmuEvent::WriteExecute { address, size } => Some((*address, *size)),
            _ => None,
        })
    }

    /// Whether an emulation that did not end by itself **handed over to the program it
    /// unpacked** (D-253, amends D-246 (b)): the unpacker finished, the unpacked program ran,
    /// and what ended the run is the emulator's API coverage, not the sample's unpacking. All
    /// of this must hold:
    ///
    /// 1. *Only unimplemented API calls stopped the run.* The worker's final status is
    ///    `Unsupported`, every unsupported thing it reported is an API call with a known
    ///    call site, no budget ran out, and the outcome has no other reason (no fault,
    ///    failure, lost worker or protocol violation).
    /// 2. *The unpacked code made those calls.* The instruction that transferred to each of
    ///    them lies inside one dump of this run: the calling code is code the sample wrote
    ///    and then executed, and it is scanned as that dump. The worker reports the address
    ///    of that instruction, not the return address on the emulated stack, which the
    ///    sample chooses (D-254). The dump is a whole write → execute region (as long as the
    ///    region the worker reported, so no part of the unpacked code went unscanned).
    /// 3. *That dump holds a program at least as large as the sample.* Its bytes in blocks
    ///    that look like a program ([`program_bytes`]) are at least `sample_len`: an
    ///    unpacker's output is larger than the packed file it came from, while a first stage,
    ///    or a decoy in front of a payload that is still packed in the file, is smaller than
    ///    that file. Blank filler and data that is still packed do not count (D-254): padding
    ///    a small stub with zeros or with a copy of the packed payload up to the size of the
    ///    file is no program of that size.
    ///
    /// A stop in the packer's own code, a budget, a fault, an unsupported instruction, a small
    /// or padded stub, a dump that was cut, or a call from memory that was not dumped never
    /// qualifies. The caller still has to scan the dumps: this only says which run counts as
    /// having unpacked the program.
    ///
    /// This is a heuristic, not a proof (D-254): a sample written against it can compute, or
    /// copy from other code, a harmless region of its own size that passes the content check,
    /// and call an unimplemented API from it. Like a sample that detects the emulator and
    /// exits (D-246), it earns the cap on the packing heuristics and nothing else.
    #[must_use]
    pub fn handed_over(&self, sample_len: usize) -> bool {
        if self.final_status != Some(EmuStatus::Unsupported) {
            return false;
        }
        let mut callers = Vec::new();
        let mut expected = Vec::new();
        for event in &self.events {
            match event {
                EmuEvent::Unsupported {
                    what: what @ EmuUnsupported::Api,
                    address,
                    name,
                } if *address != 0 => {
                    callers.push(*address);
                    expected.push(unsupported_reason(*what, name));
                }
                EmuEvent::Unsupported { .. } | EmuEvent::BudgetExhausted(_) => return false,
                EmuEvent::WriteExecute { .. }
                | EmuEvent::SelfModification { .. }
                | EmuEvent::Exception { .. } => {}
            }
        }
        if callers.is_empty() || !self.status.reasons().iter().all(|r| expected.contains(r)) {
            return false;
        }
        self.dumps.iter().any(|dump| {
            let len = u64::try_from(dump.data.len()).unwrap_or(u64::MAX);
            let end = dump.address.saturating_add(len);
            let inside = |address: u64| address >= dump.address && address < end;
            dump.data.len() >= sample_len
                && callers.iter().all(|caller| inside(*caller))
                && self
                    .write_execute()
                    .any(|(executed, size)| inside(executed) && size == len)
                && program_bytes(&dump.data) >= sample_len
        })
    }
}

/// The `Partial` reason for something the emulator does not handle.
fn unsupported_reason(what: EmuUnsupported, name: &str) -> String {
    if name.is_empty() {
        format!("emulation hit an unsupported {what}")
    } else {
        format!("emulation hit an unsupported {what}: {name}")
    }
}

/// How the conversation with the worker ended.
enum End {
    /// `Done` was received; its detail text (cleaned).
    Done(String),
    /// No usable worker: the handshake failed.
    Unavailable(String),
    /// The sample could not be delivered.
    SendFailed(String),
    /// The worker's output ended or failed after the sample was sent.
    Lost(String),
    /// The worker broke the protocol.
    Violation(String),
}

/// Emulates `sample` in a separate worker process, within `request.limits`.
///
/// Never fails and never panics on worker behaviour: everything that goes wrong is a `Partial`
/// reason in the outcome (see the module documentation).
#[must_use]
pub fn emulate(worker: &EmuWorker, sample: &[u8], request: &EmuRequest) -> EmuOutcome {
    let mut out = EmuOutcome::new();
    let sample_len = u64::try_from(sample.len()).unwrap_or(u64::MAX);
    if sample.is_empty() {
        out.partial("emulation skipped: the object is empty".to_owned());
        return out;
    }
    if sample_len > MAX_SAMPLE {
        out.partial(format!(
            "emulation skipped: the object is larger than {MAX_SAMPLE} bytes"
        ));
        return out;
    }
    let wire = Request {
        kind: request.kind,
        arch: request.arch,
        limits: request.limits,
        sample_len,
        start_rva: request.start_rva,
    };
    if let Err(e) = ToWorker::Request(wire).encode() {
        out.partial(format!("emulation unavailable: invalid request: {e}"));
        return out;
    }
    let launched = match worker {
        EmuWorker::Unavailable(reason) => Err(reason.clone()),
        EmuWorker::Program(path) => {
            launch_program(path).map_err(|e| format!("cannot start {}: {e}", path.display()))
        }
        EmuWorker::Launcher(launcher) => launcher
            .launch()
            .map_err(|e| format!("cannot start the worker: {e}")),
    };
    let connection = match launched {
        Ok(connection) => connection,
        Err(reason) => {
            out.partial(format!("emulation unavailable: {reason}"));
            return out;
        }
    };
    let WorkerConnection {
        to_worker,
        from_worker,
        control,
    } = connection;
    let control: SharedControl = Arc::new(Mutex::new(control));
    let mut guard = KillOnDrop(Some(Arc::clone(&control)));
    let limit = Duration::from_millis(request.limits.max_wall_ms).saturating_add(EMU_GRACE);
    let watchdog = match Watchdog::start(Arc::clone(&control), Some(limit)) {
        Ok(watchdog) => Some(watchdog),
        Err(e) => {
            out.partial(format!(
                "emulation unavailable: cannot start the worker's watchdog: {e}"
            ));
            None
        }
    };
    let end = if watchdog.is_some() {
        let mut session = Session::new(&mut out, request.limits, to_worker, from_worker);
        let end = session.run(sample, wire);
        // Closing the pipes lets a worker that is still reading or writing finish.
        drop(session);
        Some(end)
    } else {
        drop((to_worker, from_worker));
        None
    };
    let exited = wait_for_exit(&control);
    let fired = watchdog.is_some_and(Watchdog::stop);
    guard.0 = None;
    let status = match exited {
        Some(status) => status,
        None => {
            kill(&control);
            control
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .wait()
        }
    };
    let Some(end) = end else {
        return out;
    };
    match end {
        End::Done(detail) => out.apply_final_status(&detail),
        End::Unavailable(reason) => {
            out.partial(format!("emulation unavailable: {reason} ({status})"));
        }
        End::SendFailed(reason) | End::Lost(reason) if fired => {
            out.partial(format!(
                "emulation budget exhausted: {} (worker stopped at the deadline: {reason}; {status})",
                EmuBudget::Time
            ));
        }
        End::SendFailed(reason) => out.partial(format!(
            "emulation unavailable: the worker failed while receiving the sample: {reason} \
             ({status})"
        )),
        End::Lost(reason) => out.partial(format!(
            "emulation worker ended unexpectedly: {reason} ({status})"
        )),
        End::Violation(reason) => {
            out.partial(format!("emulation worker protocol violation: {reason}"));
        }
    }
    out
}

impl EmuOutcome {
    /// Turns the received events and the final status into `Partial` reasons.
    fn apply_final_status(&mut self, detail: &str) {
        let mut budget_reported = false;
        let mut unsupported_reported = false;
        let mut reasons = Vec::new();
        for event in &self.events {
            match event {
                EmuEvent::BudgetExhausted(budget) => {
                    budget_reported = true;
                    reasons.push(format!("emulation budget exhausted: {budget}"));
                }
                EmuEvent::Unsupported { what, name, .. } => {
                    unsupported_reported = true;
                    reasons.push(unsupported_reason(*what, name));
                }
                EmuEvent::WriteExecute { .. }
                | EmuEvent::SelfModification { .. }
                | EmuEvent::Exception { .. } => {}
            }
        }
        match self.final_status {
            Some(EmuStatus::Exited) | None => {}
            Some(EmuStatus::BudgetExhausted) if !budget_reported => {
                reasons.push("emulation budget exhausted".to_owned());
            }
            Some(EmuStatus::Unsupported) if !unsupported_reported => {
                reasons.push("emulation stopped at something unsupported".to_owned());
            }
            Some(EmuStatus::BudgetExhausted | EmuStatus::Unsupported) => {}
            Some(EmuStatus::Faulted) => {
                reasons.push("emulation stopped at an unhandled exception".to_owned());
            }
            Some(EmuStatus::Failed) if detail.is_empty() => {
                reasons.push("emulation failed".to_owned());
            }
            Some(EmuStatus::Failed) => reasons.push(format!("emulation failed: {detail}")),
        }
        // A region that ran must have been dumped whole (D-254): the worker reads a dump from
        // the emulated memory, and a region it could not read to its end (unmapped by the time
        // it ran) would otherwise leave a clean prefix standing for all of it. A dump cut by
        // the dump budgets already has its budget reason above.
        let dumps_cut = self.events.iter().any(|e| {
            matches!(
                e,
                EmuEvent::BudgetExhausted(EmuBudget::Dumps | EmuBudget::DumpBytes)
            )
        });
        if !dumps_cut {
            for (executed, size) in self.write_execute() {
                if !self.dumps.iter().any(|d| d.covers(executed, size)) {
                    reasons.push(format!(
                        "emulation dump shorter than the region that ran at 0x{executed:X}"
                    ));
                }
            }
        }
        for reason in reasons {
            self.partial(reason);
        }
    }
}

/// The dump being received.
struct CurrentDump {
    start: DumpStart,
    data: Vec<u8>,
}

/// One conversation with a worker.
struct Session<'o> {
    out: &'o mut EmuOutcome,
    limits: EmuLimits,
    to_worker: BufWriter<Box<dyn Write + Send>>,
    from_worker: BufReader<Box<dyn Read + Send>>,
    events: u32,
    dump_bytes: u64,
    current: Option<CurrentDump>,
}

impl<'o> Session<'o> {
    fn new(
        out: &'o mut EmuOutcome,
        limits: EmuLimits,
        to_worker: Box<dyn Write + Send>,
        from_worker: Box<dyn Read + Send>,
    ) -> Self {
        Self {
            out,
            limits,
            to_worker: BufWriter::new(to_worker),
            from_worker: BufReader::new(from_worker),
            events: 0,
            dump_bytes: 0,
            current: None,
        }
    }

    fn send(&mut self, msg: &ToWorker) -> Result<(), ProtoError> {
        write_message(&mut self.to_worker, msg)
    }

    fn flush(&mut self) -> Result<(), ProtoError> {
        self.to_worker.flush().map_err(ProtoError::from)
    }

    fn recv(&mut self) -> Result<FromWorker, ProtoError> {
        read_message::<FromWorker, _>(&mut self.from_worker)
    }

    fn run(&mut self, sample: &[u8], request: Request) -> End {
        let hello = self
            .send(&ToWorker::Hello { version: VERSION })
            .and_then(|()| self.flush());
        if let Err(e) = hello {
            return End::Unavailable(format!("handshake failed: {e}"));
        }
        match self.recv() {
            Ok(FromWorker::HelloAck {
                version,
                worker_version,
            }) if version == VERSION => {
                self.out.worker_version = Some(clean(&worker_version));
            }
            Ok(FromWorker::HelloAck { version, .. }) => {
                return End::Unavailable(format!("protocol version {version} is not supported"));
            }
            Ok(_) => return End::Unavailable("handshake failed: unexpected frame".to_owned()),
            Err(e) => return End::Unavailable(format!("handshake failed: {e}")),
        }
        if let Err(e) = self.send_sample(request, sample) {
            return End::SendFailed(e.to_string());
        }
        loop {
            let frame = match self.recv() {
                Ok(frame) => frame,
                Err(e @ (ProtoError::Eof | ProtoError::Truncated | ProtoError::Io(_))) => {
                    return End::Lost(e.to_string());
                }
                Err(e) => return End::Violation(e.to_string()),
            };
            match self.handle(frame) {
                Ok(None) => {}
                Ok(Some(detail)) => return End::Done(detail),
                Err(violation) => return End::Violation(violation.to_owned()),
            }
        }
    }

    fn send_sample(&mut self, request: Request, sample: &[u8]) -> Result<(), ProtoError> {
        self.send(&ToWorker::Request(request))?;
        for chunk in sample.chunks(MAX_DATA) {
            self.send(&ToWorker::Data(chunk.to_vec()))?;
        }
        self.send(&ToWorker::End)?;
        self.flush()
    }

    /// Handles one frame: `Ok(Some(detail))` ends the conversation (`Done`), `Err` is a
    /// violation.
    fn handle(&mut self, frame: FromWorker) -> Result<Option<String>, &'static str> {
        if self.current.is_some() && !matches!(frame, FromWorker::DumpData(_)) {
            return Err("a frame inside a dump");
        }
        match frame {
            FromWorker::HelloAck { .. } => Err("a second handshake"),
            FromWorker::Event(event) => {
                self.events = self.events.saturating_add(1);
                if self.events > MAX_EVENTS {
                    return Err("more events than the protocol allows");
                }
                self.out.events.push(clean_event(event));
                Ok(None)
            }
            FromWorker::ApiCall(call) => {
                let max = usize::try_from(self.limits.max_trace).unwrap_or(usize::MAX);
                if self.out.trace.len() >= max {
                    return Err("more API trace entries than the limit");
                }
                self.out.trace.push(ApiCall {
                    caller: call.caller,
                    name: clean(&call.name),
                });
                Ok(None)
            }
            FromWorker::DumpStart(start) => {
                let max = usize::try_from(self.limits.max_dumps).unwrap_or(usize::MAX);
                if self.out.dumps.len() >= max {
                    return Err("more dumps than the limit");
                }
                let total = self.dump_bytes.saturating_add(start.len);
                if total > self.limits.max_dump_bytes {
                    return Err("dumps larger than the limit");
                }
                self.dump_bytes = total;
                // Grown as data arrives: the announced length is only a claim.
                self.current = Some(CurrentDump {
                    start,
                    data: Vec::new(),
                });
                Ok(None)
            }
            FromWorker::DumpData(chunk) => {
                let current = self.current.as_mut().ok_or("dump data outside a dump")?;
                let have = u64::try_from(current.data.len()).unwrap_or(u64::MAX);
                let more = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                if have.saturating_add(more) > current.start.len {
                    return Err("more dump data than announced");
                }
                current.data.extend_from_slice(&chunk);
                if u64::try_from(current.data.len()).unwrap_or(u64::MAX) == current.start.len
                    && let Some(done) = self.current.take()
                {
                    self.out.dumps.push(EmuDump {
                        address: done.start.address,
                        data: done.data,
                    });
                }
                Ok(None)
            }
            FromWorker::Done(done) => {
                if done.instructions > self.limits.max_instructions {
                    return Err("more instructions than the limit");
                }
                self.out.final_status = Some(done.status);
                self.out.instructions = Some(done.instructions);
                Ok(Some(clean(&done.detail)))
            }
        }
    }
}

fn clean_event(event: EmuEvent) -> EmuEvent {
    match event {
        EmuEvent::Unsupported {
            what,
            address,
            name,
        } => EmuEvent::Unsupported {
            what,
            address,
            name: clean(&name),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests;
