// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The libmwemu backend: one emulation of one sample within the request's limits, as facts.
//!
//! - **Configuration** ([`configure`]): instruction limit, wall-clock timeout, fault limit and
//!   loop window from the request and the worker's own caps; no tracing, no console, no dump
//!   files, no network endpoint emulation, no real-DLL ("SSDT") execution, deterministic random
//!   source. `Config::winver` is never set and no download or ISO API is ever called, so
//!   libmwemu's only network code (the Microsoft symbol server, `ureq`) is unreachable; its
//!   guest file system is never initialised, so emulated file APIs cannot touch host files.
//! - **Raw code** ([`SampleKind::Code`]) is mapped as one RWX region and called like a
//!   function: its return address is a sentinel page, and reaching it means the code ended by
//!   itself. No operating system is simulated (no PEB, no DLLs) on any host.
//! - **Images** ([`SampleKind::Image`], PE32/PE32+) run only on Windows, with the host's own
//!   `System32`/`SysWOW64` DLLs ([`crate::host`]); elsewhere, or for other formats and
//!   architectures, the outcome is `Unsupported`.
//! - **Facts** come from libmwemu's hooks: CPU writes (`on_memory_write`) and executed
//!   addresses (`on_pre_instruction`) give write → execute and self-modification
//!   ([`crate::tracker`]); a written-then-executed range is dumped when it is first executed,
//!   across the maps it spans and whatever protection the sample gave its pages
//!   ([`read_range`]);
//!   exceptions (`on_exception`) and API calls (`on_winapi_call`) are recorded; unimplemented
//!   APIs/instructions and missing DLLs come from libmwemu's diagnostics ([`crate::logcap`]);
//!   the unimplemented API that stops a run is reported at the instruction that transferred to
//!   it (D-254).
//! - **Budgets**: libmwemu stops at the instruction limit; the worker checks the wall clock and
//!   the emulated memory every [`CHECK_EVERY`] instructions and stops the emulation itself.
//! - **Panics** (libmwemu has many `unwrap`s) are contained with `catch_unwind`: the outcome is
//!   `Failed` with the panic message, and the facts collected before stay.
//!
//! - **Start address** (Phase 6.5 WP E, D-117): by default the image's entry point or the first
//!   byte of raw code. A request's `start_rva` moves the start after the normal load (DLL
//!   closure, relocations, TLS callbacks unchanged): for raw code an offset into the code, for an
//!   image an RVA that must lie inside a section and the image ([`image_start`]) and be mapped;
//!   otherwise the outcome is `Unsupported` (format) and nothing runs.
//!
//! `Exited` is reported only on positive evidence that the sample ended by itself: raw code
//! returned to the sentinel, or an image called a process/thread exit API and libmwemu stopped.

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::time::{Duration, Instant};

use av_emu_proto::{
    ApiCall, Arch, Budget, Done, Event, Limits, MAX_DETAIL, MAX_DUMPS, MAX_TRACE, SampleKind,
    Status, Unsupported, clip,
};
use libmwemu::config::Config;
use libmwemu::emu::Emu;
use libmwemu::maps::mem64::Permission;

use crate::logcap::{self, Captured};
use crate::tracker::{Collector, Dump, PAGE};

/// Largest emulated memory the worker allows, whatever the request says (1 GiB).
pub const WORKER_MAX_MEMORY: u64 = 1 << 30;
/// Largest single dump (64 MiB); the request's total dump budget still applies.
pub const WORKER_MAX_DUMP: u64 = 64 << 20;
/// Largest single allocation inside the emulation (libmwemu's default, 16 MiB).
pub const MAX_ALLOC: u64 = 0x00ff_ffff;
/// Exceptions after which libmwemu stops (`Config::max_faults`).
pub const MAX_FAULTS: u32 = 64;
/// libmwemu's loop window (`Config::loop_limit`): when fewer than 100 distinct addresses run
/// within this many instructions, the emulation stops as a stalled (anti-emulation) loop.
pub const LOOP_WINDOW: u64 = 20_000_000;
/// The wall clock and the emulated memory are checked every this many instructions.
pub const CHECK_EVERY: u64 = 1024;
/// Seed of the emulated random source (`rdrand`/`rdseed`), for reproducible outcomes.
pub const SEED: u64 = 0x4f70_656e_4156_0001;
/// Architecture of raw code without a hint.
pub const DEFAULT_CODE_ARCH: Arch = Arch::X86;

/// Exit APIs whose call (followed by libmwemu stopping) means the sample ended by itself.
const EXIT_APIS: &[&str] = &[
    "ExitProcess",
    "RtlExitUserProcess",
    "NtTerminateProcess",
    "ZwTerminateProcess",
    "TerminateProcess",
    "ExitThread",
    "RtlExitUserThread",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
];

/// What one emulation produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Facts, then the budget events ([`Budget::Events`] last).
    pub events: Vec<Event>,
    /// API trace (at most the request's trace limit).
    pub trace: Vec<ApiCall>,
    /// Dumps of written-then-executed ranges (within the request's dump limits).
    pub dumps: Vec<Dump>,
    /// Final status.
    pub done: Done,
}

/// The limits the worker really applies: the request's, capped by the worker's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Effective {
    max_instructions: u64,
    deadline: Duration,
    max_memory: u64,
    max_dumps: u32,
    max_dump_bytes: u64,
    max_trace: u32,
}

impl Effective {
    fn new(limits: &Limits) -> Self {
        Self {
            max_instructions: limits.max_instructions.max(1),
            deadline: Duration::from_millis(limits.max_wall_ms.max(1)),
            max_memory: limits.max_memory.clamp(1, WORKER_MAX_MEMORY),
            max_dumps: limits.max_dumps.min(MAX_DUMPS),
            max_dump_bytes: limits.max_dump_bytes,
            max_trace: limits.max_trace.min(MAX_TRACE),
        }
    }
}

/// Why the worker itself stopped the emulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Time,
    Memory,
}

/// The emulator configuration of one run (see the module documentation).
pub fn configure(cfg: &mut Config, limits: &Limits) {
    let eff = Effective::new(limits);
    cfg.max_instructions = Some(eff.max_instructions);
    #[allow(clippy::cast_precision_loss)] // at most 600,000 ms: exact in an f64
    let secs = eff.deadline.as_millis() as f64 / 1000.0;
    cfg.timeout_secs = Some(secs);
    cfg.max_faults = Some(MAX_FAULTS);
    cfg.loop_limit = LOOP_WINDOW;
    cfg.loops = false;
    cfg.seed = Some(SEED);
    cfg.max_alloc_size = MAX_ALLOC.min(eff.max_memory);
    // Quiet and passive: no tracing, no console, no dump files, no network endpoint, no real
    // DLL code, no host file system, never a Windows version (no download path).
    cfg.verbose = 0;
    cfg.verbose_at = None;
    cfg.verbose_start = 0;
    cfg.verbose_end = 0;
    cfg.nocolors = true;
    cfg.trace_mem = false;
    cfg.trace_calls = false;
    cfg.trace_regs = false;
    cfg.trace_reg = false;
    cfg.trace_string = false;
    cfg.trace_flags = false;
    cfg.trace_filename = None;
    cfg.stack_trace = false;
    cfg.console = false;
    cfg.console2 = false;
    cfg.console_enabled = false;
    cfg.command = None;
    cfg.inspect = false;
    cfg.endpoint = false;
    cfg.entropy = false;
    cfg.memory_guard = false;
    cfg.dump_on_exit = false;
    cfg.dump_filename = None;
    cfg.emulate_winapi = false;
    cfg.emulate_winapi_once = false;
    cfg.enable_threading = false;
    cfg.skip_unimplemented = false;
    cfg.stop_on_unimplemented = true;
    cfg.short_circuit_sleep = true;
    cfg.soft_exception_recovery = false;
    cfg.exit_position = 0;
}

/// Emulates `sample` within `limits` from its normal start. Never panics on sample behaviour.
#[must_use]
pub fn emulate(sample: &[u8], kind: SampleKind, arch: Arch, limits: &Limits) -> Outcome {
    emulate_from(sample, kind, arch, limits, None)
}

/// Emulates `sample` within `limits`, starting at `start` (see the module documentation;
/// `None` is the normal start). Never panics on sample behaviour.
#[must_use]
pub fn emulate_from(
    sample: &[u8],
    kind: SampleKind,
    arch: Arch,
    limits: &Limits,
    start: Option<u32>,
) -> Outcome {
    let started = Instant::now();
    let eff = Effective::new(limits);
    let collector = Rc::new(RefCell::new(Collector::new(
        eff.max_trace,
        eff.max_dumps,
        eff.max_dump_bytes,
        WORKER_MAX_DUMP,
    )));
    logcap::install();
    logcap::reset();
    // Everything that touches libmwemu runs inside `catch_unwind`.
    let executed = Rc::new(Cell::new(0_u64));
    let run = catch_unwind(AssertUnwindSafe(|| {
        run(
            sample, kind, arch, start, &eff, started, &collector, &executed,
        )
    }));
    let (status, instructions, detail) = match run {
        Ok(result) => result,
        Err(payload) => {
            drain_diagnostics(&mut collector.borrow_mut());
            (
                Status::Failed,
                executed.get(),
                format!("the emulator panicked: {}", panic_text(payload.as_ref())),
            )
        }
    };
    // A panic inside a hook unwinds past its borrow guard, which releases the borrow.
    let collector = match Rc::try_unwrap(collector) {
        Ok(cell) => cell.into_inner(),
        Err(shared) => std::mem::replace(&mut *shared.borrow_mut(), Collector::new(0, 0, 0, 0)),
    };
    let (events, trace, dumps) = collector.finish();
    Outcome {
        events,
        trace,
        dumps,
        done: Done {
            status,
            instructions: instructions.min(eff.max_instructions),
            detail: clip(&detail, MAX_DETAIL).to_owned(),
        },
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "unknown panic".to_owned()
    }
}

/// A finished run: status, instructions, detail.
type RunResult = (Status, u64, String);

fn unsupported(collector: &RefCell<Collector>, what: Unsupported, name: &str) -> RunResult {
    collector.borrow_mut().fact(Event::Unsupported {
        what,
        address: 0,
        name: clip(name, av_emu_proto::MAX_NAME).to_owned(),
    });
    (Status::Unsupported, 0, String::new())
}

/// How the sample is loaded.
enum Target {
    Code(Arch),
    Image(Arch),
}

/// Decides what to load: raw code with its architecture, or a PE image (header checked here,
/// so libmwemu never sees another format: no ELF/Mach-O loader, no host libraries).
fn target(sample: &[u8], kind: SampleKind, arch: Arch) -> Result<Target, (Unsupported, String)> {
    match kind {
        SampleKind::Code => Ok(Target::Code(match arch {
            Arch::Auto => DEFAULT_CODE_ARCH,
            other => other,
        })),
        SampleKind::Image => {
            let machine =
                pe_machine(sample).ok_or((Unsupported::Format, "not a PE image".to_owned()))?;
            let image_arch = match machine {
                0x014c => Arch::X86,
                0x8664 => Arch::X64,
                0xaa64 => return Err((Unsupported::Arch, "ARM64 PE image".to_owned())),
                other => {
                    return Err((Unsupported::Arch, format!("PE machine type 0x{other:04x}")));
                }
            };
            if arch != Arch::Auto && arch != image_arch {
                return Err((
                    Unsupported::Arch,
                    format!("the image is {image_arch}, the request said {arch}"),
                ));
            }
            Ok(Target::Image(image_arch))
        }
    }
}

/// The COFF machine field of a PE image (`MZ`, `e_lfanew`, `PE\0\0`), if `data` is one.
#[must_use]
pub fn pe_machine(data: &[u8]) -> Option<u16> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32::from_le_bytes(data.get(0x3c..0x40)?.try_into().ok()?);
    let at = usize::try_from(lfanew).ok()?;
    if data.get(at..at.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let machine = data.get(at.checked_add(4)?..at.checked_add(6)?)?;
    Some(u16::from_le_bytes(machine.try_into().ok()?))
}

/// Checks a requested start RVA of a PE image against its headers: it must lie below
/// `SizeOfImage` and inside the mapped range of a section (`VirtualAddress` up to
/// `VirtualAddress + VirtualSize`, or the raw size when the virtual size is 0). `Err` names why
/// not. The caller also checks that the address is mapped after the load.
///
/// # Errors
/// When the image does not parse or the RVA is outside the image or every section.
pub fn image_start(sample: &[u8], rva: u32) -> Result<(), String> {
    let mut opts = goblin::pe::options::ParseOptions::default();
    opts.parse_attribute_certificates = false;
    opts.parse_resources = false;
    opts.parse_imports = false;
    opts.parse_tls_data = false;
    opts.parse_mode = goblin::options::ParseMode::Permissive;
    let parsed = catch_unwind(AssertUnwindSafe(|| {
        goblin::pe::PE::parse_with_opts(sample, &opts).map(|pe| {
            let size_of_image = pe
                .header
                .optional_header
                .map(|o| o.windows_fields.size_of_image);
            let sections: Vec<(u32, u32)> = pe
                .sections
                .iter()
                .map(|s| {
                    let size = if s.virtual_size == 0 {
                        s.size_of_raw_data
                    } else {
                        s.virtual_size
                    };
                    (s.virtual_address, size)
                })
                .collect();
            (size_of_image, sections)
        })
    }));
    let (size_of_image, sections) = match parsed {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(e)) => return Err(format!("the image does not parse: {e}")),
        Err(_) => return Err("the image does not parse (the PE parser panicked)".to_owned()),
    };
    let Some(size_of_image) = size_of_image else {
        return Err("the image has no optional header".to_owned());
    };
    if rva >= size_of_image {
        return Err(format!(
            "start RVA 0x{rva:x} is beyond the image (size 0x{size_of_image:x})"
        ));
    }
    let inside = sections.iter().any(|&(va, size)| {
        rva >= va && u64::from(rva) < u64::from(va).saturating_add(u64::from(size))
    });
    if inside {
        Ok(())
    } else {
        Err(format!("start RVA 0x{rva:x} is outside every section"))
    }
}

fn new_emu(arch: Arch, eff: &Effective) -> Emu {
    let mut emu = match arch {
        Arch::X64 => libmwemu::emu64(),
        Arch::X86 | Arch::Auto => libmwemu::emu32(),
    };
    configure(
        &mut emu.cfg,
        &Limits {
            max_instructions: eff.max_instructions,
            max_wall_ms: u64::try_from(eff.deadline.as_millis()).unwrap_or(u64::MAX),
            max_memory: eff.max_memory,
            max_dumps: eff.max_dumps,
            max_dump_bytes: eff.max_dump_bytes,
            max_trace: eff.max_trace,
        },
    );
    emu.maps.max_alloc_size = emu.cfg.max_alloc_size;
    emu
}

/// Shared state of the hooks.
struct Watch {
    collector: Rc<RefCell<Collector>>,
    /// Instructions seen by the pre-instruction hook (reported after a panic).
    executed: Rc<Cell<u64>>,
    stop: Rc<Cell<Option<Stop>>>,
    exit_called: Rc<Cell<bool>>,
}

fn install_hooks(emu: &mut Emu, eff: &Effective, started: Instant, watch: &Watch) {
    let collector = Rc::clone(&watch.collector);
    emu.hooks
        .on_memory_write(move |_emu, _ip, addr, bits, value| {
            collector
                .borrow_mut()
                .on_write(addr, u64::from(bits.div_ceil(8)));
            value
        });

    let collector = Rc::clone(&watch.collector);
    let stop = Rc::clone(&watch.stop);
    let deadline = eff.deadline;
    let max_memory = eff.max_memory;
    let executed = Rc::clone(&watch.executed);
    emu.hooks.on_pre_instruction(move |emu, pc, _ins, _size| {
        // An unimplemented API met while this instruction executes is reported at `pc`.
        logcap::executing(pc);
        let region = collector.borrow_mut().on_execute(pc);
        if let Some((start, end)) = region {
            dump(emu, &collector, pc, start, end);
        }
        let counter = executed.get().wrapping_add(1);
        executed.set(counter);
        if counter.is_multiple_of(CHECK_EVERY) && stop.get().is_none() {
            let over = if started.elapsed() >= deadline {
                Some(Stop::Time)
            } else if emu_memory(emu) > max_memory {
                Some(Stop::Memory)
            } else {
                None
            };
            if let Some(reason) = over {
                stop.set(Some(reason));
                emu.stop();
            }
        }
        // `true`: execute the instruction (`false` would skip it).
        true
    });

    let collector = Rc::clone(&watch.collector);
    emu.hooks.on_exception(move |_emu, ip, kind| {
        let kind = format!("{kind:?}");
        let event = if kind == "IllegalInstruction"
            && let Some(mnemonic) = logcap::take_instruction()
        {
            Event::Unsupported {
                what: Unsupported::Instruction,
                address: ip,
                name: mnemonic,
            }
        } else {
            Event::Exception {
                address: ip,
                code: exception_code(&kind),
            }
        };
        collector.borrow_mut().fact(event);
        // `true`: let libmwemu deliver the exception to the sample's handlers.
        true
    });

    let collector = Rc::clone(&watch.collector);
    let exit_called = Rc::clone(&watch.exit_called);
    emu.hooks.on_winapi_call(move |emu, caller, api| {
        let name = api_name(emu, api);
        let bare = name.rsplit('!').next().unwrap_or(&name);
        if EXIT_APIS.contains(&bare) {
            exit_called.set(true);
        }
        collector.borrow_mut().api_call(caller, &name);
        // `true`: let libmwemu run its implementation of the API.
        true
    });
}

/// Emulated memory in bytes (sum of all maps).
fn emu_memory(emu: &Emu) -> u64 {
    u64::try_from(emu.maps.size()).unwrap_or(u64::MAX)
}

/// `module!name` of an API address (or `module!0x…` when the export is unknown).
fn api_name(emu: &mut Emu, api: u64) -> String {
    let module = emu
        .maps
        .get_addr_name(api)
        .map(|map| map.split('.').next().unwrap_or(map).to_owned());
    let export = emu.api_addr_to_name(api);
    match (module, export.is_empty()) {
        (Some(module), false) => format!("{module}!{export}"),
        (Some(module), true) => format!("{module}!0x{api:x}"),
        (None, false) => export,
        (None, true) => format!("0x{api:x}"),
    }
}

/// Windows exception code for libmwemu's exception kinds (by their `Debug` names; the type is
/// not exported). Unknown kinds give `STATUS_ACCESS_VIOLATION`.
#[must_use]
pub fn exception_code(kind: &str) -> u32 {
    match kind {
        "Int3" => 0x8000_0003,
        "Div0" => 0xC000_0094,
        "SignChangeOnDivision" => 0xC000_0095,
        "IllegalInstruction" => 0xC000_001D,
        "HeapNoMemory" => 0xC000_0017,
        _ => 0xC000_0005,
    }
}

/// Dumps the written range `[start, end)` that `pc` just started executing, within the dump
/// budget: from its start, or — when the range is larger than the allowance and `pc` lies
/// beyond it — a window centred on `pc`. The range is read across adjacent maps
/// ([`read_range`], D-253).
pub(crate) fn dump(emu: &Emu, collector: &RefCell<Collector>, pc: u64, start: u64, end: u64) {
    let want = end.saturating_sub(start);
    let allowed = collector.borrow_mut().dump_allowance(want);
    if allowed == 0 {
        return;
    }
    let from = if pc.saturating_sub(start) < allowed {
        start
    } else {
        pc.saturating_sub(allowed / 2).max(start)
    };
    let bytes = read_range(emu, from, allowed.min(end.saturating_sub(from)));
    if bytes.is_empty() {
        return;
    }
    collector.borrow_mut().dump(from, bytes);
}

/// Reads up to `len` bytes of emulated memory at `from`, map after map: every section of an
/// image is a map of its own, and an in-place unpacker (UPX) writes one range across them, so
/// a read that ended with the first map left the rest of what was unpacked unscanned (D-253).
///
/// This is an analysis read of the maps' backing bytes, not a guest read: the protection the
/// sample gave a page does not apply (D-254). libmwemu maps `PAGE_EXECUTE` to execute-only
/// and `PAGE_NOACCESS` to nothing, so a guest read ended at the first such page and a sample
/// could keep the tail of what it ran out of its dump. Ends early only at the first byte that
/// is not mapped; the client then sees a dump shorter than the region that ran.
fn read_range(emu: &Emu, from: u64, len: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut at = from;
    let mut left = len;
    while left > 0 {
        let Some(mem) = emu.maps.get_mem_by_addr(at) else {
            break;
        };
        let in_map = mem.get_bottom().saturating_sub(at).min(left);
        let take = usize::try_from(in_map).unwrap_or(0);
        if take == 0 {
            break;
        }
        let Some(chunk) = usize::try_from(at.saturating_sub(mem.get_base()))
            .ok()
            .and_then(|offset| mem.get_bytes_range(offset, take))
        else {
            break;
        };
        bytes.extend_from_slice(&chunk);
        at = at.saturating_add(in_map);
        left = left.saturating_sub(in_map);
    }
    bytes
}

#[allow(clippy::too_many_arguments)]
fn run(
    sample: &[u8],
    kind: SampleKind,
    arch: Arch,
    start: Option<u32>,
    eff: &Effective,
    started: Instant,
    collector: &Rc<RefCell<Collector>>,
    executed: &Rc<Cell<u64>>,
) -> RunResult {
    let target = match target(sample, kind, arch) {
        Ok(target) => target,
        Err((what, name)) => return unsupported(collector, what, &name),
    };
    if let (Target::Image(_), Some(rva)) = (&target, start)
        && let Err(why) = image_start(sample, rva)
    {
        return unsupported(collector, Unsupported::Format, &why);
    }
    let watch = Watch {
        collector: Rc::clone(collector),
        executed: Rc::clone(executed),
        stop: Rc::new(Cell::new(None)),
        exit_called: Rc::new(Cell::new(false)),
    };
    let (mut emu, sentinel, _sample_file) = match target {
        Target::Code(arch) => {
            let mut emu = new_emu(arch, eff);
            install_hooks(&mut emu, eff, started, &watch);
            if let Err(e) = emu.load_code_bytes(sample) {
                return unsupported(collector, Unsupported::Format, &e.message);
            }
            if let Some(offset) = start {
                // The protocol keeps the offset below the sample length; checked again here.
                if usize::try_from(offset).is_ok_and(|o| o < sample.len()) {
                    let at = emu.pc().saturating_add(u64::from(offset));
                    emu.set_pc(at);
                } else {
                    return unsupported(
                        collector,
                        Unsupported::Format,
                        &format!("start offset 0x{offset:x} is outside the code"),
                    );
                }
            }
            let Some(sentinel) = return_sentinel(&mut emu) else {
                return (
                    Status::Failed,
                    0,
                    "cannot map the return sentinel".to_owned(),
                );
            };
            (emu, Some(sentinel), None)
        }
        Target::Image(arch) => match load_image(sample, arch, eff, started, &watch) {
            Ok((mut emu, file)) => {
                if let Some(rva) = start {
                    // After the normal load: the image base is known and the TLS callbacks
                    // have run; the start must be mapped memory of the image.
                    let at = emu.base.saturating_add(u64::from(rva));
                    if emu.maps.get_mem_by_addr(at).is_none() {
                        return unsupported(
                            collector,
                            Unsupported::Format,
                            &format!("start RVA 0x{rva:x} is not mapped"),
                        );
                    }
                    emu.set_pc(at);
                }
                (emu, None, Some(file))
            }
            Err(result) => return result,
        },
    };
    let memory = emu_memory(&emu);
    if memory > eff.max_memory {
        let mut collector = collector.borrow_mut();
        drain_diagnostics(&mut collector);
        collector.budget(Budget::Memory);
        return (
            Status::BudgetExhausted,
            emu.instruction_count,
            String::new(),
        );
    }
    if watch.stop.get().is_none() && started.elapsed() >= eff.deadline {
        watch.stop.set(Some(Stop::Time));
    }
    // A budget may already have run out while loading (libmwemu runs an image's TLS callbacks
    // inside `load_code`, and resets its own stop flag afterwards): then the run is skipped.
    let result = if watch.stop.get().is_some() {
        Ok(0)
    } else {
        emu.run(sentinel)
    };
    let status = classify(&emu, &result, sentinel, eff, started, &watch);
    let detail = match (&status, &result) {
        (Status::Failed, Err(e)) => e.message.clone(),
        (Status::Failed, Ok(_)) => "the emulation stopped without a reported reason".to_owned(),
        _ => String::new(),
    };
    (status, emu.instruction_count, detail)
}

/// Maps a page that raw code returns to; reaching it ends the run as `Exited`.
fn return_sentinel(emu: &mut Emu) -> Option<u64> {
    let at = emu.maps.alloc(PAGE)?;
    emu.maps
        .create_map("av-return", at, PAGE, Permission::READ_EXECUTE)
        .ok()?;
    let pushed = if emu.cfg.is_x64() {
        emu.stack_push64(at)
    } else {
        emu.stack_push32(u32::try_from(at).ok()?)
    };
    pushed.then_some(at)
}

/// What must stay alive while a PE image is emulated: the private sample file and the private
/// folder with the DLL closure (D-113).
#[cfg(windows)]
type SampleFile = (crate::host::SampleFile, crate::dlls::MapsFolder);
#[cfg(not(windows))]
type SampleFile = ();

/// Loads a PE image with the host's system DLLs (Windows only).
fn load_image(
    sample: &[u8],
    arch: Arch,
    eff: &Effective,
    started: Instant,
    watch: &Watch,
) -> Result<(Emu, SampleFile), RunResult> {
    let folder = match crate::host::system_dll_folder(arch) {
        Ok(folder) => folder,
        Err(e) => {
            let what = if e.kind() == std::io::ErrorKind::Unsupported {
                Unsupported::Format
            } else {
                Unsupported::MissingFile
            };
            return Err(unsupported(&watch.collector, what, &e.to_string()));
        }
    };
    for dll in crate::host::REQUIRED_DLLS {
        if !folder.join(dll).is_file() {
            return Err(unsupported(&watch.collector, Unsupported::MissingFile, dll));
        }
    }
    load_image_from(sample, arch, eff, started, watch, &folder)
}

#[cfg(windows)]
fn load_image_from(
    sample: &[u8],
    arch: Arch,
    eff: &Effective,
    started: Instant,
    watch: &Watch,
    folder: &std::path::Path,
) -> Result<(Emu, SampleFile), RunResult> {
    let file = crate::host::SampleFile::create(sample).map_err(|e| {
        (
            Status::Failed,
            0,
            format!("cannot create the private sample file: {e}"),
        )
    })?;
    let Some(path) = file.path().to_str() else {
        return Err((
            Status::Failed,
            0,
            "the private sample file has a non-Unicode path".to_owned(),
        ));
    };
    // Only the normal-import closure, not the whole system folder (D-113, `crate::dlls`).
    let maps = crate::dlls::MapsFolder::build(sample, folder).map_err(|e| {
        (
            Status::Failed,
            0,
            format!("cannot prepare the private system DLL folder: {e}"),
        )
    })?;
    let Some(maps_path) = maps.path().to_str() else {
        return Err(unsupported(
            &watch.collector,
            Unsupported::MissingFile,
            "the private system DLL folder has a non-Unicode path",
        ));
    };
    let mut emu = new_emu(arch, eff);
    // The maps folder is set directly (not `set_maps_folder`, which may create a directory).
    emu.cfg.maps_folder = maps_path.to_owned();
    install_hooks(&mut emu, eff, started, watch);
    let loaded = emu.load_code(path);
    // A DLL left out by a limit is reported by libmwemu itself when something binds it (the
    // filter below keeps every "missing" note once anything was left out).
    drain_load_diagnostics(&mut watch.collector.borrow_mut(), folder, &maps);
    if let Err(e) = loaded {
        return Err(unsupported(
            &watch.collector,
            Unsupported::Format,
            &e.message,
        ));
    }
    Ok((emu, (file, maps)))
}

/// Moves the diagnostics of the image load into the collector, except "missing DLL" notes for
/// DLLs the host has but the closure did not reach: those are delay-load-only dependencies that
/// libmwemu tried to bind eagerly (D-113), not something the sample needed. A DLL the host does
/// not have, one left out by a limit, and every later (run-time) note stay facts.
#[cfg(windows)]
fn drain_load_diagnostics(
    collector: &mut Collector,
    system: &std::path::Path,
    maps: &crate::dlls::MapsFolder,
) {
    let limited = !maps.left_out.is_empty();
    for captured in logcap::take() {
        match captured {
            Captured::Fact(Event::Unsupported {
                what: Unsupported::MissingFile,
                name,
                ..
            }) if !limited
                && crate::dlls::normalize(&name).is_some_and(|dll| {
                    !maps.dlls.contains(&dll) && system.join(&dll).is_file()
                }) => {}
            Captured::Fact(event) => collector.fact(event),
            Captured::Instruction(name) => collector.fact(Event::Unsupported {
                what: Unsupported::Instruction,
                address: 0,
                name,
            }),
        }
    }
}

#[cfg(not(windows))]
fn load_image_from(
    _sample: &[u8],
    _arch: Arch,
    _eff: &Effective,
    _started: Instant,
    watch: &Watch,
    _folder: &std::path::Path,
) -> Result<(Emu, SampleFile), RunResult> {
    Err(unsupported(
        &watch.collector,
        Unsupported::Format,
        "PE images are emulated only on Windows",
    ))
}

/// Moves the facts taken from libmwemu's diagnostics into the collector.
fn drain_diagnostics(collector: &mut Collector) {
    for captured in logcap::take() {
        match captured {
            Captured::Fact(event) => collector.fact(event),
            Captured::Instruction(name) => collector.fact(Event::Unsupported {
                what: Unsupported::Instruction,
                address: 0,
                name,
            }),
        }
    }
}

/// The final status (see the module documentation for the order of the checks).
fn classify(
    emu: &Emu,
    result: &Result<u64, libmwemu::err::MwemuError>,
    sentinel: Option<u64>,
    eff: &Effective,
    started: Instant,
    watch: &Watch,
) -> Status {
    let mut collector = watch.collector.borrow_mut();
    drain_diagnostics(&mut collector);
    let stop = watch.stop.get();
    if stop == Some(Stop::Time) || started.elapsed() >= eff.deadline {
        collector.budget(Budget::Time);
        return Status::BudgetExhausted;
    }
    if stop == Some(Stop::Memory) {
        collector.budget(Budget::Memory);
        return Status::BudgetExhausted;
    }
    if emu.instruction_count >= eff.max_instructions {
        collector.budget(Budget::Instructions);
        return Status::BudgetExhausted;
    }
    if let (Some(sentinel), Ok(pc)) = (sentinel, result)
        && *pc == sentinel
    {
        return Status::Exited;
    }
    if watch.exit_called.get() && emu.process_terminated {
        return Status::Exited;
    }
    let events = collector.events();
    if events
        .iter()
        .any(|e| matches!(e, Event::Unsupported { .. }))
    {
        return Status::Unsupported;
    }
    let exception_seen = events.iter().any(|e| matches!(e, Event::Exception { .. }));
    if let Err(e) = result
        && e.message.contains("infinite loop")
    {
        // A one-instruction loop: it would only have burned the instruction budget.
        collector.budget(Budget::Instructions);
        return Status::BudgetExhausted;
    }
    if result.is_err() || exception_seen || emu.fault_count > 0 {
        if !exception_seen {
            // An instruction failed without raising an exception (libmwemu returns from the
            // run on e.g. `ud2` or `hlt`): a fault at the current address, no Windows code.
            collector.fact(Event::Exception {
                address: emu.pc(),
                code: 0,
            });
        }
        return Status::Faulted;
    }
    if !emu.process_terminated {
        // Nothing failed and nothing stopped the process: libmwemu left a stalled,
        // low-diversity loop (`Config::loop_limit`).
        collector.budget(Budget::Instructions);
        return Status::BudgetExhausted;
    }
    Status::Failed
}
