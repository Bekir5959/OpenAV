// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Turns libmwemu's own diagnostics into facts.
//!
//! libmwemu 1.0.2 reports an unimplemented API, an unimplemented instruction, a system DLL
//! missing from its maps folder or a jump into library code it cannot serve only through the
//! `log` facade (and then stops or raises #UD). The worker installs a small logger that keeps
//! the warnings and errors of the `libmwemu` target which match those messages (at most
//! [`MAX_CAPTURED`] per emulation, nothing else is formatted or kept) and maps them to
//! [`Event::Unsupported`]; the unimplemented API that stops an emulation is reported at the
//! address of the instruction that transferred to it, not at the return address libmwemu
//! prints ([`executing`], D-254). The message formats are those of the pinned version
//! (`=1.0.2`); they are re-checked on every version bump (D-105, D-107). If a format ever
//! changes, a fact is lost but the final status stays honest: the worker reports
//! [`av_emu_proto::Status::Exited`] only on positive evidence that the sample ended by itself.
//!
//! The facts are kept **per thread**: libmwemu runs an emulation synchronously on the calling
//! thread and logs from it, so each emulation sees only its own diagnostics, also when several
//! emulations run concurrently in one process (the library's tests; Windows CI run 32 showed a
//! process-wide buffer handing one test's load-time notes to another). The worker program runs
//! one emulation per process (D-107) either way.

use std::cell::{Cell, RefCell};
use std::sync::OnceLock;

use av_emu_proto::{Event, MAX_NAME, Unsupported, clip};

/// Most facts kept from one emulation's diagnostics.
pub const MAX_CAPTURED: usize = 64;

/// A fact taken from a diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Captured {
    /// A finished fact.
    Fact(Event),
    /// "Unimplemented instruction" (its mnemonic); the #UD exception that follows carries the
    /// address.
    Instruction(String),
}

thread_local! {
    static CAPTURED: RefCell<Vec<Captured>> = const { RefCell::new(Vec::new()) };
    /// Address of the instruction this thread's emulation is executing (0: none yet).
    static EXECUTING: Cell<u64> = const { Cell::new(0) };
}

/// Start of libmwemu's diagnostic for the unimplemented API that stops an emulation.
const API_STOP: &str = "stopping at unimplemented API ";

/// Tells the capture which instruction this thread's emulation is about to execute (the
/// worker's pre-instruction hook calls it for every instruction).
pub fn executing(pc: u64) {
    EXECUTING.set(pc);
}

/// The fact for the diagnostic `text`, with the address the worker reports for it.
///
/// For the unimplemented API that stops the emulation, libmwemu prints the return address it
/// popped from the emulated stack. The sample chooses that value (`push <address>` followed
/// by `jmp [API]`), so it says nothing about who made the call. The diagnostic is written
/// while the transferring instruction (`call`, `jmp` or `ret`) executes: the address reported
/// is that instruction's ([`executing`]), which the sample cannot forge (D-254). It is 0 when
/// no instruction has executed yet.
fn fact(text: &str) -> Option<Captured> {
    match parse(text)? {
        Captured::Fact(Event::Unsupported {
            what: Unsupported::Api,
            name,
            ..
        }) if text.starts_with(API_STOP) => Some(Captured::Fact(Event::Unsupported {
            what: Unsupported::Api,
            address: EXECUTING.get(),
            name,
        })),
        other => Some(other),
    }
}
static INSTALLED: OnceLock<bool> = OnceLock::new();

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn && metadata.target().starts_with("libmwemu")
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let text = record.args().to_string();
        if let Some(captured) = fact(&text) {
            CAPTURED.with_borrow_mut(|list| {
                if list.len() < MAX_CAPTURED && !list.contains(&captured) {
                    list.push(captured);
                }
            });
        }
    }

    fn flush(&self) {}
}

static LOGGER: Capture = Capture;

/// Installs the capturing logger once per process. Returns whether it is the active logger
/// (`false` when the embedding process installed another one first: the facts are then not
/// captured, which only loses detail, never makes an outcome look complete).
pub fn install() -> bool {
    *INSTALLED.get_or_init(|| {
        let ok = log::set_logger(&LOGGER).is_ok();
        if ok {
            log::set_max_level(log::LevelFilter::Warn);
        }
        ok
    })
}

/// Clears this thread's facts and its executing address before an emulation.
pub fn reset() {
    CAPTURED.with_borrow_mut(Vec::clear);
    EXECUTING.set(0);
}

/// Takes the facts this thread captured since [`reset`].
pub fn take() -> Vec<Captured> {
    CAPTURED.with_borrow_mut(std::mem::take)
}

/// Takes the mnemonic of this thread's last "Unimplemented instruction" diagnostic, if one is
/// pending.
pub fn take_instruction() -> Option<String> {
    CAPTURED.with_borrow_mut(|list| {
        let at = list
            .iter()
            .rposition(|c| matches!(c, Captured::Instruction(_)))?;
        match list.remove(at) {
            Captured::Instruction(name) => Some(name),
            Captured::Fact(_) => None,
        }
    })
}

fn hex(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("0x")?;
    let end = digits
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(digits.len());
    u64::from_str_radix(digits.get(..end)?, 16).ok()
}

fn name(text: &str) -> String {
    clip(text.trim(), MAX_NAME).to_owned()
}

fn unsupported(what: Unsupported, address: u64, text: &str) -> Captured {
    Captured::Fact(Event::Unsupported {
        what,
        address,
        name: name(text),
    })
}

/// Parses one libmwemu 1.0.2 diagnostic (see the module documentation for the formats). The
/// addresses are the ones the text carries; the capture replaces the one of the API stop
/// ([`executing`]).
#[must_use]
pub fn parse(text: &str) -> Option<Captured> {
    // common/fallback.rs: "stopping at unimplemented API 0x{addr} {api} at 0x{rip}: {reason}"
    // (`rip` is the return address popped from the emulated stack).
    if let Some(rest) = text.strip_prefix(API_STOP) {
        let mut parts = rest.split(' ');
        let _api_addr = parts.next()?;
        let api = parts.next()?;
        let caller = match (parts.next(), parts.next()) {
            (Some("at"), Some(rip)) => hex(rip).unwrap_or(0),
            _ => 0,
        };
        return Some(unsupported(Unsupported::Api, caller, api));
    }
    // winapi64 gateway: "winmm: unimplemented API {name}"
    if let Some(api) = text.strip_prefix("winmm: unimplemented API ") {
        return Some(unsupported(Unsupported::Api, 0, &format!("winmm!{api}")));
    }
    // winapi64/winapi32: "unhandled import {dll}!{api}"
    if let Some(api) = text.strip_prefix("unhandled import ") {
        return Some(unsupported(Unsupported::Api, 0, api));
    }
    // instruction_pointer.rs: "jump into library code at 0x{addr} that no winapi stub can serve — stopping"
    if let Some(rest) = text.strip_prefix("jump into library code at ")
        && rest.contains("that no winapi stub can serve")
    {
        return Some(unsupported(Unsupported::Api, hex(rest).unwrap_or(0), ""));
    }
    // winver.rs: "winver: {dll} missing from the bundled maps; pass --winver to fetch it"
    // (the worker never passes a Windows version: nothing is fetched, the file is reported).
    if let Some(rest) = text.strip_prefix("winver: ")
        && let Some((dll, _)) = rest.split_once(" missing from the bundled maps")
    {
        return Some(unsupported(Unsupported::MissingFile, 0, dll));
    }
    // engine/mod.rs: "{pos} Unimplemented instruction: {mnemonic:?} — raising #UD"
    if let Some((_, rest)) = text.split_once(" Unimplemented instruction: ") {
        let mnemonic = rest.split(' ').next().unwrap_or_default();
        return Some(Captured::Instruction(name(mnemonic)));
    }
    None
}
