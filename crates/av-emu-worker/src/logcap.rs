// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Turns libmwemu's own diagnostics into facts.
//!
//! libmwemu 1.0.2 reports an unimplemented API, an unimplemented instruction, a system DLL
//! missing from its maps folder or a jump into library code it cannot serve only through the
//! `log` facade (and then stops or raises #UD). The worker installs a small logger that keeps
//! the warnings and errors of the `libmwemu` target which match those messages (at most
//! [`MAX_CAPTURED`] per emulation, nothing else is formatted or kept) and maps them to
//! [`Event::Unsupported`]. The message formats are those of the pinned version (`=1.0.2`); they
//! are re-checked on every version bump (D-105, D-107). If a format ever changes, a fact is lost
//! but the final status stays honest: the worker reports [`av_emu_proto::Status::Exited`] only on
//! positive evidence that the sample ended by itself.

use std::sync::{Mutex, OnceLock, PoisonError};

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

static CAPTURED: Mutex<Vec<Captured>> = Mutex::new(Vec::new());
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
        if let Some(captured) = parse(&text) {
            let mut list = CAPTURED.lock().unwrap_or_else(PoisonError::into_inner);
            if list.len() < MAX_CAPTURED && !list.contains(&captured) {
                list.push(captured);
            }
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

/// Clears the facts before an emulation.
pub fn reset() {
    CAPTURED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

/// Takes the facts captured since [`reset`].
pub fn take() -> Vec<Captured> {
    std::mem::take(&mut *CAPTURED.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Takes the mnemonic of the last "Unimplemented instruction" diagnostic, if one is pending.
pub fn take_instruction() -> Option<String> {
    let mut list = CAPTURED.lock().unwrap_or_else(PoisonError::into_inner);
    let at = list
        .iter()
        .rposition(|c| matches!(c, Captured::Instruction(_)))?;
    match list.remove(at) {
        Captured::Instruction(name) => Some(name),
        Captured::Fact(_) => None,
    }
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

/// Parses one libmwemu 1.0.2 diagnostic (see the module documentation for the formats).
#[must_use]
pub fn parse(text: &str) -> Option<Captured> {
    // common/fallback.rs: "stopping at unimplemented API 0x{addr} {api} at 0x{rip}: {reason}"
    if let Some(rest) = text.strip_prefix("stopping at unimplemented API ") {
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
