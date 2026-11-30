// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The separate emulator worker program (Phase 6.5 WP B, docs/PHASE6_5_PLAN.md, D-98, D-99,
//! D-102, D-105, D-107).
//!
//! `libmwemu` (Apache-2.0, pinned `=1.0.2`) runs only here: in its own process, one emulation
//! per process, speaking the permissive `av-emu-proto` pipe protocol with the scanner's client
//! (`av-scan::emu`): **sample in, facts out**. The worker knows nothing about verdicts, signals
//! or rules.
//!
//! - [`serve`] runs one session over a reader/writer pair (the program: its private protocol
//!   pipes, see [`isolate_stdio`]).
//! - [`emulate`] runs one emulation in-process and returns its [`Outcome`] (tests, fuzzing).
//! - [`isolate_stdio`] keeps libmwemu's stray output and console away from the protocol.
//!
//! Constraints (D-98 (a), D-99 (a), D-107): no network (`Config::winver` is never set, no
//! download or ISO API is called, the guest file system is never initialised); no Windows DLL
//! is shipped (PE images run only on Windows with the host's own `System32`/`SysWOW64`, read
//! only; a missing one is `Unsupported(missing file)`); budgets from the request plus the
//! worker's own caps; panics contained (`catch_unwind`, one emulation per process, the client's
//! watchdog). Inside the service the program runs sandboxed (AppContainer + job object, no
//! network capability; Phase 9). Untrusted input: covered by the `emu_worker_run` fuzz target.

// Handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod dlls;
mod emulator;
mod host;
pub mod logcap;
mod server;
mod stdio;
pub mod tracker;

#[cfg(test)]
mod tests;

pub use emulator::{
    CHECK_EVERY, DEFAULT_CODE_ARCH, LOOP_WINDOW, MAX_ALLOC, MAX_FAULTS, Outcome, SEED,
    WORKER_MAX_DUMP, WORKER_MAX_MEMORY, configure, emulate, emulate_from, exception_code,
    image_start, pe_machine,
};
pub use host::{REQUIRED_DLLS, system_dll_folder};
pub use server::{ServeError, WORKER_VERSION, send_outcome, serve};
pub use stdio::{ProtocolPipes, isolate as isolate_stdio};
pub use tracker::Dump;
