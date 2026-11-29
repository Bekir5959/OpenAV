// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The separate RAR worker program (docs/RAR_WORKER_PLAN.md, D-63, D-80).
//!
//! UnRAR (vendored C++ in `unrar_sys`, UnRAR licence) lives only here: in a program whose binary
//! contains UnRAR plus permissively licensed glue and no AGPL crate, which talks to the scanner
//! over the generic `av-rar-proto` pipe protocol (archive in, entries out). The worker knows
//! nothing about verdicts, signals or rules; it reports facts.
//!
//! - [`serve`] runs one session over a reader/writer pair (the program: stdin/stdout).
//! - [`walk_container`] walks an in-memory container through any [`Channel`] (tests, fuzzing).
//! - [`Budget`] enforces the client's limits (D-19); the client charges everything it receives
//!   to its own budget again and never trusts this one.
//!
//! The container is spooled to a private, randomly named temporary file (UnRAR can only open
//! paths; D-19, D-35) inside the private directory the client names with `--spool-dir`
//! ([`serve_in`], D-89; the client removes that directory after the worker has ended, also
//! when it had to kill it); extracted content never touches the disk and only travels over
//! the pipe.
//! One archive per process; inside the service the program runs sandboxed (AppContainer + job
//! object, Phase 9). Parser of untrusted input: covered by the `rar_worker_walk` and
//! `rar_worker_serve` fuzz targets (`crates/av-rar-worker/fuzz`).

// Handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

mod budget;
mod rar;
mod server;
mod walker;

#[cfg(test)]
mod testkit;
#[cfg(test)]
mod tests;

pub use budget::Budget;
pub use server::{ServeError, WORKER_VERSION, serve, serve_in, walk_container};
pub use walker::Channel;
