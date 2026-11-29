// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Scan engine: SHA-256 hash DB, YARA-X, file type detection, bounded archive extraction, PE
//! analysis, overlay carving, padding removal and file name tricks. Handles untrusted input;
//! inside the service it runs only in the worker process (in Phase 1 it runs in-process inside
//! the CLI).
//!
//! The detection modules (`filetype`, `names`, `pe`, `archive`, `carve`, `hashdb`, `yara`) do
//! not call each other; [`engine`] combines them into a per-object report tree.
//!
//! Platform-independent.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod archive;
pub mod carve;
pub mod engine;
pub mod filetype;
pub mod hashdb;
pub mod names;
pub mod pe;
pub mod yara;
