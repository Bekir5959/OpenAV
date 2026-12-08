// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The OpenAV service (Phase 9, `docs/PHASE9_PLAN.md`, D-160..D-179).
//!
//! * [`components`]: the supervised components — state, progress, stall limit, restarts with
//!   back-off (Phase 9.5 WP 1).
//! * [`admission`]: which IPC connections are served at a time (slots reserved for
//!   administrators and the watchdog, limits per process and user), D-230.
//! * [`core`]: the platform-neutral core — data layout, configuration, the tamper-evident
//!   event log (`av-tlog`), the definition store (`av-update`), the sandboxed worker pool
//!   (`av-worker`/`av-sandbox`) and the IPC verbs (`av-ipc`).
//! * [`guard`]: the ransomware guard and behaviour engine on the protection-hub thread, its
//!   sensor with restarts, and its log records (Phase 9.5 WP A).
//! * [`driver`]: the minifilter driver dispatcher with the shared verdict cache, the exec
//!   pool and reconnects (Phase 9.5 WP C).
//! * [`memscan`]: the memory-scanner feed for suspicious processes (Phase 9.5 WP B).
//! * [`host`]: starts and stops the service's loops (console mode and the Windows service)
//!   and runs the watchdog loop.
//! * [`install`]: what an installation guarantees about its programs — an install directory
//!   only administrators can change, and the programs' digests recorded under the
//!   installation key (D-231).
//! * [`integrity`]: user-mode self-protection — the integrity monitor over the protected items
//!   (binaries, configuration, key, data directory, SCM registration), D-176.
//! * [`realtime`]: the `av-rt` pipeline with the platform sensors, scanning through workers.
//! * [`response`]: the default response policy (P-VK-1): what a detection leads to.
//! * [`watchdog`]: progress-based supervision decisions (dead or frozen → restart, alarms
//!   queued until the service answers again).
//! * [`platform`]: the event-log fallback; on Windows the SCM integration (service main,
//!   control handler, install/uninstall).
//!
//! What user mode cannot do before the Phase 10 driver is written down in THREAT_MODEL
//! (T-206..T-230): an administrator can stop, kill, patch or unregister all of this; the
//! service makes such tampering evident and recovers what it can.

// Crate handles untrusted input (IPC requests and configuration, driver messages): use `get`
// instead of slice indexing (D-258).
#![deny(clippy::indexing_slicing)]

pub mod admission;
pub mod app;
pub mod components;
pub mod config;
pub mod core;
pub mod driver;
pub mod findings;
pub mod guard;
pub mod host;
pub mod install;
pub mod integrity;
pub mod machine;
pub mod memscan;
pub mod netmon;
pub mod platform;
pub mod realtime;
pub mod response;
pub mod scan;
pub mod watchdog;

pub use crate::config::{Config, Layout, ResponseMode};
pub use crate::core::{CoreOptions, ServiceCore};
pub use crate::integrity::{Check, Finding, ProtectedItem};
