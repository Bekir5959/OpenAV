// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Decision logic of the OpenAV kernel drivers (the minifilter, the disk filter and the ELAM driver), free of FFI and of the kernel (D-200).
//!
//! Everything here is `no_std`, allocation-free, lock-free (atomics only, so callable at any IRQL
//! the callers run at) and tested on the development host. The kernel crate `av-driver` only
//! translates between Filter Manager / object-manager structures and these types, so the parts
//! that decide *what happens* can be reviewed and tested without a test-signing VM.
//!
//! - [`altitude`]: the test altitude shared by the driver, the INF and the VM scripts (D-232).
//! - [`userbuf`]: the user-space range check before a client buffer is copied (D-232).
//! - [`access`]: which handle rights are removed for protected processes (D-204).
//! - [`protected`]: the fixed, lock-free table of protected process IDs (D-204).
//! - [`policy`]: modes, send outcomes and the fail-open rule (D-202).
//! - [`inflight`]: the bound on concurrent requests to user mode (D-202).
//! - [`client`]: the single connected user-mode client (D-203).
//! - [`volume`] and [`section`]: which volumes are attached and which section creations are
//!   decision points (D-201).
//! - [`control`]: control messages from the client (D-203).
//! - [`exchange`]: validation of the client's verdict replies (D-202).
//! - [`stats`]: counters that make every fail-open event visible (D-202).
//! - [`frozen`] and [`registry`]: what is denied to frozen processes and which registry keys are
//!   protected or audited (Phase 13 WP 5, D-441).
//! - [`disk`]: what the disk upper filter `av-disk` guards and refuses (Phase 13 WP 6, D-444).
//! - [`elam`]: what the early-launch driver `av-elam` answers and records about boot drivers
//!   (Phase 13 WP 7, D-446).
#![no_std]

pub mod access;
pub mod altitude;
pub mod client;
pub mod control;
pub mod disk;
pub mod elam;
pub mod exchange;
pub mod frozen;
pub mod inflight;
pub mod policy;
pub mod protected;
pub mod registry;
pub mod section;
pub mod stats;
pub mod userbuf;
pub mod volume;
