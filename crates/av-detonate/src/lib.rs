// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Sandbox detonation through CAPE (Phase 11, `docs/PHASE11_PLAN.md`, D-184, D-185).
//!
//! CAPE (GPL-3.0) is a **separate service** reached only over its REST API (`apiv2`); no CAPE code
//! is linked, vendored or ported (D-99 (e)). A CAPE installation and its analysis VMs are the
//! operator's; this crate is only the client.
//!
//! - [`client`]: consent check, hash-first lookup, upload, polling with backoff and a deadline,
//!   report download — every step written to the analysis log (`av_remote::log`).
//! - [`api`]: parsers for the small API answers (task creation, search, status).
//! - [`report`]: the bounded subset of the JSON report kept as [`report::DetonationFacts`].
//! - [`signals`]: facts → signals of source `Detonation` (cap 60, never decisive, never benign).
//! - [`backend`]: what every backend shares — backend kind, preflight report, request and
//!   summary shapes for clients (D-427).
//! - [`bounded`]: capped, lenient deserialization helpers.
//! - [`wsb`]: local detonation in Windows Sandbox (`docs/WSB_PLAN.md`): `.wsb` generation, the
//!   recorder's job and result formats, the strict result parser and its signals.
//!
//! Every answer from the sandbox is untrusted input (fuzz targets `cape_report_parse`,
//! `cape_api_parse` and `wsb_result_parse`). Platform-independent.
#![deny(clippy::indexing_slicing)]

pub mod api;
pub mod backend;
pub mod bounded;
pub mod client;
pub mod report;
pub mod signals;
pub mod wsb;
