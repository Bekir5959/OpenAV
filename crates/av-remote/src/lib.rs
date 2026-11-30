// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Off-device analysis plumbing for Phase 11 (`docs/PHASE11_PLAN.md`, D-180..D-183): everything
//! that sandbox detonation (`av-detonate`) and the LLM analyst (`av-llm`) share.
//!
//! - [`endpoint`]: strict validation of configured base URLs (no user info, query, fragment;
//!   plain HTTP only for loopback or an explicit opt-in).
//! - [`http`]: bounded request/response types, the [`http::HttpTransport`] trait and the strict
//!   HTTP/1.1 response parser; [`plain`] is the `std::net` client, `winhttp` the Windows (HTTPS)
//!   backend; [`http::system_transport`] picks one. No transport follows redirects.
//! - [`multipart`]: `multipart/form-data` bodies for file uploads.
//! - [`secret`]: API tokens and keys from an environment variable or a file, redacted in `Debug`.
//! - [`log`]: the append-only, hash-chained analysis log (acceptance: "reports and votes are
//!   logged").
//! - [`consent`]: consent scopes, notice texts and the consent state derived from the log.
//!
//! Nothing here sends anything by itself: callers check consent first (`docs/PRIVACY.md`).
//! Platform-independent, except the WinHTTP backend (Windows only).
#![deny(clippy::indexing_slicing)]

pub mod consent;
pub mod endpoint;
pub mod http;
pub mod log;
pub mod multipart;
pub mod plain;
pub mod secret;
pub mod time;
#[cfg(windows)]
pub mod winhttp;
