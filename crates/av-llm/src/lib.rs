// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! (Optional, Phase 11) LLM analysis of structured evidence (`docs/PHASE11_PLAN.md`,
//! D-186..D-189). A single vote that can only make a verdict more suspicious; never the sole
//! decision maker.
//!
//! - [`evidence`]: the minimised evidence summary (no file bytes, no paths, no names; bounded).
//! - [`prompt`]: fixed instructions plus the evidence fenced with a random nonce, as data.
//! - [`provider`]: the Claude Messages API and OpenAI-compatible providers behind
//!   [`provider::LlmProvider`]; no tools are ever offered.
//! - [`vote`]: strict parsing of the model's answer and its mapping to one `Llm` signal (cap 25,
//!   never decisive, never `Benign`).
//! - [`analyst`]: consent, logging of the exact evidence sent, the vote or the failure.
//!
//! Off by default: nothing is sent without a configuration and a recorded consent
//! (`av_remote::consent`). Platform-independent.
#![deny(clippy::indexing_slicing)]

pub mod analyst;
pub mod evidence;
pub mod prompt;
pub mod provider;
pub mod vote;
