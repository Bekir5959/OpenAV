// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ML training pipeline (Phase 7 WP B): reads EMBER2024 JSONL, vectorizes with the shared
//! `av_ml::features` code, trains gradient-boosted trees with `perpetual`, exports them into the
//! `av_ml::model` format and reports metrics. A development tool: never shipped with the agent,
//! no network access (the datasets are downloaded beforehand into the git-ignored `data/`).

// Parses external data (EMBER2024 lines, pool files): use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod calibrate;
pub mod dataset;
pub mod export;
pub mod jsonl;
pub mod metrics;
pub mod monotone;
pub mod pipeline;
pub mod pool;
pub mod sample;
pub mod train;
