// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Static ML: EMBER v3-compatible feature extraction, a dependency-free flat-array tree evaluator, calibration and the signed model format.
//!
//! Platform-independent. Implemented so far: [`features`] (Phase 7 WP A), the single EMBER2024
//! feature version 3 extractor shared by training and scanning; [`model`] (Phase 7 WP C), the
//! versioned, size-capped model file and its hostile-input loader; [`eval`], the iterative
//! flat-array tree evaluator.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod eval;
pub mod features;
pub mod model;
