// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Authenticode verification: the OS trust decision (WinVerifyTrust + catalog) and pure-Rust signer metadata. A signature is a risk input, never a verdict.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
//!
//! * [`inspect_embedded`] — pure Rust, every platform: is there an embedded signature, does the
//!   Authenticode digest stored in it match the file, who is named as the signer. It proves
//!   **integrity at most, never trust**: no certificate chain or signature value is verified.
//! * `verify_os` — Windows only: the trust decision of the operating system (`WinVerifyTrust`
//!   for embedded signatures, then the system catalog database).
//! * [`to_signals`] — turns both results into [`av_core::Signal`]s. Benign signals are emitted
//!   only for an OS-verified signature.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

mod pure;
mod signals;
#[cfg(test)]
// Test code: plain arithmetic and casts on small constants keep the builders readable.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod testpe;
#[cfg(windows)]
mod windows;

pub use pure::{MAX_INSPECT_SIZE, SigInfo, SignerMeta, inspect_embedded};
pub use signals::{
    OsTrust, SIG_HASH_MISMATCH, SIG_INVALID, SIG_MALFORMED, SIG_PRESENT, SIG_UNSIGNED, SIG_VALID,
    SIG_VALID_MICROSOFT, TRUST_E_BAD_DIGEST, is_trust_hresult, to_signals,
};
#[cfg(windows)]
pub use windows::{TrustResult, verify_os};
