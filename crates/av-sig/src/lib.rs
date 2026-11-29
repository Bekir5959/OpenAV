// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Authenticode verification: the OS trust decision (WinVerifyTrust + catalog), pure-Rust signer metadata and signer lists. A signature is a risk input, never a verdict on its own — except an exact block-listed signer thumbprint (D-64).
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
//!
//! * [`inspect_embedded`] — pure Rust, every platform: is there an embedded signature, does the
//!   Authenticode digest stored in it match the file, who is named as the signer, and the
//!   SHA-256 thumbprint of the signer certificate. It proves **integrity at most, never
//!   trust**: no certificate chain or signature value is verified.
//! * `verify_os` — Windows only: the trust decision of the operating system (`WinVerifyTrust`
//!   for embedded signatures, then the system catalog database), with the signer certificate's
//!   thumbprint and a verified signing time when available.
//! * [`to_signals`] — turns both results into [`av_core::Signal`]s. Benign signals are emitted
//!   only for an OS-verified signature.
//! * [`SignerList`] / [`signature_signals`] — signer lists (`trusted`, `pua`,
//!   `revoked-malicious`) matched by certificate thumbprint, the `SIG-SIGNER-*` signals and the
//!   signature's part of the reputation (D-64).

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

mod pure;
mod signals;
mod signers;
#[cfg(windows)]
mod windows;

pub use pure::{
    MAX_CERTIFICATE_BYTES, MAX_INSPECT_SIZE, MAX_READER_ENTRY_BYTES, MAX_READER_INSPECT_SIZE,
    MAX_TABLE_WALK, READER_HEAD_BYTES, SigInfo, SignerMeta, inspect_embedded,
    inspect_embedded_reader,
};
pub use signals::{
    OsTrust, SIG_HASH_MISMATCH, SIG_INVALID, SIG_MALFORMED, SIG_PRESENT, SIG_UNSIGNED, SIG_VALID,
    SIG_VALID_MICROSOFT, TRUST_E_BAD_DIGEST, is_certificate_status, is_trust_hresult, to_signals,
};
pub use signers::{
    Date, MAX_SIGNER_ENTRIES, MAX_SIGNER_FIELD_CHARS, MAX_SIGNER_LIST_BYTES, SIG_SIGNER_BLOCKLIST,
    SIG_SIGNER_BLOCKLIST_CLAIMED, SIG_SIGNER_PUA, SIG_SIGNER_TRUSTED, SIGNER_LIST_SCHEMA,
    SignatureOutcome, SignerCategory, SignerEntry, SignerHit, SignerList, SignerListError,
    SignerOutcome, signature_signals, signer_signals,
};
#[cfg(windows)]
pub use windows::{TrustResult, verify_os};
