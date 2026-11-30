// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Signed updates (Phase 9 WP B, D-163..D-167).
//!
//! A *definition set* (YARA rules, hash databases, signer/family/icon lists, ML models with
//! their thresholds) is delivered with a **manifest** ([`manifest`]): a bounded binary body
//! naming the channel, a release counter, the validity window and every artefact with its
//! length and SHA-256, followed by Ed25519 signatures. [`verify::verify_manifest`] accepts a
//! manifest only if
//!
//! * at least `threshold` distinct keys of the trusted keyset ([`keyset`]; compiled-in root
//!   keyset, or the newer one a previous manifest rotated to) signed it (`verify_strict`);
//! * a rotation to a next keyset is also signed by `threshold` of the *new* keys;
//! * its release counter is above every counter accepted before (anti-rollback) and its issue
//!   time not older than the last one's;
//! * it is inside its validity window (not expired, not issued in the future beyond a small
//!   skew, lifetime capped — freeze attacks end at the expiry, after which the installed set is
//!   reported stale).
//!
//! [`store::DefinitionStore`] downloads every artefact from an [`source::UpdateSource`] into a
//! staging directory, checks length and digest, lets the caller validate the content (rule
//! compilation, database and model loaders), and only then switches the active set with one
//! atomic rename of the MAC'd [`state::UpdateState`]; any failure leaves the old set active and
//! intact, and the previous set is kept as last-known-good. There is no network transport
//! (`docs/PRIVACY.md`); [`source::DirSource`] reads an offline update directory.
//!
//! Manifests, signatures and the state file are untrusted input: bounded parsers,
//! `clippy::indexing_slicing`, fuzz target `update_manifest`.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod keyset;
pub mod manifest;
pub mod release;
pub mod source;
pub mod state;
pub mod store;
pub mod verify;

pub use keyset::{KeyId, Keyset, KeysetError, root_keyset};
pub use manifest::{Artefact, ArtefactKind, Manifest, ManifestError, SignedManifest};
pub use source::{DirSource, UpdateSource};
pub use state::{StateError, UpdateState};
pub use store::{ActiveSet, ApplyOutcome, DefinitionStore, SetFinding, StoreError, Validator};
pub use verify::{Accepted, Policy, UpdateError, verify_manifest};

/// SHA-256 helper (hex, lowercase).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Parses 64 lowercase or uppercase hex characters into 32 bytes.
#[must_use]
pub fn unhex32(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = char::from(*text.get(i.checked_mul(2)?)?).to_digit(16)?;
        let lo = char::from(*text.get(i.checked_mul(2)?.checked_add(1)?)?).to_digit(16)?;
        *slot = u8::try_from(hi.checked_mul(16)?.checked_add(lo)?).ok()?;
    }
    Some(out)
}
