// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Reputation: whether an object is *known* — independent of the [`Verdict`](crate::Verdict)
//! and of the [`ScanStatus`](crate::ScanStatus) (H-2, D-64).
//!
//! Reputation never changes a verdict and is never turned into a signal: [`crate::decide`] does
//! not see it. A signed file that contains EICAR is `Malicious` and `Known`; an unsigned clean
//! file is `Clean` and `Unknown`. `Unknown` is not an alarm, only an input for prioritisation
//! (real-time queue, later emulation/ML selection, rescans after list updates).

use serde::{Deserialize, Serialize};

/// Whether an object is known.
// No `Default`: a forgotten reputation must not silently mean either value; producers state
// `Unknown` explicitly (fail towards `Unknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reputation {
    /// The object's identity is vouched for: its whole-object SHA-256 is in a clean-hash list,
    /// or the operating system verified its signature and the signer is not on a `pua` /
    /// `revoked-malicious` signer list.
    Known,
    /// Nothing vouches for the object (no clean-hash hit, no OS-verified signature). This
    /// includes signatures that were only parsed, not verified by the OS.
    Unknown,
}

/// Why an object is [`Reputation::Known`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReputationBasis {
    /// The whole-object SHA-256 is in a clean-hash list.
    CleanHash,
    /// The operating system verified the object's signature (embedded or catalog) and the
    /// signer is not on a `pua` / `revoked-malicious` list.
    OsSignature,
    /// Like [`ReputationBasis::OsSignature`], and the signer certificate is on the `trusted`
    /// signer list.
    TrustedSigner,
}

impl ReputationBasis {
    /// Stable lower-case name (the serde form): `clean_hash`, `os_signature`, `trusted_signer`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CleanHash => "clean_hash",
            Self::OsSignature => "os_signature",
            Self::TrustedSigner => "trusted_signer",
        }
    }
}

impl Reputation {
    /// `Known` when there is a basis, otherwise `Unknown`.
    #[must_use]
    pub const fn from_basis(basis: Option<ReputationBasis>) -> Self {
        match basis {
            Some(_) => Self::Known,
            None => Self::Unknown,
        }
    }

    /// Stable lower-case name (the serde form): `known`, `unknown`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_names_are_stable() {
        assert_eq!(
            serde_json::to_string(&Reputation::Known).unwrap(),
            "\"known\""
        );
        assert_eq!(
            serde_json::to_string(&Reputation::Unknown).unwrap(),
            "\"unknown\""
        );
        for basis in [
            ReputationBasis::CleanHash,
            ReputationBasis::OsSignature,
            ReputationBasis::TrustedSigner,
        ] {
            let json = serde_json::to_string(&basis).unwrap();
            assert_eq!(json, format!("\"{}\"", basis.as_str()));
            assert_eq!(
                serde_json::from_str::<ReputationBasis>(&json).unwrap(),
                basis
            );
        }
    }

    #[test]
    fn known_iff_basis() {
        assert_eq!(Reputation::from_basis(None), Reputation::Unknown);
        assert_eq!(
            Reputation::from_basis(Some(ReputationBasis::CleanHash)),
            Reputation::Known
        );
        assert_eq!(Reputation::Known.as_str(), "known");
        assert_eq!(Reputation::Unknown.as_str(), "unknown");
    }
}
