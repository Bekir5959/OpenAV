// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Manifest acceptance: signatures, rotation, anti-rollback, validity window (D-163..D-165).

use std::fmt;

use ed25519_dalek::Signature;
use sha2::{Digest, Sha256};

use crate::keyset::{KeyId, Keyset, KeysetError};
use crate::manifest::{ManifestError, SignedManifest};
use crate::state::UpdateState;

/// Longest validity window a manifest may declare (60 days).
pub const MAX_VALIDITY_SECS: i64 = 60 * 24 * 3600;
/// How far in the future an issue time may lie (clock skew between build and client).
pub const MAX_FUTURE_SKEW_SECS: i64 = 10 * 60;

/// The verifier's context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The channel this installation follows.
    pub channel: String,
    /// The current time (Unix seconds).
    pub now: i64,
}

/// A manifest that passed every check.
#[derive(Debug, Clone)]
pub struct Accepted {
    /// The parsed manifest.
    pub signed: SignedManifest,
    /// SHA-256 of the whole manifest file.
    pub sha256: [u8; 32],
    /// The keyset that becomes trusted (rotation), already validated.
    pub new_keyset: Option<Keyset>,
    /// Identifiers of the trusted keys whose signatures verified.
    pub signers: Vec<KeyId>,
}

/// Why an update was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// The manifest is malformed.
    Malformed(ManifestError),
    /// No key is trusted (the compiled-in root keyset is empty, D-164).
    NoTrustedKeys,
    /// The manifest is for another channel.
    WrongChannel {
        /// This installation's channel.
        expected: String,
        /// The manifest's channel.
        found: String,
    },
    /// A signature from a known key does not verify (forged or edited manifest).
    BadSignature(String),
    /// Fewer valid signatures from distinct trusted keys than the threshold.
    NotEnoughSignatures {
        /// Valid signatures found.
        valid: usize,
        /// Needed.
        needed: usize,
    },
    /// The next keyset is invalid.
    BadNextKeyset(KeysetError),
    /// The next keyset does not have a higher version than the trusted one.
    RotationVersion {
        /// Trusted keyset version.
        current: u64,
        /// Proposed version.
        proposed: u64,
    },
    /// The next keyset is not signed by its own threshold of keys.
    RotationNotCrossSigned {
        /// Valid signatures from new keys.
        valid: usize,
        /// Needed.
        needed: usize,
    },
    /// The release counter is lower than one accepted before (rollback).
    Rollback {
        /// Highest accepted counter.
        current: u64,
        /// Offered counter.
        offered: u64,
    },
    /// The same release counter with different content (replay or a re-signed release).
    Replay(u64),
    /// The very manifest that is already installed (not an error for the user; no change).
    AlreadyInstalled(u64),
    /// Issued before the manifest accepted last (clock games with an old counter scheme).
    IssuedBeforeCurrent,
    /// The manifest has expired.
    Expired {
        /// Its expiry.
        expires_at: i64,
        /// Now.
        now: i64,
    },
    /// Issued in the future beyond the allowed clock skew.
    NotYetValid {
        /// Its issue time.
        issued_at: i64,
        /// Now.
        now: i64,
    },
    /// The declared validity window exceeds [`MAX_VALIDITY_SECS`].
    LifetimeTooLong,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "{e}"),
            Self::NoTrustedKeys => f.write_str("no trusted update key (the root keyset is empty)"),
            Self::WrongChannel { expected, found } => {
                write!(
                    f,
                    "manifest for channel {found:?}, this installation follows {expected:?}"
                )
            }
            Self::BadSignature(id) => write!(f, "signature of key {id} does not verify"),
            Self::NotEnoughSignatures { valid, needed } => {
                write!(f, "{valid} valid trusted signature(s), {needed} needed")
            }
            Self::BadNextKeyset(e) => write!(f, "next keyset: {e}"),
            Self::RotationVersion { current, proposed } => write!(
                f,
                "next keyset version {proposed} is not above the trusted version {current}"
            ),
            Self::RotationNotCrossSigned { valid, needed } => write!(
                f,
                "next keyset signed by {valid} of its own keys, {needed} needed"
            ),
            Self::Rollback { current, offered } => write!(
                f,
                "release counter {offered} is below the installed counter {current} (rollback)"
            ),
            Self::Replay(c) => write!(
                f,
                "release counter {c} is already installed with other content"
            ),
            Self::AlreadyInstalled(c) => write!(f, "release {c} is already installed"),
            Self::IssuedBeforeCurrent => {
                f.write_str("issued before the installed manifest (rollback of the issue time)")
            }
            Self::Expired { expires_at, now } => {
                write!(f, "manifest expired at {expires_at} (now {now})")
            }
            Self::NotYetValid { issued_at, now } => {
                write!(
                    f,
                    "manifest issued in the future at {issued_at} (now {now})"
                )
            }
            Self::LifetimeTooLong => write!(
                f,
                "validity window longer than {} days",
                MAX_VALIDITY_SECS / 86_400
            ),
        }
    }
}

impl std::error::Error for UpdateError {}

impl UpdateError {
    /// Whether the refusal indicates an attack or tampering (alarm) rather than an ordinary
    /// condition (no key configured, already installed).
    #[must_use]
    pub fn is_alarm(&self) -> bool {
        !matches!(self, Self::NoTrustedKeys | Self::AlreadyInstalled(_))
    }
}

/// Verifies a manifest file against the trusted keyset and the installation's state.
///
/// Order: structure → channel → signatures (every signature from a known key must verify;
/// `threshold` distinct trusted keys) → rotation (version above the trusted one, `threshold`
/// signatures of the new keys) → counter and issue time against `state` → validity window.
///
/// # Errors
/// The first rule the manifest breaks.
pub fn verify_manifest(
    file: &[u8],
    trusted: &Keyset,
    state: Option<&UpdateState>,
    policy: &Policy,
) -> Result<Accepted, UpdateError> {
    let signed = SignedManifest::parse(file).map_err(UpdateError::Malformed)?;
    let m = &signed.manifest;
    if trusted.is_empty() {
        return Err(UpdateError::NoTrustedKeys);
    }
    if m.channel != policy.channel {
        return Err(UpdateError::WrongChannel {
            expected: policy.channel.clone(),
            found: m.channel.clone(),
        });
    }
    let next = match &m.next_keyset {
        Some((version, threshold, keys)) => {
            let ks = Keyset::new(*version, *threshold, keys).map_err(UpdateError::BadNextKeyset)?;
            if ks.version <= trusted.version {
                return Err(UpdateError::RotationVersion {
                    current: trusted.version,
                    proposed: ks.version,
                });
            }
            Some(ks)
        }
        None => None,
    };
    let message = SignedManifest::signed_message(&signed.body);
    let mut valid_trusted = Vec::new();
    let mut valid_next = 0usize;
    for (id, sig) in &signed.signatures {
        let in_trusted = trusted.find(id);
        let in_next = next.as_ref().and_then(|n| n.find(id));
        let Some(key) = in_trusted.or(in_next) else {
            // Unknown signers are ignored (bounded by MAX_SIGNATURES).
            continue;
        };
        let signature = Signature::from_bytes(sig);
        if key.verify_strict(&message, &signature).is_err() {
            return Err(UpdateError::BadSignature(crate::hex(id)));
        }
        if in_trusted.is_some() {
            valid_trusted.push(*id);
        }
        if in_next.is_some() {
            valid_next = valid_next.saturating_add(1);
        }
    }
    let needed = usize::from(trusted.threshold);
    if valid_trusted.len() < needed {
        return Err(UpdateError::NotEnoughSignatures {
            valid: valid_trusted.len(),
            needed,
        });
    }
    if let Some(n) = &next {
        let needed = usize::from(n.threshold);
        if valid_next < needed {
            return Err(UpdateError::RotationNotCrossSigned {
                valid: valid_next,
                needed,
            });
        }
    }
    let sha256: [u8; 32] = Sha256::digest(file).into();
    if let Some(state) = state {
        if m.counter < state.counter {
            return Err(UpdateError::Rollback {
                current: state.counter,
                offered: m.counter,
            });
        }
        if m.counter == state.counter {
            let same = state.active.as_ref().is_some_and(|a| {
                a.counter == m.counter && a.manifest_sha256 == crate::hex(&sha256)
            });
            return Err(if same {
                UpdateError::AlreadyInstalled(m.counter)
            } else {
                UpdateError::Replay(m.counter)
            });
        }
        if m.issued_at < state.issued_at {
            return Err(UpdateError::IssuedBeforeCurrent);
        }
    }
    if m.expires_at.saturating_sub(m.issued_at) > MAX_VALIDITY_SECS {
        return Err(UpdateError::LifetimeTooLong);
    }
    if policy.now >= m.expires_at {
        return Err(UpdateError::Expired {
            expires_at: m.expires_at,
            now: policy.now,
        });
    }
    if m.issued_at > policy.now.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(UpdateError::NotYetValid {
            issued_at: m.issued_at,
            now: policy.now,
        });
    }
    Ok(Accepted {
        signed,
        sha256,
        new_keyset: next,
        signers: valid_trusted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyset::key_id;
    use crate::manifest::tests::sample;
    use crate::release::sign_manifest;
    use crate::state::ActiveRecord;
    use ed25519_dalek::SigningKey;

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn ks(version: u64, threshold: u8, seeds: &[u8]) -> Keyset {
        let keys: Vec<[u8; 32]> = seeds
            .iter()
            .map(|s| sk(*s).verifying_key().to_bytes())
            .collect();
        Keyset::new(version, threshold, &keys).unwrap()
    }

    fn policy() -> Policy {
        Policy {
            channel: "stable".into(),
            now: 1_500,
        }
    }

    fn state(counter: u64, issued_at: i64) -> UpdateState {
        let mut s = UpdateState::new("stable");
        s.counter = counter;
        s.issued_at = issued_at;
        s
    }

    #[test]
    fn valid_manifest_is_accepted() {
        let file = sign_manifest(&sample(), &[&sk(1)]).unwrap();
        let a = verify_manifest(&file, &ks(0, 1, &[1]), None, &policy()).unwrap();
        assert_eq!(a.signed.manifest.counter, 7);
        assert_eq!(a.signers, vec![key_id(&sk(1).verifying_key())]);
        assert!(a.new_keyset.is_none());
        // Accepted again on top of an older state.
        verify_manifest(&file, &ks(0, 1, &[1]), Some(&state(6, 900)), &policy()).unwrap();
    }

    #[test]
    fn signature_rules() {
        let m = sample();
        let trusted = ks(0, 2, &[1, 2, 3]);
        // One of two needed.
        let one = sign_manifest(&m, &[&sk(1)]).unwrap();
        assert_eq!(
            verify_manifest(&one, &trusted, None, &policy()).unwrap_err(),
            UpdateError::NotEnoughSignatures {
                valid: 1,
                needed: 2
            }
        );
        // An untrusted extra signer does not count.
        let with_stranger = sign_manifest(&m, &[&sk(1), &sk(9)]).unwrap();
        assert_eq!(
            verify_manifest(&with_stranger, &trusted, None, &policy()).unwrap_err(),
            UpdateError::NotEnoughSignatures {
                valid: 1,
                needed: 2
            }
        );
        let two = sign_manifest(&m, &[&sk(1), &sk(3)]).unwrap();
        verify_manifest(&two, &trusted, None, &policy()).unwrap();
        // Edited body: the signature from a known key fails hard.
        let mut edited = two.clone();
        let pos = 30; // inside the counter/time fields
        edited[pos] ^= 1;
        assert!(matches!(
            verify_manifest(&edited, &trusted, None, &policy()).unwrap_err(),
            UpdateError::BadSignature(_) | UpdateError::Malformed(_)
        ));
        // Edited signature bytes.
        let mut bad_sig = two.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x40;
        assert!(matches!(
            verify_manifest(&bad_sig, &trusted, None, &policy()).unwrap_err(),
            UpdateError::BadSignature(_)
        ));
        // Empty root keyset.
        assert_eq!(
            verify_manifest(&two, &Keyset::empty_root(0), None, &policy()).unwrap_err(),
            UpdateError::NoTrustedKeys
        );
        // Wrong channel.
        let mut other = m.clone();
        other.channel = "test".into();
        let f = sign_manifest(&other, &[&sk(1), &sk(2)]).unwrap();
        assert!(matches!(
            verify_manifest(&f, &trusted, None, &policy()).unwrap_err(),
            UpdateError::WrongChannel { .. }
        ));
    }

    #[test]
    fn rotation_rules() {
        let trusted = ks(1, 1, &[1]);
        let new_keys: Vec<[u8; 32]> = [4u8, 5]
            .iter()
            .map(|s| sk(*s).verifying_key().to_bytes())
            .collect();
        let mut m = sample();
        m.next_keyset = Some((2, 1, new_keys.clone()));
        // Signed by the old key only: not cross-signed.
        let f = sign_manifest(&m, &[&sk(1)]).unwrap();
        assert_eq!(
            verify_manifest(&f, &trusted, None, &policy()).unwrap_err(),
            UpdateError::RotationNotCrossSigned {
                valid: 0,
                needed: 1
            }
        );
        // Signed by the new key only: not trusted yet.
        let f = sign_manifest(&m, &[&sk(4)]).unwrap();
        assert!(matches!(
            verify_manifest(&f, &trusted, None, &policy()).unwrap_err(),
            UpdateError::NotEnoughSignatures {
                valid: 0,
                needed: 1
            }
        ));
        // Both: accepted, the new keyset is returned.
        let f = sign_manifest(&m, &[&sk(1), &sk(5)]).unwrap();
        let a = verify_manifest(&f, &trusted, None, &policy()).unwrap();
        assert_eq!(a.new_keyset.unwrap().version, 2);
        // Same or lower version: refused.
        m.next_keyset = Some((1, 1, new_keys));
        let f = sign_manifest(&m, &[&sk(1), &sk(5)]).unwrap();
        assert_eq!(
            verify_manifest(&f, &trusted, None, &policy()).unwrap_err(),
            UpdateError::RotationVersion {
                current: 1,
                proposed: 1
            }
        );
        // Weak key in the next keyset.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        m.next_keyset = Some((3, 1, vec![identity]));
        let f = sign_manifest(&m, &[&sk(1)]).unwrap();
        assert!(matches!(
            verify_manifest(&f, &trusted, None, &policy()).unwrap_err(),
            UpdateError::BadNextKeyset(_)
        ));
    }

    #[test]
    fn rollback_replay_and_window() {
        let trusted = ks(0, 1, &[1]);
        let file = sign_manifest(&sample(), &[&sk(1)]).unwrap();
        assert_eq!(
            verify_manifest(&file, &trusted, Some(&state(8, 900)), &policy()).unwrap_err(),
            UpdateError::Rollback {
                current: 8,
                offered: 7
            }
        );
        assert_eq!(
            verify_manifest(&file, &trusted, Some(&state(7, 900)), &policy()).unwrap_err(),
            UpdateError::Replay(7)
        );
        let mut installed = state(7, 1_000);
        installed.active = Some(ActiveRecord {
            counter: 7,
            manifest_sha256: crate::hex(&Sha256::digest(&file)),
            expires_at: 2_000,
        });
        let e = verify_manifest(&file, &trusted, Some(&installed), &policy()).unwrap_err();
        assert_eq!(e, UpdateError::AlreadyInstalled(7));
        assert!(!e.is_alarm());
        assert_eq!(
            verify_manifest(&file, &trusted, Some(&state(6, 1_001)), &policy()).unwrap_err(),
            UpdateError::IssuedBeforeCurrent
        );
        let late = Policy {
            now: 2_000,
            ..policy()
        };
        assert!(matches!(
            verify_manifest(&file, &trusted, None, &late).unwrap_err(),
            UpdateError::Expired { .. }
        ));
        let early = Policy {
            now: 1_000 - MAX_FUTURE_SKEW_SECS - 1,
            ..policy()
        };
        assert!(matches!(
            verify_manifest(&file, &trusted, None, &early).unwrap_err(),
            UpdateError::NotYetValid { .. }
        ));
        let mut long = sample();
        long.expires_at = long.issued_at + MAX_VALIDITY_SECS + 1;
        let f = sign_manifest(&long, &[&sk(1)]).unwrap();
        assert_eq!(
            verify_manifest(&f, &trusted, None, &policy()).unwrap_err(),
            UpdateError::LifetimeTooLong
        );
        assert!(
            UpdateError::Rollback {
                current: 1,
                offered: 0
            }
            .is_alarm()
        );
    }
}
