// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Trusted keysets and the compiled-in root keyset (D-164).

use std::fmt;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Most keys in one keyset.
pub const MAX_KEYS: usize = 8;

/// A key's identifier: the SHA-256 of its 32-byte Ed25519 public key.
pub type KeyId = [u8; 32];

/// The identifier of `key`.
#[must_use]
pub fn key_id(key: &VerifyingKey) -> KeyId {
    Sha256::digest(key.as_bytes()).into()
}

/// A set of Ed25519 public keys of which `threshold` must sign.
#[derive(Clone, PartialEq, Eq)]
pub struct Keyset {
    /// Version; a rotation must increase it.
    pub version: u64,
    /// Valid signatures from distinct keys needed (1..=number of keys).
    pub threshold: u8,
    keys: Vec<VerifyingKey>,
}

impl fmt::Debug for Keyset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyset")
            .field("version", &self.version)
            .field("threshold", &self.threshold)
            .field(
                "keys",
                &self
                    .keys
                    .iter()
                    .map(|k| crate::hex(k.as_bytes()))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Why a keyset is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeysetError {
    /// Malformed text or field.
    Malformed(String),
    /// A public key is not a valid, non-weak Ed25519 point.
    BadKey(usize),
    /// The same key appears twice.
    DuplicateKey,
    /// More than [`MAX_KEYS`] keys.
    TooManyKeys,
    /// The threshold is 0 or larger than the number of keys.
    BadThreshold,
}

impl fmt::Display for KeysetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "malformed keyset: {e}"),
            Self::BadKey(i) => write!(f, "key {i} is not a valid Ed25519 public key"),
            Self::DuplicateKey => f.write_str("duplicate key"),
            Self::TooManyKeys => write!(f, "more than {MAX_KEYS} keys"),
            Self::BadThreshold => f.write_str("threshold must be between 1 and the number of keys"),
        }
    }
}

impl std::error::Error for KeysetError {}

/// The text form (TOML / JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysetText {
    /// Version.
    pub version: u64,
    /// Threshold.
    pub threshold: u8,
    /// Public keys, 64 hex characters each.
    pub keys: Vec<String>,
}

impl Keyset {
    /// Builds a keyset from raw public keys.
    ///
    /// # Errors
    /// Invalid or weak keys, duplicates, too many keys, a bad threshold. An empty keyset is
    /// valid only through [`Keyset::empty_root`].
    pub fn new(version: u64, threshold: u8, keys: &[[u8; 32]]) -> Result<Self, KeysetError> {
        if keys.len() > MAX_KEYS {
            return Err(KeysetError::TooManyKeys);
        }
        let mut parsed: Vec<VerifyingKey> = Vec::with_capacity(keys.len());
        for (i, raw) in keys.iter().enumerate() {
            let key = VerifyingKey::from_bytes(raw).map_err(|_| KeysetError::BadKey(i))?;
            if key.is_weak() {
                return Err(KeysetError::BadKey(i));
            }
            if parsed.iter().any(|k| k == &key) {
                return Err(KeysetError::DuplicateKey);
            }
            parsed.push(key);
        }
        if threshold == 0 || usize::from(threshold) > parsed.len() {
            return Err(KeysetError::BadThreshold);
        }
        Ok(Self {
            version,
            threshold,
            keys: parsed,
        })
    }

    /// A keyset without keys (the compiled-in root before the maintainer adds the release key):
    /// nothing verifies against it.
    #[must_use]
    pub fn empty_root(version: u64) -> Self {
        Self {
            version,
            threshold: 1,
            keys: Vec::new(),
        }
    }

    /// Parses the text form.
    ///
    /// # Errors
    /// See [`Keyset::new`]; an empty key list is accepted only when `allow_empty`.
    pub fn from_text(text: &KeysetText, allow_empty: bool) -> Result<Self, KeysetError> {
        if text.keys.is_empty() && allow_empty {
            return Ok(Self::empty_root(text.version));
        }
        if text.keys.len() > MAX_KEYS {
            return Err(KeysetError::TooManyKeys);
        }
        let raw = text
            .keys
            .iter()
            .map(|k| crate::unhex32(k.trim()).ok_or_else(|| KeysetError::Malformed(k.clone())))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(text.version, text.threshold, &raw)
    }

    /// Parses a TOML keyset file (`version`, `threshold`, `keys`), at most 16 KiB.
    ///
    /// # Errors
    /// Malformed TOML or an invalid keyset.
    pub fn from_toml(text: &str, allow_empty: bool) -> Result<Self, KeysetError> {
        if text.len() > 16 * 1024 {
            return Err(KeysetError::Malformed("keyset file too large".into()));
        }
        let t: KeysetText =
            toml::from_str(text).map_err(|e| KeysetError::Malformed(e.to_string()))?;
        Self::from_text(&t, allow_empty)
    }

    /// The text form.
    #[must_use]
    pub fn to_text(&self) -> KeysetText {
        KeysetText {
            version: self.version,
            threshold: self.threshold,
            keys: self.keys.iter().map(|k| crate::hex(k.as_bytes())).collect(),
        }
    }

    /// The keys.
    #[must_use]
    pub fn keys(&self) -> &[VerifyingKey] {
        &self.keys
    }

    /// The key with identifier `id`.
    #[must_use]
    pub fn find(&self, id: &KeyId) -> Option<&VerifyingKey> {
        self.keys.iter().find(|k| &key_id(k) == id)
    }

    /// Whether the keyset has no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// The compiled-in root keyset text (`keys/root_keyset.toml`).
pub const ROOT_KEYSET_TOML: &str = include_str!("../keys/root_keyset.toml");

/// The compiled-in root keyset.
///
/// # Errors
/// The compiled-in file is invalid (a test pins that it is not).
pub fn root_keyset() -> Result<Keyset, KeysetError> {
    Keyset::from_toml(ROOT_KEYSET_TOML, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    pub(crate) fn pk(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    #[test]
    fn compiled_in_root_keyset_parses() {
        let root = root_keyset().unwrap();
        assert_eq!(root.version, 0);
        // Empty until the maintainer adds the release key (D-164); a test fails loudly if the
        // file is broken.
        assert!(root.keys().len() <= MAX_KEYS);
    }

    #[test]
    fn keyset_rules() {
        let ks = Keyset::new(1, 2, &[pk(1), pk(2), pk(3)]).unwrap();
        assert_eq!(ks.keys().len(), 3);
        let id = key_id(&ks.keys()[1]);
        assert_eq!(ks.find(&id).unwrap().to_bytes(), pk(2));
        assert_eq!(
            Keyset::new(1, 0, &[pk(1)]).unwrap_err(),
            KeysetError::BadThreshold
        );
        assert_eq!(
            Keyset::new(1, 2, &[pk(1)]).unwrap_err(),
            KeysetError::BadThreshold
        );
        assert_eq!(
            Keyset::new(1, 1, &[pk(1), pk(1)]).unwrap_err(),
            KeysetError::DuplicateKey
        );
        assert_eq!(
            Keyset::new(1, 1, &[pk(1); 9]).unwrap_err(),
            KeysetError::TooManyKeys
        );
        // The identity point is a weak (small-order) key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            Keyset::new(1, 1, &[identity]).unwrap_err(),
            KeysetError::BadKey(0)
        );
        let text = ks.to_text();
        assert_eq!(Keyset::from_text(&text, false).unwrap(), ks);
        let toml_text = format!(
            "version = 4\nthreshold = 1\nkeys = [\"{}\"]\n",
            crate::hex(&pk(5))
        );
        assert_eq!(Keyset::from_toml(&toml_text, false).unwrap().version, 4);
        assert!(matches!(
            Keyset::from_toml("version = 1\nthreshold = 1\nkeys = []\n", false),
            Err(KeysetError::BadThreshold)
        ));
        assert!(
            Keyset::from_toml("version = 1\nthreshold = 1\nkeys = []\n", true)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            Keyset::from_toml("version = 1\nthreshold = 1\nkeys = [\"zz\"]\n", false),
            Err(KeysetError::Malformed(_))
        ));
    }
}
