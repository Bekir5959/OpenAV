// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The update state: highest accepted release, trusted keyset, active and previous set (D-165).
//!
//! One small JSON file (`state.json`) under an HMAC-SHA256 with the installation key
//! (label [`STATE_LABEL`]; the same key as the event log, another label, D-162). Written
//! atomically (temporary file + rename), so a crash leaves either the old or the new state. A
//! state that does not verify is tampering: the counter it holds is the anti-rollback anchor.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;

use av_tlog::LogKey;
use serde::{Deserialize, Serialize};

use crate::keyset::{Keyset, KeysetError, KeysetText};

/// MAC label of the state file.
pub const STATE_LABEL: &str = "openav update state v1";
/// Largest state file.
pub const MAX_STATE_LEN: u64 = 16 * 1024;
const STATE_VERSION: u32 = 1;

/// One installed definition set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveRecord {
    /// Release counter of the set (its directory name).
    pub counter: u64,
    /// SHA-256 (hex) of the set's manifest file.
    pub manifest_sha256: String,
    /// Expiry of the set's manifest (stale after it).
    pub expires_at: i64,
}

/// The persisted update state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateState {
    /// Format version (1).
    pub version: u32,
    /// Channel.
    pub channel: String,
    /// Highest release counter ever accepted (never decreases, also not on fallback).
    pub counter: u64,
    /// Issue time of that release.
    pub issued_at: i64,
    /// Keyset rotated to by an accepted manifest (`None`: the compiled-in root keyset).
    pub keyset: Option<KeysetText>,
    /// The active set (`None`: the definitions compiled into the program).
    pub active: Option<ActiveRecord>,
    /// The last-known-good set kept for fallback.
    pub previous: Option<ActiveRecord>,
    /// HMAC-SHA256 (hex) over the canonical state with an empty `mac`.
    #[serde(default)]
    pub mac: String,
}

/// Why a state file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// Larger than [`MAX_STATE_LEN`].
    TooLarge,
    /// Not valid JSON / unknown fields / wrong version.
    Malformed(String),
    /// Not canonical (rewritten by hand).
    NotCanonical,
    /// The MAC does not verify (edited, or another installation's state).
    BadMac,
    /// The stored keyset is invalid.
    Keyset(KeysetError),
    /// I/O error (`what` names the operation).
    Io(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("update state file too large"),
            Self::Malformed(e) => write!(f, "malformed update state: {e}"),
            Self::NotCanonical => f.write_str("update state not in canonical form"),
            Self::BadMac => f.write_str("update state MAC does not verify"),
            Self::Keyset(e) => write!(f, "update state keyset: {e}"),
            Self::Io(e) => write!(f, "update state: {e}"),
        }
    }
}

impl std::error::Error for StateError {}

impl UpdateState {
    /// The state of an installation that never accepted an update.
    #[must_use]
    pub fn new(channel: &str) -> Self {
        Self {
            version: STATE_VERSION,
            channel: channel.to_string(),
            counter: 0,
            issued_at: i64::MIN,
            keyset: None,
            active: None,
            previous: None,
            mac: String::new(),
        }
    }

    fn mac_input(&self) -> Result<Vec<u8>, StateError> {
        let mut u = self.clone();
        u.mac.clear();
        serde_json::to_vec(&u).map_err(|e| StateError::Malformed(e.to_string()))
    }

    /// The canonical, MAC'd file content.
    ///
    /// # Errors
    /// Serialization failed (not expected).
    pub fn encode(&self, key: &LogKey) -> Result<Vec<u8>, StateError> {
        let mut s = self.clone();
        s.mac = crate::hex(&key.mac(STATE_LABEL, &s.mac_input()?));
        serde_json::to_vec(&s).map_err(|e| StateError::Malformed(e.to_string()))
    }

    /// Parses and authenticates a state file.
    ///
    /// # Errors
    /// See [`StateError`].
    pub fn parse(bytes: &[u8], key: &LogKey) -> Result<Self, StateError> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_STATE_LEN {
            return Err(StateError::TooLarge);
        }
        let s: Self =
            serde_json::from_slice(bytes).map_err(|e| StateError::Malformed(e.to_string()))?;
        if s.version != STATE_VERSION {
            return Err(StateError::Malformed(format!("version {}", s.version)));
        }
        if serde_json::to_vec(&s).map_err(|e| StateError::Malformed(e.to_string()))? != bytes {
            return Err(StateError::NotCanonical);
        }
        let tag = crate::unhex32(&s.mac).ok_or(StateError::BadMac)?;
        if s.mac.bytes().any(|b| b.is_ascii_uppercase())
            || !key.verify(STATE_LABEL, &s.mac_input()?, &tag)
        {
            return Err(StateError::BadMac);
        }
        if let Some(k) = &s.keyset {
            Keyset::from_text(k, false).map_err(StateError::Keyset)?;
        }
        Ok(s)
    }

    /// Loads `path`; `Ok(None)` when it does not exist.
    ///
    /// # Errors
    /// I/O errors and every [`UpdateState::parse`] error.
    pub fn load(path: &Path, key: &LogKey) -> Result<Option<Self>, StateError> {
        let file = match av_fs::open_file_no_follow(path, false) {
            Ok(f) => f,
            Err(av_fs::OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(StateError::Io(e.to_string())),
        };
        let mut buf = Vec::new();
        file.file()
            .take(MAX_STATE_LEN.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| StateError::Io(e.to_string()))?;
        Self::parse(&buf, key).map(Some)
    }

    /// Writes `path` atomically (temporary file in the same directory, synced, renamed).
    ///
    /// # Errors
    /// I/O errors.
    pub fn store(&self, path: &Path, key: &LogKey) -> Result<(), StateError> {
        let bytes = self.encode(key)?;
        let tmp = path.with_extension("json.tmp");
        let io = |e: io::Error| StateError::Io(e.to_string());
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp).map_err(io)?;
        f.write_all(&bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(io)
    }

    /// The keyset to verify the next manifest with: the stored rotated keyset or the
    /// compiled-in root, whichever has the higher version (a program update may ship a newer
    /// root).
    ///
    /// # Errors
    /// The stored keyset is invalid.
    pub fn trusted_keyset(&self, root: &Keyset) -> Result<Keyset, KeysetError> {
        match &self.keyset {
            Some(k) => {
                let stored = Keyset::from_text(k, false)?;
                Ok(if stored.version > root.version {
                    stored
                } else {
                    root.clone()
                })
            }
            None => Ok(root.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> LogKey {
        LogKey::from_bytes([1; 32])
    }

    fn sample() -> UpdateState {
        let mut s = UpdateState::new("stable");
        s.counter = 4;
        s.issued_at = 100;
        s.active = Some(ActiveRecord {
            counter: 4,
            manifest_sha256: "ab".repeat(32),
            expires_at: 900,
        });
        s
    }

    #[test]
    fn round_trip_and_tamper() {
        let s = sample();
        let bytes = s.encode(&key()).unwrap();
        let p = UpdateState::parse(&bytes, &key()).unwrap();
        assert_eq!(p.counter, 4);
        assert_eq!(p.active, s.active);
        // Rolled-back counter with the old MAC.
        let edited =
            String::from_utf8(bytes.clone())
                .unwrap()
                .replacen("\"counter\":4", "\"counter\":3", 1);
        assert_eq!(
            UpdateState::parse(edited.as_bytes(), &key()).unwrap_err(),
            StateError::BadMac
        );
        assert_eq!(
            UpdateState::parse(&bytes, &LogKey::from_bytes([2; 32])).unwrap_err(),
            StateError::BadMac
        );
        let spaced = String::from_utf8(bytes.clone())
            .unwrap()
            .replacen(",", ", ", 1);
        assert_eq!(
            UpdateState::parse(spaced.as_bytes(), &key()).unwrap_err(),
            StateError::NotCanonical
        );
        assert!(matches!(
            UpdateState::parse(b"{}", &key()).unwrap_err(),
            StateError::Malformed(_)
        ));
        assert_eq!(
            UpdateState::parse(&vec![b' '; 20_000], &key()).unwrap_err(),
            StateError::TooLarge
        );
    }

    #[test]
    fn store_load_and_keyset_choice() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("state.json");
        assert!(UpdateState::load(&path, &key()).unwrap().is_none());
        let s = sample();
        s.store(&path, &key()).unwrap();
        let loaded = UpdateState::load(&path, &key()).unwrap().unwrap();
        assert_eq!(loaded.counter, s.counter);
        let root = Keyset::empty_root(0);
        assert!(loaded.trusted_keyset(&root).unwrap().is_empty());
        let pk = ed25519_dalek::SigningKey::from_bytes(&[3; 32])
            .verifying_key()
            .to_bytes();
        let mut rotated = loaded.clone();
        rotated.keyset = Some(Keyset::new(2, 1, &[pk]).unwrap().to_text());
        assert_eq!(rotated.trusted_keyset(&root).unwrap().version, 2);
        let newer_root = Keyset::new(5, 1, &[pk]).unwrap();
        assert_eq!(rotated.trusted_keyset(&newer_root).unwrap().version, 5);
    }
}
