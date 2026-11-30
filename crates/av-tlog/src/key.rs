// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The per-installation MAC key (D-162).
//!
//! 32 bytes from the OS CSPRNG, kept in a file inside the service's private data directory
//! (Unix mode `0600`; on Windows the directory's protected DACL — SYSTEM and Administrators
//! only — is the barrier). The key is not wrapped with DPAPI: machine-scope DPAPI can be
//! unwrapped by every process on the machine, so the file ACL is what keeps it from
//! non-administrators either way (the same analysis as the quarantine key, CRYPTO_POLICY).
//! The key is used with a domain-separation label per purpose ([`LogKey::mac`]), so the log and
//! the update state can share it without one MAC ever being valid for the other.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Length of the key in bytes.
pub const KEY_LEN: usize = 32;

/// The installation key, wiped from memory when dropped.
#[derive(Clone)]
pub struct LogKey(Zeroizing<[u8; KEY_LEN]>);

impl fmt::Debug for LogKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogKey(..)")
    }
}

impl LogKey {
    /// A fresh random key.
    ///
    /// # Errors
    /// The OS random number generator failed.
    pub fn generate() -> io::Result<Self> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(key.as_mut()).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(key))
    }

    /// A key from raw bytes (tests, key files read by the caller).
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw bytes (to derive other MACs from the same installation key).
    #[must_use]
    pub fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Loads the key file at `path`, or creates it (create-new, never overwriting, Unix mode
    /// `0600`) when it does not exist. Returns the key and whether it was created.
    ///
    /// # Errors
    /// I/O errors, a key file of the wrong size, a key file that is a link or not a regular
    /// file.
    pub fn load_or_create(path: &Path) -> io::Result<(Self, bool)> {
        match Self::load(path) {
            Ok(key) => return Ok((key, false)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let key = Self::generate()?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(path)?;
        file.write_all(key.bytes())?;
        file.sync_all()?;
        Ok((key, true))
    }

    /// Loads an existing key file (no link in any path component, exactly [`KEY_LEN`] bytes).
    ///
    /// # Errors
    /// `NotFound` when it does not exist; other I/O errors; a file of the wrong size
    /// (`InvalidData`).
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = av_fs::open_file_no_follow(path, false).map_err(|e| match e {
            av_fs::OpenError::Io(e) => e,
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        })?;
        let mut buf = Zeroizing::new(Vec::new());
        file.file()
            .take(u64::try_from(KEY_LEN).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut buf)?;
        let key: [u8; KEY_LEN] = buf.as_slice().try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("key file must be exactly {KEY_LEN} bytes"),
            )
        })?;
        Ok(Self::from_bytes(key))
    }

    /// HMAC-SHA256 over `label || 0x00 || data`.
    #[must_use]
    pub fn mac(&self, label: &str, data: &[u8]) -> [u8; 32] {
        self.hmac(label, data).finalize().into_bytes().into()
    }

    /// Constant-time check of `tag` against [`LogKey::mac`].
    #[must_use]
    pub fn verify(&self, label: &str, data: &[u8], tag: &[u8]) -> bool {
        self.hmac(label, data).verify_slice(tag).is_ok()
    }

    fn hmac(&self, label: &str, data: &[u8]) -> Hmac<Sha256> {
        // HMAC accepts keys of any length; the error branch cannot happen for 32 bytes, and an
        // empty-keyed MAC would still never verify against a real tag.
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(self.0.as_ref())
            .unwrap_or_else(|_| <Hmac<Sha256> as Mac>::new(&Default::default()));
        m.update(label.as_bytes());
        m.update(&[0]);
        m.update(data);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_load_and_domain_separation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.key");
        let (a, created) = LogKey::load_or_create(&path).unwrap();
        assert!(created);
        let (b, created) = LogKey::load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(a.bytes(), b.bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let tag = a.mac("one", b"data");
        assert!(a.verify("one", b"data", &tag));
        assert!(!a.verify("two", b"data", &tag));
        assert!(!a.verify("one", b"datb", &tag));
        assert!(!LogKey::generate().unwrap().verify("one", b"data", &tag));
        std::fs::write(&path, b"short").unwrap();
        assert_eq!(
            LogKey::load(&path).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(format!("{a:?}"), "LogKey(..)");
    }
}
