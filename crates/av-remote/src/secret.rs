// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! API tokens and keys (D-182): read from an environment variable or a file named in the
//! configuration, never from the configuration itself, never logged, redacted in `Debug`.

use std::fmt;
use std::io::Read;
use std::path::PathBuf;

/// Longest accepted secret.
pub const MAX_SECRET_LEN: usize = 4096;

/// Where a secret comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// An environment variable (its name).
    Env(String),
    /// A file whose whole content (trimmed) is the secret.
    File(PathBuf),
}

/// A secret value. `Debug` and `Display` never show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Secret {
    /// Wraps a value (tests and callers that obtained it elsewhere). The value must pass the
    /// same checks as a loaded one.
    ///
    /// # Errors
    /// [`SecretError::Invalid`] for empty, oversized or non-printable values.
    pub fn new(value: &str) -> Result<Self, SecretError> {
        let v = value.trim();
        if v.is_empty() || v.len() > MAX_SECRET_LEN || !v.bytes().all(|b| (0x21..0x7f).contains(&b))
        {
            return Err(SecretError::Invalid);
        }
        Ok(Self(v.to_string()))
    }

    /// The value, for building a request header. Never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Why a secret could not be loaded. Never contains the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// The environment variable is not set (its name).
    MissingEnv(String),
    /// The file could not be read (I/O error kind).
    File(String),
    /// Empty, longer than [`MAX_SECRET_LEN`], or containing whitespace/control/non-ASCII bytes.
    Invalid,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEnv(name) => write!(f, "environment variable {name} is not set"),
            Self::File(e) => write!(f, "cannot read the secret file: {e}"),
            Self::Invalid => f.write_str(
                "the secret is empty, too long or contains whitespace or non-printable characters",
            ),
        }
    }
}

impl std::error::Error for SecretError {}

/// Loads a secret.
///
/// # Errors
/// See [`SecretError`].
pub fn load(source: &SecretSource) -> Result<Secret, SecretError> {
    match source {
        SecretSource::Env(name) => {
            let value = std::env::var(name).map_err(|_| SecretError::MissingEnv(name.clone()))?;
            Secret::new(&value)
        }
        SecretSource::File(path) => {
            let file =
                std::fs::File::open(path).map_err(|e| SecretError::File(e.kind().to_string()))?;
            let mut text = String::new();
            let limit = u64::try_from(MAX_SECRET_LEN)
                .unwrap_or(4096)
                .saturating_add(2);
            file.take(limit)
                .read_to_string(&mut text)
                .map_err(|e| SecretError::File(e.kind().to_string()))?;
            Secret::new(&text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_and_validated() {
        let s = Secret::new("  sk-abc123\n").unwrap();
        assert_eq!(s.expose(), "sk-abc123");
        assert!(!format!("{s:?}").contains("abc"));
        assert_eq!(Secret::new(""), Err(SecretError::Invalid));
        assert_eq!(Secret::new("a b"), Err(SecretError::Invalid));
        assert_eq!(Secret::new("a\r\nX: y"), Err(SecretError::Invalid));
        assert_eq!(
            Secret::new(&"a".repeat(MAX_SECRET_LEN + 1)),
            Err(SecretError::Invalid)
        );
    }

    #[test]
    fn loads_from_file_and_reports_missing_env() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("token");
        std::fs::write(&p, "tok-1\n").unwrap();
        assert_eq!(load(&SecretSource::File(p)).unwrap().expose(), "tok-1");
        let missing = SecretSource::Env("OPENAV_TEST_SURELY_UNSET_VARIABLE_1234".into());
        assert!(matches!(load(&missing), Err(SecretError::MissingEnv(_))));
        let big = dir.path().join("big");
        std::fs::write(&big, "a".repeat(MAX_SECRET_LEN + 10)).unwrap();
        assert_eq!(load(&SecretSource::File(big)), Err(SecretError::Invalid));
    }
}
