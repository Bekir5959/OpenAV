// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Error type of the quarantine store.

use std::fmt;
use std::io;
use std::path::PathBuf;

use av_fs::OpenError;

use crate::audit::AuditError;
use crate::format::FormatError;

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a quarantine operation was refused or failed. Nothing is ever partially applied
/// silently: an error means the original file (for `quarantine`) or the destination (for
/// `restore`) was left as it was and no new item was left in the store, unless the variant
/// says otherwise ([`Error::AuditLog`] and [`Error::NotDurable`] describe actions that
/// **completed**; [`Error::Unrecorded`] wraps the error of an action that did not).
#[derive(Debug)]
pub enum Error {
    /// A path could not be opened safely. [`OpenError::ReparsePoint`] / [`OpenError::PathMismatch`]
    /// here mean a symlink or junction was found on the path — a possible redirection attack.
    Open {
        /// The path that was being opened.
        path: PathBuf,
        /// What went wrong.
        source: OpenError,
    },
    /// An I/O error while reading or writing.
    Io(io::Error),
    /// The store directory at the configured path is no longer the directory that was opened.
    StoreReplaced,
    /// The store directory or its key file is not private to the current user (wrong owner, or
    /// accessible by group/others on Unix; foreign owner on Windows). Such a store is not used:
    /// someone else could have planted the key or could read and replace items.
    InsecureStore {
        /// The offending directory or file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// The store key is missing its content or has the wrong size.
    Key(&'static str),
    /// The operating system's random number generator failed.
    Random(String),
    /// The request itself is invalid (for example an over-long reason).
    InvalidRequest(&'static str),
    /// Not a well-formed item id.
    InvalidId,
    /// No item with this id.
    NotFound(String),
    /// The file is larger than the store's size limit.
    TooLarge {
        /// Actual size in bytes (at least).
        size: u64,
        /// Configured limit in bytes.
        limit: u64,
    },
    /// The file's content is not what was scanned: its SHA-256 differs from the expected one
    /// (TOCTOU, T-47). Nothing was quarantined or deleted.
    HashMismatch {
        /// SHA-256 the caller expected (hex).
        expected: String,
        /// SHA-256 of the file as it is now (hex).
        actual: String,
    },
    /// The file changed while it was being read.
    ChangedDuringRead,
    /// The file is under a never-touch directory (for example the Windows directory) and
    /// `force` was not set.
    Protected(PathBuf),
    /// The file is part of the quarantine store itself.
    InsideStore,
    /// The restore destination already exists; restore never overwrites.
    DestinationExists(PathBuf),
    /// The restore destination has no parent directory or file name.
    InvalidDestination(PathBuf),
    /// The item was quarantined on another platform; an explicit destination is required.
    ForeignPath,
    /// A stored item failed parsing or integrity verification (tampering, corruption, wrong
    /// key).
    Format(FormatError),
    /// The action itself **completed**, but it could not be recorded in the audit log.
    AuditLog(String),
    /// The action itself **completed** and is recorded as completed in the audit log, but the
    /// directory change could not be flushed to stable storage, so it may not survive a crash
    /// or power loss. Only returned where the action cannot be undone ([`crate::Store::purge`]);
    /// `quarantine` and `restore` undo their work instead and return the I/O error.
    NotDurable(String),
    /// The action failed with `error` **and** that failure could not be recorded in the audit
    /// log (`audit_error` says why). The failed action's guarantees are those of `error`.
    Unrecorded {
        /// Why the action itself failed.
        error: Box<Error>,
        /// Why the audit record could not be written.
        audit_error: String,
    },
    /// The audit log failed verification (malformed record or broken hash chain).
    Audit(AuditError),
    /// The item just written could not be read back and verified; it was removed and the
    /// original file was not touched.
    VerifyFailed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open { path, source } => {
                write!(f, "cannot safely open {}: {source}", path.display())
            }
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::StoreReplaced => {
                f.write_str("the quarantine store directory was replaced after it was opened")
            }
            Self::InsecureStore { path, reason } => write!(
                f,
                "refusing to use the quarantine store: {} is not private to the current user: {reason}",
                path.display()
            ),
            Self::Key(msg) => write!(f, "quarantine store key: {msg}"),
            Self::Random(e) => write!(f, "random number generator failed: {e}"),
            Self::InvalidRequest(msg) => write!(f, "invalid request: {msg}"),
            Self::InvalidId => f.write_str("invalid quarantine item id"),
            Self::NotFound(id) => write!(f, "no quarantine item {id}"),
            Self::TooLarge { size, limit } => {
                write!(
                    f,
                    "file too large for quarantine ({size} bytes, limit {limit})"
                )
            }
            Self::HashMismatch { expected, actual } => write!(
                f,
                "file content changed since it was scanned (expected SHA-256 {expected}, found {actual})"
            ),
            Self::ChangedDuringRead => f.write_str("file changed while it was being read"),
            Self::Protected(root) => write!(
                f,
                "file is under the protected directory {}; refusing without force",
                root.display()
            ),
            Self::InsideStore => f.write_str("file belongs to the quarantine store itself"),
            Self::DestinationExists(p) => write!(
                f,
                "restore destination {} already exists; not overwriting",
                p.display()
            ),
            Self::InvalidDestination(p) => {
                write!(f, "invalid restore destination {}", p.display())
            }
            Self::ForeignPath => f.write_str(
                "item was quarantined on another platform; give an explicit destination",
            ),
            Self::Format(e) => write!(f, "quarantine item rejected: {e}"),
            Self::AuditLog(e) => write!(
                f,
                "the action completed but could not be recorded in the audit log: {e}"
            ),
            Self::NotDurable(e) => write!(
                f,
                "the action completed but could not be flushed to stable storage: {e}"
            ),
            Self::Unrecorded { error, audit_error } => write!(
                f,
                "{error}; additionally this failure could not be recorded in the audit log: {audit_error}"
            ),
            Self::Audit(e) => write!(f, "audit log verification failed: {e}"),
            Self::VerifyFailed(e) => write!(
                f,
                "quarantine item failed read-back verification and was discarded: {e}"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open { source, .. } => Some(source),
            Self::Io(e) => Some(e),
            Self::Format(e) => Some(e),
            Self::Audit(e) => Some(e),
            Self::Unrecorded { error, .. } => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<AuditError> for Error {
    fn from(e: AuditError) -> Self {
        Self::Audit(e)
    }
}

impl From<FormatError> for Error {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}
