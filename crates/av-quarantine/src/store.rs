// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The quarantine store: a directory of encrypted items plus the store key.
//!
//! Layout (all inside the store root):
//!
//! * `store.key` — the 32-byte random master key: raw and `0600` on Unix, DPAPI-wrapped
//!   (machine scope) on Windows; service-owned ACLs follow in Phase 9. It is written under a
//!   temporary name (`store.key.tmp-<random>`) and published with a no-replace rename, so a
//!   reader never sees a partial key;
//! * `<id>.q` — one encrypted item each (see [`crate::format`]);
//! * `audit.jsonl` — hash-chained log of every action (see [`crate::audit`]).
//!
//! The store is private to its user. The root is created `0700` (Windows: protected DACL for
//! the current user, SYSTEM and Administrators) and, like the key file, checked on every open:
//! Unix requires owner == effective uid and no group/other permission bits (`fstat` on the open
//! descriptors); Windows requires the owner to be the current user, SYSTEM or Administrators
//! (the DACL of a pre-existing store is not re-verified — Phase 9).
//!
//! Every file system access goes through `av-fs`: paths are opened without following links in
//! any component, items are created with create-new semantics inside the verified store
//! directory, and the original file is deleted through the handle it was read from.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use av_fs::{
    FileId, LockMode, OpenError, SafeDir, SafeFile, open_dir_no_follow, open_file_for_delete,
};
use serde::Serialize;

use crate::audit::{self, AUDIT_FILE, AuditAction, AuditOutcome, AuditRecord};
use crate::error::{Error, Result};
use crate::format::{
    self, FormatError, KEY_LEN, MAX_METADATA_LEN, Metadata, NONCE_LEN, OVERHEAD, OriginalPath,
    SALT_LEN, StoredFileId, Unsealed, hex_encode, is_valid_id,
};
use crate::key::{self, MAX_KEY_FILE_LEN, MasterKey};

/// Default per-file size limit (512 MiB). Items are processed in memory; bounded-memory
/// streaming is a later improvement (`docs/PHASE2_PLAN.md` §2.2).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;
/// Upper bound for [`QuarantineRequest::reason`] in bytes.
pub const MAX_REASON_LEN: usize = 64 * 1024;
/// Upper bound for [`QuarantineRequest::verdict`] in bytes.
pub const MAX_VERDICT_LEN: usize = 1024;

const KEY_FILE: &str = "store.key";
/// Prefix of the temporary name a new key is written under before it is published.
const KEY_TMP_PREFIX: &str = "store.key.tmp-";
const ITEM_EXT: &str = ".q";

/// How long an audit append (or a verification read) waits for other processes that hold the
/// audit lock. Appends take milliseconds; the bound only matters if a lock holder is stuck.
const AUDIT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the key file is re-read when it does not decode (a key written by a version
/// without atomic publication may be seen half-written), and the pause between tries.
const KEY_READ_ATTEMPTS: u32 = 20;
const KEY_READ_PAUSE: Duration = Duration::from_millis(25);

/// What to quarantine and why.
#[derive(Debug, Clone, Default)]
pub struct QuarantineRequest {
    /// SHA-256 of the content that was scanned. When set, a file whose current content differs
    /// is refused (it was modified or swapped after the scan — TOCTOU).
    pub expected_sha256: Option<[u8; 32]>,
    /// Why the file is quarantined (free text or the reasons from the scan report).
    pub reason: String,
    /// Verdict from the scan report, if any.
    pub verdict: Option<String>,
    /// Override the never-touch list (protected system directories).
    pub force: bool,
}

/// Result of a successful [`Store::quarantine`]. The item is safely stored in every case;
/// **check [`original_deleted`](Self::original_deleted)** to know whether the original is gone.
#[derive(Debug, Clone, Serialize)]
pub struct QuarantineOutcome {
    /// Id of the new item.
    pub id: String,
    /// Whether the original file was removed. `false` means the quarantined copy exists but the
    /// original is still present (see `delete_error`).
    pub original_deleted: bool,
    /// Why the original could not be removed, when it could not.
    pub delete_error: Option<String>,
    /// What was recorded about the file.
    pub metadata: Metadata,
    /// Set when the action completed but could not be recorded in the audit log.
    pub audit_error: Option<String>,
}

/// One item of [`Store::list`].
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// Item id (from the file name).
    pub id: String,
    /// Size of the stored item in bytes.
    pub stored_size: u64,
    /// The item's metadata, if it could be decrypted and verified.
    pub metadata: Option<Metadata>,
    /// Why the item could not be read (tampered, corrupt, wrong key, I/O error).
    pub error: Option<String>,
}

/// An open quarantine store.
pub struct Store {
    root: SafeDir,
    root_id: FileId,
    key: MasterKey,
    max_file_size: u64,
    never_touch: Vec<PathBuf>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is deliberately not printed.
        f.debug_struct("Store")
            .field("root", &self.root.path())
            .field("max_file_size", &self.max_file_size)
            .field("never_touch", &self.never_touch)
            .finish_non_exhaustive()
    }
}

fn open_error(path: &Path) -> impl FnOnce(OpenError) -> Error + '_ {
    move |source| Error::Open {
        path: path.to_path_buf(),
        source,
    }
}

fn insecure(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |e| Error::InsecureStore {
        path: path.to_path_buf(),
        reason: e.to_string(),
    }
}

fn is_not_found(e: &OpenError) -> bool {
    matches!(e, OpenError::Io(io) if io.kind() == io::ErrorKind::NotFound)
}

/// Seconds since the Unix epoch, negative for earlier times.
fn unix_secs(t: SystemTime) -> Option<i64> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs())
            .ok()
            .and_then(i64::checked_neg),
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Random(e.to_string()))?;
    Ok(buf)
}

/// Creates the store directory itself (last component only), mode `0700` on Unix. Returns
/// whether this call created it (`false`: it appeared in the meantime).
fn create_private_dir(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    match builder.create(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// Reads the whole file through its handle, refusing more than `limit` bytes.
fn read_limited(file: &File, limit: u64) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    let size = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if size > limit {
        return Err(Error::TooLarge { size, limit });
    }
    Ok(buf)
}

/// Removes a file we created ourselves after a failure, and makes sure a failed cleanup is
/// reported together with the original error.
fn discard(file: SafeFile, cause: impl fmt::Display) -> String {
    match file.delete() {
        Ok(()) => cause.to_string(),
        Err(e) => format!("{cause}; additionally the partial file could not be removed: {e}"),
    }
}

fn item_name(id: &str) -> OsString {
    OsString::from(format!("{id}{ITEM_EXT}"))
}

impl Store {
    /// Opens the store at `root`, creating the directory (last component only) and the store
    /// key on first use.
    ///
    /// A new store directory is created private to the user (Unix `0700`; Windows: protected
    /// DACL for the current user, SYSTEM and Administrators). An existing directory and key
    /// file are only used if they are private: see the module documentation for exactly what
    /// is checked on each platform.
    ///
    /// # Errors
    /// [`Error::Open`] if `root` or one of its parents is a symlink/junction or cannot be
    /// opened; [`Error::InsecureStore`] if the directory or key file belongs to someone else or
    /// is accessible by others; [`Error::Key`] if the key file is damaged; I/O errors.
    pub fn open(root: &Path) -> Result<Self> {
        let (dir, created) = match open_dir_no_follow(root) {
            Ok(dir) => (dir, false),
            Err(e) if is_not_found(&e) => {
                // Create only inside a parent that itself passes verification. `mkdir` does not
                // follow a link in the last component, and the result is verified again below.
                let parent = match root.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                open_dir_no_follow(parent).map_err(open_error(parent))?;
                let created = create_private_dir(root)?;
                (open_dir_no_follow(root).map_err(open_error(root))?, created)
            }
            Err(e) => return Err(open_error(root)(e)),
        };
        if created {
            // Unix: already 0700 from mkdir. Windows: replaces the ACL inherited from the
            // parent before anything is stored inside.
            dir.make_private().map_err(insecure(dir.path()))?;
        }
        // Decided from the handle we hold, not from the path.
        dir.verify_private().map_err(insecure(dir.path()))?;
        let root_id = dir.id()?;
        let key = load_or_create_key(&dir)?;
        Ok(Self {
            root: dir,
            root_id,
            key,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            never_touch: av_fs::protected_system_roots(),
        })
    }

    /// The verified absolute path of the store directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.root.path()
    }

    /// The per-file size limit in bytes.
    #[must_use]
    pub fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    /// Sets the per-file size limit in bytes.
    pub fn set_max_file_size(&mut self, limit: u64) {
        self.max_file_size = limit;
    }

    /// Directories whose files are refused without `force`.
    #[must_use]
    pub fn never_touch(&self) -> &[PathBuf] {
        &self.never_touch
    }

    /// Replaces the never-touch list (default: [`av_fs::protected_system_roots`]).
    pub fn set_never_touch(&mut self, roots: Vec<PathBuf>) {
        self.never_touch = roots;
    }

    /// Fails if the store path no longer leads, without links, to the directory we hold open.
    /// All item I/O goes through the held directory handle anyway; this check turns a swapped
    /// store path into a loud error instead of a store that silently lives elsewhere.
    fn check_root(&self) -> Result<()> {
        let path = self.root.path();
        let now = open_dir_no_follow(path).map_err(open_error(path))?;
        if now.id()? != self.root_id {
            return Err(Error::StoreReplaced);
        }
        Ok(())
    }

    /// Moves a file into quarantine.
    ///
    /// Steps: open the file without following links (with the right to remove it; Unix: write
    /// access); refuse protected locations;
    /// read it through the handle; compare with `expected_sha256`; write the encrypted item with
    /// create-new + fsync; read the item back and verify it; only then delete the original
    /// through the same handle. If that last step fails the item stays quarantined and the
    /// outcome says so.
    ///
    /// Every call, successful or not, is recorded in the audit log. If the record of a
    /// successful call cannot be written, [`QuarantineOutcome::audit_error`] says so; if the
    /// record of a failed call cannot be written, the error is wrapped in
    /// [`Error::Unrecorded`].
    ///
    /// # Errors
    /// See [`Error`]. On any error the original file has not been modified or deleted, and no
    /// item was left in the store (an item that could not be made durable is removed again).
    pub fn quarantine(
        &self,
        path: &Path,
        request: &QuarantineRequest,
    ) -> Result<QuarantineOutcome> {
        match self.quarantine_inner(path, request) {
            Ok(mut out) => {
                let outcome = if out.original_deleted {
                    AuditOutcome::Ok
                } else {
                    AuditOutcome::OriginalNotDeleted
                };
                out.audit_error = self
                    .append_audit(AuditRecord::new(
                        now_rfc3339(),
                        AuditAction::Quarantine,
                        outcome,
                        Some(&out.id),
                        Some(&out.metadata.original_path.display),
                        Some(&out.metadata.sha256),
                        out.delete_error.as_deref(),
                    ))
                    .err();
                Ok(out)
            }
            Err(e) => {
                let actual = match &e {
                    Error::HashMismatch { actual, .. } => Some(actual.as_str()),
                    _ => None,
                };
                let actual = actual.map(str::to_owned);
                Err(self.audit_failure(
                    AuditAction::Quarantine,
                    None,
                    Some(&path.to_string_lossy()),
                    actual.as_deref(),
                    e,
                ))
            }
        }
    }

    /// Stores an encrypted copy of a file and **leaves the original in place** (the ransomware
    /// backup cache of `av-ransom`, D-142). Same checks as [`Store::quarantine`] — no links
    /// followed, protected locations refused unless `force`, content read through one handle and
    /// refused if it changed during the read, item written create-new, flushed and verified —
    /// but the file is opened read-only and never deleted. The outcome's `original_deleted` is
    /// always `false` and `delete_error` is `None`. Every call is recorded in the audit log as a
    /// `copy` action.
    ///
    /// # Errors
    /// As [`Store::quarantine`]; on error no item was left in the store.
    pub fn copy_in(&self, path: &Path, request: &QuarantineRequest) -> Result<QuarantineOutcome> {
        match self.store_inner(path, request, false) {
            Ok(mut out) => {
                out.audit_error = self
                    .append_audit(AuditRecord::new(
                        now_rfc3339(),
                        AuditAction::Copy,
                        AuditOutcome::Ok,
                        Some(&out.id),
                        Some(&out.metadata.original_path.display),
                        Some(&out.metadata.sha256),
                        None,
                    ))
                    .err();
                Ok(out)
            }
            Err(e) => Err(self.audit_failure(
                AuditAction::Copy,
                None,
                Some(&path.to_string_lossy()),
                None,
                e,
            )),
        }
    }

    fn quarantine_inner(
        &self,
        path: &Path,
        request: &QuarantineRequest,
    ) -> Result<QuarantineOutcome> {
        self.store_inner(path, request, true)
    }

    /// Stores an encrypted item for `path`; removes the original through the same handle only
    /// when `remove_original` is set.
    fn store_inner(
        &self,
        path: &Path,
        request: &QuarantineRequest,
        remove_original: bool,
    ) -> Result<QuarantineOutcome> {
        if request.reason.len() > MAX_REASON_LEN {
            return Err(Error::InvalidRequest("reason too long"));
        }
        if request
            .verdict
            .as_ref()
            .is_some_and(|v| v.len() > MAX_VERDICT_LEN)
        {
            return Err(Error::InvalidRequest("verdict too long"));
        }
        self.check_root()?;

        // Windows: DELETE access, not write access, so the read-only attribute cannot be
        // used to keep a file out of quarantine. A copy only reads.
        let original = if remove_original {
            open_file_for_delete(path).map_err(open_error(path))?
        } else {
            av_fs::open_file_no_follow(path, false).map_err(open_error(path))?
        };
        if original.is_within(self.root.path())? {
            return Err(Error::InsideStore);
        }
        if !request.force {
            for root in &self.never_touch {
                if original.is_within(root)? {
                    return Err(Error::Protected(root.clone()));
                }
            }
        }

        let before = original.file().metadata()?;
        if before.len() > self.max_file_size {
            return Err(Error::TooLarge {
                size: before.len(),
                limit: self.max_file_size,
            });
        }
        let payload = read_limited(original.file(), self.max_file_size)?;
        let after = original.file().metadata()?;
        let size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        if after.len() != size
            || before.len() != size
            || before.modified().ok() != after.modified().ok()
        {
            return Err(Error::ChangedDuringRead);
        }

        let sha256 = format::sha256(&payload);
        if let Some(expected) = request.expected_sha256
            && expected != sha256
        {
            return Err(Error::HashMismatch {
                expected: hex_encode(&expected),
                actual: hex_encode(&sha256),
            });
        }

        let id = hex_encode(&random_bytes::<16>()?);
        let salt = random_bytes::<SALT_LEN>()?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let file_id = original.id();
        let metadata = Metadata {
            id: id.clone(),
            original_path: OriginalPath::from_path(original.path()),
            size,
            sha256: hex_encode(&sha256),
            file_id: StoredFileId {
                volume: file_id.volume,
                index_hex: hex_encode(&file_id.index.to_be_bytes()),
            },
            modified_unix: after.modified().ok().and_then(unix_secs),
            created_unix: after.created().ok().and_then(unix_secs),
            quarantined_at: now_rfc3339(),
            verdict: request.verdict.clone(),
            reason: request.reason.clone(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        let sealed = format::seal(&self.key, &salt, &nonce, &metadata, &payload)?;
        drop(payload);

        self.write_item(&id, sealed, &metadata)?;

        // The item is durable and verified; now remove the original through its handle.
        let (original_deleted, delete_error) = if remove_original {
            match original.delete() {
                Ok(()) => (true, None),
                Err(e) => (false, Some(e.to_string())),
            }
        } else {
            (false, None)
        };
        Ok(QuarantineOutcome {
            id,
            original_deleted,
            delete_error,
            metadata,
            audit_error: None,
        })
    }

    /// Writes `<id>.q` with create-new, flushes it, reads it back through the same handle and
    /// verifies that it decrypts to exactly `expect`. A failed item is removed again.
    fn write_item(&self, id: &str, sealed: Vec<u8>, expect: &Metadata) -> Result<()> {
        let sealed_len = u64::try_from(sealed.len()).unwrap_or(u64::MAX);
        let item = self.root.create_new(&item_name(id))?;
        let written = (|| -> io::Result<()> {
            let mut f = item.file();
            f.write_all(&sealed)?;
            f.sync_all()
        })();
        drop(sealed);
        if let Err(e) = written {
            return Err(Error::Io(io::Error::new(e.kind(), discard(item, e))));
        }

        let verified = (|| -> Result<()> {
            let mut f = item.file();
            f.seek(SeekFrom::Start(0))?;
            let back = read_limited(f, sealed_len)?;
            let unsealed = format::open(&self.key, back)?;
            if unsealed.metadata != *expect {
                return Err(Error::Format(FormatError::IdMismatch));
            }
            Ok(())
        })();
        if let Err(e) = verified {
            return Err(Error::VerifyFailed(discard(item, e)));
        }
        // The item is only safe once its directory entry is on stable storage. If that cannot
        // be guaranteed, the original must not be deleted — and the item is removed again, so
        // that the error (and the "failed" audit record) match the state of the store.
        if let Err(e) = self.root.sync() {
            let cause = format!("could not flush the store directory: {e}");
            return Err(Error::Io(io::Error::new(e.kind(), discard(item, cause))));
        }
        Ok(())
    }

    /// Opens, decrypts and verifies the item `id`.
    fn load(&self, id: &str) -> Result<Unsealed> {
        if !is_valid_id(id) {
            return Err(Error::InvalidId);
        }
        let name = item_name(id);
        let item = self.root.open_child(&name, false).map_err(|e| {
            if is_not_found(&e) {
                Error::NotFound(id.to_string())
            } else {
                open_error(&self.root.path().join(&name))(e)
            }
        })?;
        let limit = self
            .max_file_size
            .saturating_add(u64::try_from(MAX_METADATA_LEN.saturating_add(OVERHEAD)).unwrap_or(0));
        let stored = item.file().metadata()?.len();
        if stored > limit {
            return Err(Error::TooLarge {
                size: stored,
                limit,
            });
        }
        let unsealed = format::open(&self.key, read_limited(item.file(), limit)?)?;
        // An item renamed to another id is still authentic, but it is not the item asked for.
        if unsealed.metadata.id != id {
            return Err(Error::Format(FormatError::IdMismatch));
        }
        Ok(unsealed)
    }

    /// Restores an item to `to`, or to its original path when `to` is `None`. The item stays in
    /// the store (use [`Store::purge`] to remove it).
    ///
    /// The content is decrypted and its SHA-256 verified first. The destination's parent
    /// directory is opened without following links and the file is created with create-new:
    /// an existing destination is never overwritten, and a symlink planted at the destination
    /// is never followed. The restored file is created private to the user (Unix mode `0600`,
    /// no execute bits).
    ///
    /// # Errors
    /// [`Error::Format`] for a tampered item, [`Error::DestinationExists`],
    /// [`Error::Open`] for an unsafe destination, and others; see [`Error`].
    /// [`Error::AuditLog`] means the file **was** restored but the audit record could not be
    /// written. Every other error means the destination was left as it was: a file that was
    /// written but could not be flushed to stable storage is removed again (the item is still
    /// in the store). [`Error::Unrecorded`] wraps the error of a failed restore whose audit
    /// record could not be written either.
    pub fn restore(&self, id: &str, to: Option<&Path>) -> Result<PathBuf> {
        match self.restore_inner(id, to) {
            Ok((dest, metadata)) => {
                let detail = format!("restored to {}", dest.display());
                self.append_audit(AuditRecord::new(
                    now_rfc3339(),
                    AuditAction::Restore,
                    AuditOutcome::Ok,
                    Some(id),
                    Some(&metadata.original_path.display),
                    Some(&metadata.sha256),
                    Some(&detail),
                ))
                .map_err(Error::AuditLog)?;
                Ok(dest)
            }
            Err(e) => Err(self.audit_failure(AuditAction::Restore, Some(id), None, None, e)),
        }
    }

    fn restore_inner(&self, id: &str, to: Option<&Path>) -> Result<(PathBuf, Metadata)> {
        self.check_root()?;
        let unsealed = self.load(id)?;
        let dest = match to {
            Some(p) => p.to_path_buf(),
            None => unsealed
                .metadata
                .original_path
                .to_path()
                .ok_or(Error::ForeignPath)?,
        };
        let (Some(parent), Some(name)) = (dest.parent(), dest.file_name()) else {
            return Err(Error::InvalidDestination(dest));
        };
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = open_dir_no_follow(parent).map_err(open_error(&dest))?;
        let out = dir.create_new(name).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Error::DestinationExists(dest.clone())
            } else {
                Error::Io(e)
            }
        })?;
        let written = (|| -> io::Result<()> {
            let mut f = out.file();
            f.write_all(unsealed.payload())?;
            f.sync_all()
        })();
        if let Err(e) = written {
            return Err(Error::Io(io::Error::new(e.kind(), discard(out, e))));
        }
        // Same rule as for items: an error must mean "nothing was restored". The item stays in
        // the store, so removing the not-yet-durable copy loses nothing.
        if let Err(e) = dir.sync() {
            let cause = format!("could not flush the destination directory: {e}");
            return Err(Error::Io(io::Error::new(e.kind(), discard(out, cause))));
        }
        Ok((out.path().to_path_buf(), unsealed.metadata))
    }

    /// Lists the items in the store, oldest first. Items that cannot be decrypted or verified
    /// are listed with an `error` instead of metadata; other files in the directory are ignored.
    ///
    /// Note: verifying an item means reading and decrypting all of it.
    ///
    /// # Errors
    /// Errors from reading the store directory itself.
    pub fn list(&self) -> Result<Vec<Entry>> {
        self.check_root()?;
        let mut entries = Vec::new();
        for name in self.root.child_names()? {
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(ITEM_EXT)) else {
                continue;
            };
            if !is_valid_id(id) {
                continue;
            }
            let stored_size = self
                .root
                .open_child(&name, false)
                .ok()
                .and_then(|f| f.file().metadata().ok())
                .map_or(0, |m| m.len());
            let (metadata, error) = match self.load(id) {
                Ok(u) => (Some(u.metadata), None),
                Err(e) => (None, Some(e.to_string())),
            };
            entries.push(Entry {
                id: id.to_string(),
                stored_size,
                metadata,
                error,
            });
        }
        entries.sort_by(|a, b| {
            let time = |e: &Entry| e.metadata.as_ref().map(|m| m.quarantined_at.clone());
            time(a).cmp(&time(b)).then_with(|| a.id.cmp(&b.id))
        });
        Ok(entries)
    }

    /// Permanently removes an item from the store (the quarantined content is lost).
    ///
    /// # Errors
    /// [`Error::InvalidId`], [`Error::NotFound`], or the error from deleting (the item is
    /// still there). Two errors mean the item **was** removed: [`Error::AuditLog`] (the audit
    /// record could not be written) and [`Error::NotDurable`] (the removal is recorded in the
    /// audit log, with a note, but the store directory could not be flushed to stable
    /// storage). [`Error::Unrecorded`] wraps the error of a failed purge whose audit record
    /// could not be written either.
    pub fn purge(&self, id: &str) -> Result<()> {
        match self.purge_inner(id) {
            Ok((metadata, sync_error)) => {
                let m = metadata.as_ref();
                let unread = m
                    .is_none()
                    .then_some("item could not be decrypted; purged unread");
                let not_flushed = sync_error
                    .as_ref()
                    .map(|e| format!("removed, but the store directory could not be flushed: {e}"));
                let detail = match (unread, not_flushed.as_deref()) {
                    (Some(a), Some(b)) => Some(format!("{a}; {b}")),
                    (Some(a), None) => Some(a.to_string()),
                    (None, Some(b)) => Some(b.to_string()),
                    (None, None) => None,
                };
                self.append_audit(AuditRecord::new(
                    now_rfc3339(),
                    AuditAction::Purge,
                    AuditOutcome::Ok,
                    Some(id),
                    m.map(|m| m.original_path.display.as_str()),
                    m.map(|m| m.sha256.as_str()),
                    detail.as_deref(),
                ))
                .map_err(|audit| match &not_flushed {
                    Some(sync) => Error::AuditLog(format!("{audit} (also: {sync})")),
                    None => Error::AuditLog(audit),
                })?;
                match sync_error {
                    Some(e) => Err(Error::NotDurable(e)),
                    None => Ok(()),
                }
            }
            Err(e) => Err(self.audit_failure(AuditAction::Purge, Some(id), None, None, e)),
        }
    }

    /// Removes the item; returns its metadata when it was still readable (for the audit log)
    /// and, when the item was removed but the directory could not be flushed, that error.
    fn purge_inner(&self, id: &str) -> Result<(Option<Metadata>, Option<String>)> {
        self.check_root()?;
        if !is_valid_id(id) {
            return Err(Error::InvalidId);
        }
        // A damaged item must still be purgeable, so failing to read it is not an error here.
        let metadata = self.load(id).ok().map(|u| u.metadata);
        let name = item_name(id);
        let path = self.root.path().join(&name);
        let item = self.root.open_child_for_delete(&name).map_err(|e| {
            if is_not_found(&e) {
                Error::NotFound(id.to_string())
            } else {
                open_error(&path)(e)
            }
        })?;
        item.delete().map_err(open_error(&path))?;
        // The removal cannot be undone, so a failed flush is reported as "done, not durable"
        // rather than as a failure.
        let sync_error = self.root.sync().err().map(|e| e.to_string());
        Ok((metadata, sync_error))
    }

    /// Appends one record to the audit log, chained to the previous line. Returns a description
    /// of the problem if the record could not be written.
    ///
    /// The log is opened without following links inside the held store directory, for
    /// appending and shared with other appenders. Reading the tail (for the chain value) and
    /// writing the new line happen under an exclusive advisory lock on the log, so concurrent
    /// appends from other threads or processes are serialized and each record chains to the
    /// one really before it. The handle is append-only: even a writer that ignored the lock
    /// could not overwrite earlier records through it. Waiting for the lock is bounded
    /// ([`AUDIT_LOCK_TIMEOUT`]); a timeout is reported like any other failure, never dropped.
    fn append_audit(&self, mut record: AuditRecord) -> std::result::Result<(), String> {
        let name = OsString::from(AUDIT_FILE);
        let log = self
            .root
            .open_append(&name, true)
            .map_err(|e| e.to_string())?;
        (|| -> io::Result<()> {
            let _lock = log.lock(LockMode::Exclusive, AUDIT_LOCK_TIMEOUT)?;
            let mut f = log.file();
            // The length is read under the lock: nobody else appends until we are done.
            let len = f.metadata()?.len();
            // One line plus its newline plus the newline before it always fits in the window.
            let window = u64::try_from(audit::MAX_LINE_LEN.saturating_add(2)).unwrap_or(u64::MAX);
            let start = len.saturating_sub(window);
            f.seek(SeekFrom::Start(start))?;
            let mut tail = Vec::new();
            f.take(window).read_to_end(&mut tail)?;
            let state = audit::tail_state(&tail, start == 0).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "audit log is damaged (last line too long); not extending it",
                )
            })?;
            record.prev = state.prev;
            let mut out = Vec::new();
            if state.needs_newline {
                out.push(b'\n');
            }
            out.extend_from_slice(record.to_line().map_err(io::Error::other)?.as_bytes());
            out.push(b'\n');
            // Append handle: the write lands at the end of the file wherever the read left the
            // file position.
            f.write_all(&out)?;
            f.sync_all()
        })()
        .map_err(|e| e.to_string())
    }

    /// Records a failed action and returns the error to hand to the caller: `error` itself, or
    /// — if the record could not be written — `error` wrapped in [`Error::Unrecorded`], so
    /// that a missing audit record is never silent.
    fn audit_failure(
        &self,
        action: AuditAction,
        id: Option<&str>,
        path: Option<&str>,
        sha256_hex: Option<&str>,
        error: Error,
    ) -> Error {
        let id = id.filter(|id| is_valid_id(id));
        let detail = error.to_string();
        match self.append_audit(AuditRecord::new(
            now_rfc3339(),
            action,
            AuditOutcome::Failed,
            id,
            path,
            sha256_hex,
            Some(&detail),
        )) {
            Ok(()) => error,
            Err(audit_error) => Error::Unrecorded {
                error: Box::new(error),
                audit_error,
            },
        }
    }

    /// Reads the audit log and verifies its hash chain. The read takes a shared lock on the
    /// log, so it never observes a half-written record of a concurrent append.
    ///
    /// # Errors
    /// [`Error::Audit`] if a record is malformed or the chain is broken (the log was modified);
    /// [`Error::TooLarge`] beyond [`audit::MAX_LOG_LEN`]; I/O errors (including a timeout
    /// waiting for the lock). A store without any recorded action has an empty log.
    pub fn audit_log(&self) -> Result<Vec<AuditRecord>> {
        let name = OsString::from(AUDIT_FILE);
        let log = match self.root.open_child(&name, false) {
            Ok(f) => f,
            Err(e) if is_not_found(&e) => return Ok(Vec::new()),
            Err(e) => return Err(open_error(&self.root.path().join(AUDIT_FILE))(e)),
        };
        let bytes = {
            let _lock = log.lock(LockMode::Shared, AUDIT_LOCK_TIMEOUT)?;
            read_limited(log.file(), audit::MAX_LOG_LEN)?
        };
        Ok(audit::verify(&bytes)?)
    }
}

fn now_rfc3339() -> String {
    format::rfc3339_utc(unix_secs(SystemTime::now()).unwrap_or(0))
}

/// Reads `<root>/store.key`. `Ok(None)` means there is no key file yet.
///
/// The key file is opened without following links, must be a regular file and must be private
/// to the current user (checked on the open handle, before its content is used); its encoding
/// is platform specific (see [`crate::key`]).
fn read_key(root: &SafeDir) -> Result<Option<MasterKey>> {
    let key_path = root.path().join(KEY_FILE);
    let file = match root.open_child(&OsString::from(KEY_FILE), false) {
        Ok(f) => f,
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(open_error(&key_path)(e)),
    };
    file.verify_private().map_err(insecure(&key_path))?;
    let bytes = zeroize::Zeroizing::new(
        read_limited(file.file(), MAX_KEY_FILE_LEN)
            .map_err(|_| Error::Key("key file unreadable or too large"))?,
    );
    key::decode(&bytes).map(Some)
}

/// Creates the key file with a fresh random master key. `Ok(None)` means another process
/// published a key first (ours is discarded; the caller reads theirs).
///
/// The key is written to a temporary create-new file in the store directory, flushed, and only
/// then given its real name with a rename that never replaces an existing file. A reader thus
/// sees either no key file or a complete one, and two concurrent creators cannot both win.
/// A crash in between leaves a `store.key.tmp-*` file behind, which is ignored.
fn create_key(root: &SafeDir) -> Result<Option<MasterKey>> {
    let master: MasterKey = zeroize::Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let encoded = key::encode(&master)?;
    let tmp_name = OsString::from(format!(
        "{KEY_TMP_PREFIX}{}",
        hex_encode(&random_bytes::<8>()?)
    ));
    let mut tmp = root.create_new(&tmp_name)?;
    let written = (|| -> io::Result<()> {
        // Unix: created 0600 already. Windows: owner-only DACL before the key goes in.
        tmp.make_private()?;
        let mut file = tmp.file();
        file.write_all(&encoded)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        return Err(Error::Io(io::Error::new(e.kind(), discard(tmp, e))));
    }
    match tmp.rename_no_replace(root, &OsString::from(KEY_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return match tmp.delete() {
                Ok(()) => Ok(None),
                Err(e) => Err(open_error(&root.path().join(&tmp_name))(e)),
            };
        }
        // The key was published but the rename reported a problem afterwards (its temporary
        // name could not be removed). It must not be deleted: another process may already be
        // using it. Report the problem; the next open simply reads the key.
        Err(e) if tmp.path().file_name() == Some(std::ffi::OsStr::new(KEY_FILE)) => {
            return Err(Error::Io(e));
        }
        Err(e) => return Err(Error::Io(io::Error::new(e.kind(), discard(tmp, e)))),
    }
    root.sync()?;
    Ok(Some(master))
}

/// Loads `<root>/store.key`, creating it with a fresh random master key if it does not exist.
///
/// A damaged key file is an error, never a reason to generate a new key: losing the key makes
/// every item unrecoverable. A key file that does not decode is re-read a few times first
/// (about half a second in total), in case it is being written by a version of this code that
/// did not publish the key atomically.
fn load_or_create_key(root: &SafeDir) -> Result<MasterKey> {
    let mut last = Error::Key("could not create or read the key file");
    for _ in 0..KEY_READ_ATTEMPTS {
        match read_key(root) {
            Ok(Some(key)) => return Ok(key),
            Ok(None) => {
                if let Some(key) = create_key(root)? {
                    return Ok(key);
                }
                // Lost the race with another creator: read theirs on the next round.
            }
            Err(e @ Error::Key(_)) => {
                last = e;
                std::thread::sleep(KEY_READ_PAUSE);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}
