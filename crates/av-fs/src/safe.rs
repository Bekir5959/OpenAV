// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Platform-independent face of the safe file primitives.
//!
//! # Guarantees
//!
//! * [`open_dir_no_follow`] / [`open_file_no_follow`] fail if **any** component of the path is a
//!   symlink, junction or other reparse point. This is deliberately strict: a legitimate path
//!   that runs through a symlink (for example `/var` on macOS, a redirected "Documents" junction
//!   or an 8.3 short name on Windows) is refused too. Callers that want to accept such paths
//!   must resolve them first and show the resolved path to the user.
//! * Everything done through a [`SafeDir`] happens inside the directory that was verified, even
//!   if the path it was opened by is later renamed or replaced.
//!
//! # Residual races (honest list)
//!
//! * **Unix, delete:** there is no "unlink by file descriptor". [`SafeFile::delete`] and
//!   [`SafeDir::remove_child_if_same`] compare the file id of the directory entry
//!   (`fstatat(AT_SYMLINK_NOFOLLOW)`) and then call `unlinkat` on the held directory descriptor.
//!   Between the two calls a process with write access to that same directory can rename another
//!   entry over the name; that entry is then unlinked instead. The damage is confined to the
//!   verified directory (the directory is held by descriptor and `unlinkat` never follows a
//!   symlink), i.e. to entries the racing process could have removed itself.
//! * **Windows, child opens:** children are opened as `<final path of the directory handle>\name`
//!   with `CreateFileW`, not relative to the handle (`NtCreateFile` + `RootDirectory` +
//!   `OBJ_DONT_REPARSE` is Phase 9). The directory handle is held without `FILE_SHARE_DELETE`
//!   (so the directory itself cannot be renamed or replaced) and the result is verified with
//!   `GetFinalPathNameByHandleW`, but an ancestor swapped for a junction between the two steps is
//!   only detected *after* the open; for [`SafeDir::create_new`] this means an empty file may
//!   briefly exist at the redirected location before it is removed again by handle.
//! * **Windows, redirection that is not a reparse point** (bind links, cloud-filter
//!   redirection, a remapped drive letter) is not detected here; see Redirection Guard, Phase 9.
//! * **Windows, case folding:** the final-path comparison folds case with Unicode lowercase
//!   mapping, which is not exactly NTFS's upcase table; two names that differ only in case inside
//!   a case-sensitive directory compare equal.
//! * **Windows, `FILE_FLAG_BACKUP_SEMANTICS` on directories:** `CreateFileW` cannot open a
//!   directory without this flag. As a side effect, a process whose token has
//!   `SeBackupPrivilege` *enabled* is granted read-type access to the directory regardless of
//!   its ACL. Directory handles here only ask for list/read-attributes access (and
//!   `READ_CONTROL`/`WRITE_DAC` for the store's own directory), files are never opened with the
//!   flag, and an unprivileged or non-elevated process does not have the privilege enabled, so
//!   the Phase 2 CLI does not act beyond the user's rights. For the SYSTEM service this must be
//!   closed properly (open directories with `NtCreateFile` + `FILE_DIRECTORY_FILE` without
//!   `FILE_OPEN_FOR_BACKUP_INTENT`, or impersonate the requesting user) — a Phase 9 item.
//! * **Advisory locks:** [`SafeFile::lock`] only excludes other users of [`SafeFile::lock`];
//!   it does not stop a process that writes the file without taking the lock.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::imp;

/// Identity of a file system object, independent of its name.
///
/// Unix: `st_dev` + `st_ino`. Windows: volume serial number + 128-bit file id (`FileIdInfo`; on
/// file systems without it, the 64-bit index of `GetFileInformationByHandle`).
///
/// An id is only meaningful while a handle to the object is open (inode numbers and file ids are
/// reused after deletion).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    /// Device number / volume serial number.
    pub volume: u64,
    /// Inode number / file id.
    pub index: u128,
}

impl FileId {
    /// The identity that Windows reports as `FILE_ID_INFO` / `FILE_ID_INFORMATION` (the 64-bit
    /// volume serial number and the 16 identifier bytes of `FILE_ID_128`, as stored): the one
    /// mapping used for a handle's own identity ([`file_id`]) and for an identity received from
    /// another component that read the same structure (the minifilter's requests), so that the
    /// two compare equal exactly when they name the same file.
    #[must_use]
    pub fn from_file_id_info(volume_serial: u64, identifier: [u8; 16]) -> Self {
        Self {
            volume: volume_serial,
            index: u128::from_le_bytes(identifier),
        }
    }

    /// The inverse of [`FileId::from_file_id_info`]: volume serial number and identifier bytes.
    #[must_use]
    pub fn to_file_id_info(self) -> (u64, [u8; 16]) {
        (self.volume, self.index.to_le_bytes())
    }
}

/// Why a safe open (or a verified destructive operation) was refused.
#[derive(Debug)]
pub enum OpenError {
    /// A component of the path is a symlink, junction or other reparse point.
    ReparsePoint,
    /// The object is not of the expected kind (a regular file, or a directory for a parent
    /// component).
    NotRegular,
    /// The object reached is not the one the path was expected to name: the resolved path
    /// differs from the requested one, or the file id no longer matches.
    PathMismatch,
    /// Any other operating system error.
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReparsePoint => {
                f.write_str("path contains a symlink, junction or other reparse point")
            }
            Self::NotRegular => f.write_str("not a regular file (or not a directory)"),
            Self::PathMismatch => {
                f.write_str("the object at the path is not the expected one (path or id mismatch)")
            }
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for OpenError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// An open directory that was verified not to be reached through a symlink/reparse point.
#[derive(Debug)]
pub struct SafeDir {
    inner: imp::Dir,
}

/// An open regular file, its identity and the path it was opened as.
#[derive(Debug)]
pub struct SafeFile {
    inner: imp::Opened,
}

/// Opens a directory without following symlinks, junctions or mount-point reparse points in any
/// component. Relative paths are made absolute against the current directory first (lexically).
///
/// # Errors
/// [`OpenError::ReparsePoint`] if a component is a link, [`OpenError::NotRegular`] if a
/// component is not a directory, [`OpenError::PathMismatch`] if the opened object's real path is
/// not the requested one (Windows), [`OpenError::Io`] otherwise (`..` components are rejected
/// with `InvalidInput` on Unix).
pub fn open_dir_no_follow(path: &Path) -> Result<SafeDir, OpenError> {
    imp::open_dir(path).map(|inner| SafeDir { inner })
}

/// Opens a regular file without following links in any component.
///
/// With `write` the handle also carries write access (Windows: and `DELETE` access, which
/// [`SafeFile::delete`] needs). Opening for write is a deliberate privilege check: a caller that
/// may not modify the file should not be able to make us remove it.
///
/// # Errors
/// See [`open_dir_no_follow`]; additionally [`OpenError::NotRegular`] if the object is a
/// directory, device, FIFO or socket.
pub fn open_file_no_follow(path: &Path, write: bool) -> Result<SafeFile, OpenError> {
    let (parent, name) = split_parent(path)?;
    open_dir_no_follow(parent)?.open_child(name, write)
}

/// Opens a regular file for reading only, without following links in any component, and keeps
/// other writers out for as long as the handle is open where the OS can do that.
///
/// Windows: the handle is opened with `FILE_SHARE_READ` only, so while it is open nobody can
/// open the file for writing or deletion, and the file cannot be renamed or removed; an open
/// fails with a sharing violation while another process already holds a write handle. Unix has
/// no mandatory sharing modes: this is [`open_file_no_follow`] with `write = false`, and only the
/// file's permissions keep writers out (a documented residual for read-mostly data such as the
/// hash database, D-72).
///
/// # Errors
/// See [`open_file_no_follow`].
pub fn open_file_deny_write(path: &Path) -> Result<SafeFile, OpenError> {
    let (dir, name) = split_parent(path)?;
    open_dir_no_follow(dir)?.open_child_deny_write(name)
}

/// Makes the directory at `path`, which the caller has just created (for example a randomly
/// named temporary directory), private to the current user without following a link at its
/// last component. Unix: `fchmod` to `0700` through an `O_NOFOLLOW | O_DIRECTORY` handle.
/// Windows: the protected DACL of [`SafeDir::make_private`] (full control for the current user,
/// `SYSTEM` and `BUILTIN\Administrators` only, inherited by everything created inside) through a
/// handle opened with `FILE_FLAG_OPEN_REPARSE_POINT`; a reparse point or a non-directory is
/// refused. Unlike [`open_dir_no_follow`], earlier path components are resolved normally (the
/// temporary directory may be reached through 8.3 names or links); the caller's own random name
/// is what this protects.
///
/// # Errors
/// The OS error, or `Other` when the object is not a plain directory.
pub fn make_new_dir_private(path: &Path) -> io::Result<()> {
    imp::make_new_dir_private(path)
}

/// Reads exactly `buf.len()` bytes at `offset` without using or changing a shared file position
/// that other readers depend on (Unix `pread`; Windows `ReadFile` with an explicit offset, which
/// moves the handle's position, so callers must never mix it with cursor-based reads on the same
/// handle).
///
/// # Errors
/// I/O errors; [`io::ErrorKind::UnexpectedEof`] if the file ends before `buf` is full.
pub fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    imp::read_exact_at(file, buf, offset)
}

/// Opens a regular file for reading and later removal with [`SafeFile::delete`], without
/// following links in any component.
///
/// Unlike [`open_file_no_follow`] with `write = true`, this does not ask for the right to change
/// the file's *content* on Windows, so a file carrying the read-only attribute can still be
/// opened and removed (the attribute is a convenience flag, not a permission; malware sets it to
/// resist cleanup). The privilege check is the `DELETE` access right itself, plus
/// `FILE_WRITE_ATTRIBUTES` for the fallback that clears the attribute. Writers are excluded
/// while the handle is open. Unix: identical to `open_file_no_follow(path, true)` (read/write
/// open as a deliberate privilege check; the unlink itself is authorized by the directory).
///
/// # Errors
/// See [`open_file_no_follow`].
pub fn open_file_for_delete(path: &Path) -> Result<SafeFile, OpenError> {
    let (dir, name) = split_parent(path)?;
    open_dir_no_follow(dir)?.open_child_for_delete(name)
}

fn split_parent(path: &Path) -> Result<(&Path, &OsStr), OpenError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(OpenError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path has no file name",
        )));
    };
    // `Path::parent` of a bare file name is "", meaning the current directory.
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Ok((parent, name))
}

/// Which kind of advisory lock [`SafeFile::lock`] takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Any number of shared holders, no exclusive holder (readers).
    Shared,
    /// Exactly one holder (writers).
    Exclusive,
}

/// An advisory lock on a [`SafeFile`], released when dropped (or when the file is closed).
#[derive(Debug)]
#[must_use = "the lock is released as soon as the guard is dropped"]
pub struct FileLock<'a> {
    file: &'a File,
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        // A failed unlock cannot be handled here; closing the file releases the lock anyway.
        let _ = imp::unlock(self.file);
    }
}

impl SafeDir {
    /// The absolute path this directory was verified as.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.inner.path()
    }

    /// Identity of the directory.
    ///
    /// # Errors
    /// The OS error.
    pub fn id(&self) -> io::Result<FileId> {
        self.inner.id()
    }

    /// Creates a new regular file `name` in this directory (`O_EXCL` / `CREATE_NEW`, never
    /// follows a link, never opens an existing object). Unix mode is `0600`. The file is open
    /// for reading and writing.
    ///
    /// # Errors
    /// `AlreadyExists` if anything (including a dangling symlink) has that name; `InvalidInput`
    /// if `name` is not a single plain component; other OS errors.
    pub fn create_new(&self, name: &OsStr) -> io::Result<SafeFile> {
        self.inner.create_new(name).map(|inner| SafeFile { inner })
    }

    /// Opens the regular file `name` in this directory without following a link.
    ///
    /// # Errors
    /// See [`open_file_no_follow`].
    pub fn open_child(&self, name: &OsStr, write: bool) -> Result<SafeFile, OpenError> {
        self.inner
            .open_child(name, write)
            .map(|inner| SafeFile { inner })
    }

    /// Opens the regular file `name` for reading only, denying writers where the OS can; see
    /// [`open_file_deny_write`].
    ///
    /// # Errors
    /// See [`open_file_no_follow`].
    pub fn open_child_deny_write(&self, name: &OsStr) -> Result<SafeFile, OpenError> {
        self.inner
            .open_child_deny_write(name)
            .map(|inner| SafeFile { inner })
    }

    /// Opens the regular file `name` for reading and removal; see [`open_file_for_delete`].
    ///
    /// # Errors
    /// See [`open_file_no_follow`].
    pub fn open_child_for_delete(&self, name: &OsStr) -> Result<SafeFile, OpenError> {
        self.inner
            .open_child_for_delete(name)
            .map(|inner| SafeFile { inner })
    }

    /// Opens the regular file `name` for reading and **appending**, shared with other readers
    /// and appenders, without following a link. With `create` the file is created (Unix mode
    /// `0600`) if it does not exist.
    ///
    /// Every write through the returned handle goes to the current end of the file (Unix
    /// `O_APPEND`; Windows `FILE_APPEND_DATA` without `FILE_WRITE_DATA`), whatever other
    /// processes appended in the meantime. Use [`SafeFile::lock`] to make a read-then-append
    /// sequence atomic with respect to other lock users.
    ///
    /// # Errors
    /// See [`open_file_no_follow`]. Windows: a sharing violation that persists (another process
    /// holds the file without sharing) is returned after a bounded number of retries.
    pub fn open_append(&self, name: &OsStr, create: bool) -> Result<SafeFile, OpenError> {
        self.inner
            .open_append(name, create)
            .map(|inner| SafeFile { inner })
    }

    /// Checks that this directory is private to the current user.
    ///
    /// * **Unix** (`fstat` on the held descriptor): the owner is the effective user id and the
    ///   mode grants nothing to group or others (`mode & 0o077 == 0`).
    /// * **Windows:** the owner in the security descriptor (read through a handle that is
    ///   verified to be this directory) is the current process user, `SYSTEM` or
    ///   `BUILTIN\Administrators`. **Only the owner is checked, not the DACL:** an owner can
    ///   always rewrite the DACL, so the owner is the trust anchor; verifying every ACE (and
    ///   service-owned ACLs) is Phase 9.
    ///
    /// # Errors
    /// `PermissionDenied` with a description when the check fails; the OS error otherwise.
    pub fn verify_private(&self) -> io::Result<()> {
        self.inner.verify_private()
    }

    /// Makes this directory private to the current user. Unix: `fchmod` to `0700`. Windows:
    /// replaces the DACL with a protected one (inheritance from the parent disabled) that
    /// grants full control to the current process user, `SYSTEM` and `BUILTIN\Administrators`
    /// only, inherited by everything created inside.
    ///
    /// Meant for a directory the caller just created.
    ///
    /// # Errors
    /// The OS error (for example when the caller is not the owner).
    pub fn make_private(&self) -> io::Result<()> {
        self.inner.make_private()
    }

    /// Removes the non-directory entry `name` if (and only if) it currently is the object
    /// `expect`. See the module documentation for the residual race on Unix.
    ///
    /// # Errors
    /// [`OpenError::PathMismatch`] if the entry is a different object, [`OpenError::NotRegular`]
    /// if it is a directory, [`OpenError::Io`] otherwise.
    pub fn remove_child_if_same(&self, name: &OsStr, expect: &FileId) -> Result<(), OpenError> {
        self.inner.remove_child_if_same(name, expect)
    }

    /// Names of the entries in this directory (without `.` and `..`), in no particular order.
    ///
    /// # Errors
    /// The OS error, or `InvalidData` if the directory has more than a million entries.
    pub fn child_names(&self) -> io::Result<Vec<OsString>> {
        self.inner.child_names()
    }

    /// Flushes the directory itself (new/removed entries) to stable storage. Unix: `fsync` on
    /// the directory. Windows: a no-op (NTFS journals metadata; flushing a directory handle
    /// would need write access to the volume).
    ///
    /// # Errors
    /// The OS error.
    pub fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
}

impl SafeFile {
    /// Identity of the file, captured from the open handle.
    #[must_use]
    pub fn id(&self) -> FileId {
        self.inner.id
    }

    /// The open file. Reads and writes through it always reach the object that was verified.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.inner.file
    }

    /// The absolute path the file was opened as (Windows: the `\\?\` final path of the handle).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Takes an advisory lock on the file, waiting up to `timeout` for other holders.
    ///
    /// Unix: `flock` (per open file description, so two [`SafeFile`]s for the same file exclude
    /// each other even inside one process). Windows: `LockFileEx` on a single byte far beyond
    /// any real file size, so the lock never blocks plain reads or appends — it is advisory on
    /// both platforms. The wait polls with a short back-off; it is bounded so that a stuck lock
    /// holder cannot hang the caller forever.
    ///
    /// # Errors
    /// `TimedOut` if the lock could not be taken within `timeout`; the OS error otherwise.
    pub fn lock(&self, mode: LockMode, timeout: Duration) -> io::Result<FileLock<'_>> {
        let file = self.file();
        let deadline = Instant::now().checked_add(timeout);
        let mut pause = Duration::from_millis(1);
        loop {
            if imp::try_lock(file, mode == LockMode::Exclusive)? {
                return Ok(FileLock { file });
            }
            if deadline.is_none_or(|d| Instant::now() >= d) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for the file lock (held by another process)",
                ));
            }
            std::thread::sleep(pause);
            pause = pause.saturating_mul(2).min(Duration::from_millis(20));
        }
    }

    /// Checks that this file is private to the current user; see [`SafeDir::verify_private`]
    /// (Unix: owner is the effective user and `mode & 0o077 == 0`; Windows: owner is the
    /// current user, `SYSTEM` or Administrators — the DACL is not inspected).
    ///
    /// # Errors
    /// `PermissionDenied` with a description when the check fails; the OS error otherwise.
    pub fn verify_private(&self) -> io::Result<()> {
        imp::verify_private_file(&self.inner)
    }

    /// Makes this file private to the current user. Unix: `fchmod` to `0600`. Windows: a
    /// protected DACL granting full control to the current process user, `SYSTEM` and
    /// Administrators only; the handle must come from [`SafeDir::create_new`] (it carries
    /// `WRITE_DAC`).
    ///
    /// # Errors
    /// The OS error.
    pub fn make_private(&self) -> io::Result<()> {
        imp::make_private_file(&self.inner)
    }

    /// Atomically gives this file the name `new_name` inside `dir`, **never replacing** an
    /// existing entry, and drops its old name. `dir` must be on the same volume (normally the
    /// directory the file was created in). This is how a file is published under its final
    /// name only once it is complete: readers see either no file or the whole file.
    ///
    /// Unix: `linkat` to the new name, check that the new entry is this file, `unlinkat` of the
    /// old name. Windows: `SetFileInformationByHandle(FileRenameInfo)` with
    /// `ReplaceIfExists = FALSE` on the handle (which must come from [`SafeDir::create_new`]).
    ///
    /// # Errors
    /// `AlreadyExists` if `new_name` is taken (the file keeps its old name and can still be
    /// deleted through this handle); other OS errors. Unix: if the old name cannot be removed
    /// after the new one was created, the error says so and the file is reachable by both.
    pub fn rename_no_replace(&mut self, dir: &SafeDir, new_name: &OsStr) -> io::Result<()> {
        imp::rename_no_replace(&mut self.inner, &dir.inner, new_name)
    }

    /// Whether the file lies under the directory `root`.
    ///
    /// Windows: decided from the handle's final path (case-insensitive), so it cannot be fooled
    /// by path spelling. Unix: decided from the verified absolute path, which contains no
    /// symlinks.
    ///
    /// # Errors
    /// The OS error from resolving either path.
    pub fn is_within(&self, root: &Path) -> io::Result<bool> {
        imp::is_within(&self.inner, root)
    }

    /// Deletes the file that this handle refers to.
    ///
    /// Windows: `SetFileInformationByHandle(FileDispositionInfoEx)` with POSIX semantics on the
    /// handle, ignoring the read-only attribute (`FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`;
    /// where that flag or the extended class is unsupported, the attribute is cleared through
    /// the handle and the delete retried; if it then still fails the attribute is put back).
    /// The handle must come from [`open_file_for_delete`] /
    /// [`SafeDir::open_child_for_delete`], `write = true`, or [`SafeDir::create_new`]. Unix: the
    /// directory entry is re-checked against [`SafeFile::id`] and unlinked relative to the
    /// verified parent directory (see the module documentation for the residual race).
    ///
    /// # Errors
    /// [`OpenError::PathMismatch`] if the name no longer refers to this file (it was renamed or
    /// replaced; nothing is deleted), [`OpenError::Io`] otherwise.
    pub fn delete(self) -> Result<(), OpenError> {
        imp::delete(self.inner)
    }
}

/// Identity of an open file or directory.
///
/// # Errors
/// The OS error.
pub fn file_id(file: &File) -> io::Result<FileId> {
    imp::file_id(file)
}

/// Directories that remediation code must not touch without an explicit override.
///
/// Windows: the system Windows directory (`GetSystemWindowsDirectoryW`, usually `C:\Windows`).
/// Unix: none by default.
#[must_use]
pub fn protected_system_roots() -> Vec<PathBuf> {
    imp::protected_roots()
}
