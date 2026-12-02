// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows implementation of the safe primitives.
//!
//! Every open uses `CreateFileW` on a verbatim (`\\?\`) path with `FILE_FLAG_OPEN_REPARSE_POINT`
//! (the reparse point itself is opened, never its target), rejects objects that carry
//! `FILE_ATTRIBUTE_REPARSE_POINT`, and then compares `GetFinalPathNameByHandleW` with the path
//! that was requested: a junction or symlink in a *parent* component makes the two differ.
//! Deletion sets the delete disposition on the handle, so it always hits the opened object.
//! Security descriptors are read and written through handles too (`GetSecurityInfo` /
//! `SetSecurityInfo`), never by path.
//!
//! FFI rules applied here (CLAUDE.md §5): handles are owned by `std::fs::File` (RAII, closed
//! exactly once); every buffer is passed with its explicit size; every return value is checked
//! and mapped to `io::Error`; strings passed to the OS are NUL-terminated by us and checked for
//! interior NULs; memory the OS allocates for us (`LocalAlloc`) is owned by a guard that frees it
//! exactly once; no callbacks, so no unwinding across the boundary.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_LOCK_VIOLATION,
    ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, DELETE, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TAG_INFO,
    FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    FILE_WRITE_ATTRIBUTES, FileAttributeTagInfo, FileBasicInfo, FileDispositionInfo,
    FileDispositionInfoEx, FileIdInfo, FileRenameInfo, GetFileAttributesW,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType, GetLongPathNameW,
    INVALID_FILE_ATTRIBUTES, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, UnlockFileEx, WRITE_DAC,
};
use windows_sys::Win32::System::IO::{OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::handle::{final_nt_path, final_path};
use crate::safe::{FileId, OpenError};
use crate::winpath;

/// Upper bound for [`Dir::child_names`].
const MAX_DIR_ENTRIES: usize = 1_000_000;

/// How often [`Dir::open_append`] retries a sharing violation, and the pause between tries
/// (about one second in total).
const SHARING_RETRIES: u32 = 100;
const SHARING_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

/// The attributes `FileBasicInfo` can set; everything else (directory, reparse point,
/// compressed, sparse, encrypted, ...) is managed by other means and must not be written back.
const SETTABLE_ATTRIBUTES: u32 = FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_TEMPORARY
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

// The rename buffer is allocated as `u64`s; that must satisfy the struct's alignment.
const _: () = assert!(align_of::<FILE_RENAME_INFO>() <= align_of::<u64>());

/// A verified directory handle (held without `FILE_SHARE_DELETE`, so the directory cannot be
/// renamed or deleted while it is open) and its final path at open time.
#[derive(Debug)]
pub(crate) struct Dir {
    dir: File,
    path: PathBuf,
}

/// An open regular file, its identity and its final path.
#[derive(Debug)]
pub(crate) struct Opened {
    pub(crate) file: File,
    pub(crate) id: FileId,
    pub(crate) path: PathBuf,
}

fn invalid_input(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// Size of an FFI struct as the `u32` the API expects. A size that does not fit (impossible for
/// the small structs used here) becomes 0, which makes the OS call fail instead of overrun.
fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(0)
}

fn is_os_error(e: &io::Error, code: u32) -> bool {
    e.raw_os_error().and_then(|c| u32::try_from(c).ok()) == Some(code)
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

/// A child name must be exactly one plain component: no separators, no `:` (which would address
/// an alternate data stream or a drive), no NUL.
fn validate_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let w = to_wide(name);
    let dot = u16::from(b'.');
    if w.is_empty() || w == [dot] || w == [dot, dot] {
        return Err(invalid_input("empty or relative child name"));
    }
    let forbidden = [u16::from(b'\\'), u16::from(b'/'), u16::from(b':'), 0u16];
    if w.iter().any(|u| forbidden.contains(u)) {
        return Err(invalid_input(
            "child name contains a separator, colon or NUL",
        ));
    }
    Ok(w)
}

/// `CreateFileW` wrapper. `path` must be a verbatim path without a terminating NUL.
fn open_raw(
    path: &[u16],
    access: u32,
    share: u32,
    disposition: u32,
    flags: u32,
) -> io::Result<File> {
    if path.contains(&0) {
        return Err(invalid_input("path contains NUL"));
    }
    let mut z = Vec::with_capacity(path.len().saturating_add(1));
    z.extend_from_slice(path);
    z.push(0);
    // SAFETY: `z` is a NUL-terminated UTF-16 string that outlives the call; the security
    // attributes and template handle are optional and passed as null.
    let handle = unsafe {
        CreateFileW(
            z.as_ptr(),
            access,
            share,
            std::ptr::null(),
            disposition,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid file handle just returned by CreateFileW and owned by nobody
    // else; `File` takes ownership and closes it exactly once.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// See [`crate::make_new_dir_private`].
pub(crate) fn make_new_dir_private(path: &Path) -> io::Result<()> {
    let dir = open_raw(
        &to_wide(path.as_os_str()),
        READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let tag = attr_tag(&dir)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::other("not a plain directory"));
    }
    security::set_private_dacl(&dir, true)
}

/// File attributes and reparse tag of an open handle (`FileAttributeTagInfo`).
fn attr_tag(file: &File) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is live for the duration of the call (borrowed from `file`); `info` is
    // a writable FILE_ATTRIBUTE_TAG_INFO, the struct that FileAttributeTagInfo fills, and its
    // exact size is passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut info).cast::<c_void>(),
            size_u32::<FILE_ATTRIBUTE_TAG_INFO>(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

/// `read_exact_at` for Windows: `seek_read` until `buf` is full (it moves the handle's file
/// position; see `av_fs::read_exact_at`).
pub(crate) fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(file, buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file ended before the requested range",
                ));
            }
            Ok(n) => {
                buf = buf.get_mut(n..).unwrap_or_default();
                offset = offset.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Identity of an open handle: `FileIdInfo` (128-bit id), or the classic 64-bit index on file
/// systems that do not support it (FAT/exFAT).
pub(crate) fn file_id(file: &File) -> io::Result<FileId> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the handle is live for the duration of the call; `info` is a writable
    // FILE_ID_INFO, the struct that FileIdInfo fills, and its exact size is passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast::<c_void>(),
            size_u32::<FILE_ID_INFO>(),
        )
    };
    if ok != 0 {
        return Ok(FileId::from_file_id_info(
            info.VolumeSerialNumber,
            info.FileId.Identifier,
        ));
    }
    let mut basic = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live for the duration of the call; `basic` is a writable
    // BY_HANDLE_FILE_INFORMATION, which the function fills completely on success.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut basic) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileId {
        volume: u64::from(basic.dwVolumeSerialNumber),
        index: (u128::from(basic.nFileIndexHigh) << 32) | u128::from(basic.nFileIndexLow),
    })
}

/// Checks that the handle's final path is the path we asked for and returns it.
///
/// The final path always uses long names, while the requested path may contain 8.3 short names
/// (`C:\Users\RUNNER~1\...`; `%TEMP%` often does). On a mismatch the requested path is expanded
/// with `GetLongPathNameW` and compared again. That call only translates names component by
/// component; it does not resolve junctions or symbolic links, so a link anywhere in the path
/// still produces a different final path and is refused.
///
/// A path through `GLOBALROOT` (`\\?\GLOBALROOT\Device\HarddiskVolume4\…`, how the minifilter's
/// NT names are opened) is compared with the handle's NT device name instead. The rule is the
/// same: only a path that already is the final name passes, so a junction, a symbolic link or an
/// object-manager link (`\??\C:`, `\Device\BootDevice`) anywhere in it is refused. The returned
/// path is the drive-letter form in both cases.
fn check_final(file: &File, expected: &[u16]) -> Result<PathBuf, OpenError> {
    let actual = final_path(file)?;
    // The handle's name in the form of the requested path: with a drive letter, or — for a path
    // through `GLOBALROOT` — as an NT device name, which the drive-letter form never equals.
    let by_device = winpath::global_root_nt(expected).is_some();
    let actual_w = if by_device {
        to_wide(final_nt_path(file)?.as_os_str())
    } else {
        to_wide(actual.as_os_str())
    };
    let same = |candidate: &[u16]| {
        let candidate = if by_device {
            winpath::global_root_nt(candidate)
        } else {
            Some(candidate)
        };
        candidate.is_some_and(|c| winpath::same_path(&actual_w, c))
    };
    if same(expected)
        || long_path(expected).is_some_and(|long| same(&long))
        || long_parent(expected).is_some_and(|long| same(&long))
    {
        Ok(actual)
    } else {
        Err(OpenError::PathMismatch)
    }
}

/// Upper bound for a path returned by `GetLongPathNameW` (UTF-16 units, the NT limit).
const MAX_LONG_PATH: u32 = 32_768;

/// The long-name form of an existing path, or `None` (path gone, no change, or an error).
fn long_path(path: &[u16]) -> Option<Vec<u16>> {
    if path.contains(&0) {
        return None;
    }
    let mut z = Vec::with_capacity(path.len().saturating_add(1));
    z.extend_from_slice(path);
    z.push(0);
    let mut buf = vec![0u16; usize::try_from(MAX_LONG_PATH).ok()?];
    // SAFETY: `z` is NUL-terminated and outlives the call; `buf` is a writable buffer of exactly
    // MAX_LONG_PATH UTF-16 units, and that length is passed. The function writes at most that many
    // units (including the NUL) and returns the length without the NUL, or the required size
    // (> MAX_LONG_PATH) / 0 on failure.
    let n = unsafe { GetLongPathNameW(z.as_ptr(), buf.as_mut_ptr(), MAX_LONG_PATH) };
    if n == 0 || n >= MAX_LONG_PATH {
        return None;
    }
    buf.truncate(usize::try_from(n).ok()?);
    (buf.as_slice() != path).then_some(buf)
}

/// `path` with 8.3 names expanded in its parent directory only; the final component is kept
/// exactly as requested. For names that only a verbatim path can express (a trailing dot or
/// space, T-68) this does not depend on how the name lookup of `GetLongPathNameW` treats them.
/// Like [`long_path`], it translates names and resolves no links.
fn long_parent(path: &[u16]) -> Option<Vec<u16>> {
    let (parent, name) = winpath::split_last(path)?;
    let mut out = long_path(parent)?;
    out.push(u16::from(b'\\'));
    out.extend_from_slice(name);
    Some(out)
}

/// Whether anything (file, directory, link) has this name. `GetFileAttributesW` does not follow
/// a reparse point in the last component. Only used to classify an error that already happened.
fn exists(path: &[u16]) -> bool {
    if path.contains(&0) {
        return false;
    }
    let mut z = path.to_vec();
    z.push(0);
    // SAFETY: `z` is a NUL-terminated UTF-16 string that outlives the call.
    let attrs = unsafe { GetFileAttributesW(z.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES
}

/// After a failed open: decide whether the name is a reparse point or a directory, only to
/// report a precise error (the open has already been refused). `GetFileAttributesW` does not
/// follow a reparse point in the last component.
fn classify_failure(path: &[u16], err: io::Error) -> OpenError {
    let mut z = path.to_vec();
    z.push(0);
    // SAFETY: `z` is a NUL-terminated UTF-16 string that outlives the call.
    let attrs = unsafe { GetFileAttributesW(z.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        OpenError::Io(err)
    } else if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        OpenError::ReparsePoint
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        OpenError::NotRegular
    } else {
        OpenError::Io(err)
    }
}

pub(crate) fn open_dir(path: &Path) -> Result<Dir, OpenError> {
    let abs = std::path::absolute(path)?;
    let verbatim = winpath::to_verbatim(&to_wide(abs.as_os_str()))
        .ok_or_else(|| OpenError::Io(invalid_input("unsupported or non-absolute path")))?;
    // No FILE_SHARE_DELETE: while we hold the handle the directory cannot be renamed, deleted
    // or replaced by a junction. FILE_FLAG_BACKUP_SEMANTICS is required to open a directory
    // with CreateFileW; with SeBackupPrivilege *enabled* in the token it also bypasses the
    // directory's ACL for the (list/read-attributes only) access requested here. Avoiding that
    // needs NtCreateFile and is a Phase 9 item (see the residual list in `safe.rs`).
    let dir = open_raw(
        &verbatim,
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let tag = attr_tag(&dir)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(OpenError::ReparsePoint);
    }
    if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(OpenError::NotRegular);
    }
    // A junction/symlink in any parent component shows up as a different final path.
    let path = check_final(&dir, &verbatim)?;
    Ok(Dir { dir, path })
}

impl Dir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn id(&self) -> io::Result<FileId> {
        file_id(&self.dir)
    }

    /// `<current final path of the directory handle>\<name>` as a verbatim path. Derived from
    /// the handle each time, so it names the verified directory even if an ancestor was renamed.
    fn child_path(&self, name: &[u16]) -> io::Result<Vec<u16>> {
        let mut p = to_wide(final_path(&self.dir)?.as_os_str());
        let backslash = u16::from(b'\\');
        if p.last() != Some(&backslash) {
            p.push(backslash);
        }
        p.extend_from_slice(name);
        Ok(p)
    }

    /// Opens an existing regular file child with the given access and verifies it.
    fn open_child_with(&self, name: &OsStr, access: u32, share: u32) -> Result<Opened, OpenError> {
        let name = validate_name(name)?;
        let path = self.child_path(&name)?;
        // No FILE_FLAG_BACKUP_SEMANTICS for files: it would let a holder of SeBackupPrivilege
        // bypass the file's ACL, i.e. act beyond the user's own rights (T-13).
        let file = match open_raw(
            &path,
            access,
            share,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
        ) {
            Ok(f) => f,
            Err(e) => return Err(classify_failure(&path, e)),
        };
        verify_regular(&file)?;
        let final_path = check_final(&file, &path)?;
        let id = file_id(&file)?;
        Ok(Opened {
            file,
            id,
            path: final_path,
        })
    }

    pub(crate) fn open_child(&self, name: &OsStr, write: bool) -> Result<Opened, OpenError> {
        if write {
            // Writers are excluded while we hold the handle, so the bytes we read are the bytes
            // we delete. DELETE access is needed for the by-handle delete.
            self.open_child_with(
                name,
                GENERIC_READ | GENERIC_WRITE | DELETE,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
            )
        } else {
            self.open_child_with(
                name,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )
        }
    }

    pub(crate) fn open_child_deny_write(&self, name: &OsStr) -> Result<Opened, OpenError> {
        // FILE_SHARE_READ only: while we hold the handle nobody can write, rename or delete the
        // file, so the bytes we validated stay the bytes we read later.
        self.open_child_with(name, GENERIC_READ, FILE_SHARE_READ)
    }

    pub(crate) fn open_child_for_delete(&self, name: &OsStr) -> Result<Opened, OpenError> {
        // No FILE_WRITE_DATA: the read-only attribute makes any request for it fail, and
        // removal does not need it. DELETE is the right that authorizes the removal;
        // FILE_WRITE_ATTRIBUTES lets `delete_by_handle` clear the read-only attribute where the
        // OS cannot ignore it. Writers stay excluded (no FILE_SHARE_WRITE), so the bytes we
        // read are the bytes we delete.
        self.open_child_with(
            name,
            GENERIC_READ | DELETE | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
        )
    }

    pub(crate) fn open_append(&self, name: &OsStr, create: bool) -> Result<Opened, OpenError> {
        let mut last = None;
        for _ in 0..SHARING_RETRIES {
            // FILE_APPEND_DATA without FILE_WRITE_DATA: every write lands at the end of the
            // file. Other readers and appenders are let in (the callers serialize with
            // `try_lock`); deletion or renaming while we hold the file is not.
            match self.open_child_with(
                name,
                GENERIC_READ | FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
            ) {
                Ok(f) => return Ok(f),
                // Somebody holds the file without sharing (for example while creating it).
                Err(OpenError::Io(e)) if is_os_error(&e, ERROR_SHARING_VIOLATION) => {
                    last = Some(e);
                    std::thread::sleep(SHARING_PAUSE);
                }
                Err(OpenError::Io(e)) if create && e.kind() == io::ErrorKind::NotFound => {
                    match self.create_new(name) {
                        // Created (not shareable through this handle): close and reopen shared.
                        Ok(created) => drop(created),
                        // Lost the race to another creator: open theirs.
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(OpenError::Io(e)),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(OpenError::Io(last.unwrap_or_else(|| {
            io::Error::other("file kept appearing and disappearing while it was being opened")
        })))
    }

    /// A second handle to this directory with `access` (for its security descriptor), opened
    /// by the held handle's current final path and verified to be the same directory.
    fn reopen_for_security(&self, access: u32) -> io::Result<File> {
        let path = to_wide(final_path(&self.dir)?.as_os_str());
        let again = open_raw(
            &path,
            access | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )?;
        let tag = attr_tag(&again)?;
        if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || file_id(&again)? != file_id(&self.dir)?
        {
            return Err(io::Error::other(
                "the directory was replaced while its security descriptor was being accessed",
            ));
        }
        Ok(again)
    }

    pub(crate) fn verify_private(&self) -> io::Result<()> {
        let handle = self.reopen_for_security(READ_CONTROL)?;
        security::verify_owner(&handle, "directory")
    }

    pub(crate) fn make_private(&self) -> io::Result<()> {
        let handle = self.reopen_for_security(READ_CONTROL | WRITE_DAC)?;
        security::set_private_dacl(&handle, true)
    }

    pub(crate) fn create_new(&self, name: &OsStr) -> io::Result<Opened> {
        let name = validate_name(name)?;
        let path = self.child_path(&name)?;
        // CREATE_NEW fails if anything already has the name; with FILE_FLAG_OPEN_REPARSE_POINT
        // an existing (even dangling) link counts as "exists" instead of being followed.
        // WRITE_DAC (always granted to the creator of a new file) is for `make_private_file`.
        let file = open_raw(
            &path,
            GENERIC_READ | GENERIC_WRITE | DELETE | WRITE_DAC,
            FILE_SHARE_READ,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .map_err(|e| {
            // CREATE_NEW over an existing *directory* fails with ERROR_ACCESS_DENIED, not
            // ERROR_FILE_EXISTS (seen on the first Windows CI run). The contract is
            // `AlreadyExists` whenever anything has the name.
            if e.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() && exists(&path) {
                io::Error::new(io::ErrorKind::AlreadyExists, e)
            } else {
                e
            }
        })?;
        let verified = verify_regular(&file)
            .and_then(|()| check_final(&file, &path))
            .and_then(|p| Ok((p, file_id(&file)?)));
        match verified {
            Ok((final_path, id)) => Ok(Opened {
                file,
                id,
                path: final_path,
            }),
            Err(e) => {
                // The file was created somewhere we did not intend (an ancestor was swapped
                // between resolving the directory and creating the child). It is ours, empty and
                // new: remove it by handle. A failure to remove is reported together with the
                // cause instead of being dropped.
                let cleanup = delete_by_handle(&file);
                let msg = match cleanup {
                    Ok(()) => format!("new file failed verification and was removed: {e}"),
                    Err(c) => {
                        format!("new file failed verification ({e}) and could not be removed ({c})")
                    }
                };
                Err(io::Error::other(msg))
            }
        }
    }

    pub(crate) fn remove_child_if_same(
        &self,
        name: &OsStr,
        expect: &FileId,
    ) -> Result<(), OpenError> {
        let opened = self.open_child_with(
            name,
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )?;
        if opened.id != *expect {
            return Err(OpenError::PathMismatch);
        }
        delete_by_handle(&opened.file)?;
        Ok(())
    }

    pub(crate) fn child_names(&self) -> io::Result<Vec<OsString>> {
        // Enumerates by the handle's current final path; callers open what they find through
        // `open_child`, which verifies each object again.
        let mut names = Vec::new();
        for entry in std::fs::read_dir(final_path(&self.dir)?)? {
            if names.len() >= MAX_DIR_ENTRIES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many directory entries",
                ));
            }
            names.push(entry?.file_name());
        }
        Ok(names)
    }

    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    pub(crate) fn sync(&self) -> io::Result<()> {
        // Documented no-op on Windows (see `SafeDir::sync`).
        Ok(())
    }
}

/// The handle must be a plain disk file: not a reparse point, not a directory, not a pipe or
/// device.
fn verify_regular(file: &File) -> Result<(), OpenError> {
    let tag = attr_tag(file)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(OpenError::ReparsePoint);
    }
    if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(OpenError::NotRegular);
    }
    // SAFETY: the handle is live for the duration of the call; GetFileType only inspects it.
    let kind = unsafe { GetFileType(file.as_raw_handle()) };
    if kind != FILE_TYPE_DISK {
        return Err(OpenError::NotRegular);
    }
    Ok(())
}

fn is_unsupported(e: &io::Error) -> bool {
    [
        ERROR_INVALID_PARAMETER,
        ERROR_INVALID_FUNCTION,
        ERROR_NOT_SUPPORTED,
    ]
    .iter()
    .any(|&code| is_os_error(e, code))
}

/// `FileDispositionInfoEx` with the given flags.
fn set_disposition_ex(file: &File, flags: u32) -> io::Result<()> {
    let ex = FILE_DISPOSITION_INFO_EX { Flags: flags };
    // SAFETY: the handle is live for the duration of the call; `ex` is a valid
    // FILE_DISPOSITION_INFO_EX, the struct FileDispositionInfoEx expects, passed with its exact
    // size; the call only reads it.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const ex).cast::<c_void>(),
            size_u32::<FILE_DISPOSITION_INFO_EX>(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The classic `FileDispositionInfo` (delete when the last handle is closed).
fn set_disposition_classic(file: &File) -> io::Result<()> {
    let classic = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the handle is live for the duration of the call; `classic` is a valid
    // FILE_DISPOSITION_INFO, the struct FileDispositionInfo expects, passed with its exact
    // size; the call only reads it.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const classic).cast::<c_void>(),
            size_u32::<FILE_DISPOSITION_INFO>(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets the file attributes through the handle (needs `FILE_WRITE_ATTRIBUTES`). The time
/// stamps are passed as 0, which means "leave unchanged".
fn set_attributes(file: &File, attributes: u32) -> io::Result<()> {
    let settable = attributes & SETTABLE_ATTRIBUTES;
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        // 0 would mean "leave the attributes unchanged"; NORMAL means "none".
        FileAttributes: if settable == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            settable
        },
    };
    // SAFETY: the handle is live for the duration of the call; `info` is a valid
    // FILE_BASIC_INFO, the struct FileBasicInfo expects, passed with its exact size; the call
    // only reads it.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw const info).cast::<c_void>(),
            size_u32::<FILE_BASIC_INFO>(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Marks the object behind `file` for deletion, read-only attribute or not.
///
/// 1. POSIX semantics (the name disappears immediately even if other handles are open) plus
///    `FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE` (Windows 10 1809+, NTFS).
/// 2. Where that flag or the extended class is not supported (older systems, FAT/exFAT), or the
///    file is read-only and the first attempt was denied: clear the read-only attribute through
///    the same handle, then POSIX delete without the flag, then the classic disposition. If the
///    delete still fails, the attribute is put back so a failed quarantine leaves the file as
///    it was.
fn delete_by_handle(file: &File) -> io::Result<()> {
    let posix = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
    let first = match set_disposition_ex(
        file,
        posix | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    ) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let attributes = attr_tag(file)?.FileAttributes;
    let read_only = attributes & FILE_ATTRIBUTE_READONLY != 0;
    if !is_unsupported(&first) && !(read_only && is_os_error(&first, ERROR_ACCESS_DENIED)) {
        return Err(first);
    }
    if read_only {
        set_attributes(file, attributes & !FILE_ATTRIBUTE_READONLY)?;
    }
    let result = match set_disposition_ex(file, posix) {
        Err(e) if is_unsupported(&e) => set_disposition_classic(file),
        other => other,
    };
    match result {
        Ok(()) => Ok(()),
        Err(e) if read_only => Err(match set_attributes(file, attributes) {
            Ok(()) => e,
            Err(restore) => io::Error::new(
                e.kind(),
                format!(
                    "{e}; additionally the read-only attribute could not be restored: {restore}"
                ),
            ),
        }),
        Err(e) => Err(e),
    }
}

pub(crate) fn delete(opened: Opened) -> Result<(), OpenError> {
    // Re-check on the handle right before the destructive step: it must still be the plain file
    // we identified (a file can be turned into a reparse point after it was opened).
    verify_regular(&opened.file)?;
    if file_id(&opened.file)? != opened.id {
        return Err(OpenError::PathMismatch);
    }
    delete_by_handle(&opened.file)?;
    // Closing the handle completes the deletion.
    drop(opened);
    Ok(())
}

/// The byte range used for advisory locks: one byte just below `i64::MAX`, far beyond any real
/// file content, so the lock never gets in the way of reads or appends.
fn lock_range() -> OVERLAPPED {
    OVERLAPPED {
        Internal: 0,
        InternalHigh: 0,
        Anonymous: OVERLAPPED_0 {
            Anonymous: OVERLAPPED_0_0 {
                Offset: 0xFFFF_FFFE,
                OffsetHigh: 0x7FFF_FFFF,
            },
        },
        hEvent: std::ptr::null_mut(),
    }
}

/// One non-blocking `LockFileEx` attempt. `Ok(false)` means "held by someone else, try again".
pub(crate) fn try_lock(file: &File, exclusive: bool) -> io::Result<bool> {
    let mut range = lock_range();
    let mut flags = LOCKFILE_FAIL_IMMEDIATELY;
    if exclusive {
        flags |= LOCKFILE_EXCLUSIVE_LOCK;
    }
    // SAFETY: the handle is live for the duration of the call; `range` is a valid OVERLAPPED
    // that only carries the lock offset (no event) and outlives the call, which completes
    // synchronously because the handle was not opened with FILE_FLAG_OVERLAPPED.
    let ok = unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &raw mut range) };
    if ok != 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if is_os_error(&err, ERROR_LOCK_VIOLATION) {
        return Ok(false);
    }
    Err(err)
}

pub(crate) fn unlock(file: &File) -> io::Result<()> {
    let mut range = lock_range();
    // SAFETY: as in `try_lock`; the same one-byte range is released.
    let ok = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &raw mut range) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn verify_private_file(opened: &Opened) -> io::Result<()> {
    // Every file handle opened here carries READ_CONTROL (part of GENERIC_READ).
    security::verify_owner(&opened.file, "file")
}

pub(crate) fn make_private_file(opened: &Opened) -> io::Result<()> {
    security::set_private_dacl(&opened.file, false)
}

pub(crate) fn rename_no_replace(
    opened: &mut Opened,
    dir: &Dir,
    new_name: &OsStr,
) -> io::Result<()> {
    let name = validate_name(new_name)?;
    let target = dir.child_path(&name)?;
    if target.contains(&0) {
        return Err(invalid_input("path contains NUL"));
    }
    let too_long = || invalid_input("path too long");
    // FILE_RENAME_INFO is a header followed by the target path (UTF-16, length in bytes).
    let name_bytes = target.len().checked_mul(2).ok_or_else(too_long)?;
    let total = std::mem::offset_of!(FILE_RENAME_INFO, FileName)
        .checked_add(name_bytes)
        .and_then(|n| n.checked_add(2))
        .ok_or_else(too_long)?
        .max(size_of::<FILE_RENAME_INFO>());
    let name_bytes_u32 = u32::try_from(name_bytes).map_err(|_| too_long())?;
    let total_u32 = u32::try_from(total).map_err(|_| too_long())?;
    // Zeroed storage with the alignment of the struct (checked at compile time above):
    // ReplaceIfExists = FALSE, RootDirectory = null, and the path's terminating NUL are
    // already in place.
    let mut buf = vec![0u64; total.div_ceil(size_of::<u64>())];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `info` points to zero-initialized, suitably aligned memory of at least
    // `size_of::<FILE_RENAME_INFO>()` bytes owned by `buf`; the field is written through a raw
    // pointer without creating a reference.
    unsafe { (&raw mut (*info).FileNameLength).write(name_bytes_u32) };
    // SAFETY: the destination starts at the `FileName` field inside `buf` and `buf` holds at
    // least `offset_of(FileName) + name_bytes + 2` bytes, so `target.len()` UTF-16 units fit;
    // source and destination are different allocations.
    unsafe {
        std::ptr::copy_nonoverlapping(
            target.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            target.len(),
        );
    }
    // SAFETY: the handle is live for the duration of the call; `info` points to a complete
    // FILE_RENAME_INFO of `total_u32` bytes (header, path, NUL) that the call only reads.
    let ok = unsafe {
        SetFileInformationByHandle(
            opened.file.as_raw_handle(),
            FileRenameInfo,
            info.cast::<c_void>(),
            total_u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(buf);
    // The handle now has a new name; it must be the one we asked for.
    opened.path = check_final(&opened.file, &target).map_err(|e| match e {
        OpenError::Io(e) => e,
        other => io::Error::other(other),
    })?;
    Ok(())
}

/// Security descriptors: an owner-only DACL for the store's own objects and the owner check.
///
/// FFI rules: SIDs and ACLs are only borrowed while the buffer or security descriptor that
/// contains them is alive; OS-allocated memory is owned by [`LocalMem`]; the token handle is
/// owned by `OwnedHandle`; every return value is checked.
mod security {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Longest SID string we accept (the format allows about 190 characters).
    const MAX_SID_STRING: usize = 256;

    /// Memory allocated by the OS with `LocalAlloc`, released exactly once.
    struct LocalMem(*mut c_void);

    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer was returned by an API documented to allocate with
                // LocalAlloc and is freed only here. A failure cannot be handled in a
                // destructor and would only leak the block.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn win32(code: u32) -> io::Error {
        io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
    }

    /// `TOKEN_USER` of the current process. The SID it points to lives inside `buf`, which is
    /// heap-allocated so that moving this value does not move the SID.
    struct CurrentUser {
        buf: Vec<u64>,
    }

    impl CurrentUser {
        fn query() -> io::Result<Self> {
            let mut raw: HANDLE = std::ptr::null_mut();
            // SAFETY: GetCurrentProcess returns a pseudo handle that needs no cleanup; `raw` is
            // a valid location for the token handle.
            let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) };
            if ok == 0 || raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a token handle just returned to us and owned by nobody else;
            // `OwnedHandle` closes it exactly once.
            let token = unsafe { OwnedHandle::from_raw_handle(raw) };
            // TOKEN_USER (16 bytes) followed by the SID (at most 68 bytes), 8-byte aligned.
            let mut buf = vec![0u64; 16];
            let cap = u32::try_from(size_of_val(buf.as_slice())).unwrap_or(0);
            let mut needed = 0u32;
            // SAFETY: the token handle is live; `buf` is writable for `cap` bytes and suitably
            // aligned for TOKEN_USER; `needed` is a valid location for the returned length.
            let ok = unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenUser,
                    buf.as_mut_ptr().cast::<c_void>(),
                    cap,
                    &raw mut needed,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let user = Self { buf };
            if user.sid().is_null() {
                return Err(io::Error::other("the process token has no user SID"));
            }
            Ok(user)
        }

        /// The user's SID; valid while `self` is alive.
        fn sid(&self) -> PSID {
            // SAFETY: `buf` is 128 zero-initialized-then-filled bytes, aligned for and at least
            // as large as TOKEN_USER; reading the pointer field does not dereference it.
            unsafe { (*self.buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }
    }

    /// The `S-1-...` form of a SID.
    fn sid_string(sid: PSID) -> io::Result<String> {
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid SID (callers pass one that is alive); `out` is a valid
        // location for the pointer to the OS-allocated string.
        let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut out) };
        if ok == 0 || out.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _mem = LocalMem(out.cast::<c_void>());
        let mut units = Vec::new();
        for i in 0..MAX_SID_STRING {
            // SAFETY: `out` is a NUL-terminated UTF-16 string; we read one unit at a time and
            // stop at the NUL, so no read goes past the end of the allocation.
            let unit = unsafe { out.add(i).read() };
            if unit == 0 {
                return String::from_utf16(&units)
                    .map_err(|_| io::Error::other("SID string is not valid UTF-16"));
            }
            units.push(unit);
        }
        Err(io::Error::other("SID string too long"))
    }

    /// Replaces the DACL of the object behind `handle` (which needs `WRITE_DAC`) with a
    /// protected one: full control for the current user, SYSTEM and Administrators, nothing
    /// inherited from the parent. For a directory the entries are inherited by its children.
    pub(super) fn set_private_dacl(handle: &File, directory: bool) -> io::Result<()> {
        let user = CurrentUser::query()?;
        let sid = sid_string(user.sid())?;
        let inherit = if directory { "OICI" } else { "" };
        // D:P = protected DACL; A = allow; FA = FILE_ALL_ACCESS; SY = SYSTEM; BA = Administrators.
        let sddl = format!("D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)");
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call; `sd` is a
        // valid location for the OS-allocated descriptor; the size output is optional (null).
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _mem = LocalMem(sd);
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: `sd` is the valid descriptor just built; the three outputs are valid
        // locations. The returned ACL pointer points into `sd`, which `_mem` keeps alive.
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut dacl, &raw mut defaulted)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // A missing (NULL) DACL would mean "everyone, full access": never apply that.
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other("built security descriptor has no DACL"));
        }
        // SAFETY: the handle is live for the duration of the call; `dacl` is a valid ACL kept
        // alive by `_mem`; owner, group and SACL are not being set and are passed as null.
        let status = unsafe {
            SetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return Err(win32(status));
        }
        Ok(())
    }

    /// Checks that the owner of the object behind `handle` (which needs `READ_CONTROL`) is the
    /// current process user, SYSTEM or the Administrators group. The DACL is not inspected.
    pub(super) fn verify_owner(handle: &File, what: &str) -> io::Result<()> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the handle is live for the duration of the call; only the owner is requested,
        // so the group/DACL/SACL outputs are null; `owner` and `sd` are valid locations. The
        // owner pointer points into the OS-allocated descriptor `sd`.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &raw mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut sd,
            )
        };
        if status != 0 {
            return Err(win32(status));
        }
        let _mem = LocalMem(sd);
        let denied = |msg: String| Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        if owner.is_null() {
            return denied(format!("{what} has no owner"));
        }
        let user = CurrentUser::query()?;
        // SAFETY: `owner` is a valid SID inside `sd` (alive through `_mem`) and `user.sid()` is
        // a valid SID inside `user`; the call only reads them.
        let is_user = unsafe { EqualSid(owner, user.sid()) } != 0;
        // SAFETY: `owner` is a valid SID (see above); the call only reads it.
        let is_system = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0;
        // SAFETY: as above.
        let is_admins = unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) } != 0;
        let trusted = is_user || is_system || is_admins;
        if !trusted {
            return denied(format!(
                "{what} is not owned by the current user, SYSTEM or the Administrators group"
            ));
        }
        Ok(())
    }
}

pub(crate) fn is_within(opened: &Opened, root: &Path) -> io::Result<bool> {
    let actual = final_path(&opened.file)?;
    let root = to_wide(std::path::absolute(root)?.as_os_str());
    // The final path uses long names; `root` may contain 8.3 short names (see `check_final`).
    let root_long = long_path(&root);
    let actual = to_wide(actual.as_os_str());
    Ok(winpath::is_under(&actual, &root)
        || root_long.is_some_and(|long| winpath::is_under(&actual, &long)))
}

/// The system Windows directory (not the per-session one that `GetWindowsDirectoryW` may return
/// under Terminal Services).
fn windows_directory() -> Option<PathBuf> {
    let mut buf = vec![0u16; 512];
    for _ in 0..3 {
        let cap = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` is writable for `cap` UTF-16 units and `cap` is passed explicitly.
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), cap) };
        let n = usize::try_from(n).ok()?;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            // Success: `n` is the length without the terminating NUL.
            buf.truncate(n);
            return Some(PathBuf::from(OsString::from_wide(&buf)));
        }
        // Too small: `n` is the required size including the NUL.
        if n > 32_768 {
            return None;
        }
        buf.resize(n.saturating_add(1), 0);
    }
    None
}

pub(crate) fn protected_roots() -> Vec<PathBuf> {
    // If the directory cannot be determined, fall back to the conventional location rather than
    // to "nothing is protected".
    vec![windows_directory().unwrap_or_else(|| PathBuf::from(r"C:\Windows"))]
}
