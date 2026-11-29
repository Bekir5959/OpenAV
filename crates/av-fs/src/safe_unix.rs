// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Unix implementation of the safe primitives: `openat` + `O_NOFOLLOW` component by component
//! (Linux: `openat2(RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` first), identity from
//! `fstat`, removal with `unlinkat` relative to the verified parent directory, advisory locks
//! with `flock`, ownership/mode checks with `fstat` on the held descriptor.
//!
//! All system calls go through `rustix`'s safe wrappers; there is no `unsafe` here.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::safe::{FileId, OpenError};

/// Upper bound for [`Dir::child_names`].
const MAX_DIR_ENTRIES: usize = 1_000_000;

/// Flags for every directory open: never follow a symlink in the last component.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// A verified directory descriptor and the absolute, symlink-free path it was opened as.
#[derive(Debug)]
pub(crate) struct Dir {
    fd: OwnedFd,
    path: PathBuf,
}

/// An open regular file plus what is needed to unlink it relative to its verified parent.
#[derive(Debug)]
pub(crate) struct Opened {
    pub(crate) file: File,
    pub(crate) id: FileId,
    pub(crate) path: PathBuf,
    parent: OwnedFd,
    name: OsString,
}

/// `st_dev`/`st_ino` have different integer types across Unix flavors; widen them uniformly.
/// The same helper is used for every id so that ids are always comparable.
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    clippy::unnecessary_cast,
    clippy::useless_conversion
)]
fn stat_id(st: &Stat) -> FileId {
    FileId {
        volume: st.st_dev as u64,
        index: st.st_ino as u128,
    }
}

/// Owner-only check on an `fstat` result: owned by the effective user, nothing for group/others.
/// `st_uid`/`st_mode` have different integer types across Unix flavors, hence the casts.
#[allow(
    clippy::cast_lossless,
    clippy::unnecessary_cast,
    clippy::useless_conversion
)]
fn verify_private_stat(st: &Stat, what: &str) -> io::Result<()> {
    let denied = |msg: String| Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
    let owner = st.st_uid as u32;
    let euid = rustix::process::geteuid().as_raw();
    if owner != euid {
        return denied(format!(
            "{what} is owned by uid {owner}, not by the current user (uid {euid})"
        ));
    }
    let mode = (st.st_mode as u32) & 0o7777;
    if mode & 0o077 != 0 {
        return denied(format!(
            "{what} is accessible by group or others (mode {mode:04o}); \
             it must be private to its owner (remove the group/other permissions)"
        ));
    }
    Ok(())
}

fn stat_type(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
}

fn invalid_input(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// A child name must be exactly one plain path component.
fn validate_name(name: &OsStr) -> io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." {
        return Err(invalid_input("empty or relative child name"));
    }
    if bytes.contains(&b'/') || bytes.contains(&0) {
        return Err(invalid_input("child name contains a separator or NUL"));
    }
    Ok(())
}

/// Makes `path` absolute (lexically) and splits it into its normal components. `..` is refused:
/// resolving it lexically would be wrong in the presence of symlinks, and resolving it through
/// the file system is exactly what an attacker wants.
fn absolute_components(path: &Path) -> Result<(PathBuf, Vec<OsString>), OpenError> {
    let abs = std::path::absolute(path)?;
    let mut clean = PathBuf::from("/");
    let mut comps = Vec::new();
    for c in abs.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(n) => {
                clean.push(n);
                comps.push(n.to_os_string());
            }
            Component::ParentDir => {
                return Err(OpenError::Io(invalid_input(
                    "'..' components are not allowed",
                )));
            }
            Component::Prefix(_) => {
                return Err(OpenError::Io(invalid_input("unsupported path prefix")));
            }
        }
    }
    Ok((clean, comps))
}

/// Opens directory `name` inside `dir` without following a symlink; classifies failures.
fn open_dir_at(dir: &OwnedFd, name: &OsStr) -> Result<OwnedFd, OpenError> {
    match rfs::openat(dir, name, DIR_FLAGS, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(e) => Err(classify_failure(dir, name, e.into(), true)),
    }
}

/// Turns a failed no-follow open into the most specific [`OpenError`]. The extra `fstatat` only
/// chooses the error variant (the errno for "was a symlink" differs between systems: `ELOOP`,
/// `EMLINK`, `ENOTDIR`); the open has already been refused.
fn classify_failure(dir: &OwnedFd, name: &OsStr, err: io::Error, want_dir: bool) -> OpenError {
    match rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => match stat_type(&st) {
            FileType::Symlink => OpenError::ReparsePoint,
            FileType::Directory if want_dir => OpenError::Io(err),
            FileType::RegularFile if !want_dir => OpenError::Io(err),
            _ => OpenError::NotRegular,
        },
        Err(_) => OpenError::Io(err),
    }
}

/// Component-wise walk from the root: every component is opened with `O_NOFOLLOW|O_DIRECTORY`
/// relative to the previous one.
pub(crate) fn walk_components(comps: &[OsString]) -> Result<OwnedFd, OpenError> {
    let mut cur = rfs::open("/", DIR_FLAGS, Mode::empty()).map_err(io::Error::from)?;
    for name in comps {
        cur = open_dir_at(&cur, name)?;
    }
    Ok(cur)
}

/// Single-syscall resolution that refuses every symlink (Linux 5.6+). `None` means "not
/// available or refused"; the caller then walks component by component, which both serves old
/// kernels/seccomp sandboxes and produces a precise error.
#[cfg(target_os = "linux")]
pub(crate) fn open_dir_openat2(abs: &Path) -> Option<OwnedFd> {
    use rustix::fs::ResolveFlags;
    rfs::openat2(
        rfs::CWD,
        abs,
        DIR_FLAGS,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .ok()
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn open_dir_openat2(_abs: &Path) -> Option<OwnedFd> {
    None
}

pub(crate) fn open_dir(path: &Path) -> Result<Dir, OpenError> {
    let (abs, comps) = absolute_components(path)?;
    let fd = match open_dir_openat2(&abs) {
        Some(fd) => fd,
        None => walk_components(&comps)?,
    };
    Ok(Dir { fd, path: abs })
}

/// See [`crate::make_new_dir_private`].
pub(crate) fn make_new_dir_private(path: &Path) -> io::Result<()> {
    let fd = rfs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(rfs::fchmod(&fd, Mode::RWXU)?)
}

impl Dir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn id(&self) -> io::Result<FileId> {
        Ok(stat_id(&rfs::fstat(&self.fd)?))
    }

    fn opened(&self, fd: OwnedFd, name: &OsStr) -> Result<Opened, OpenError> {
        // Decide from the descriptor we actually hold, not from an earlier stat by name.
        let st = rfs::fstat(&fd).map_err(io::Error::from)?;
        if stat_type(&st) != FileType::RegularFile {
            return Err(OpenError::NotRegular);
        }
        Ok(Opened {
            file: File::from(fd),
            id: stat_id(&st),
            path: self.path.join(name),
            parent: self.fd.try_clone()?,
            name: name.to_os_string(),
        })
    }

    pub(crate) fn create_new(&self, name: &OsStr) -> io::Result<Opened> {
        validate_name(name)?;
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rfs::openat(&self.fd, name, flags, Mode::RUSR | Mode::WUSR)?;
        self.opened(fd, name).map_err(|e| match e {
            OpenError::Io(e) => e,
            other => io::Error::other(other),
        })
    }

    pub(crate) fn open_child(&self, name: &OsStr, write: bool) -> Result<Opened, OpenError> {
        validate_name(name)?;
        let access = if write { OFlags::RDWR } else { OFlags::RDONLY };
        self.open_existing(name, access)
    }

    pub(crate) fn open_child_deny_write(&self, name: &OsStr) -> Result<Opened, OpenError> {
        // No mandatory sharing modes on Unix: a plain read-only open (see `open_file_deny_write`).
        self.open_child(name, false)
    }

    pub(crate) fn open_child_for_delete(&self, name: &OsStr) -> Result<Opened, OpenError> {
        // Read/write open as a privilege check; the unlink is authorized by the directory.
        self.open_child(name, true)
    }

    pub(crate) fn open_append(&self, name: &OsStr, create: bool) -> Result<Opened, OpenError> {
        validate_name(name)?;
        let access = OFlags::RDWR | OFlags::APPEND;
        // Open-existing and create-new are separate steps (so that an existing FIFO or link is
        // never opened with O_CREAT semantics); losing a race in either direction just loops.
        for _ in 0..4 {
            match self.open_existing(name, access) {
                Err(OpenError::Io(e)) if create && e.kind() == io::ErrorKind::NotFound => {}
                other => return other,
            }
            let flags = access | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            match rfs::openat(&self.fd, name, flags, Mode::RUSR | Mode::WUSR) {
                Ok(fd) => return self.opened(fd, name),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(OpenError::Io(e.into())),
            }
        }
        Err(OpenError::Io(io::Error::other(
            "file kept appearing and disappearing while it was being opened",
        )))
    }

    pub(crate) fn verify_private(&self) -> io::Result<()> {
        verify_private_stat(&rfs::fstat(&self.fd)?, "directory")
    }

    pub(crate) fn make_private(&self) -> io::Result<()> {
        Ok(rfs::fchmod(&self.fd, Mode::RWXU)?)
    }

    /// Opens the existing regular file `name` (already validated) with the given access flags.
    fn open_existing(&self, name: &OsStr, access: OFlags) -> Result<Opened, OpenError> {
        // Look before opening: opening a FIFO or device node can block or have side effects.
        let st = rfs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
        match stat_type(&st) {
            FileType::RegularFile => {}
            FileType::Symlink => return Err(OpenError::ReparsePoint),
            _ => return Err(OpenError::NotRegular),
        }
        // The entry can still be swapped between the stat and the open: O_NOFOLLOW refuses a
        // symlink, O_NONBLOCK/O_NOCTTY keep a swapped-in FIFO or tty from hanging or attaching,
        // and `opened` re-checks the type on the descriptor.
        let flags = access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        match rfs::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => self.opened(fd, name),
            Err(e) => Err(classify_failure(&self.fd, name, e.into(), false)),
        }
    }

    pub(crate) fn remove_child_if_same(
        &self,
        name: &OsStr,
        expect: &FileId,
    ) -> Result<(), OpenError> {
        validate_name(name)?;
        remove_if_same(&self.fd, name, expect)
    }

    pub(crate) fn child_names(&self) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        for entry in rfs::Dir::read_from(&self.fd)? {
            let entry = entry?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if names.len() >= MAX_DIR_ENTRIES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many directory entries",
                ));
            }
            names.push(OsString::from_vec(bytes.to_vec()));
        }
        Ok(names)
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        Ok(rfs::fsync(&self.fd)?)
    }
}

/// Unlinks `name` in `dir` if the entry is the object `expect`.
///
/// Residual race (documented in `safe.rs`): the id check and the unlink are two system calls.
/// `unlinkat` without `AT_REMOVEDIR` removes only the directory entry in `dir` and never follows
/// a symlink, so a racing swap can at worst remove another entry of this same directory.
fn remove_if_same(dir: &OwnedFd, name: &OsStr, expect: &FileId) -> Result<(), OpenError> {
    let st = rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
    if stat_id(&st) != *expect {
        return Err(OpenError::PathMismatch);
    }
    if stat_type(&st) == FileType::Directory {
        return Err(OpenError::NotRegular);
    }
    rfs::unlinkat(dir, name, AtFlags::empty()).map_err(io::Error::from)?;
    Ok(())
}

pub(crate) fn delete(opened: Opened) -> Result<(), OpenError> {
    // The descriptor stays open until after the unlink, so the inode number cannot be reused
    // for another file while we compare ids.
    remove_if_same(&opened.parent, &opened.name, &opened.id)
}

pub(crate) fn verify_private_file(opened: &Opened) -> io::Result<()> {
    verify_private_stat(&rfs::fstat(&opened.file)?, "file")
}

pub(crate) fn make_private_file(opened: &Opened) -> io::Result<()> {
    Ok(rfs::fchmod(&opened.file, Mode::RUSR | Mode::WUSR)?)
}

/// One non-blocking `flock` attempt. `Ok(false)` means "held by someone else, try again".
pub(crate) fn try_lock(file: &File, exclusive: bool) -> io::Result<bool> {
    let op = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    match rfs::flock(file, op) {
        Ok(()) => Ok(true),
        Err(Errno::WOULDBLOCK | Errno::INTR) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn unlock(file: &File) -> io::Result<()> {
    Ok(rfs::flock(file, FlockOperation::Unlock)?)
}

pub(crate) fn rename_no_replace(
    opened: &mut Opened,
    dir: &Dir,
    new_name: &OsStr,
) -> io::Result<()> {
    validate_name(new_name)?;
    let new_parent = dir.fd.try_clone()?;
    // `linkat` fails with EEXIST if anything (even a dangling symlink) has the new name, and
    // never follows a symlink at the old name (no AT_SYMLINK_FOLLOW).
    rfs::linkat(
        &opened.parent,
        &opened.name,
        &dir.fd,
        new_name,
        AtFlags::empty(),
    )?;
    // The link was made by name. Make sure the new entry is the file we hold and not something
    // that was swapped in under the old name in the meantime.
    let st = rfs::statat(&dir.fd, new_name, AtFlags::SYMLINK_NOFOLLOW)?;
    let linked = stat_id(&st);
    if linked != opened.id {
        let cleanup = match remove_if_same(&dir.fd, new_name, &linked) {
            Ok(()) => "it was removed again".to_string(),
            Err(e) => format!("it could not be removed again: {e}"),
        };
        return Err(io::Error::other(format!(
            "the file was replaced while it was being renamed; the wrong entry was linked and {cleanup}"
        )));
    }
    let old = match remove_if_same(&opened.parent, &opened.name, &opened.id) {
        // Somebody already removed the old name: the goal is reached.
        Err(OpenError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    opened.parent = new_parent;
    opened.name = new_name.to_os_string();
    opened.path = dir.path.join(new_name);
    old.map_err(|e| {
        io::Error::other(format!(
            "the file now has its new name, but its old name could not be removed: {e}"
        ))
    })
}

pub(crate) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

pub(crate) fn file_id(file: &File) -> io::Result<FileId> {
    Ok(stat_id(&rfs::fstat(file)?))
}

pub(crate) fn is_within(opened: &Opened, root: &Path) -> io::Result<bool> {
    // `opened.path` is absolute and was resolved without following any symlink, so a lexical
    // prefix test is exact for it.
    let root = std::path::absolute(root)?;
    Ok(opened.path.starts_with(root))
}

pub(crate) fn protected_roots() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(tmp.path()).unwrap();
        (tmp, real)
    }

    /// The portable fallback must behave like `openat2`: same directory, same refusals.
    #[test]
    fn component_walk_reaches_the_same_directory() {
        let (_t, dir) = scratch();
        fs::create_dir_all(dir.join("a/b")).unwrap();
        let (abs, comps) = absolute_components(&dir.join("a/./b")).unwrap();
        assert_eq!(abs, dir.join("a/b"));
        let walked = walk_components(&comps).unwrap();
        let expect = stat_id(&rfs::stat(&abs).unwrap());
        assert_eq!(stat_id(&rfs::fstat(&walked).unwrap()), expect);
        #[cfg(target_os = "linux")]
        if let Some(fd) = open_dir_openat2(&abs) {
            assert_eq!(stat_id(&rfs::fstat(&fd).unwrap()), expect);
        }
    }

    #[test]
    fn component_walk_refuses_symlinks_at_any_depth() {
        let (_t, dir) = scratch();
        fs::create_dir_all(dir.join("real/sub")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        for p in [dir.join("link"), dir.join("link/sub")] {
            let (abs, comps) = absolute_components(&p).unwrap();
            assert!(matches!(
                walk_components(&comps),
                Err(OpenError::ReparsePoint)
            ));
            assert!(open_dir_openat2(&abs).is_none());
        }
    }

    #[test]
    fn component_walk_classifies_non_directories() {
        let (_t, dir) = scratch();
        fs::write(dir.join("file"), b"x").unwrap();
        let (_, comps) = absolute_components(&dir.join("file")).unwrap();
        assert!(matches!(
            walk_components(&comps),
            Err(OpenError::NotRegular)
        ));
        let (_, comps) = absolute_components(&dir.join("missing")).unwrap();
        assert!(matches!(walk_components(&comps), Err(OpenError::Io(_))));
    }
}
