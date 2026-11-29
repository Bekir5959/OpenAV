// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Safe file primitives for remediation code (Phase 2, `docs/PHASE2_PLAN.md` §2.1) and NTFS
//! alternate data stream enumeration (Phase 1).
//!
//! Remediation (quarantine, delete, restore) is the most dangerous code path of an antivirus
//! (`docs/THREAT_MODEL.md` §2.5, T-12/T-13/T-16/T-47): an attacker who can swap a path component
//! for a symlink or junction redirects a privileged file operation to a target of their choice.
//! The primitives here therefore
//!
//! * never follow symlinks, junctions or other reparse points — neither in the last component
//!   nor in any parent ([`open_dir_no_follow`], [`open_file_no_follow`]);
//! * identify objects by [`FileId`] (device + inode / volume serial + 128-bit file id), not by
//!   name;
//! * create, open and remove children relative to an already verified directory ([`SafeDir`]);
//! * delete the object that was opened, not whatever the path names now ([`SafeFile::delete`]);
//! * support private (owner-only) directories and files ([`SafeDir::verify_private`],
//!   [`SafeDir::make_private`]), shared append handles with advisory locking
//!   ([`SafeDir::open_append`], [`SafeFile::lock`]) and publish-when-complete renames that never
//!   replace an existing file ([`SafeFile::rename_no_replace`]).
//!
//! Platform notes and residual races are documented on the individual items and in the
//! `safe` module documentation.

pub mod handle;
mod safe;
pub mod streams;
mod verbatim;
#[cfg(any(windows, test))]
mod winpath;

#[cfg(unix)]
#[path = "safe_unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "safe_windows.rs"]
mod imp;

pub use handle::final_path;
pub use safe::{
    FileId, FileLock, LockMode, OpenError, SafeDir, SafeFile, file_id, make_new_dir_private,
    open_dir_no_follow, open_file_deny_write, open_file_for_delete, open_file_no_follow,
    protected_system_roots, read_exact_at,
};
pub use verbatim::{display_path, verbatim_exact, verbatim_path};
