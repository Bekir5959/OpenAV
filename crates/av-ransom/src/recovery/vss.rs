// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Volume Shadow Copies: listing and copying files out of them (P-2, D-153).
//!
//! * **Listing** queries WMI `Win32_ShadowCopy` through the shared read-only helper
//!   `crate::wmi` (Windows only; `windows` crate COM bindings, D-148).
//! * **Reading** opens `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\<path>` with
//!   `FILE_FLAG_BACKUP_SEMANTICS` after enabling `SeBackupPrivilege` (elevated administrator or
//!   Backup Operators), so file ACLs inside the snapshot do not block the copy.
//! * **Restoring** copies one file to a new path chosen by the user (create-new: an existing file
//!   is never overwritten). Creating or deleting snapshots is a system change and is not done
//!   here.
//!
//! No shadow copy is the normal case on many machines (non-system volumes, ransomware that ran
//! `vssadmin delete shadows`); the result says so instead of failing.
//!
//! Everything a shadow listing returns is treated as untrusted text: device paths are accepted
//! only in the exact `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<digits>` form, and the path
//! inside the snapshot must be relative without `..`, stream names or wildcards.

use std::io::{self, Read, Write};
use std::path::Path;

use serde::Serialize;

/// The only accepted prefix of a shadow-copy device path.
pub const DEVICE_PREFIX: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy";
/// Largest file copied out of a snapshot by default.
pub const DEFAULT_MAX_COPY: u64 = 16 * 1024 * 1024 * 1024;
/// Shadow copies listed at most.
pub const MAX_SHADOWS: usize = 4_096;

/// One shadow copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShadowCopy {
    /// Shadow copy id (GUID text, `{...}`).
    pub id: String,
    /// Device path (validated, see [`valid_device_object`]).
    pub device_object: String,
    /// Volume the snapshot was taken of (`\\?\Volume{GUID}\`).
    pub volume_name: String,
    /// Creation time as WMI reports it (CIM datetime text).
    pub install_date: String,
    /// Whether the snapshot is client-accessible (a "Previous Versions" snapshot).
    pub client_accessible: bool,
}

/// Why a shadow-copy operation failed.
#[derive(Debug)]
pub enum VssError {
    /// Not available on this platform (Windows only).
    Unsupported,
    /// WMI / COM failed (the HRESULT text).
    Wmi(String),
    /// The path or device is not acceptable.
    InvalidPath(&'static str),
    /// File I/O failed.
    Io(io::Error),
    /// The file is larger than the copy limit.
    TooLarge {
        /// The limit.
        limit: u64,
    },
}

impl std::fmt::Display for VssError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("shadow copies are only available on Windows"),
            Self::Wmi(e) => write!(f, "WMI query failed: {e}"),
            Self::InvalidPath(m) => write!(f, "invalid path: {m}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::TooLarge { limit } => {
                write!(f, "file is larger than the copy limit ({limit} bytes)")
            }
        }
    }
}

impl std::error::Error for VssError {}

impl From<io::Error> for VssError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Whether `s` is a shadow-copy device path in the exact expected form.
#[must_use]
pub fn valid_device_object(s: &str) -> bool {
    s.strip_prefix(DEVICE_PREFIX)
        .is_some_and(|n| !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Validates a path inside a snapshot and returns it with backslash separators.
///
/// # Errors
/// [`VssError::InvalidPath`] for an empty or absolute path, `.`/`..` components, stream names
/// (`:`), wildcards, control characters or more than 32,767 characters.
pub fn relative_path(p: &str) -> Result<String, VssError> {
    let bad = VssError::InvalidPath;
    if p.is_empty() || p.chars().count() > 32_767 {
        return Err(bad("empty or too long"));
    }
    let mut parts = Vec::new();
    for c in p.split(['\\', '/']) {
        if c.is_empty() {
            return Err(bad("absolute path or empty component"));
        }
        if c == "." || c == ".." {
            return Err(bad("`.` or `..` component"));
        }
        if c.contains([':', '*', '?', '"', '<', '>', '|']) || c.chars().any(char::is_control) {
            return Err(bad("stream name, wildcard or reserved character"));
        }
        parts.push(c);
    }
    Ok(parts.join("\\"))
}

/// The full path of `relative` inside the snapshot `device_object`.
///
/// # Errors
/// [`VssError::InvalidPath`] if either part is not acceptable.
pub fn shadow_file_path(device_object: &str, relative: &str) -> Result<String, VssError> {
    if !valid_device_object(device_object) {
        return Err(VssError::InvalidPath("not a shadow-copy device path"));
    }
    Ok(format!("{device_object}\\{}", relative_path(relative)?))
}

/// Copies at most `limit` bytes; fails (after writing nothing beyond the limit) if the source
/// is longer.
///
/// # Errors
/// I/O errors and [`VssError::TooLarge`].
pub fn copy_bounded(src: &mut dyn Read, dst: &mut dyn Write, limit: u64) -> Result<u64, VssError> {
    let mut buf = vec![0_u8; 256 * 1024];
    let mut total = 0_u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        total = total.saturating_add(u64::try_from(n).map_err(io::Error::other)?);
        if total > limit {
            return Err(VssError::TooLarge { limit });
        }
        dst.write_all(buf.get(..n).ok_or_else(|| io::Error::other("read size"))?)?;
    }
}

/// Copies `relative` out of the snapshot to the new file `to` (create-new; an existing file is
/// never overwritten). On failure the partial output is removed.
///
/// # Errors
/// Invalid paths, unsupported platform, I/O errors, [`VssError::TooLarge`].
pub fn copy_out(
    device_object: &str,
    relative: &str,
    to: &Path,
    limit: u64,
) -> Result<u64, VssError> {
    let src_path = shadow_file_path(device_object, relative)?;
    let mut src = platform::open_backup(&src_path)?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)?;
    let r = copy_bounded(&mut src, &mut dst, limit).and_then(|n| {
        dst.sync_all()?;
        Ok(n)
    });
    if r.is_err() {
        drop(dst);
        let _ = std::fs::remove_file(to);
    }
    r
}

/// Lists the shadow copies of the machine.
///
/// # Errors
/// [`VssError::Unsupported`] off Windows, [`VssError::Wmi`] if the query fails (it needs an
/// elevated administrator).
pub fn list() -> Result<Vec<ShadowCopy>, VssError> {
    platform::list()
}

/// For an absolute path on a local volume: the volume GUID path (`\\?\Volume{...}\`) and the
/// path relative to the volume root, to find the file in that volume's snapshots.
///
/// # Errors
/// [`VssError::Unsupported`] off Windows, I/O errors.
pub fn locate(path: &Path) -> Result<(String, String), VssError> {
    platform::locate(path)
}

#[cfg(not(windows))]
mod platform {
    use super::{ShadowCopy, VssError};

    pub(super) fn list() -> Result<Vec<ShadowCopy>, VssError> {
        Err(VssError::Unsupported)
    }

    pub(super) fn open_backup(_path: &str) -> Result<std::fs::File, VssError> {
        Err(VssError::Unsupported)
    }

    pub(super) fn locate(_path: &std::path::Path) -> Result<(String, String), VssError> {
        Err(VssError::Unsupported)
    }
}

#[cfg(windows)]
mod platform {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;

    use super::{MAX_SHADOWS, ShadowCopy, VssError, valid_device_object};

    /// `FILE_FLAG_BACKUP_SEMANTICS`.
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// Lists through the shared read-only WMI helper (`crate::wmi`, D-148). Properties are
    /// read as strings, so client accessibility comes from two filtered queries instead of a
    /// boolean conversion.
    pub(super) fn list() -> Result<Vec<ShadowCopy>, VssError> {
        let props = ["ID", "DeviceObject", "VolumeName", "InstallDate"];
        let mut out = Vec::new();
        for accessible in [true, false] {
            let wql = format!(
                "SELECT ID, DeviceObject, VolumeName, InstallDate FROM Win32_ShadowCopy WHERE ClientAccessible = {}",
                if accessible { "TRUE" } else { "FALSE" }
            );
            let rows = crate::wmi::query("ROOT\\CIMV2", &wql, &props).map_err(VssError::Wmi)?;
            for row in rows {
                let field = |i: usize| row.get(i).cloned().flatten().unwrap_or_default();
                let device_object = field(1);
                if !valid_device_object(&device_object) {
                    continue;
                }
                if out.len() >= MAX_SHADOWS {
                    return Err(VssError::Wmi(
                        "more shadow copies than the listing limit".to_owned(),
                    ));
                }
                out.push(ShadowCopy {
                    id: field(0),
                    device_object,
                    volume_name: field(2),
                    install_date: field(3),
                    client_accessible: accessible,
                });
            }
        }
        Ok(out)
    }

    pub(super) fn open_backup(path: &str) -> Result<std::fs::File, VssError> {
        crate::recovery::privilege::enable("SeBackupPrivilege")?;
        Ok(std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(BACKUP_SEMANTICS)
            .open(path)?)
    }

    pub(super) fn locate(path: &std::path::Path) -> Result<(String, String), VssError> {
        use windows_sys::Win32::Storage::FileSystem::{
            GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
        };
        if !path.is_absolute() {
            return Err(VssError::InvalidPath("path must be absolute"));
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut mount = vec![0_u16; 32_768];
        let mount_len = u32::try_from(mount.len()).map_err(std::io::Error::other)?;
        // SAFETY: `wide` is NUL-terminated; `mount` has `mount_len` u16 slots.
        if unsafe { GetVolumePathNameW(wide.as_ptr(), mount.as_mut_ptr(), mount_len) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut guid = [0_u16; 64];
        let guid_len = u32::try_from(guid.len()).map_err(std::io::Error::other)?;
        // SAFETY: `mount` was NUL-terminated by the call above; `guid` has `guid_len` slots.
        if unsafe { GetVolumeNameForVolumeMountPointW(mount.as_ptr(), guid.as_mut_ptr(), guid_len) }
            == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let to_string = |w: &[u16]| {
            let end = w.iter().position(|c| *c == 0).unwrap_or(w.len());
            String::from_utf16_lossy(w.get(..end).unwrap_or_default())
        };
        let mount = to_string(&mount);
        let volume = to_string(&guid);
        let full = path.to_string_lossy();
        let rel = full
            .get(mount.len()..)
            .filter(|_| full.to_lowercase().starts_with(&mount.to_lowercase()))
            .ok_or(VssError::InvalidPath(
                "path is not below its volume mount point",
            ))?;
        Ok((volume, rel.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_are_strict() {
        assert!(valid_device_object(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12"
        ));
        for bad in [
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\..",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"\\?\C:\",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12345678901",
        ] {
            assert!(!valid_device_object(bad), "{bad}");
        }
    }

    #[test]
    fn relative_paths_are_strict() {
        assert_eq!(
            relative_path("Users/a/doc.txt").unwrap(),
            r"Users\a\doc.txt"
        );
        for bad in [
            "",
            r"\Users",
            r"Users\..\Windows",
            r"a\.\b",
            "a:stream",
            r"C:\x",
            "a*",
            "a\u{1}b",
            r"a\\b",
        ] {
            assert!(relative_path(bad).is_err(), "{bad:?}");
        }
        assert!(shadow_file_path(r"\\?\C:", "a").is_err());
        assert_eq!(
            shadow_file_path(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3", "a/b").unwrap(),
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\a\b"
        );
    }

    #[test]
    fn copy_is_bounded() {
        let data = vec![7_u8; 1000];
        let mut out = Vec::new();
        assert_eq!(
            copy_bounded(&mut data.as_slice(), &mut out, 1000).unwrap(),
            1000
        );
        assert_eq!(out, data);
        let mut out = Vec::new();
        assert!(matches!(
            copy_bounded(&mut data.as_slice(), &mut out, 999),
            Err(VssError::TooLarge { limit: 999 })
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn unsupported_off_windows() {
        assert!(matches!(list(), Err(VssError::Unsupported)));
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("out");
        assert!(matches!(
            copy_out(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1",
                "a",
                &to,
                10
            ),
            Err(VssError::Unsupported)
        ));
        assert!(
            !to.exists(),
            "nothing is created when the source cannot be opened"
        );
    }
}
