// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Handle-based path resolution.

use std::fs::File;
use std::io;
use std::path::PathBuf;

/// The final, fully resolved path of an open file (`GetFinalPathNameByHandleW`, `\\?\` form).
///
/// Use this instead of re-resolving a user-supplied path: the result always names the object the
/// handle refers to, even if the original path was swapped for another file in the meantime.
///
/// # Errors
/// The OS error, or `Unsupported` on non-Windows platforms.
#[cfg(not(windows))]
pub fn final_path(_file: &File) -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "final_path is Windows-only",
    ))
}

/// The final, fully resolved path of an open file (`GetFinalPathNameByHandleW`, `\\?\` form).
///
/// Use this instead of re-resolving a user-supplied path: the result always names the object the
/// handle refers to, even if the original path was swapped for another file in the meantime.
///
/// # Errors
/// The OS error, or `Unsupported` on non-Windows platforms.
#[cfg(windows)]
pub fn final_path(file: &File) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let handle = file.as_raw_handle();
    let mut buf: Vec<u16> = vec![0; 512];
    // Grow at most a few times; paths are limited to 32,767 UTF-16 units.
    for _ in 0..4 {
        let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `handle` is a live file handle owned by `file` for the duration of the call;
        // `buf` is writable for `cap` UTF-16 units and `cap` is passed explicitly.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                cap,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        if n < buf.len() {
            // Success: `n` excludes the terminating NUL.
            buf.truncate(n);
            return Ok(PathBuf::from(OsString::from_wide(&buf)));
        }
        // Buffer too small: `n` is the required size including the NUL.
        if n > 32_768 {
            break;
        }
        buf.resize(n, 0);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "final path too long",
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    #[test]
    fn unsupported_off_windows() {
        let f = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            super::final_path(&f).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
    }

    #[cfg(windows)]
    #[test]
    fn resolves_open_file() {
        let exe = std::env::current_exe().unwrap();
        let f = std::fs::File::open(&exe).unwrap();
        let p = super::final_path(&f).unwrap();
        assert!(
            p.to_string_lossy()
                .to_lowercase()
                .ends_with(&exe.file_name().unwrap().to_string_lossy().to_lowercase())
        );
    }
}
