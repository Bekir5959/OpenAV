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
    final_path_as(
        file,
        windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_DOS,
    )
}

/// The final, fully resolved path of an open file as an NT device name
/// (`\Device\HarddiskVolume4\dir\file`, no drive letter): the form in which a kernel component
/// names a file, and the only one in which such a name can be compared with a handle.
#[cfg(windows)]
pub(crate) fn final_nt_path(file: &File) -> io::Result<PathBuf> {
    final_path_as(
        file,
        windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_NT,
    )
}

/// `GetFinalPathNameByHandleW` with normalized names and the given volume-name form.
#[cfg(windows)]
fn final_path_as(file: &File, volume_name: u32) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW,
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
                FILE_NAME_NORMALIZED | volume_name,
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

    /// The NT form names the same file through `GLOBALROOT` and carries no drive letter.
    #[cfg(windows)]
    #[test]
    fn nt_form_names_the_same_file() {
        let exe = std::env::current_exe().unwrap();
        let f = std::fs::File::open(&exe).unwrap();
        let nt = super::final_nt_path(&f).unwrap();
        let text = nt.to_string_lossy().into_owned();
        assert!(text.to_lowercase().starts_with("\\device\\"), "{text}");
        let again = std::fs::File::open(format!("\\\\?\\GLOBALROOT{text}")).unwrap();
        assert_eq!(crate::file_id(&again).unwrap(), crate::file_id(&f).unwrap());
    }

    /// A file named by its NT device path (how the minifilter names the file it asks about) is
    /// opened without following links; the same path through a junction is still refused.
    #[cfg(windows)]
    #[test]
    fn a_device_path_opens_the_named_file_and_refuses_a_junction() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let file = real.join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        let plain = std::fs::File::open(&file).unwrap();
        let nt = super::final_nt_path(&plain)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let tail = "\\real\\a.txt";
        assert!(nt.ends_with(tail), "{nt}");
        let by_device = format!("\\\\?\\GLOBALROOT{nt}");
        let opened = crate::open_file_no_follow(std::path::Path::new(&by_device), false).unwrap();
        assert_eq!(opened.id(), crate::file_id(&plain).unwrap());

        let junction = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(t.path().join("link"))
            .arg(&real)
            .output()
            .unwrap();
        assert!(junction.status.success(), "{junction:?}");
        let through = format!(
            "\\\\?\\GLOBALROOT{}\\link\\a.txt",
            &nt[..nt.len() - tail.len()]
        );
        // The junction leads to the same file ...
        let followed = std::fs::File::open(&through).unwrap();
        assert_eq!(
            crate::file_id(&followed).unwrap(),
            crate::file_id(&plain).unwrap()
        );
        // ... and is refused all the same.
        let refused = crate::open_file_no_follow(std::path::Path::new(&through), false);
        assert!(
            matches!(
                refused,
                Err(crate::OpenError::ReparsePoint | crate::OpenError::PathMismatch)
            ),
            "{refused:?}"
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
