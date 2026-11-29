// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! What PE emulation needs from the Windows host (D-99, D-107): the folder with the host's own
//! system DLLs — `System32` for x86-64 images, `SysWOW64` for x86 images — and a private file
//! for the sample (libmwemu's PE loader only opens paths).
//!
//! libmwemu only *reads* its maps folder: it loads each DLL with `std::fs::read` (no mapping,
//! no write), and the only code that writes into a maps folder is its symbol-server download
//! path, which needs `Config::winver` — never set by this worker. Since D-113 the maps folder
//! is a private per-emulation folder with copies of the image's normal-import closure taken from
//! this folder ([`crate::dlls::MapsFolder`]); nothing Microsoft-owned leaves the machine or is
//! redistributed. On other platforms there is no such folder and PE images are reported as
//! unsupported.

use std::io;
use std::path::PathBuf;

use av_emu_proto::Arch;

/// System DLLs that must exist in the maps folder before an image is loaded; a missing one is
/// reported as `Unsupported(missing file)` and never fetched.
pub const REQUIRED_DLLS: &[&str] = &["ntdll.dll", "kernel32.dll", "kernelbase.dll"];

/// The host folder with the system DLLs for `arch`.
///
/// # Errors
/// When the folder cannot be determined (and always on non-Windows hosts).
#[cfg(windows)]
pub fn system_dll_folder(arch: Arch) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetSystemWow64DirectoryW,
    };

    const CAPACITY: u32 = 1024;
    let mut buf = vec![0_u16; CAPACITY as usize];
    let len = match arch {
        // SAFETY: `buf` is a valid, writable buffer of exactly `CAPACITY` UTF-16 units; the
        // function writes at most that many units and returns the length written (0 on error).
        Arch::X86 => unsafe { GetSystemWow64DirectoryW(buf.as_mut_ptr(), CAPACITY) },
        // SAFETY: as above.
        Arch::X64 | Arch::Auto => unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), CAPACITY) },
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len >= CAPACITY {
        return Err(io::Error::other("the system directory path is too long"));
    }
    buf.truncate(len as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf)))
}

/// The host folder with the system DLLs for `arch`.
///
/// # Errors
/// Always: PE emulation needs the host's own Windows system DLLs.
#[cfg(not(windows))]
pub fn system_dll_folder(_arch: Arch) -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "PE images are emulated only on Windows (with the host's own system DLLs)",
    ))
}

/// A private copy of the sample for libmwemu's PE loader, deleted when it is dropped — and, on
/// Windows, by the operating system when the last handle closes, also when the worker is
/// killed (`FILE_FLAG_DELETE_ON_CLOSE`), so a sample never outlives its worker.
#[cfg(windows)]
#[derive(Debug)]
pub struct SampleFile(tempfile::NamedTempFile);

#[cfg(windows)]
impl SampleFile {
    /// Writes `sample` to a new, randomly named file in the temporary directory, opened
    /// exclusively by this process (others may only read it) and marked delete-on-close.
    ///
    /// # Errors
    /// When the file cannot be created or written.
    pub fn create(sample: &[u8]) -> io::Result<Self> {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE, FILE_SHARE_DELETE,
            FILE_SHARE_READ,
        };

        let mut file = tempfile::Builder::new()
            .prefix("av-emu-")
            .suffix(".bin")
            .make(|path| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
                    // libmwemu re-opens the file by path for reading (std opens with
                    // read/write/delete sharing, which this handle's access allows).
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
                    .attributes(FILE_ATTRIBUTE_TEMPORARY)
                    .open(path)
            })?;
        file.as_file_mut().write_all(sample)?;
        file.as_file_mut().flush()?;
        Ok(Self(file))
    }

    /// The file's path (for libmwemu's loader).
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        self.0.path()
    }
}
