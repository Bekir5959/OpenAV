// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! NTFS alternate data streams (ADS).
//!
//! Malware hides payloads in named streams (`file.txt:payload.exe`, ATT&CK T1564.004); the
//! scanner must enumerate and scan them. On non-Windows platforms [`alternate_streams`] always
//! returns an empty list.

use std::io;
use std::path::Path;

/// Maximum number of streams reported per file (a file with thousands of streams is itself
/// suspicious, but we must not loop forever on a hostile volume).
pub const MAX_STREAMS: usize = 1024;

/// A named alternate data stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamInfo {
    /// Stream name without the leading `:` and without the `:$DATA` suffix (e.g. `payload.exe`).
    pub name: String,
    /// Stream size in bytes.
    pub size: u64,
}

/// Result of [`alternate_streams`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamList {
    /// The named streams found (at most [`MAX_STREAMS`]).
    pub streams: Vec<StreamInfo>,
    /// More than [`MAX_STREAMS`] streams exist; the rest were not listed (callers must report
    /// this as an incomplete scan).
    pub truncated: bool,
}

/// Turns a raw `FindFirstStreamW` name (`:name:$DATA`) into the bare stream name. Returns `None`
/// for the unnamed default stream (`::$DATA`) and for non-`$DATA` streams.
#[must_use]
pub fn parse_stream_name(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix(':')?;
    let name = rest.strip_suffix(":$DATA")?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Lists the named `$DATA` streams of a file (not the default stream). Returns an empty list on
/// file systems without stream support.
///
/// # Errors
/// I/O errors other than "no streams" / "not supported".
#[cfg(not(windows))]
pub fn alternate_streams(_path: &Path) -> io::Result<StreamList> {
    Ok(StreamList::default())
}

/// Lists the named `$DATA` streams of a file (not the default stream). Returns an empty list on
/// file systems without stream support.
///
/// # Errors
/// I/O errors other than "no streams" / "not supported".
#[cfg(windows)]
pub fn alternate_streams(path: &Path) -> io::Result<StreamList> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_INVALID_PARAMETER, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };

    /// Closes the find handle on every exit path.
    struct FindGuard(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for FindGuard {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful FindFirstStreamW call and is closed
            // exactly once, here.
            unsafe {
                FindClose(self.0);
            }
        }
    }

    fn name_of(data: &WIN32_FIND_STREAM_DATA) -> String {
        let len = data
            .cStreamName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cStreamName.len());
        String::from_utf16_lossy(data.cStreamName.get(..len).unwrap_or_default())
    }

    // NUL-terminated wide path; an interior NUL would truncate the path, so reject it.
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL",
        ));
    }
    wide.push(0);

    // SAFETY: WIN32_FIND_STREAM_DATA is a plain C struct (i64 + u16 array); all-zero is valid.
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string that outlives the call; `data`
    // is a valid, writable WIN32_FIND_STREAM_DATA as required by FindStreamInfoStandard;
    // flags must be 0.
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            std::ptr::from_mut(&mut data).cast(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: GetLastError has no preconditions.
        let err = unsafe { GetLastError() };
        // No streams, or a file system without stream support (FAT/exFAT, network shares).
        if err == ERROR_HANDLE_EOF || err == ERROR_INVALID_PARAMETER {
            return Ok(StreamList::default());
        }
        return Err(io::Error::from_raw_os_error(
            i32::try_from(err).unwrap_or(i32::MAX),
        ));
    }
    let _guard = FindGuard(handle);

    let mut out = StreamList::default();
    loop {
        if let Some(name) = parse_stream_name(&name_of(&data)) {
            if out.streams.len() >= MAX_STREAMS {
                out.truncated = true;
                break;
            }
            out.streams.push(StreamInfo {
                name,
                size: u64::try_from(data.StreamSize).unwrap_or(0),
            });
        }
        // SAFETY: `handle` is a valid find handle (guarded) and `data` is writable.
        let ok = unsafe { FindNextStreamW(handle, std::ptr::from_mut(&mut data).cast()) };
        if ok == 0 {
            // SAFETY: GetLastError has no preconditions.
            let err = unsafe { GetLastError() };
            if err == ERROR_HANDLE_EOF {
                break;
            }
            return Err(io::Error::from_raw_os_error(
                i32::try_from(err).unwrap_or(i32::MAX),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stream_names() {
        assert_eq!(parse_stream_name("::$DATA"), None);
        assert_eq!(
            parse_stream_name(":payload.exe:$DATA"),
            Some("payload.exe".into())
        );
        assert_eq!(
            parse_stream_name(":Zone.Identifier:$DATA"),
            Some("Zone.Identifier".into())
        );
        assert_eq!(parse_stream_name(":x:$INDEX_ALLOCATION"), None);
        assert_eq!(parse_stream_name("garbage"), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_reports_no_streams() {
        assert_eq!(
            alternate_streams(Path::new("/nonexistent")).unwrap(),
            StreamList::default()
        );
    }

    #[cfg(windows)]
    #[test]
    fn finds_named_stream() {
        let dir = std::env::temp_dir().join(format!("av-fs-ads-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("host.txt");
        std::fs::write(&f, b"host").unwrap();
        let ads = format!("{}:hidden.bin", f.display());
        // The temp directory is NTFS on every supported setup (and in CI); a failed stream write
        // is a test failure, not a reason to silently pass without checking anything.
        std::fs::write(&ads, b"payload")
            .unwrap_or_else(|e| panic!("cannot create an alternate data stream in {dir:?}: {e}"));
        let s = alternate_streams(&f).unwrap();
        assert!(!s.truncated);
        assert!(
            s.streams
                .iter()
                .any(|s| s.name == "hidden.bin" && s.size == 7),
            "{s:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
