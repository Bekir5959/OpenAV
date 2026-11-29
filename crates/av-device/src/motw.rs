// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Mark-of-the-Web: the `Zone.Identifier` alternate data stream.
//!
//! Browsers, mail clients and (some) archivers attach a small INI-style stream to files that came
//! from another security zone:
//!
//! ```text
//! [ZoneTransfer]
//! ZoneId=3
//! ReferrerUrl=https://example.test/page
//! HostUrl=https://example.test/file.exe
//! ```
//!
//! The stream is fully attacker-controlled (any process running as the user can write or delete
//! it), so [`parse_motw`] is a total function over arbitrary bytes and the result is only ever a
//! *signal* and a scan-priority input: a missing mark proves nothing (`docs/THREAT_MODEL.md`
//! T-21/T-22), a present mark can only raise suspicion.

use std::fs::File;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Name of the alternate data stream that carries the mark.
pub const STREAM_NAME: &str = "Zone.Identifier";

/// At most this many bytes of the stream are read and parsed; the rest is ignored and reported
/// through [`Motw::truncated`].
pub const MAX_MOTW_BYTES: usize = 64 * 1024;

/// Maximum number of characters kept per string value (URLs, package names).
pub const MAX_VALUE_CHARS: usize = 4096;

/// `URLZONE_INTERNET`.
pub const ZONE_INTERNET: u32 = 3;

/// Parsed `Zone.Identifier` content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Motw {
    /// `ZoneId` (0 local machine, 1 intranet, 2 trusted, 3 internet, 4 restricted). `None` when
    /// the key is missing or not a decimal `u32`.
    pub zone: Option<u32>,
    /// `HostUrl`: where the file was downloaded from.
    pub host_url: Option<String>,
    /// `ReferrerUrl`: the page that linked to it.
    pub referrer_url: Option<String>,
    /// `LastWriterPackageFamilyName`: the packaged app that wrote the file.
    pub last_writer_package: Option<String>,
    /// `AppZoneId` (written by SmartScreen / packaged apps).
    pub app_zone_id: Option<u32>,
    /// A `[ZoneTransfer]` section header was found.
    pub has_zone_transfer: bool,
    /// The stream was larger than [`MAX_MOTW_BYTES`]; only the head was parsed.
    pub truncated: bool,
}

impl Motw {
    /// Whether the file must be treated as coming from an untrusted origin.
    ///
    /// Only the explicitly trusted zones 0–2 clear the flag: a stream that exists but is
    /// malformed, has no `ZoneId`, or names an unknown zone is treated as untrusted (a mark can
    /// only raise suspicion).
    #[must_use]
    pub fn is_untrusted(&self) -> bool {
        !matches!(self.zone, Some(0..=2))
    }
}

/// Decodes the stream text: UTF-8 (with or without BOM), UTF-16 LE/BE with BOM, and BOM-less
/// UTF-16LE (detected by a NUL second byte). Invalid sequences become U+FFFD.
fn decode(data: &[u8]) -> String {
    if let Some(rest) = data.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        return String::from_utf16_lossy(&crate::bytes::utf16le_units(rest));
    }
    if let Some(rest) = data.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = crate::bytes::utf16le_units(rest)
            .into_iter()
            .map(u16::swap_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let [first, 0, ..] = data
        && *first != 0
    {
        return String::from_utf16_lossy(&crate::bytes::utf16le_units(data));
    }
    String::from_utf8_lossy(data).into_owned()
}

/// Trims a value, drops control characters (the value ends up in logs and reports) and caps its
/// length.
fn clean(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE_CHARS)
        .collect()
}

/// Parses the content of a `Zone.Identifier` stream. Never fails and never panics: unknown
/// sections, keys and garbage are ignored. As with the Win32 profile API, keys are
/// case-insensitive, only the `[ZoneTransfer]` section counts and the first occurrence of a key
/// wins.
#[must_use]
pub fn parse_motw(data: &[u8]) -> Motw {
    let mut motw = Motw::default();
    let data = match data.get(..MAX_MOTW_BYTES) {
        Some(head) if data.len() > MAX_MOTW_BYTES => {
            motw.truncated = true;
            head
        }
        _ => data,
    };
    let text = decode(data);

    let mut in_section = false;
    let (mut seen_zone, mut seen_app_zone) = (false, false);
    for line in text.split(['\n', '\r']) {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.split(']').next().unwrap_or_default().trim();
            in_section = name.eq_ignore_ascii_case("ZoneTransfer");
            motw.has_zone_transfer |= in_section;
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("ZoneId") {
            if !seen_zone {
                seen_zone = true;
                motw.zone = value.trim().parse().ok();
            }
        } else if key.eq_ignore_ascii_case("AppZoneId") {
            if !seen_app_zone {
                seen_app_zone = true;
                motw.app_zone_id = value.trim().parse().ok();
            }
        } else if key.eq_ignore_ascii_case("HostUrl") {
            motw.host_url.get_or_insert_with(|| clean(value));
        } else if key.eq_ignore_ascii_case("ReferrerUrl") {
            motw.referrer_url.get_or_insert_with(|| clean(value));
        } else if key.eq_ignore_ascii_case("LastWriterPackageFamilyName") {
            motw.last_writer_package.get_or_insert_with(|| clean(value));
        }
    }
    motw
}

/// Builds `path:Zone.Identifier`.
///
/// A relative path that starts with a plain name gets a `.\` prefix first: otherwise a
/// one-letter file name such as `a` would turn into `a:Zone.Identifier`, which Win32 reads as a
/// drive-relative path on drive `A:` (a different object than the one asked for).
#[cfg(windows)]
fn stream_path(path: &Path) -> std::ffi::OsString {
    let mut name = std::ffi::OsString::new();
    if matches!(
        path.components().next(),
        Some(std::path::Component::Normal(_))
    ) {
        name.push(".\\");
    }
    name.push(path.as_os_str());
    name.push(":");
    name.push(STREAM_NAME);
    name
}

/// Reads and parses the `Zone.Identifier` stream of `path` (read-only, at most
/// [`MAX_MOTW_BYTES`] bytes). `Ok(None)` when the file has no mark, the file system has no
/// alternate streams, or the platform is not Windows.
///
/// The path is resolved again by the OS; use [`read_motw_of`] when a handle is available. The
/// result is a signal only, so the residual race cannot cause a destructive action on the wrong
/// object.
///
/// # Errors
/// I/O errors other than "not found" / "invalid name".
#[cfg(windows)]
pub fn read_motw(path: &Path) -> io::Result<Option<Motw>> {
    use std::io::Read;

    /// `ERROR_INVALID_NAME`: file systems without streams, or a path that already names a stream.
    const ERROR_INVALID_NAME: i32 = 123;

    let file = match File::open(stream_path(path)) {
        Ok(f) => f,
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || e.raw_os_error() == Some(ERROR_INVALID_NAME) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    // One byte more than the cap so that `parse_motw` can report truncation.
    let limit = u64::try_from(MAX_MOTW_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut data = Vec::new();
    file.take(limit).read_to_end(&mut data)?;
    Ok(Some(parse_motw(&data)))
}

/// Reads and parses the `Zone.Identifier` stream of `path`. Always `Ok(None)` off Windows.
///
/// # Errors
/// Never fails on this platform.
#[cfg(not(windows))]
pub fn read_motw(_path: &Path) -> io::Result<Option<Motw>> {
    Ok(None)
}

/// Like [`read_motw`], for an already open file: the stream is looked up under the handle's final
/// path (`av_fs::final_path`), not under whatever name the caller used to find the file.
///
/// # Errors
/// I/O errors from the path lookup or the read.
pub fn read_motw_of(file: &File) -> io::Result<Option<Motw>> {
    if cfg!(not(windows)) {
        return Ok(None);
    }
    read_motw(&av_fs::final_path(file)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(s: &str, bom: bool) -> Vec<u8> {
        let mut out = if bom { vec![0xFF, 0xFE] } else { Vec::new() };
        out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    const SAMPLE: &str = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.test/page\r\nHostUrl=https://example.test/a.exe\r\nLastWriterPackageFamilyName=Vendor.App_8wekyb3d8bbwe\r\n";

    #[test]
    fn parses_typical_stream() {
        let m = parse_motw(SAMPLE.as_bytes());
        assert_eq!(m.zone, Some(3));
        assert_eq!(m.host_url.as_deref(), Some("https://example.test/a.exe"));
        assert_eq!(m.referrer_url.as_deref(), Some("https://example.test/page"));
        assert_eq!(
            m.last_writer_package.as_deref(),
            Some("Vendor.App_8wekyb3d8bbwe")
        );
        assert!(m.has_zone_transfer && !m.truncated && m.is_untrusted());
    }

    #[test]
    fn all_encodings_and_line_endings_agree() {
        let expected = parse_motw(SAMPLE.as_bytes());
        let lf = SAMPLE.replace("\r\n", "\n");
        let cr = SAMPLE.replace("\r\n", "\r");
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(SAMPLE.as_bytes());
        let mut utf16be = vec![0xFE, 0xFF];
        utf16be.extend(SAMPLE.encode_utf16().flat_map(u16::to_be_bytes));
        for data in [
            lf.into_bytes(),
            cr.into_bytes(),
            utf8_bom,
            utf16le(SAMPLE, true),
            utf16le(SAMPLE, false),
            utf16be,
        ] {
            assert_eq!(parse_motw(&data), expected);
        }
    }

    #[test]
    fn keys_are_case_insensitive_and_first_wins() {
        let m = parse_motw(b"[zonetransfer]\nzoneid = 4 \nZoneId=0\nHOSTURL= a \nHostUrl=b\n");
        assert_eq!(m.zone, Some(4));
        assert_eq!(m.host_url.as_deref(), Some("a"));
    }

    #[test]
    fn only_zone_transfer_section_counts() {
        let m =
            parse_motw(b"ZoneId=0\n[Other]\nZoneId=1\n[ZoneTransfer]\n;ZoneId=2\nAppZoneId=4\n");
        assert_eq!(m.zone, None);
        assert_eq!(m.app_zone_id, Some(4));
        assert!(m.has_zone_transfer && m.is_untrusted());
    }

    #[test]
    fn trust_only_for_known_trusted_zones() {
        for (text, untrusted) in [
            ("[ZoneTransfer]\nZoneId=0", false),
            ("[ZoneTransfer]\nZoneId=2", false),
            ("[ZoneTransfer]\nZoneId=3", true),
            ("[ZoneTransfer]\nZoneId=4", true),
            ("[ZoneTransfer]\nZoneId=1000", true),
            ("[ZoneTransfer]\nZoneId=-1", true),
            ("[ZoneTransfer]\nZoneId=99999999999999999999", true),
            ("[ZoneTransfer]\nZoneId=", true),
            ("", true),
        ] {
            assert_eq!(
                parse_motw(text.as_bytes()).is_untrusted(),
                untrusted,
                "{text}"
            );
        }
    }

    #[test]
    fn hostile_input_is_bounded_and_cleaned() {
        // Control characters are dropped, long values capped.
        let long = format!(
            "[ZoneTransfer]\nHostUrl=a\u{1b}[31m\0b{}\n",
            "x".repeat(10_000)
        );
        let m = parse_motw(long.as_bytes());
        let url = m.host_url.unwrap();
        assert!(url.starts_with("a[31mb"));
        assert_eq!(url.chars().count(), MAX_VALUE_CHARS);

        // Oversized stream: only the head is parsed.
        let mut big = vec![b'\n'; MAX_MOTW_BYTES];
        big.extend_from_slice(b"[ZoneTransfer]\nZoneId=0\n");
        let m = parse_motw(&big);
        assert!(m.truncated && m.zone.is_none() && m.is_untrusted());

        // Garbage of every flavour must not panic.
        for data in [
            &b"\xFF\xFE\x00"[..],
            b"\xFE\xFF\xD8",
            b"\xEF\xBB\xBF\xFF\xFF",
            b"[",
            b"[[[]]]=\n=\n===",
            b"\0\0\0\0",
            b"A\0",
        ] {
            let _ = parse_motw(data);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn reader_reports_no_mark_off_windows() {
        let f = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(read_motw(f.path()).unwrap(), None);
        assert_eq!(read_motw_of(f.as_file()).unwrap(), None);
    }

    #[cfg(windows)]
    #[test]
    fn stream_path_never_becomes_drive_relative() {
        let s = |p: &str| stream_path(Path::new(p)).to_string_lossy().into_owned();
        assert_eq!(s("a"), r".\a:Zone.Identifier");
        assert_eq!(s(r"dir\f.exe"), r".\dir\f.exe:Zone.Identifier");
        assert_eq!(s(r"C:\dir\f.exe"), r"C:\dir\f.exe:Zone.Identifier");
        assert_eq!(s(r"\\?\C:\f"), r"\\?\C:\f:Zone.Identifier");
        assert_eq!(s(r".\a"), r".\a:Zone.Identifier");
        assert_eq!(s(r"..\a"), r"..\a:Zone.Identifier");
    }

    #[cfg(windows)]
    #[test]
    fn reads_real_stream() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("download.bin");
        std::fs::write(&path, b"data").unwrap();
        assert_eq!(read_motw(&path).unwrap(), None);
        let ads = format!("{}:{STREAM_NAME}", path.display());
        // Nothing to test when the temp directory is on a file system without streams.
        if std::fs::write(&ads, SAMPLE).is_ok() {
            let m = read_motw(&path).unwrap().unwrap();
            assert_eq!(m.zone, Some(3));
            let f = File::open(&path).unwrap();
            assert_eq!(read_motw_of(&f).unwrap(), Some(m));
        }
    }
}
