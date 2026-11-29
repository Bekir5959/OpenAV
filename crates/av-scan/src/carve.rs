//! Overlay carving candidates and trailing-padding detection (Phase 1.5 work package A,
//! decisions D-55 and D-57).
//!
//! Pure, bounded helpers over untrusted bytes. They never decide anything: the
//! [`engine`](crate::engine) uses them to turn the overlay of a PE into child objects and to
//! remove bloat padding before a PE is scanned.
//!
//! * [`next_candidate`] finds the next embedded object (PE, zip, 7z, RAR, gzip, tar, cab) by its
//!   magic bytes and validates a few header fields so that random compressed data rarely produces
//!   a candidate. Sizes from attacker-controlled headers are never used to skip data: the search
//!   continues right after each candidate's magic.
//! * [`trailing_run`] (in memory) and [`trailing_run_reader`] (from a file, reading backwards in
//!   bounded chunks) measure the run of one repeated byte value at the end of an object.
//!
//! Parser of untrusted input: covered by the `overlay_carve` fuzz target.

use std::io::{self, Read, Seek, SeekFrom};

use av_core::Budget;
use serde::{Deserialize, Serialize};

const MIB: u64 = 1024 * 1024;

/// A PE whose content ends in **more than** this many bytes of one repeated value is rescanned
/// without the padding (D-57).
pub const DEFAULT_MIN_PADDING: u64 = 8 * MIB;
/// Carved child objects (overlays and embedded objects) per top-level file (D-55).
pub const DEFAULT_MAX_OBJECTS: u32 = 64;
/// Bytes rescanned as carved child objects per top-level file (D-55).
pub const DEFAULT_MAX_BYTES: u64 = 1024 * MIB;
/// Leading bytes of each overlay region that are searched for embedded objects (D-55).
pub const DEFAULT_SEARCH_WINDOW: u64 = 128 * MIB;
/// Longest trailing run verified when a file is read backwards from disk (D-57).
pub const DEFAULT_MAX_PADDING_SCAN: u64 = 4 * 1024 * MIB;

/// Largest chunk read or compared at once while measuring a trailing run.
const MAX_CHUNK: usize = 1024 * 1024;
/// First chunk size: an ordinary file ends after a few non-repeating bytes, so the common case
/// costs almost nothing; the chunk doubles up to [`MAX_CHUNK`] while the run continues.
const FIRST_CHUNK: usize = 64;

/// Largest `e_lfanew` accepted for an embedded PE candidate.
const MAX_LFANEW: usize = 0x1_0000;

/// Limits of overlay carving and padding removal (part of the engine configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarveLimits {
    /// Carved child objects (overlays + embedded objects) per top-level file.
    pub max_objects: u32,
    /// Total bytes rescanned as carved child objects per top-level file.
    pub max_bytes: u64,
    /// Leading bytes of each overlay region searched for embedded objects.
    pub search_window: u64,
    /// A trailing run of one byte value longer than this is removed before the scan.
    pub min_padding: u64,
    /// Longest trailing run verified when reading a file backwards from disk.
    pub max_padding_scan: u64,
}

impl Default for CarveLimits {
    fn default() -> Self {
        Self {
            max_objects: DEFAULT_MAX_OBJECTS,
            max_bytes: DEFAULT_MAX_BYTES,
            search_window: DEFAULT_SEARCH_WINDOW,
            min_padding: DEFAULT_MIN_PADDING,
            max_padding_scan: DEFAULT_MAX_PADDING_SCAN,
        }
    }
}

/// What a carved child object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarveKind {
    /// A whole overlay region (data after the image, certificate table excluded).
    Overlay,
    /// An embedded PE (`MZ` + `PE\0\0` at `e_lfanew`), carved to the end of its image.
    Pe,
    /// An embedded zip (local file header).
    Zip,
    /// An embedded 7z archive.
    SevenZip,
    /// An embedded RAR 4 or RAR 5 archive.
    Rar,
    /// An embedded gzip stream.
    Gzip,
    /// An embedded POSIX/GNU tar archive (header checksum verified).
    Tar,
    /// An embedded Microsoft Cabinet (hashed and YARA-scanned; the engine does not unpack cab).
    Cab,
    /// The object without its trailing padding (`<trimmed>`).
    Trimmed,
}

impl CarveKind {
    /// Short lower-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overlay => "overlay",
            Self::Pe => "pe",
            Self::Zip => "zip",
            Self::SevenZip => "7z",
            Self::Rar => "rar",
            Self::Gzip => "gzip",
            Self::Tar => "tar",
            Self::Cab => "cab",
            Self::Trimmed => "trimmed",
        }
    }
}

/// Where a carved child came from: its kind and its byte range inside the parent object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Carved {
    /// What was carved.
    pub kind: CarveKind,
    /// Offset of the child inside its parent object.
    pub offset: u64,
    /// Length of the child in bytes.
    pub length: u64,
}

/// A trailing padding run that was removed before the object's content was scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaddingTrim {
    /// The repeated byte value.
    pub byte: u8,
    /// Length of the removed run in bytes.
    pub length: u64,
    /// Size of the content without the padding.
    pub content_size: u64,
}

/// An embedded object found by [`next_candidate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Kind (never [`CarveKind::Overlay`] or [`CarveKind::Trimmed`]).
    pub kind: CarveKind,
    /// Offset of the object's first byte in the searched slice.
    pub offset: usize,
}

/// Finds the first embedded object that starts at an offset in `from..end` (`end` is clamped to
/// `data.len()`). Header validation may read past `end` (up to the end of `data`), so an object
/// that starts inside the window is recognised even if its header crosses the window border.
///
/// Recognised (in this order at one offset): PE (`MZ`, `4 <= e_lfanew <= 0x10000`, `PE\0\0`),
/// cab (`MSCF\0\0\0\0`, version 1.3), zip (`PK\3\4` with a plausible version, no reserved flag
/// bits, a known method and a 1–4096 byte name), 7z (signature + major version 0), RAR 4/5
/// (full signature), gzip (`1f 8b 08`, no reserved flags, valid XFL/OS bytes), tar (`ustar`
/// magic at +257 and a matching header checksum). Linear in `end - from`; never panics.
#[must_use]
pub fn next_candidate(data: &[u8], from: usize, end: usize) -> Option<Candidate> {
    let end = end.min(data.len());
    (from..end).find_map(|offset| candidate_at(data, offset).map(|kind| Candidate { kind, offset }))
}

/// The kind of embedded object starting at `offset`, if any.
fn candidate_at(data: &[u8], offset: usize) -> Option<CarveKind> {
    let rest = data.get(offset..)?;
    let first = *rest.first()?;
    let kind = match first {
        b'M' if is_pe(rest) => Some(CarveKind::Pe),
        b'M' if is_cab(rest) => Some(CarveKind::Cab),
        b'P' if is_zip(rest) => Some(CarveKind::Zip),
        b'7' if is_7z(rest) => Some(CarveKind::SevenZip),
        b'R' if is_rar(rest) => Some(CarveKind::Rar),
        0x1f if is_gzip(rest) => Some(CarveKind::Gzip),
        _ => None,
    };
    kind.or_else(|| is_tar(rest).then_some(CarveKind::Tar))
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(d.get(at..end)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(d.get(at..end)?.try_into().ok()?))
}

fn is_pe(d: &[u8]) -> bool {
    if !d.starts_with(b"MZ") {
        return false;
    }
    let Some(lfanew) = u32_at(d, 0x3c).and_then(|v| usize::try_from(v).ok()) else {
        return false;
    };
    (4..=MAX_LFANEW).contains(&lfanew)
        && lfanew
            .checked_add(4)
            .and_then(|end| d.get(lfanew..end))
            .is_some_and(|sig| sig == b"PE\0\0")
}

fn is_cab(d: &[u8]) -> bool {
    d.starts_with(b"MSCF\0\0\0\0")
        && u32_at(d, 8).is_some_and(|size| size >= 36)
        && d.get(24..26) == Some(&[3, 1])
}

/// Compression methods seen in practice (stored, shrink, implode, deflate, deflate64, bzip2,
/// LZMA, zstd, MP3, xz, PPMd, AES).
const ZIP_METHODS: [u16; 12] = [0, 1, 6, 8, 9, 12, 14, 93, 94, 95, 98, 99];
/// Reserved general-purpose flag bits (7–10, 12, 14, 15).
const ZIP_RESERVED_FLAGS: u16 = 0xd780;

fn is_zip(d: &[u8]) -> bool {
    d.starts_with(b"PK\x03\x04")
        && u16_at(d, 4).is_some_and(|version| version <= 63)
        && u16_at(d, 6).is_some_and(|flags| flags & ZIP_RESERVED_FLAGS == 0)
        && u16_at(d, 8).is_some_and(|m| ZIP_METHODS.contains(&m))
        && u16_at(d, 26).is_some_and(|name| (1..=4096).contains(&name))
}

fn is_7z(d: &[u8]) -> bool {
    d.starts_with(b"7z\xbc\xaf\x27\x1c") && d.get(6) == Some(&0)
}

fn is_rar(d: &[u8]) -> bool {
    d.starts_with(b"Rar!\x1a\x07\x00") || d.starts_with(b"Rar!\x1a\x07\x01\x00")
}

fn is_gzip(d: &[u8]) -> bool {
    d.starts_with(b"\x1f\x8b\x08")
        && d.get(3).is_some_and(|flags| flags & 0xe0 == 0)
        && d.get(8).is_some_and(|xfl| matches!(xfl, 0 | 2 | 4))
        && d.get(9).is_some_and(|os| *os <= 13 || *os == 255)
}

fn is_tar(d: &[u8]) -> bool {
    let Some(header) = d.get(..512) else {
        return false;
    };
    let magic = header.get(257..265);
    let posix = magic == Some(b"ustar\x0000");
    let gnu = magic == Some(b"ustar  \0");
    if !(posix || gnu) {
        return false;
    }
    let Some(stored) = header.get(148..156).and_then(parse_octal) else {
        return false;
    };
    // The checksum is the sum of all header bytes with the checksum field read as spaces.
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            }
        })
        .sum();
    sum == stored
}

/// Octal number with optional leading spaces and a NUL/space terminator.
fn parse_octal(field: &[u8]) -> Option<u64> {
    let digits = field
        .iter()
        .skip_while(|&&b| b == b' ')
        .take_while(|&&b| (b'0'..=b'7').contains(&b));
    let mut value: u64 = 0;
    let mut any = false;
    for &b in digits {
        value = value
            .checked_mul(8)?
            .checked_add(u64::from(b.checked_sub(b'0')?))?;
        any = true;
    }
    any.then_some(value)
}

/// A run of one repeated byte value at the end of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrailingRun {
    /// The repeated value.
    pub byte: u8,
    /// Run length in bytes (at least 1).
    pub len: u64,
}

/// Is every byte of `chunk` equal to `value`? Compares the chunk with itself shifted by one
/// byte (a `memcmp`), so it is fast without an optimised build and needs no fill buffer.
/// An empty chunk is uniform.
#[must_use]
pub fn is_uniform(chunk: &[u8], value: u8) -> bool {
    match chunk.split_first() {
        None => true,
        Some((&first, rest)) => first == value && chunk.get(..rest.len()) == Some(rest),
    }
}

/// Length of the run of identical bytes at the end of `data` (`None` for empty input).
/// Works backwards in growing chunks; the cost is proportional to the run length.
#[must_use]
pub fn trailing_run(data: &[u8]) -> Option<TrailingRun> {
    let byte = *data.last()?;
    let mut start = data.len();
    let mut chunk = FIRST_CHUNK;
    while start > 0 {
        let from = start.saturating_sub(chunk);
        let part = data.get(from..start).unwrap_or_default();
        if is_uniform(part, byte) {
            start = from;
            chunk = chunk.saturating_mul(2).min(MAX_CHUNK);
            continue;
        }
        let differs = part.iter().rposition(|&b| b != byte).unwrap_or(0);
        start = from.saturating_add(differs).saturating_add(1);
        break;
    }
    let len = data.len().saturating_sub(start) as u64;
    Some(TrailingRun { byte, len })
}

/// Result of [`trailing_run_reader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunScan {
    /// The run found (`None` for an empty file). A lower bound when `stopped` is set.
    pub run: Option<TrailingRun>,
    /// Why the backward scan stopped before the run ended (scan cap or deadline).
    pub stopped: Option<String>,
}

/// Measures the trailing run of a file of `len` bytes by reading it **backwards** in bounded
/// chunks (64 bytes, doubling to 1 MiB), so a huge padded file is never held in memory. Stops
/// early, with [`RunScan::stopped`] set, once `max_scan` bytes of run have been verified or the
/// budget's deadline has passed.
///
/// # Errors
/// I/O errors of `reader` (including a file that shrank below `len` while it was read).
pub fn trailing_run_reader<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    max_scan: u64,
    budget: &Budget,
) -> io::Result<RunScan> {
    if len == 0 {
        return Ok(RunScan {
            run: None,
            stopped: None,
        });
    }
    let mut buf = vec![0u8; FIRST_CHUNK];
    let mut byte = None;
    let mut run: u64 = 0;
    let mut pos = len;
    let mut chunk = FIRST_CHUNK;
    let mut stopped = None;
    while pos > 0 {
        if let Err(hit) = budget.check_deadline() {
            stopped = Some(format!("{hit} exceeded"));
            break;
        }
        if run >= max_scan {
            stopped = Some(format!(
                "longer than the {max_scan}-byte padding scan limit"
            ));
            break;
        }
        let n = usize::try_from(pos).unwrap_or(usize::MAX).min(chunk);
        let from = pos.saturating_sub(n as u64);
        buf.resize(n, 0);
        let part = buf.get_mut(..n).unwrap_or_default();
        reader.seek(SeekFrom::Start(from))?;
        reader.read_exact(part)?;
        let value = *byte.get_or_insert(part.last().copied().unwrap_or_default());
        if is_uniform(part, value) {
            run = run.saturating_add(n as u64);
            pos = from;
            chunk = chunk.saturating_mul(2).min(MAX_CHUNK);
            continue;
        }
        let differs = part.iter().rposition(|&b| b != value).unwrap_or(0);
        run = run.saturating_add(n.saturating_sub(differs).saturating_sub(1) as u64);
        break;
    }
    Ok(RunScan {
        run: byte.map(|byte| TrailingRun { byte, len: run }),
        stopped,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use av_core::ScanLimits;

    use super::*;

    fn naive_run(data: &[u8]) -> Option<TrailingRun> {
        let byte = *data.last()?;
        let len = data.iter().rev().take_while(|&&b| b == byte).count() as u64;
        Some(TrailingRun { byte, len })
    }

    fn budget() -> Budget {
        Budget::new(ScanLimits::default())
    }

    fn reader_run(data: &[u8], max_scan: u64) -> RunScan {
        trailing_run_reader(
            &mut Cursor::new(data),
            data.len() as u64,
            max_scan,
            &budget(),
        )
        .unwrap()
    }

    #[test]
    fn trailing_run_matches_naive_count() {
        let mut cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![7],
            vec![1, 2, 3],
            vec![0; 63],
            vec![0; 64],
            vec![0; 65],
            vec![0; 5000],
        ];
        for run in [
            1usize,
            63,
            64,
            65,
            127,
            128,
            129,
            4095,
            70_000,
            MAX_CHUNK + 3,
        ] {
            let mut v = b"MZ header".to_vec();
            v.extend(std::iter::repeat_n(0xAAu8, run));
            cases.push(v.clone());
            // A different byte just before the run.
            v.insert(9, 0x55);
            cases.push(v);
        }
        for data in &cases {
            assert_eq!(trailing_run(data), naive_run(data), "len {}", data.len());
            let scan = reader_run(data, u64::MAX);
            assert_eq!(scan.run, naive_run(data), "reader, len {}", data.len());
            assert_eq!(scan.stopped, None);
        }
    }

    #[test]
    fn mixed_padding_has_a_short_run() {
        let mut data = b"MZ".to_vec();
        data.extend(std::iter::repeat_n(0u8, 3 * MAX_CHUNK));
        data.extend(std::iter::repeat_n(0xFFu8, 1000));
        assert_eq!(
            trailing_run(&data),
            Some(TrailingRun {
                byte: 0xFF,
                len: 1000
            })
        );
    }

    #[test]
    fn reader_stops_at_the_scan_cap_and_the_deadline() {
        let data = vec![0u8; 3 * MAX_CHUNK];
        let scan = reader_run(&data, MAX_CHUNK as u64);
        assert!(
            scan.stopped
                .as_deref()
                .unwrap()
                .contains("padding scan limit")
        );
        assert!(scan.run.unwrap().len >= MAX_CHUNK as u64);

        let expired = Budget::new(ScanLimits {
            max_duration: Duration::ZERO,
            ..ScanLimits::default()
        });
        std::thread::sleep(Duration::from_millis(2));
        let scan = trailing_run_reader(
            &mut Cursor::new(&data),
            data.len() as u64,
            u64::MAX,
            &expired,
        )
        .unwrap();
        assert!(scan.stopped.as_deref().unwrap().contains("time limit"));
    }

    #[test]
    fn reader_reports_a_shrunk_file() {
        let data = vec![0u8; 100];
        let err = trailing_run_reader(&mut Cursor::new(&data), 200, u64::MAX, &budget());
        assert!(err.is_err());
    }

    fn zip_header() -> Vec<u8> {
        let mut h = b"PK\x03\x04".to_vec();
        h.extend_from_slice(&20u16.to_le_bytes()); // version
        h.extend_from_slice(&0u16.to_le_bytes()); // flags
        h.extend_from_slice(&8u16.to_le_bytes()); // method
        h.extend_from_slice(&[0; 16]); // time, date, crc, sizes
        h.extend_from_slice(&5u16.to_le_bytes()); // name length
        h.extend_from_slice(&0u16.to_le_bytes()); // extra length
        h.extend_from_slice(b"a.txt");
        h
    }

    fn pe_header() -> Vec<u8> {
        let mut h = vec![0u8; 0x48];
        h[..2].copy_from_slice(b"MZ");
        h[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        h[0x40..0x44].copy_from_slice(b"PE\0\0");
        h
    }

    fn tar_header() -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..5].copy_from_slice(b"a.txt");
        h[124..135].copy_from_slice(b"00000000000");
        h[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u32::from(b)
                }
            })
            .sum();
        let field = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(field.as_bytes());
        h
    }

    fn found(data: &[u8]) -> Vec<(CarveKind, usize)> {
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(c) = next_candidate(data, pos, data.len()) {
            out.push((c.kind, c.offset));
            pos = c.offset + 1;
        }
        out
    }

    #[test]
    fn every_kind_is_found_at_its_offset() {
        let mut cab = b"MSCF\0\0\0\0".to_vec();
        cab.extend_from_slice(&100u32.to_le_bytes());
        cab.resize(24, 0);
        cab.extend_from_slice(&[3, 1]);
        let objects: Vec<(CarveKind, Vec<u8>)> = vec![
            (CarveKind::Pe, pe_header()),
            (CarveKind::Cab, cab),
            (CarveKind::Zip, zip_header()),
            (CarveKind::SevenZip, b"7z\xbc\xaf\x27\x1c\x00\x04".to_vec()),
            (CarveKind::Rar, b"Rar!\x1a\x07\x00".to_vec()),
            (CarveKind::Rar, b"Rar!\x1a\x07\x01\x00".to_vec()),
            (
                CarveKind::Gzip,
                b"\x1f\x8b\x08\x08\0\0\0\0\x00\x03".to_vec(),
            ),
            (CarveKind::Tar, tar_header()),
        ];
        for (kind, bytes) in objects {
            let mut data = vec![b'.'; 100];
            data.extend_from_slice(&bytes);
            data.extend_from_slice(&[b'.'; 16]);
            assert_eq!(found(&data), vec![(kind, 100)], "{kind:?}");
        }
    }

    #[test]
    fn corrupted_headers_are_not_candidates() {
        let mut pe = pe_header();
        pe[0x40..0x44].copy_from_slice(b"PE\0\x01");
        let mut far = pe_header();
        far[0x3c..0x40].copy_from_slice(&0x2_0000u32.to_le_bytes());
        let mut zip_flags = zip_header();
        zip_flags[6..8].copy_from_slice(&0x8000u16.to_le_bytes());
        let mut zip_method = zip_header();
        zip_method[8..10].copy_from_slice(&77u16.to_le_bytes());
        let mut zip_name = zip_header();
        zip_name[26..28].copy_from_slice(&0u16.to_le_bytes());
        let mut tar = tar_header();
        tar[0] = b'b'; // checksum no longer matches
        let bad: Vec<Vec<u8>> = vec![
            pe,
            far,
            zip_flags,
            zip_method,
            zip_name,
            tar,
            b"7z\xbc\xaf\x27\x1c\x01".to_vec(),
            b"Rar!\x1a\x07\x02".to_vec(),
            b"\x1f\x8b\x08\xe0\0\0\0\0\x00\x03".to_vec(),
            b"\x1f\x8b\x08\x00\0\0\0\0\x07\x03".to_vec(),
            b"MSCF\0\0\0\0\x10\0\0\0".to_vec(),
        ];
        for bytes in bad {
            let mut data = vec![b'.'; 10];
            data.extend_from_slice(&bytes);
            data.extend_from_slice(&[b'.'; 600]);
            assert_eq!(found(&data), vec![], "{bytes:02x?}");
        }
    }

    #[test]
    fn search_window_and_bounds() {
        let mut data = vec![b'.'; 50];
        data.extend_from_slice(&zip_header());
        assert_eq!(
            next_candidate(&data, 0, 50),
            None,
            "starts outside the window"
        );
        assert_eq!(
            next_candidate(&data, 0, 51).map(|c| c.offset),
            Some(50),
            "header may cross the window border"
        );
        assert_eq!(next_candidate(&data, 51, usize::MAX), None);
        assert_eq!(next_candidate(&data, usize::MAX, usize::MAX), None);
        assert_eq!(next_candidate(&[], 0, 10), None);
        // A truncated header at the very end is not a candidate.
        assert_eq!(next_candidate(b"..PK\x03\x04\x14", 0, 10), None);
    }

    #[test]
    fn parse_octal_forms() {
        assert_eq!(parse_octal(b"0001234\0"), Some(0o1234));
        assert_eq!(parse_octal(b"  777 \0"), Some(0o777));
        assert_eq!(parse_octal(b"\0\0\0"), None);
        assert_eq!(parse_octal(b"77777777777777777777777777"), None);
    }

    #[test]
    fn kind_names() {
        assert_eq!(CarveKind::SevenZip.as_str(), "7z");
        assert_eq!(CarveKind::Trimmed.as_str(), "trimmed");
        assert_eq!(CarveKind::Overlay.as_str(), "overlay");
    }
}
