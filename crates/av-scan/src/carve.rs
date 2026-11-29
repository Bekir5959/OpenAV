// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Overlay carving candidates and trailing-padding detection (Phase 1.5 work package A,
//! decisions D-55, D-57 and D-58).
//!
//! Pure, bounded helpers over untrusted bytes. They never decide anything: the
//! [`engine`](crate::engine) uses them to turn the overlay of a PE into child objects and to
//! remove bloat padding before a PE is scanned.
//!
//! * [`next_candidate`] finds the next embedded object (PE, zip, 7z, RAR, gzip, tar, cab) by its
//!   magic bytes and validates a few header fields (CRCs for 7z and RAR) so that random
//!   compressed data and bare signatures do not produce a candidate.
//! * [`RegionCarver`] decides which candidates of a region are carved and how long each object
//!   is (D-58): every object is carved once, to its own end, and candidates inside bytes the
//!   carved object's own scan already covers are skipped. Sizes from attacker-controlled headers
//!   only bound the length of a child; they never move the search, which continues right after
//!   each candidate's magic.
//! * [`trailing_run`] (in memory) and [`trailing_run_reader`] (from a file, reading backwards in
//!   bounded chunks) measure the run of one repeated byte value at the end of an object.
//!
//! Parser of untrusted input: covered by the `overlay_carve` and `engine_carve` fuzz targets.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;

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
    /// Section raw data beyond what the loader maps (`SizeOfRawData` larger than the aligned
    /// `VirtualSize`), scanned like an overlay region (`<slack:0x…>`, D-58).
    Slack,
    /// Bytes of the certificate table that do not parse as `WIN_CERTIFICATE` entries holding a
    /// DER blob: a malformed table, or data after the DER blob inside an entry (`<cert:0x…>`,
    /// D-58).
    Certificate,
}

impl CarveKind {
    /// Short lower-case name; identical to the JSON (`serde`) name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overlay => "overlay",
            Self::Pe => "pe",
            Self::Zip => "zip",
            Self::SevenZip => "seven_zip",
            Self::Rar => "rar",
            Self::Gzip => "gzip",
            Self::Tar => "tar",
            Self::Cab => "cab",
            Self::Trimmed => "trimmed",
            Self::Slack => "slack",
            Self::Certificate => "certificate",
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

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_le_bytes(d.get(at..end)?.try_into().ok()?))
}

/// CRC-32 (IEEE), as used by 7z, RAR and gzip.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

/// 7z signature, major version 0 and a start header whose CRC matches (L-1: a bare signature
/// is not enough).
fn is_7z(d: &[u8]) -> bool {
    d.starts_with(b"7z\xbc\xaf\x27\x1c")
        && d.get(6) == Some(&0)
        && d.get(12..32)
            .zip(u32_at(d, 8))
            .is_some_and(|(header, crc)| crc32(header) == crc)
}

/// RAR 4 or RAR 5 signature followed by a first header with a valid CRC (L-1): RAR 5 a main
/// archive header (type 1) or an archive encryption header (type 4), RAR 4 a main header
/// (type `0x73`).
fn is_rar(d: &[u8]) -> bool {
    if d.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return rar5_block(d, RAR5_SIG_LEN).is_some_and(|b| matches!(b.kind, 1 | 4));
    }
    d.starts_with(b"Rar!\x1a\x07\x00")
        && rar4_block(d, RAR4_SIG_LEN).is_some_and(|b| b.kind == 0x73)
}

const RAR4_SIG_LEN: usize = 7;
const RAR5_SIG_LEN: usize = 8;

/// One CRC-checked RAR block header.
struct RarBlock {
    kind: u64,
    flags: u64,
    /// End of the header.
    header_end: usize,
    /// Size of the data area that follows the header.
    data: u64,
}

/// RAR 5 variable-length integer at `at`: (value, length).
fn rar_vint(d: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for i in 0..10usize {
        let byte = *d.get(at.checked_add(i)?)?;
        let shift = u32::try_from(i.checked_mul(7)?).ok()?;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((value, i.checked_add(1)?));
        }
    }
    None
}

/// RAR 5 block header at `at` (CRC32 over the size field and the header).
fn rar5_block(d: &[u8], at: usize) -> Option<RarBlock> {
    let crc = u32_at(d, at)?;
    let size_at = at.checked_add(4)?;
    let (size, size_len) = rar_vint(d, size_at)?;
    let start = size_at.checked_add(size_len)?;
    let header_end = start.checked_add(usize::try_from(size).ok()?)?;
    if crc32(d.get(size_at..header_end)?) != crc {
        return None;
    }
    let (kind, n) = rar_vint(d, start)?;
    let mut p = start.checked_add(n)?;
    let (flags, n) = rar_vint(d, p)?;
    p = p.checked_add(n)?;
    if flags & 0x0001 != 0 {
        p = p.checked_add(rar_vint(d, p)?.1)?;
    }
    let data = if flags & 0x0002 != 0 {
        rar_vint(d, p)?.0
    } else {
        0
    };
    Some(RarBlock {
        kind,
        flags,
        header_end,
        data,
    })
}

/// RAR 4 block header at `at` (low 16 bits of the CRC32 from the type byte to the header end).
fn rar4_block(d: &[u8], at: usize) -> Option<RarBlock> {
    let crc = u16_at(d, at)?;
    let kind = *d.get(at.checked_add(2)?)?;
    let flags = u16_at(d, at.checked_add(3)?)?;
    let size = u16_at(d, at.checked_add(5)?)?;
    if size < 7 {
        return None;
    }
    let header_end = at.checked_add(usize::from(size))?;
    let checked = d.get(at.checked_add(2)?..header_end)?;
    if crc32(checked) & 0xffff != u32::from(crc) {
        return None;
    }
    // File (0x74) and new sub-blocks (0x7a) always carry a data size; others when flag 0x8000.
    let data = if flags & 0x8000 != 0 || matches!(kind, 0x74 | 0x7a) {
        let low = u64::from(u32_at(d, at.checked_add(7)?)?);
        let high = if matches!(kind, 0x74 | 0x7a) && flags & 0x0100 != 0 {
            u64::from(u32_at(d, at.checked_add(32)?)?)
        } else {
            0
        };
        high.checked_shl(32)? | low
    } else {
        0
    };
    Some(RarBlock {
        kind: u64::from(kind),
        flags: u64::from(flags),
        header_end,
        data,
    })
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

// ---------------------------------------------------------------------------------------------
// Region planning: which embedded objects of a region are carved, and how long each one is
// (D-58, audit finding H-3).
// ---------------------------------------------------------------------------------------------

/// Largest number of end-of-central-directory records indexed per region.
const MAX_ZIP_ARCHIVES: usize = 1024;
/// Largest number of central-directory records indexed per region (all archives together).
const MAX_ZIP_RECORDS: usize = 1 << 17;
/// Largest number of gzip members followed when measuring a gzip stream.
const MAX_GZIP_MEMBERS: usize = 4096;
/// Largest number of RAR blocks followed when measuring a RAR archive.
const MAX_RAR_BLOCKS: usize = 1 << 16;
/// Number of [`CarveKind`] variants (size of the per-kind table).
const KINDS: usize = 11;

/// An embedded object chosen for carving: its kind and its byte range inside the region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planned {
    /// Kind (an embedded kind, never `Overlay`, `Slack`, `Certificate` or `Trimmed`).
    pub kind: CarveKind,
    /// Byte range inside the region (never empty).
    pub range: Range<usize>,
}

/// How the region object itself is scanned ([`RegionCarver::head`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Whether the region object's own container walk runs. `false` when the region starts
    /// with an archive that ends before the region does: walking the whole region as that
    /// archive would read the wrong central directory (zip) or fail on the data behind it
    /// (gzip), so the archive is carved as its own child ([`Head::child`]) instead. Hash and
    /// YARA still cover every byte of the region object.
    pub walk_container: bool,
    /// The archive at offset 0, when it is carved as its own child.
    pub child: Option<Planned>,
    /// The region starts with a PE image: the region object's own PE analysis carves what lies
    /// outside that image (recursively), so no further object of this region is carved here.
    pub done: bool,
}

/// Plans the carving of one region (an overlay, slack or certificate region of a PE).
///
/// Candidates come from [`next_candidate`]. A candidate is carved at most once and only when
/// it is not part of an object that is already carved:
///
/// * **zip** — the end-of-central-directory records of the region are indexed once; a local
///   header that a central directory references stands for its whole archive, which is
///   carved once from its first local header to the end of its EOCD record; every local
///   header the directory lists is then skipped. A local header no directory references is
///   carved up to the next indexed archive (or the region end), and further unreferenced
///   headers inside that span are skipped.
/// * **tar** — member headers are followed (checksum verified) to the end-of-archive blocks;
///   the archive is carved to that end.
/// * **gzip** — members are decoded (output discarded, at most `max_decode` bytes per member,
///   deadline checked) to find where the member chain ends.
/// * **7z** — start header (CRC verified): next-header offset + size. **RAR** — CRC-checked
///   block headers to the end-of-archive block. **cab** — `cbCabinet`. **PE** —
///   [`crate::pe::image_extent`].
///
/// Coverage: bytes that the carved object's own scan delivers — zip entries (local header plus
/// compressed data of every non-encrypted entry its directory lists), tar headers and the data
/// of the members the tar walker reads, and the whole image of an embedded PE (its own
/// analysis carves its slack and overlay) — are not searched again: a candidate starting
/// inside them is skipped. Inside a 7z, RAR, gzip or cab only candidates of the **same** kind
/// are skipped. When a length cannot be determined (truncated, corrupt, encrypted headers,
/// decode limit or deadline) the object runs to the region end, so data is never cut off;
/// header sizes never move the search position, which advances one byte past each candidate.
#[derive(Debug)]
pub struct RegionCarver<'a> {
    bytes: &'a [u8],
    base: usize,
    window: usize,
    max_decode: u64,
    pos: usize,
    started: bool,
    done: bool,
    covered: Coverage,
    until: [usize; KINDS],
    zip: Option<ZipIndex>,
    notes: Vec<String>,
}

impl<'a> RegionCarver<'a> {
    /// `bytes`: the region; `base`: its offset inside the parent object (zip offsets may be
    /// relative to the parent); `window`: candidates are searched in `bytes[..window]`;
    /// `max_decode`: decoded bytes per gzip member while measuring its length.
    #[must_use]
    pub fn new(bytes: &'a [u8], base: usize, window: usize, max_decode: u64) -> Self {
        Self {
            bytes,
            base,
            window,
            max_decode,
            pos: 0,
            started: false,
            done: false,
            covered: Coverage::default(),
            until: [0; KINDS],
            zip: None,
            notes: Vec::new(),
        }
    }

    /// Decides how the region object itself is scanned (see [`Head`]). Call once, before
    /// [`RegionCarver::next_object`].
    pub fn head(&mut self, budget: &Budget) -> Head {
        self.started = true;
        self.pos = 1;
        let whole = Head {
            walk_container: true,
            child: None,
            done: false,
        };
        let Some(kind) = candidate_at(self.bytes, 0) else {
            return whole;
        };
        if kind == CarveKind::Pe {
            self.done = true;
            return Head {
                done: true,
                ..whole
            };
        }
        let Some(planned) = self.plan(kind, 0, budget) else {
            return whole;
        };
        let spans_region = planned.range.start == 0 && planned.range.end >= self.bytes.len();
        if spans_region && walked_as(self.bytes, kind) {
            return whole;
        }
        Head {
            walk_container: false,
            child: Some(planned),
            done: false,
        }
    }

    /// The next embedded object to carve, in ascending candidate order; `None` when the window
    /// is exhausted.
    pub fn next_object(&mut self, budget: &Budget) -> Option<Planned> {
        if !self.started {
            let _ = self.head(budget);
        }
        if self.done {
            return None;
        }
        while let Some(found) = next_candidate(self.bytes, self.pos, self.window) {
            self.pos = found.offset.saturating_add(1);
            if let Some(planned) = self.plan(found.kind, found.offset, budget) {
                return Some(planned);
            }
        }
        self.done = true;
        None
    }

    /// Reasons why the planning itself was incomplete (index caps); the engine records them as
    /// `Partial` reasons.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    fn plan(&mut self, kind: CarveKind, at: usize, budget: &Budget) -> Option<Planned> {
        let len = self.bytes.len();
        if self.covered.contains(at) {
            return None;
        }
        let slot = kind_slot(kind);
        if kind != CarveKind::Zip && at < self.until.get(slot).copied().unwrap_or(0) {
            return None;
        }
        let rest = self.bytes.get(at..)?;
        let end = match kind {
            CarveKind::Pe => {
                return Some(match crate::pe::image_extent(rest) {
                    Some(extent) => {
                        let end = at.saturating_add(extent).min(len);
                        self.covered.add(at..end);
                        Planned {
                            kind,
                            range: at..end,
                        }
                    }
                    // Unparsable image: carved to the region end, but the search goes on inside
                    // it (a broken header must not swallow what follows).
                    None => Planned {
                        kind,
                        range: at..len,
                    },
                });
            }
            CarveKind::Zip => return self.plan_zip(at),
            CarveKind::Tar => {
                let (end, delivered) = tar_extent(self.bytes, at);
                for range in delivered {
                    self.covered.add(range);
                }
                end
            }
            CarveKind::Gzip => gzip_end(self.bytes, at, self.max_decode, budget),
            CarveKind::SevenZip => sevenz_end(rest).map_or(len, |n| at.saturating_add(n)),
            CarveKind::Rar => rar_end(rest).map_or(len, |n| at.saturating_add(n)),
            CarveKind::Cab => u32_at(rest, 8)
                .and_then(|n| usize::try_from(n).ok())
                .map_or(len, |n| at.saturating_add(n)),
            CarveKind::Overlay | CarveKind::Trimmed | CarveKind::Slack | CarveKind::Certificate => {
                return None;
            }
        };
        let end = end.clamp(at.saturating_add(1), len);
        if let Some(until) = self.until.get_mut(slot) {
            *until = (*until).max(end);
        }
        Some(Planned {
            kind,
            range: at..end,
        })
    }

    fn plan_zip(&mut self, at: usize) -> Option<Planned> {
        let len = self.bytes.len();
        if self.zip.is_none() {
            let index = ZipIndex::build(self.bytes, self.base);
            if let Some(note) = &index.note {
                self.notes.push(note.clone());
            }
            self.zip = Some(index);
        }
        let index = self.zip.as_mut()?;
        if let Some(&id) = index.refs.get(&at) {
            let archive = index.archives.get_mut(id)?;
            if archive.carved {
                return None;
            }
            archive.carved = true;
            for range in &archive.entries {
                self.covered.add(range.clone());
            }
            return Some(Planned {
                kind: CarveKind::Zip,
                range: archive.start..archive.end,
            });
        }
        // A local header that no central directory lists: carved up to the next indexed
        // archive, once per such span.
        let slot = kind_slot(CarveKind::Zip);
        if at < self.until.get(slot).copied().unwrap_or(0) {
            return None;
        }
        let end = index
            .archives
            .iter()
            .map(|a| a.start)
            .filter(|&start| start > at)
            .min()
            .unwrap_or(len);
        if let Some(until) = self.until.get_mut(slot) {
            *until = end;
        }
        Some(Planned {
            kind: CarveKind::Zip,
            range: at..end,
        })
    }
}

const fn kind_slot(kind: CarveKind) -> usize {
    match kind {
        CarveKind::Overlay => 0,
        CarveKind::Pe => 1,
        CarveKind::Zip => 2,
        CarveKind::SevenZip => 3,
        CarveKind::Rar => 4,
        CarveKind::Gzip => 5,
        CarveKind::Tar => 6,
        CarveKind::Cab => 7,
        CarveKind::Trimmed => 8,
        CarveKind::Slack => 9,
        CarveKind::Certificate => 10,
    }
}

/// Whether the region object's own type detection walks the archive of `kind` at offset 0
/// (cab is hashed and YARA-scanned only, like the region object itself).
fn walked_as(bytes: &[u8], kind: CarveKind) -> bool {
    use crate::filetype::FileType;
    let detected = crate::filetype::detect(bytes);
    match kind {
        CarveKind::Zip => matches!(
            detected,
            FileType::Zip | FileType::Ooxml | FileType::Jar | FileType::Apk | FileType::Msix
        ),
        CarveKind::SevenZip => detected == FileType::SevenZip,
        CarveKind::Rar => matches!(detected, FileType::Rar4 | FileType::Rar5),
        CarveKind::Gzip => detected == FileType::Gzip,
        CarveKind::Tar => detected == FileType::Tar,
        CarveKind::Cab => true,
        CarveKind::Pe
        | CarveKind::Overlay
        | CarveKind::Trimmed
        | CarveKind::Slack
        | CarveKind::Certificate => false,
    }
}

/// Disjoint, merged byte ranges.
#[derive(Debug, Default)]
struct Coverage {
    ranges: BTreeMap<usize, usize>,
}

impl Coverage {
    fn add(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        let (mut start, mut end) = (range.start, range.end);
        let touching: Vec<usize> = self
            .ranges
            .range(..=end)
            .rev()
            .take_while(|&(_, &e)| e >= start)
            .map(|(&s, _)| s)
            .collect();
        for s in touching {
            if let Some(e) = self.ranges.remove(&s) {
                start = start.min(s);
                end = end.max(e);
            }
        }
        self.ranges.insert(start, end);
    }

    fn contains(&self, at: usize) -> bool {
        self.ranges
            .range(..=at)
            .next_back()
            .is_some_and(|(_, &end)| at < end)
    }
}

/// One zip archive found through its end-of-central-directory record.
#[derive(Debug)]
struct ZipArchive {
    /// First local header (region offset).
    start: usize,
    /// End of the EOCD record (comment included, clamped to the region).
    end: usize,
    /// Local header + compressed data of every listed entry (header only when encrypted).
    entries: Vec<Range<usize>>,
    carved: bool,
}

/// The zip archives of a region, indexed by the local-header offsets their directories list.
#[derive(Debug, Default)]
struct ZipIndex {
    archives: Vec<ZipArchive>,
    refs: HashMap<usize, usize>,
    note: Option<String>,
}

/// A central-directory record: local-header offset (as stored), compressed size, encrypted.
struct CdRecord {
    local: u64,
    compressed: u64,
    encrypted: bool,
}

impl ZipIndex {
    fn build(bytes: &[u8], base: usize) -> Self {
        let mut index = Self::default();
        let mut budget = MAX_ZIP_RECORDS;
        let mut from = 0;
        while let Some(eocd) = find(bytes, from, b"PK\x05\x06") {
            from = eocd.saturating_add(1);
            if index.archives.len() >= MAX_ZIP_ARCHIVES {
                index.note = Some(format!(
                    "more than {MAX_ZIP_ARCHIVES} zip end-of-directory records; later archives \
                     are carved without their directory"
                ));
                break;
            }
            let Some(archive) = parse_eocd(bytes, base, eocd, &mut budget) else {
                continue;
            };
            let id = index.archives.len();
            for range in &archive.entries {
                index.refs.entry(range.start).or_insert(id);
            }
            index.archives.push(archive);
            if budget == 0 {
                index.note = Some(format!(
                    "more than {MAX_ZIP_RECORDS} zip directory records; later archives are \
                     carved without their directory"
                ));
                break;
            }
        }
        index
    }
}

/// Position of `needle` at or after `from`.
fn find(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let rest = haystack.get(from..)?;
    rest.windows(needle.len())
        .position(|w| w == needle)
        .and_then(|p| p.checked_add(from))
}

/// Parses the EOCD record at `eocd` (zip64 when its fields are saturated and the zip64 record
/// directly precedes the locator) and the central directory it points to.
fn parse_eocd(bytes: &[u8], base: usize, eocd: usize, budget: &mut usize) -> Option<ZipArchive> {
    let len = bytes.len();
    let comment = usize::from(u16_at(bytes, eocd.checked_add(20)?)?);
    let end = eocd.checked_add(22)?.checked_add(comment)?.min(len);
    let mut total = u64::from(u16_at(bytes, eocd.checked_add(10)?)?);
    let mut cd_size = u64::from(u32_at(bytes, eocd.checked_add(12)?)?);
    let mut cd_offset = u64::from(u32_at(bytes, eocd.checked_add(16)?)?);
    let mut directory_end = eocd;
    if total == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        let locator = eocd.checked_sub(20)?;
        let record = eocd.checked_sub(76)?;
        if bytes.get(locator..locator.checked_add(4)?) != Some(b"PK\x06\x07")
            || bytes.get(record..record.checked_add(4)?) != Some(b"PK\x06\x06")
        {
            return None;
        }
        total = u64_at(bytes, record.checked_add(32)?)?;
        cd_size = u64_at(bytes, record.checked_add(40)?)?;
        cd_offset = u64_at(bytes, record.checked_add(48)?)?;
        directory_end = record;
    }
    let cd_start = directory_end.checked_sub(usize::try_from(cd_size).ok()?)?;
    let records = read_directory(bytes, cd_start, directory_end, total, budget);
    let first = i128::from(records.iter().map(|r| r.local).min()?);
    // Offsets are relative to the archive start (usual) or to the parent object (`zip -A`).
    let archive_delta = i128::try_from(cd_start)
        .ok()?
        .checked_sub(i128::from(cd_offset))?;
    let parent_delta = i128::try_from(base).ok()?.checked_neg()?;
    let delta = [archive_delta, parent_delta]
        .into_iter()
        .find(|&d| local_header_at(bytes, first.saturating_add(d)).is_some())?;
    let mut entries = Vec::new();
    let mut start = usize::MAX;
    for record in &records {
        let Some(at) = local_header_at(bytes, i128::from(record.local).saturating_add(delta))
        else {
            continue;
        };
        let name = usize::from(u16_at(bytes, at.saturating_add(26)).unwrap_or(0));
        let extra = usize::from(u16_at(bytes, at.saturating_add(28)).unwrap_or(0));
        let header_end = at
            .saturating_add(30)
            .saturating_add(name)
            .saturating_add(extra);
        let data_end = if record.encrypted {
            header_end
        } else {
            header_end.saturating_add(usize::try_from(record.compressed).unwrap_or(usize::MAX))
        };
        entries.push(at..data_end.min(len));
        start = start.min(at);
    }
    (start < end).then_some(ZipArchive {
        start,
        end,
        entries,
        carved: false,
    })
}

/// Offset of a local file header at the signed position `at`, if one is there.
fn local_header_at(bytes: &[u8], at: i128) -> Option<usize> {
    let at = usize::try_from(at).ok()?;
    (bytes.get(at..at.checked_add(4)?) == Some(b"PK\x03\x04")).then_some(at)
}

/// Reads up to `total` central-directory records in `start..end`, charging `budget`.
fn read_directory(
    bytes: &[u8],
    start: usize,
    end: usize,
    total: u64,
    budget: &mut usize,
) -> Vec<CdRecord> {
    let mut records = Vec::new();
    let mut at = start;
    let mut count: u64 = 0;
    while count < total && *budget > 0 {
        let Some(next) = cd_record(bytes, at, end, &mut records) else {
            break;
        };
        at = next;
        count = count.saturating_add(1);
        *budget = budget.saturating_sub(1);
    }
    records
}

/// Parses one central-directory record at `at` (inside `..end`); returns the next offset.
fn cd_record(bytes: &[u8], at: usize, end: usize, out: &mut Vec<CdRecord>) -> Option<usize> {
    if at.checked_add(46)? > end || bytes.get(at..at.checked_add(4)?) != Some(b"PK\x01\x02") {
        return None;
    }
    let flags = u16_at(bytes, at.checked_add(8)?)?;
    let mut compressed = u64::from(u32_at(bytes, at.checked_add(20)?)?);
    let uncompressed = u32_at(bytes, at.checked_add(24)?)?;
    let name = usize::from(u16_at(bytes, at.checked_add(28)?)?);
    let extra = usize::from(u16_at(bytes, at.checked_add(30)?)?);
    let comment = usize::from(u16_at(bytes, at.checked_add(32)?)?);
    let mut local = u64::from(u32_at(bytes, at.checked_add(42)?)?);
    let extra_start = at.checked_add(46)?.checked_add(name)?;
    let extra_end = extra_start.checked_add(extra)?;
    if compressed == 0xffff_ffff || local == 0xffff_ffff {
        // Zip64 extended information (id 1): the saturated fields in a fixed order.
        let mut p = extra_start;
        while p.saturating_add(4) <= extra_end {
            let id = u16_at(bytes, p)?;
            let size = usize::from(u16_at(bytes, p.checked_add(2)?)?);
            let data = p.checked_add(4)?;
            if id == 1 {
                let mut q = data;
                if uncompressed == 0xffff_ffff {
                    q = q.checked_add(8)?;
                }
                if compressed == 0xffff_ffff {
                    compressed = u64_at(bytes, q)?;
                    q = q.checked_add(8)?;
                }
                if local == 0xffff_ffff {
                    local = u64_at(bytes, q)?;
                }
                break;
            }
            p = data.checked_add(size)?;
        }
    }
    out.push(CdRecord {
        local,
        compressed,
        encrypted: flags & 0x0001 != 0,
    });
    extra_end.checked_add(comment)
}

/// Tar members the walker reads as content (not directories, links, devices, FIFOs, or the
/// GNU long-name and pax extension headers the tar reader consumes itself).
const fn tar_delivers(type_flag: u8) -> bool {
    !matches!(
        type_flag,
        b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'L' | b'K' | b'x'
    )
}

/// Size field of a tar header: octal, or GNU base-256 when the high bit is set.
fn tar_size(header: &[u8]) -> Option<u64> {
    let field = header.get(124..136)?;
    let (&first, rest) = field.split_first()?;
    if first & 0x80 == 0 {
        // An empty field (all NUL/space) means size 0; the header checksum was verified.
        return Some(parse_octal(field).unwrap_or(0));
    }
    let mut value = u64::from(first & 0x7f);
    for &b in rest {
        value = value.checked_mul(256)?.checked_add(u64::from(b))?;
    }
    Some(value)
}

/// End of the tar archive starting at `at` (after its end-of-archive blocks, at the first
/// block that is not a valid header, or the region end) and the ranges the walker reads:
/// every header and the data of every member it delivers.
fn tar_extent(bytes: &[u8], at: usize) -> (usize, Vec<Range<usize>>) {
    let len = bytes.len();
    let mut delivered: Vec<Range<usize>> = Vec::new();
    let push = |range: Range<usize>, delivered: &mut Vec<Range<usize>>| match delivered.last_mut() {
        Some(last) if last.end == range.start => last.end = range.end,
        _ => delivered.push(range),
    };
    let mut pos = at;
    loop {
        let Some(block) = pos.checked_add(512).and_then(|end| bytes.get(pos..end)) else {
            return (len, delivered);
        };
        if block.iter().all(|&b| b == 0) {
            let second = pos
                .checked_add(1024)
                .and_then(|end| bytes.get(pos.saturating_add(512)..end))
                .is_some_and(|b| b.iter().all(|&x| x == 0));
            let end = pos.saturating_add(if second { 1024 } else { 512 });
            return (end, delivered);
        }
        if !is_tar(block) {
            return (pos, delivered);
        }
        let Some(size) = tar_size(block).and_then(|s| usize::try_from(s).ok()) else {
            return (len, delivered);
        };
        let data = pos.saturating_add(512);
        push(pos..data, &mut delivered);
        if tar_delivers(block.get(156).copied().unwrap_or(0)) && size > 0 {
            push(data..data.saturating_add(size).min(len), &mut delivered);
        }
        let Some(next) = size
            .checked_next_multiple_of(512)
            .and_then(|padded| data.checked_add(padded))
            .filter(|&next| next < len)
        else {
            return (len, delivered);
        };
        pos = next;
    }
}

/// End of the gzip member chain starting at `at`: each member is decoded (output discarded,
/// at most `max_decode` bytes) to find where it ends; the chain continues while another valid
/// gzip header follows. Corrupt data, the decode limit or the deadline give the region end.
fn gzip_end(bytes: &[u8], at: usize, max_decode: u64, budget: &Budget) -> usize {
    let len = bytes.len();
    let mut pos = at;
    let mut scratch = vec![0u8; 64 * 1024];
    for _ in 0..MAX_GZIP_MEMBERS {
        let Some(rest) = bytes.get(pos..) else {
            return len;
        };
        let mut decoder = flate2::bufread::GzDecoder::new(rest);
        let mut produced: u64 = 0;
        loop {
            if budget.check_deadline().is_err() {
                return len;
            }
            match decoder.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    produced = produced.saturating_add(n as u64);
                    if produced > max_decode {
                        return len;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return len,
            }
        }
        let consumed = rest.len().saturating_sub(decoder.into_inner().len());
        if consumed == 0 {
            return len;
        }
        pos = pos.saturating_add(consumed);
        if !bytes.get(pos..).is_some_and(is_gzip) {
            return pos;
        }
    }
    len
}

/// Length of a 7z archive: start header + next-header offset + next-header size.
fn sevenz_end(d: &[u8]) -> Option<usize> {
    let offset = u64_at(d, 12)?;
    let size = u64_at(d, 20)?;
    usize::try_from(offset.checked_add(size)?.checked_add(32)?).ok()
}

/// Length of a RAR archive up to the end of its end-of-archive block; `None` when the block
/// chain breaks first or the headers are encrypted.
fn rar_end(d: &[u8]) -> Option<usize> {
    let rar5 = d.starts_with(b"Rar!\x1a\x07\x01\x00");
    let mut at = if rar5 { RAR5_SIG_LEN } else { RAR4_SIG_LEN };
    for _ in 0..MAX_RAR_BLOCKS {
        let block = if rar5 {
            rar5_block(d, at)?
        } else {
            rar4_block(d, at)?
        };
        let (end_block, encrypted) = if rar5 {
            (block.kind == 5, block.kind == 4)
        } else {
            (
                block.kind == 0x7b,
                block.kind == 0x73 && block.flags & 0x0080 != 0,
            )
        };
        if end_block {
            return Some(block.header_end);
        }
        if encrypted {
            return None;
        }
        at = block
            .header_end
            .checked_add(usize::try_from(block.data).ok()?)?;
        if at >= d.len() {
            return None;
        }
    }
    None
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

    /// 7z signature + version + CRC-valid start header of an empty archive.
    fn sevenz_header() -> Vec<u8> {
        let mut h = b"7z\xbc\xaf\x27\x1c\x00\x04".to_vec();
        h.resize(32, 0);
        let crc = crc32(&h[12..32]);
        h[8..12].copy_from_slice(&crc.to_le_bytes());
        h
    }

    /// RAR 4 signature + CRC-valid main header.
    fn rar4_header() -> Vec<u8> {
        let mut h = b"Rar!\x1a\x07\x00".to_vec();
        h.extend_from_slice(&[0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]);
        let crc = crc32(&h[9..20]) & 0xffff;
        h[7..9].copy_from_slice(&(crc as u16).to_le_bytes());
        h
    }

    /// RAR 5 signature + CRC-valid main archive header (type 1).
    fn rar5_header() -> Vec<u8> {
        let mut h = b"Rar!\x1a\x07\x01\x00".to_vec();
        let block = [3u8, 1, 0, 0]; // size 3: type 1, flags 0, archive flags 0
        h.extend_from_slice(&crc32(&block).to_le_bytes());
        h.extend_from_slice(&block);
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
            (CarveKind::SevenZip, sevenz_header()),
            (CarveKind::Rar, rar4_header()),
            (CarveKind::Rar, rar5_header()),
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
        let mut seven_bad_crc = sevenz_header();
        seven_bad_crc[20] ^= 1;
        let mut rar4_bad_crc = rar4_header();
        rar4_bad_crc[12] ^= 1;
        let mut rar5_bad_crc = rar5_header();
        rar5_bad_crc[14] ^= 1;
        let bad: Vec<Vec<u8>> = vec![
            pe,
            far,
            zip_flags,
            zip_method,
            zip_name,
            tar,
            b"7z\xbc\xaf\x27\x1c\x01".to_vec(),
            b"Rar!\x1a\x07\x02".to_vec(),
            // Bare signatures without a CRC-valid first header (L-1).
            b"7z\xbc\xaf\x27\x1c\x00\x04".to_vec(),
            b"Rar!\x1a\x07\x00".to_vec(),
            b"Rar!\x1a\x07\x01\x00".to_vec(),
            seven_bad_crc,
            rar4_bad_crc,
            rar5_bad_crc,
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
        // `as_str` and the JSON name agree for every kind (L-5).
        for kind in [
            CarveKind::Overlay,
            CarveKind::Pe,
            CarveKind::Zip,
            CarveKind::SevenZip,
            CarveKind::Rar,
            CarveKind::Gzip,
            CarveKind::Tar,
            CarveKind::Cab,
            CarveKind::Trimmed,
            CarveKind::Slack,
            CarveKind::Certificate,
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{}\"", kind.as_str()), "{kind:?}");
        }
        assert_eq!(CarveKind::SevenZip.as_str(), "seven_zip");
        assert_eq!(CarveKind::Trimmed.as_str(), "trimmed");
        assert_eq!(CarveKind::Overlay.as_str(), "overlay");
    }

    #[test]
    fn coverage_merges_and_answers_containment() {
        let mut c = Coverage::default();
        c.add(10..20);
        c.add(30..40);
        c.add(15..32);
        c.add(50..50);
        assert!(!c.contains(9));
        assert!(c.contains(10) && c.contains(25) && c.contains(39));
        assert!(!c.contains(40) && !c.contains(50));
        assert_eq!(c.ranges.len(), 1);
        c.add(40..45);
        assert!(c.contains(44));
        assert_eq!(c.ranges.len(), 1);
    }

    fn budget_ok() -> Budget {
        Budget::new(ScanLimits::default())
    }

    fn plan_all(bytes: &[u8]) -> (Head, Vec<Planned>) {
        let budget = budget_ok();
        let mut plan = RegionCarver::new(bytes, 0, bytes.len(), 1 << 20);
        let head = plan.head(&budget);
        let mut out = Vec::new();
        while let Some(p) = plan.next_object(&budget) {
            out.push(p);
        }
        (head, out)
    }

    #[test]
    fn region_plan_without_candidates_and_with_a_pe_head() {
        let (head, objects) = plan_all(b"just some text, no embedded objects here");
        assert!(head.walk_container && head.child.is_none() && !head.done);
        assert!(objects.is_empty());

        // A PE at offset 0 carves its own overlay: nothing else is planned.
        let mut data = pe_header();
        data.extend_from_slice(&zip_header());
        let (head, objects) = plan_all(&data);
        assert!(head.done);
        assert!(objects.is_empty());
    }

    #[test]
    fn gzip_member_chain_end_is_found() {
        use std::io::Write;
        let gz = |data: &[u8]| {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let mut data = gz(b"first member");
        data.extend(gz(b"second member"));
        let chain = data.len();
        data.extend_from_slice(b"junk after the chain");
        assert_eq!(gzip_end(&data, 0, 1 << 20, &budget_ok()), chain);
        // Decode limit: unknown end, the region end is used.
        assert_eq!(gzip_end(&data, 0, 4, &budget_ok()), data.len());
        // Corrupt stream: region end.
        let mut bad = gz(b"payload payload payload");
        bad[12] ^= 0xff;
        assert_eq!(gzip_end(&bad, 0, 1 << 20, &budget_ok()), bad.len());
    }

    #[test]
    fn rar_and_sevenz_ends() {
        let mut rar = rar5_header();
        let end = [3u8, 5, 0, 0]; // end-of-archive block
        rar.extend_from_slice(&crc32(&end).to_le_bytes());
        rar.extend_from_slice(&end);
        let archive = rar.len();
        rar.extend_from_slice(b"trailing");
        assert_eq!(rar_end(&rar), Some(archive));
        // Unterminated: unknown.
        assert_eq!(rar_end(&rar5_header()), None);
        let mut rar4 = rar4_header();
        let mut end4 = vec![0u8, 0, 0x7b, 0, 0, 7, 0];
        let crc = crc32(&end4[2..7]) & 0xffff;
        end4[..2].copy_from_slice(&(crc as u16).to_le_bytes());
        rar4.extend_from_slice(&end4);
        assert_eq!(rar_end(&rar4), Some(rar4.len()));

        let mut seven = sevenz_header();
        seven[12..20].copy_from_slice(&100u64.to_le_bytes());
        seven[20..28].copy_from_slice(&20u64.to_le_bytes());
        assert_eq!(sevenz_end(&seven), Some(152));
        seven[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(sevenz_end(&seven), None);
    }

    #[test]
    fn tar_size_forms() {
        let mut h = tar_header();
        assert_eq!(tar_size(&h), Some(0));
        h[124..136].copy_from_slice(b"00000001750\0");
        assert_eq!(tar_size(&h), Some(1000));
        h[124..136].copy_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00]);
        assert_eq!(tar_size(&h), Some(256));
        h[124..136].copy_from_slice(&[0; 12]);
        assert_eq!(tar_size(&h), Some(0));
    }

    #[test]
    fn der_shaped_headers_do_not_confuse_the_zip_index() {
        // EOCD records without a directory, truncated records and an EOCD at the very start
        // never panic and index nothing.
        for data in [
            b"PK\x05\x06".to_vec(),
            [b"PK\x05\x06".as_slice(), &[0xff; 18]].concat(),
            [&[0u8; 100][..], b"PK\x05\x06", &[0u8; 18]].concat(),
        ] {
            let index = ZipIndex::build(&data, 0);
            assert!(index.archives.is_empty());
        }
    }
}
