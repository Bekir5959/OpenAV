// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded byte-slice parsers for the NTFS structures the undelete scan needs (D-150): the boot
//! sector, FILE records with their update-sequence fixup, attribute headers, `$FILE_NAME`,
//! `$ATTRIBUTE_LIST` entries and data runs.
//!
//! Everything here is pure and treats its input as hostile: every offset and length is checked,
//! arithmetic is checked, and the number of attributes, list entries and data runs is capped.
//! Fuzz target `ntfs_mft`. Structure layouts follow the public NTFS documentation (the Linux-NTFS
//! project's on-disk format description and Microsoft's `FILE_RECORD_SEGMENT_HEADER`
//! documentation); no code was copied.

use std::fmt;

/// Bytes covered by one update-sequence entry (fixed by NTFS, independent of the sector size).
pub const FIXUP_STRIDE: usize = 512;
/// Largest FILE record accepted (real volumes use 1 KiB or 4 KiB).
pub const MAX_RECORD_SIZE: u32 = 64 * 1024;
/// Largest cluster accepted (NTFS allows up to 2 MiB).
pub const MAX_CLUSTER_SIZE: u64 = 2 * 1024 * 1024;
/// Attributes parsed per record.
pub const MAX_ATTRIBUTES: usize = 256;
/// Data runs decoded per attribute.
pub const MAX_RUNS: usize = 65_536;
/// `$ATTRIBUTE_LIST` entries parsed.
pub const MAX_LIST_ENTRIES: usize = 4_096;

/// `$STANDARD_INFORMATION`.
pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
/// `$ATTRIBUTE_LIST`.
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
/// `$FILE_NAME`.
pub const ATTR_FILE_NAME: u32 = 0x30;
/// `$DATA`.
pub const ATTR_DATA: u32 = 0x80;
/// End-of-attributes marker.
pub const ATTR_END: u32 = 0xFFFF_FFFF;

/// Record flag: the record is in use (cleared when the file is deleted).
pub const RECORD_IN_USE: u16 = 0x0001;
/// Record flag: the record describes a directory.
pub const RECORD_DIRECTORY: u16 = 0x0002;

/// Attribute flag: compressed.
pub const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
/// Attribute flag: encrypted (EFS).
pub const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
/// Attribute flag: sparse.
pub const ATTR_FLAG_SPARSE: u16 = 0x8000;

/// `$FILE_NAME` namespace: DOS 8.3 only (a second name of the same file).
pub const NAMESPACE_DOS: u8 = 2;

/// Why an NTFS structure was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtfsError {
    /// The boot sector is not an NTFS boot sector or has impossible geometry.
    BootSector(&'static str),
    /// A FILE record is malformed (bad signature, fixup, header or attribute bounds).
    Record(&'static str),
    /// A data-run list is malformed.
    Runs(&'static str),
    /// A `$FILE_NAME` or `$ATTRIBUTE_LIST` value is malformed.
    Value(&'static str),
}

impl fmt::Display for NtfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BootSector(m) => write!(f, "NTFS boot sector: {m}"),
            Self::Record(m) => write!(f, "MFT record: {m}"),
            Self::Runs(m) => write!(f, "data runs: {m}"),
            Self::Value(m) => write!(f, "attribute value: {m}"),
        }
    }
}

impl std::error::Error for NtfsError {}

pub(crate) fn le_u16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

pub(crate) fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

pub(crate) fn le_u64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

/// Geometry from the NTFS boot sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootSector {
    /// Bytes per sector (256 ..= 4096, a power of two).
    pub bytes_per_sector: u32,
    /// Bytes per cluster (a power of two, ≤ [`MAX_CLUSTER_SIZE`]).
    pub cluster_size: u64,
    /// Sectors in the volume.
    pub total_sectors: u64,
    /// First cluster of `$MFT`.
    pub mft_lcn: u64,
    /// First cluster of `$MFTMirr`.
    pub mft_mirror_lcn: u64,
    /// Bytes per FILE record (512 ..= [`MAX_RECORD_SIZE`], a power of two).
    pub record_size: u32,
    /// Volume serial number (offset 0x48; Windows reports it in `FILE_ID_INFO`, its low 32 bits
    /// in `BY_HANDLE_FILE_INFORMATION`).
    pub volume_serial: u64,
}

impl BootSector {
    /// Volume size in bytes (saturating).
    #[must_use]
    pub fn volume_bytes(&self) -> u64 {
        self.total_sectors
            .saturating_mul(u64::from(self.bytes_per_sector))
    }

    /// Clusters in the volume.
    #[must_use]
    pub fn total_clusters(&self) -> u64 {
        self.volume_bytes()
            .checked_div(self.cluster_size)
            .unwrap_or(0)
    }
}

/// Parses an NTFS boot sector (the first sector of the volume, at least 512 bytes).
///
/// # Errors
/// [`NtfsError::BootSector`] if the OEM id, end marker or geometry is invalid.
pub fn parse_boot_sector(b: &[u8]) -> Result<BootSector, NtfsError> {
    let bad = NtfsError::BootSector;
    if b.get(3..11) != Some(b"NTFS    ".as_slice()) {
        return Err(bad("OEM id is not NTFS"));
    }
    if b.get(510..512) != Some([0x55, 0xAA].as_slice()) {
        return Err(bad("missing 0x55AA end marker"));
    }
    let bps = u32::from(le_u16(b, 0x0B).ok_or(bad("truncated"))?);
    if !(256..=4096).contains(&bps) || !bps.is_power_of_two() {
        return Err(bad("bytes per sector out of range"));
    }
    let spc_raw = *b.get(0x0D).ok_or(bad("truncated"))?;
    // Values above 0x80 encode 2^(256 - value) sectors (clusters above 64 KiB).
    let spc: u64 = if spc_raw == 0 {
        return Err(bad("zero sectors per cluster"));
    } else if spc_raw <= 0x80 {
        if !spc_raw.is_power_of_two() {
            return Err(bad("sectors per cluster not a power of two"));
        }
        u64::from(spc_raw)
    } else {
        let shift = 256_u32.saturating_sub(u32::from(spc_raw));
        1_u64.checked_shl(shift).ok_or(bad("sectors per cluster"))?
    };
    let cluster_size = spc
        .checked_mul(u64::from(bps))
        .filter(|c| *c <= MAX_CLUSTER_SIZE)
        .ok_or(bad("cluster size out of range"))?;
    let total_sectors = le_u64(b, 0x28).ok_or(bad("truncated"))?;
    let mft_lcn = le_u64(b, 0x30).ok_or(bad("truncated"))?;
    let mft_mirror_lcn = le_u64(b, 0x38).ok_or(bad("truncated"))?;
    let cpr = i8::from_le_bytes([*b.get(0x40).ok_or(bad("truncated"))?]);
    let record_size: u64 = if cpr > 0 {
        u64::from(cpr.unsigned_abs())
            .checked_mul(cluster_size)
            .ok_or(bad("record size"))?
    } else {
        1_u64
            .checked_shl(u32::from(cpr.unsigned_abs()))
            .ok_or(bad("record size"))?
    };
    if !(512..=u64::from(MAX_RECORD_SIZE)).contains(&record_size) || !record_size.is_power_of_two()
    {
        return Err(bad("FILE record size out of range"));
    }
    let record_size = u32::try_from(record_size).map_err(|_| bad("record size"))?;
    let bs = BootSector {
        bytes_per_sector: bps,
        cluster_size,
        total_sectors,
        mft_lcn,
        mft_mirror_lcn,
        record_size,
        volume_serial: le_u64(b, 0x48).ok_or(bad("truncated"))?,
    };
    if total_sectors == 0 || mft_lcn >= bs.total_clusters() {
        return Err(bad("$MFT lies outside the volume"));
    }
    Ok(bs)
}

/// Applies the update-sequence fixup of a FILE record in place and checks the `FILE` signature.
///
/// # Errors
/// [`NtfsError::Record`] if the signature, the update-sequence array or a sector tail is wrong
/// (a torn or damaged record).
pub fn apply_fixup(rec: &mut [u8]) -> Result<(), NtfsError> {
    let bad = NtfsError::Record;
    if rec.get(0..4) != Some(b"FILE".as_slice()) {
        return Err(bad("no FILE signature"));
    }
    if !rec.len().is_multiple_of(FIXUP_STRIDE) || rec.is_empty() {
        return Err(bad("record size is not a multiple of 512"));
    }
    let off = usize::from(le_u16(rec, 4).ok_or(bad("truncated"))?);
    let count = usize::from(le_u16(rec, 6).ok_or(bad("truncated"))?);
    let sectors = rec.len() / FIXUP_STRIDE;
    if count != sectors.saturating_add(1) {
        return Err(bad("update sequence count does not match the record size"));
    }
    let end = count
        .checked_mul(2)
        .and_then(|n| n.checked_add(off))
        .ok_or(bad("update sequence array"))?;
    if off < 0x28 || off % 2 != 0 || end > FIXUP_STRIDE.saturating_sub(2) {
        return Err(bad("update sequence array out of bounds"));
    }
    let usn = le_u16(rec, off).ok_or(bad("truncated"))?;
    for i in 1..count {
        let tail = i
            .checked_mul(FIXUP_STRIDE)
            .and_then(|p| p.checked_sub(2))
            .ok_or(bad("fixup"))?;
        if le_u16(rec, tail) != Some(usn) {
            return Err(bad("torn record (update sequence mismatch)"));
        }
        let src = off.checked_add(i.checked_mul(2).ok_or(bad("fixup"))?);
        let fix: [u8; 2] = src
            .and_then(|s| rec.get(s..s.checked_add(2)?))
            .and_then(|s| s.try_into().ok())
            .ok_or(bad("fixup"))?;
        let dst = rec
            .get_mut(tail..tail.saturating_add(2))
            .ok_or(bad("fixup"))?;
        dst.copy_from_slice(&fix);
    }
    Ok(())
}

/// The fixed part of a FILE record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    /// Sequence number (incremented when the record is reused).
    pub sequence: u16,
    /// Hard-link count.
    pub link_count: u16,
    /// Offset of the first attribute.
    pub first_attribute: u16,
    /// [`RECORD_IN_USE`], [`RECORD_DIRECTORY`].
    pub flags: u16,
    /// Bytes in use.
    pub used_size: u32,
    /// Base record reference (0 for a base record).
    pub base_reference: u64,
}

impl RecordHeader {
    /// Whether the record is in use.
    #[must_use]
    pub const fn in_use(&self) -> bool {
        self.flags & RECORD_IN_USE != 0
    }

    /// Whether the record describes a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.flags & RECORD_DIRECTORY != 0
    }

    /// Whether this is a base record (not an extension record of another file).
    #[must_use]
    pub const fn is_base(&self) -> bool {
        self.base_reference & 0x0000_FFFF_FFFF_FFFF == 0
    }
}

/// Parses the header of a fixed-up FILE record.
///
/// # Errors
/// [`NtfsError::Record`] if the header fields point outside the record.
pub fn parse_record_header(rec: &[u8]) -> Result<RecordHeader, NtfsError> {
    let bad = NtfsError::Record;
    let first_attribute = le_u16(rec, 0x14).ok_or(bad("truncated"))?;
    let used_size = le_u32(rec, 0x18).ok_or(bad("truncated"))?;
    let used = usize::try_from(used_size).map_err(|_| bad("used size"))?;
    if used > rec.len()
        || usize::from(first_attribute) < 0x30
        || usize::from(first_attribute) >= used
    {
        return Err(bad("header sizes out of bounds"));
    }
    Ok(RecordHeader {
        sequence: le_u16(rec, 0x10).ok_or(bad("truncated"))?,
        link_count: le_u16(rec, 0x12).ok_or(bad("truncated"))?,
        first_attribute,
        flags: le_u16(rec, 0x16).ok_or(bad("truncated"))?,
        used_size,
        base_reference: le_u64(rec, 0x20).ok_or(bad("truncated"))?,
    })
}

/// Where an attribute's value lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue<'a> {
    /// Inside the record.
    Resident(&'a [u8]),
    /// In clusters described by data runs.
    NonResident {
        /// First virtual cluster covered by this attribute segment.
        start_vcn: u64,
        /// Last virtual cluster covered by this attribute segment.
        last_vcn: u64,
        /// Encoded data runs.
        runs: &'a [u8],
        /// Logical size of the value (only meaningful in the first segment).
        data_size: u64,
        /// Initialized size: bytes beyond it read as zeros.
        initialized_size: u64,
    },
}

/// One attribute of a FILE record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// Attribute type code ([`ATTR_DATA`], ...).
    pub type_code: u32,
    /// Whether the attribute has a name (named `$DATA` = an alternate data stream).
    pub named: bool,
    /// [`ATTR_FLAG_COMPRESSED`], [`ATTR_FLAG_ENCRYPTED`], [`ATTR_FLAG_SPARSE`].
    pub flags: u16,
    /// The value.
    pub value: AttrValue<'a>,
}

/// Parses the attributes of a fixed-up FILE record (at most [`MAX_ATTRIBUTES`]).
///
/// # Errors
/// [`NtfsError::Record`] if an attribute header is malformed or leaves the used part of the
/// record.
pub fn parse_attributes<'a>(
    rec: &'a [u8],
    hdr: &RecordHeader,
) -> Result<Vec<Attribute<'a>>, NtfsError> {
    let bad = NtfsError::Record;
    let used = usize::try_from(hdr.used_size).map_err(|_| bad("used size"))?;
    let rec = rec.get(..used).ok_or(bad("used size"))?;
    let mut at = usize::from(hdr.first_attribute);
    let mut out = Vec::new();
    loop {
        let type_code = le_u32(rec, at).ok_or(bad("attribute list not terminated"))?;
        if type_code == ATTR_END {
            return Ok(out);
        }
        if out.len() >= MAX_ATTRIBUTES {
            return Err(bad("too many attributes"));
        }
        let len = usize::try_from(le_u32(rec, at.saturating_add(4)).ok_or(bad("truncated"))?)
            .map_err(|_| bad("attribute length"))?;
        let end = at.checked_add(len).ok_or(bad("attribute length"))?;
        if len < 0x18 || len % 8 != 0 || end > rec.len() {
            return Err(bad("attribute length out of bounds"));
        }
        let a = rec.get(at..end).ok_or(bad("attribute bounds"))?;
        let non_resident = *a.get(8).ok_or(bad("truncated"))? != 0;
        let name_len = *a.get(9).ok_or(bad("truncated"))?;
        let flags = le_u16(a, 0x0C).ok_or(bad("truncated"))?;
        let value = if non_resident {
            if a.len() < 0x40 {
                return Err(bad("non-resident header truncated"));
            }
            let runs_off = usize::from(le_u16(a, 0x20).ok_or(bad("truncated"))?);
            let runs = a.get(runs_off..).ok_or(bad("data runs out of bounds"))?;
            if runs_off < 0x40 {
                return Err(bad("data runs overlap the header"));
            }
            AttrValue::NonResident {
                start_vcn: le_u64(a, 0x10).ok_or(bad("truncated"))?,
                last_vcn: le_u64(a, 0x18).ok_or(bad("truncated"))?,
                runs,
                data_size: le_u64(a, 0x30).ok_or(bad("truncated"))?,
                initialized_size: le_u64(a, 0x38).ok_or(bad("truncated"))?,
            }
        } else {
            let vlen = usize::try_from(le_u32(a, 0x10).ok_or(bad("truncated"))?)
                .map_err(|_| bad("value length"))?;
            let voff = usize::from(le_u16(a, 0x14).ok_or(bad("truncated"))?);
            let vend = voff.checked_add(vlen).ok_or(bad("value length"))?;
            if voff < 0x18 {
                return Err(bad("resident value overlaps the header"));
            }
            AttrValue::Resident(
                a.get(voff..vend)
                    .ok_or(bad("resident value out of bounds"))?,
            )
        };
        out.push(Attribute {
            type_code,
            named: name_len != 0,
            flags,
            value,
        });
        at = end;
    }
}

/// One decoded data run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// First logical cluster, `None` for a sparse run (reads as zeros).
    pub lcn: Option<u64>,
    /// Length in clusters (> 0).
    pub clusters: u64,
}

fn le_var(bytes: &[u8], signed: bool) -> Option<i128> {
    let mut v: i128 = 0;
    for (i, b) in bytes.iter().enumerate() {
        let shift = u32::try_from(i.checked_mul(8)?).ok()?;
        v |= i128::from(*b).checked_shl(shift)?;
    }
    if signed && bytes.last().is_some_and(|last| last & 0x80 != 0) {
        let bits = u32::try_from(bytes.len().checked_mul(8)?).ok()?;
        v = v.checked_sub(1_i128.checked_shl(bits)?)?;
    }
    Some(v)
}

/// Decodes a data-run list (at most `max_runs` runs; terminated by a zero header byte or the end
/// of the slice).
///
/// # Errors
/// [`NtfsError::Runs`] if a run is truncated, has zero length, a field wider than 8 bytes, a
/// negative cluster number or more than `max_runs` runs.
pub fn decode_runs(bytes: &[u8], max_runs: usize) -> Result<Vec<Run>, NtfsError> {
    let bad = NtfsError::Runs;
    let mut out = Vec::new();
    let mut at = 0_usize;
    let mut lcn: i128 = 0;
    let mut total: u64 = 0;
    while let Some(&h) = bytes.get(at) {
        if h == 0 {
            break;
        }
        if out.len() >= max_runs {
            return Err(bad("too many data runs"));
        }
        let len_size = usize::from(h & 0x0F);
        let off_size = usize::from(h >> 4);
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(bad("field size out of range"));
        }
        let len_start = at.checked_add(1).ok_or(bad("overflow"))?;
        let off_start = len_start.checked_add(len_size).ok_or(bad("overflow"))?;
        let next = off_start.checked_add(off_size).ok_or(bad("overflow"))?;
        let len_bytes = bytes
            .get(len_start..off_start)
            .ok_or(bad("truncated run"))?;
        let off_bytes = bytes.get(off_start..next).ok_or(bad("truncated run"))?;
        let clusters = u64::try_from(le_var(len_bytes, false).ok_or(bad("length"))?)
            .map_err(|_| bad("length"))?;
        if clusters == 0 {
            return Err(bad("zero-length run"));
        }
        total = total
            .checked_add(clusters)
            .ok_or(bad("total length overflow"))?;
        let run_lcn = if off_size == 0 {
            None
        } else {
            let delta = le_var(off_bytes, true).ok_or(bad("offset"))?;
            lcn = lcn.checked_add(delta).ok_or(bad("offset overflow"))?;
            Some(u64::try_from(lcn).map_err(|_| bad("negative cluster number"))?)
        };
        if let Some(start) = run_lcn {
            start
                .checked_add(clusters)
                .ok_or(bad("run end overflows"))?;
        }
        out.push(Run {
            lcn: run_lcn,
            clusters,
        });
        at = next;
    }
    Ok(out)
}

/// A parsed `$FILE_NAME` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileName {
    /// Parent directory record number (48 bits).
    pub parent_record: u64,
    /// Parent directory sequence number.
    pub parent_sequence: u16,
    /// Last modification time (FILETIME, 100 ns since 1601).
    pub modified: u64,
    /// Namespace (0 POSIX, 1 Win32, 2 DOS, 3 Win32 + DOS).
    pub namespace: u8,
    /// The name (lossy UTF-16 decode; control characters replaced).
    pub name: String,
}

/// Parses a `$FILE_NAME` value.
///
/// # Errors
/// [`NtfsError::Value`] if the value is shorter than its declared name.
pub fn parse_file_name(v: &[u8]) -> Result<FileName, NtfsError> {
    let bad = NtfsError::Value;
    let parent = le_u64(v, 0).ok_or(bad("file name truncated"))?;
    let chars = usize::from(*v.get(0x40).ok_or(bad("file name truncated"))?);
    let namespace = *v.get(0x41).ok_or(bad("file name truncated"))?;
    let end = chars
        .checked_mul(2)
        .and_then(|n| n.checked_add(0x42))
        .ok_or(bad("name length"))?;
    let raw = v.get(0x42..end).ok_or(bad("name out of bounds"))?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| {
            u16::from_le_bytes([
                c.first().copied().unwrap_or(0),
                c.get(1).copied().unwrap_or(0),
            ])
        })
        .collect();
    let name: String = char::decode_utf16(units)
        .map(|r| match r {
            Ok(c) if !c.is_control() => c,
            _ => '\u{FFFD}',
        })
        .collect();
    Ok(FileName {
        parent_record: parent & 0x0000_FFFF_FFFF_FFFF,
        parent_sequence: u16::try_from(parent >> 48).unwrap_or(0),
        modified: le_u64(v, 0x10).ok_or(bad("file name truncated"))?,
        namespace,
        name,
    })
}

/// One `$ATTRIBUTE_LIST` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListEntry {
    /// Attribute type.
    pub type_code: u32,
    /// Whether the attribute is named.
    pub named: bool,
    /// First VCN of the segment.
    pub start_vcn: u64,
    /// Record holding the segment (48 bits).
    pub record: u64,
}

/// Parses an `$ATTRIBUTE_LIST` value (at most [`MAX_LIST_ENTRIES`] entries).
///
/// # Errors
/// [`NtfsError::Value`] if an entry is truncated or has an impossible length.
pub fn parse_attribute_list(v: &[u8]) -> Result<Vec<ListEntry>, NtfsError> {
    let bad = NtfsError::Value;
    let mut out = Vec::new();
    let mut at = 0_usize;
    while at < v.len() {
        if out.len() >= MAX_LIST_ENTRIES {
            return Err(bad("too many attribute list entries"));
        }
        let len = usize::from(le_u16(v, at.saturating_add(4)).ok_or(bad("list entry truncated"))?);
        if len < 0x1A || len % 8 != 0 || at.checked_add(len).is_none_or(|e| e > v.len()) {
            return Err(bad("list entry length out of bounds"));
        }
        out.push(ListEntry {
            type_code: le_u32(v, at).ok_or(bad("truncated"))?,
            named: *v.get(at.saturating_add(6)).ok_or(bad("truncated"))? != 0,
            start_vcn: le_u64(v, at.saturating_add(8)).ok_or(bad("truncated"))?,
            record: le_u64(v, at.saturating_add(0x10)).ok_or(bad("truncated"))?
                & 0x0000_FFFF_FFFF_FFFF,
        });
        at = at.saturating_add(len);
    }
    Ok(out)
}

/// Converts a FILETIME (100 ns since 1601-01-01) to Unix seconds, `None` for 0 or out of range.
#[must_use]
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    let secs = i64::try_from(ft / 10_000_000).ok()?;
    secs.checked_sub(11_644_473_600)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_decode_with_negative_and_sparse() {
        // 0x21: len 1 byte, off 2 bytes: 0x10 clusters at 0x1000.
        // 0x11: 4 clusters at -0x10 relative (0x0FF0).
        // 0x01: sparse 8 clusters.
        let r = [0x21, 0x10, 0x00, 0x10, 0x11, 0x04, 0xF0, 0x01, 0x08, 0x00];
        let runs = decode_runs(&r, 16).unwrap();
        assert_eq!(
            runs,
            vec![
                Run {
                    lcn: Some(0x1000),
                    clusters: 0x10
                },
                Run {
                    lcn: Some(0x0FF0),
                    clusters: 4
                },
                Run {
                    lcn: None,
                    clusters: 8
                },
            ]
        );
    }

    #[test]
    fn runs_reject_negative_lcn_zero_length_and_truncation() {
        assert!(decode_runs(&[0x11, 0x01, 0xFF], 4).is_err(), "negative LCN");
        assert!(decode_runs(&[0x11, 0x00, 0x05], 4).is_err(), "zero length");
        assert!(decode_runs(&[0x21, 0x01, 0x05], 4).is_err(), "truncated");
        assert!(decode_runs(&[0x09, 0x01], 4).is_err(), "nine-byte length");
        assert!(
            decode_runs(&[0x11, 1, 1, 0x11, 1, 1, 0x11, 1, 1], 2).is_err(),
            "cap"
        );
    }

    #[test]
    fn fixup_detects_torn_records() {
        let mut rec = vec![0_u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&0x30_u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3_u16.to_le_bytes());
        rec[0x30..0x32].copy_from_slice(&0x0007_u16.to_le_bytes());
        rec[0x32..0x34].copy_from_slice(&0xAABB_u16.to_le_bytes());
        rec[0x34..0x36].copy_from_slice(&0xCCDD_u16.to_le_bytes());
        rec[510..512].copy_from_slice(&7_u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&7_u16.to_le_bytes());
        let mut ok = rec.clone();
        apply_fixup(&mut ok).unwrap();
        assert_eq!(&ok[510..512], &0xAABB_u16.to_le_bytes());
        assert_eq!(&ok[1022..1024], &0xCCDD_u16.to_le_bytes());
        rec[1022] = 8;
        assert_eq!(
            apply_fixup(&mut rec),
            Err(NtfsError::Record("torn record (update sequence mismatch)"))
        );
    }

    #[test]
    fn filetime_epoch() {
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), Some(0));
        assert_eq!(filetime_to_unix(0), None);
    }
}
