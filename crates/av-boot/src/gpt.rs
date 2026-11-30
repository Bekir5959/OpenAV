// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! GUID Partition Table parsers (UEFI spec §5.3): the header with its CRC-32, and the entry
//! array with its CRC-32. Both the primary (LBA 1) and the backup (last LBA) are parsed by the
//! same code; [`crate::check`] compares them.

use serde::Serialize;

use crate::bytes::{Guid, guid_at, u16_at, u32_at, u64_at};

/// `"EFI PART"`.
pub const SIGNATURE: &[u8; 8] = b"EFI PART";
/// Smallest header size the spec allows.
pub const MIN_HEADER_SIZE: u32 = 92;
/// Largest number of entries accepted (the spec minimum array is 128 entries of 128 bytes).
pub const MAX_ENTRIES: u32 = 1024;
/// Largest entry size accepted.
pub const MAX_ENTRY_SIZE: u32 = 1024;
/// Largest entry array accepted (bytes).
pub const MAX_ARRAY_BYTES: u64 = 1024 * 1024;
/// EFI System Partition type.
pub const TYPE_ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
/// Microsoft basic data partition type.
pub const TYPE_BASIC_DATA: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";

/// Why a GPT structure was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GptError {
    /// No `EFI PART` signature.
    NoSignature,
    /// Header size, entry size or entry count outside the accepted range.
    BadGeometry(&'static str),
    /// The header CRC-32 does not match.
    HeaderCrc,
    /// The entry array CRC-32 does not match.
    EntriesCrc,
    /// The input is shorter than the structure.
    Truncated,
}

impl std::fmt::Display for GptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSignature => f.write_str("no GPT signature"),
            Self::BadGeometry(m) => write!(f, "GPT header: {m}"),
            Self::HeaderCrc => f.write_str("GPT header CRC-32 mismatch"),
            Self::EntriesCrc => f.write_str("GPT partition entry array CRC-32 mismatch"),
            Self::Truncated => f.write_str("GPT structure truncated"),
        }
    }
}

impl std::error::Error for GptError {}

/// A GPT header whose CRC-32 matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GptHeader {
    /// Revision (`0x0001_0000` for 1.0).
    pub revision: u32,
    /// Header size in bytes.
    pub header_size: u32,
    /// The stored header CRC-32.
    pub header_crc: u32,
    /// LBA of this header.
    pub my_lba: u64,
    /// LBA of the other header.
    pub alternate_lba: u64,
    /// First usable LBA.
    pub first_usable: u64,
    /// Last usable LBA.
    pub last_usable: u64,
    /// Disk GUID.
    pub disk_guid: Guid,
    /// LBA of the entry array.
    pub entries_lba: u64,
    /// Number of entries.
    pub entry_count: u32,
    /// Bytes per entry.
    pub entry_size: u32,
    /// The stored entry array CRC-32.
    pub entries_crc: u32,
}

impl GptHeader {
    /// Bytes of the entry array.
    #[must_use]
    pub fn array_bytes(&self) -> u64 {
        u64::from(self.entry_count).saturating_mul(u64::from(self.entry_size))
    }
}

/// Parses and verifies a GPT header in `sector` (one logical sector).
///
/// # Errors
/// [`GptError`] for a missing signature, impossible sizes or a CRC mismatch.
pub fn parse_header(sector: &[u8]) -> Result<GptHeader, GptError> {
    if sector.get(..8) != Some(SIGNATURE.as_slice()) {
        return Err(GptError::NoSignature);
    }
    let header_size = u32_at(sector, 12).ok_or(GptError::Truncated)?;
    let hs = usize::try_from(header_size).map_err(|_| GptError::BadGeometry("header size"))?;
    if header_size < MIN_HEADER_SIZE || hs > sector.len() {
        return Err(GptError::BadGeometry("header size out of range"));
    }
    let header_crc = u32_at(sector, 16).ok_or(GptError::Truncated)?;
    let mut copy = sector.get(..hs).ok_or(GptError::Truncated)?.to_vec();
    copy.get_mut(16..20).ok_or(GptError::Truncated)?.fill(0);
    if crc32fast::hash(&copy) != header_crc {
        return Err(GptError::HeaderCrc);
    }
    let entry_count = u32_at(sector, 80).ok_or(GptError::Truncated)?;
    let entry_size = u32_at(sector, 84).ok_or(GptError::Truncated)?;
    if entry_count > MAX_ENTRIES
        || !(128..=MAX_ENTRY_SIZE).contains(&entry_size)
        || !entry_size.is_power_of_two()
    {
        return Err(GptError::BadGeometry("entry count or size out of range"));
    }
    let h = GptHeader {
        revision: u32_at(sector, 8).ok_or(GptError::Truncated)?,
        header_size,
        header_crc,
        my_lba: u64_at(sector, 24).ok_or(GptError::Truncated)?,
        alternate_lba: u64_at(sector, 32).ok_or(GptError::Truncated)?,
        first_usable: u64_at(sector, 40).ok_or(GptError::Truncated)?,
        last_usable: u64_at(sector, 48).ok_or(GptError::Truncated)?,
        disk_guid: guid_at(sector, 56).ok_or(GptError::Truncated)?,
        entries_lba: u64_at(sector, 72).ok_or(GptError::Truncated)?,
        entry_count,
        entry_size,
        entries_crc: u32_at(sector, 88).ok_or(GptError::Truncated)?,
    };
    if h.array_bytes() > MAX_ARRAY_BYTES || h.first_usable > h.last_usable {
        return Err(GptError::BadGeometry("usable range or array size"));
    }
    Ok(h)
}

/// One used GPT entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GptEntry {
    /// Index in the array.
    pub index: u32,
    /// Partition type GUID.
    pub type_guid: Guid,
    /// Unique partition GUID.
    pub unique_guid: Guid,
    /// First LBA.
    pub first_lba: u64,
    /// Last LBA (inclusive).
    pub last_lba: u64,
    /// Attribute flags.
    pub attributes: u64,
    /// Partition name (UTF-16LE, up to 36 characters; control characters replaced).
    pub name: String,
}

impl GptEntry {
    /// Whether this is an EFI System Partition.
    #[must_use]
    pub fn is_esp(&self) -> bool {
        Guid::parse(TYPE_ESP) == Some(self.type_guid)
    }
}

/// Parses the entry array of `header`; unused entries (nil type GUID) are skipped.
///
/// # Errors
/// [`GptError::Truncated`] if `array` is shorter than the header declares,
/// [`GptError::EntriesCrc`] on a CRC mismatch.
pub fn parse_entries(header: &GptHeader, array: &[u8]) -> Result<Vec<GptEntry>, GptError> {
    let len = usize::try_from(header.array_bytes()).map_err(|_| GptError::Truncated)?;
    let array = array.get(..len).ok_or(GptError::Truncated)?;
    if crc32fast::hash(array) != header.entries_crc {
        return Err(GptError::EntriesCrc);
    }
    let size = usize::try_from(header.entry_size).map_err(|_| GptError::Truncated)?;
    let mut out = Vec::new();
    for (i, e) in array.chunks_exact(size).enumerate() {
        let type_guid = guid_at(e, 0).ok_or(GptError::Truncated)?;
        if type_guid == Guid::NIL {
            continue;
        }
        let units: Vec<u16> = (0..36_usize)
            .filter_map(|k| u16_at(e, 56_usize.checked_add(k.checked_mul(2)?)?))
            .take_while(|u| *u != 0)
            .collect();
        let name = char::decode_utf16(units)
            .map(|r| match r {
                Ok(c) if !c.is_control() => c,
                _ => '\u{FFFD}',
            })
            .collect();
        out.push(GptEntry {
            index: u32::try_from(i).map_err(|_| GptError::Truncated)?,
            type_guid,
            unique_guid: guid_at(e, 16).ok_or(GptError::Truncated)?,
            first_lba: u64_at(e, 32).ok_or(GptError::Truncated)?,
            last_lba: u64_at(e, 40).ok_or(GptError::Truncated)?,
            attributes: u64_at(e, 48).ok_or(GptError::Truncated)?,
            name,
        });
    }
    Ok(out)
}
