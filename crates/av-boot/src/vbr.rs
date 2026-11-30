// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Volume boot record summary: which file system the first sector of a partition announces.
//! The full boot area (first [`VBR_BYTES`]) is what the baseline saves and compares; this module
//! only names it for the report.

use serde::Serialize;

use crate::bytes::{sha256_hex, u16_at};

/// Bytes of a partition's start saved as its boot record (the NTFS boot code area is 16
/// sectors of 512 bytes; FAT32 keeps its boot sectors and the backup copy inside it too).
pub const VBR_BYTES: usize = 8 * 1024;

/// File-system kind announced by the boot sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VbrKind {
    /// `NTFS    `.
    Ntfs,
    /// `EXFAT   `.
    ExFat,
    /// BitLocker (`-FVE-FS-`).
    BitLocker,
    /// FAT32 (`FAT32   ` at 0x52).
    Fat32,
    /// FAT12/16 (`FAT1?   ` at 0x36).
    Fat,
    /// Signature `0x55AA` but no known file-system id.
    Other,
    /// No boot signature.
    None,
}

/// Summary of one volume boot record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VbrSummary {
    /// File-system kind.
    pub kind: VbrKind,
    /// OEM id (bytes 3..11, printable ASCII only).
    pub oem: String,
    /// Bytes per sector from the BPB (0 if absent).
    pub bytes_per_sector: u16,
    /// SHA-256 of the saved boot area.
    pub sha256: String,
}

/// Summarizes a boot area (`area` starts at the partition's first byte).
#[must_use]
pub fn summarize(area: &[u8]) -> VbrSummary {
    let oem_bytes = area.get(3..11).unwrap_or_default();
    let oem: String = oem_bytes
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                char::from(*b)
            } else {
                '.'
            }
        })
        .collect();
    let sig = area.get(510..512) == Some([0x55, 0xAA].as_slice());
    let kind = if oem_bytes == b"NTFS    " {
        VbrKind::Ntfs
    } else if oem_bytes == b"EXFAT   " {
        VbrKind::ExFat
    } else if oem_bytes == b"-FVE-FS-" {
        VbrKind::BitLocker
    } else if area.get(0x52..0x5A) == Some(b"FAT32   ".as_slice()) {
        VbrKind::Fat32
    } else if area.get(0x36..0x3B).is_some_and(|s| s.starts_with(b"FAT1")) {
        VbrKind::Fat
    } else if sig {
        VbrKind::Other
    } else {
        VbrKind::None
    };
    VbrSummary {
        kind,
        oem,
        bytes_per_sector: u16_at(area, 11).unwrap_or(0),
        sha256: sha256_hex(area),
    }
}
