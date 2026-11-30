// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Reads a disk's boot structures into one snapshot: the raw sectors that matter (MBR, both GPT
//! headers and entry arrays, each partition's boot area) and their parsed form, plus the ESP
//! inventory. The baseline stores the raw regions; the check compares them.

use std::io;

use serde::Serialize;

use crate::disk::Disk;
use crate::esp::{self, EspReport};
use crate::fat::FatLimits;
use crate::gpt::{self, GptEntry, GptError, GptHeader};
use crate::mbr::{self, Mbr};
use crate::vbr::{self, VBR_BYTES, VbrSummary};

/// Partitions whose boot area is saved at most.
pub const MAX_PARTITIONS: usize = 128;

/// Kind of a saved region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    /// LBA 0.
    Mbr,
    /// Primary GPT header sector (LBA 1).
    GptPrimaryHeader,
    /// Primary GPT entry array.
    GptPrimaryEntries,
    /// Backup GPT header sector.
    GptBackupHeader,
    /// Backup GPT entry array.
    GptBackupEntries,
    /// A partition's boot area (first [`VBR_BYTES`]).
    Vbr,
}

impl RegionKind {
    /// On-disk code in the baseline file.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Mbr => 1,
            Self::GptPrimaryHeader => 2,
            Self::GptPrimaryEntries => 3,
            Self::GptBackupHeader => 4,
            Self::GptBackupEntries => 5,
            Self::Vbr => 6,
        }
    }

    /// Inverse of [`RegionKind::code`].
    #[must_use]
    pub const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::Mbr,
            2 => Self::GptPrimaryHeader,
            3 => Self::GptPrimaryEntries,
            4 => Self::GptBackupHeader,
            5 => Self::GptBackupEntries,
            6 => Self::Vbr,
            _ => return None,
        })
    }
}

/// Raw bytes of one region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    /// Kind.
    pub kind: RegionKind,
    /// Partition index for [`RegionKind::Vbr`], 0 otherwise.
    pub index: u32,
    /// First LBA.
    pub lba: u64,
    /// The bytes (whole sectors).
    pub bytes: Vec<u8>,
}

/// A partition, from the GPT or the MBR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Partition {
    /// GPT entry index or MBR slot.
    pub index: u32,
    /// First LBA.
    pub first_lba: u64,
    /// Last LBA (inclusive).
    pub last_lba: u64,
    /// Type: GPT type GUID or `mbr:0xNN`.
    pub kind: String,
    /// GPT name (empty on MBR disks).
    pub name: String,
    /// EFI System Partition.
    pub esp: bool,
}

/// The parsed state of one GPT copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GptCopy {
    /// The header, if valid.
    pub header: Option<GptHeader>,
    /// Why the header (or its entry array) is invalid.
    pub error: Option<GptError>,
    /// The entries, if header and array are valid.
    pub entries: Option<Vec<GptEntry>>,
    /// LBA the header was read from.
    pub lba: u64,
}

/// A snapshot of a disk's boot structures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Layout {
    /// Logical sector size.
    pub sector_size: u32,
    /// Disk size in bytes.
    pub disk_size: u64,
    /// The MBR.
    pub mbr: Mbr,
    /// Primary GPT (absent on a legacy-MBR disk without a GPT signature).
    pub gpt_primary: Option<GptCopy>,
    /// Backup GPT.
    pub gpt_backup: Option<GptCopy>,
    /// Partitions (from the first valid GPT copy, else the MBR).
    pub partitions: Vec<Partition>,
    /// Boot-area summaries by partition index.
    pub vbrs: Vec<(u32, VbrSummary)>,
    /// ESP inventory (first ESP found).
    pub esp: Option<EspReport>,
    /// Regions that could not be read (partition beyond the disk, read errors).
    pub unreadable: Vec<String>,
    /// Raw regions (saved by the baseline; not serialized in reports).
    #[serde(skip)]
    pub regions: Vec<Region>,
}

impl Layout {
    /// The region of `kind` / `index`, if read.
    #[must_use]
    pub fn region(&self, kind: RegionKind, index: u32) -> Option<&Region> {
        self.regions
            .iter()
            .find(|r| r.kind == kind && r.index == index)
    }
}

fn read_gpt<D: Disk + ?Sized>(
    disk: &mut D,
    lba: u64,
    regions: &mut Vec<Region>,
    primary: bool,
) -> GptCopy {
    let (hk, ek) = if primary {
        (RegionKind::GptPrimaryHeader, RegionKind::GptPrimaryEntries)
    } else {
        (RegionKind::GptBackupHeader, RegionKind::GptBackupEntries)
    };
    let mut copy = GptCopy {
        header: None,
        error: None,
        entries: None,
        lba,
    };
    let Ok(sector) = disk.read_sectors(lba, 1) else {
        copy.error = Some(GptError::Truncated);
        return copy;
    };
    regions.push(Region {
        kind: hk,
        index: 0,
        lba,
        bytes: sector.clone(),
    });
    let header = match gpt::parse_header(&sector) {
        Ok(h) if h.my_lba == lba => h,
        Ok(_) => {
            copy.error = Some(GptError::BadGeometry(
                "header LBA does not match its position",
            ));
            return copy;
        }
        Err(e) => {
            copy.error = Some(e);
            return copy;
        }
    };
    let ss = u64::from(disk.sector_size());
    let sectors = header.array_bytes().div_ceil(ss.max(1));
    match disk.read_sectors(header.entries_lba, sectors) {
        Ok(array) => {
            match gpt::parse_entries(&header, &array) {
                Ok(e) => copy.entries = Some(e),
                Err(e) => copy.error = Some(e),
            }
            regions.push(Region {
                kind: ek,
                index: 0,
                lba: header.entries_lba,
                bytes: array,
            });
        }
        Err(_) => copy.error = Some(GptError::Truncated),
    }
    copy.header = Some(header);
    copy
}

/// Reads the boot structures of `disk`.
///
/// # Errors
/// Only if LBA 0 cannot be read; everything else is recorded in the layout.
pub fn read_layout<D: Disk + ?Sized>(disk: &mut D, fat_limits: &FatLimits) -> io::Result<Layout> {
    let ss = disk.sector_size();
    let lba0 = disk.read_sectors(0, 1)?;
    let mbr =
        mbr::parse(&lba0).ok_or_else(|| io::Error::other("sector 0 shorter than 512 bytes"))?;
    let mut regions = vec![Region {
        kind: RegionKind::Mbr,
        index: 0,
        lba: 0,
        bytes: lba0,
    }];
    let has_sig = disk
        .read_sectors(1, 1)
        .is_ok_and(|s| s.get(..8) == Some(gpt::SIGNATURE.as_slice()));
    let (mut gpt_primary, mut gpt_backup) = (None, None);
    let mut partitions = Vec::new();
    let mut unreadable = Vec::new();
    if mbr.expects_gpt() || has_sig {
        let p = read_gpt(disk, 1, &mut regions, true);
        let last = disk.sector_count().saturating_sub(1);
        let backup_lba = p.header.as_ref().map_or(last, |h| h.alternate_lba);
        let b = read_gpt(disk, backup_lba, &mut regions, false);
        let entries = p.entries.as_ref().or(b.entries.as_ref());
        for e in entries.into_iter().flatten() {
            partitions.push(Partition {
                index: e.index,
                first_lba: e.first_lba,
                last_lba: e.last_lba,
                kind: e.type_guid.to_string(),
                name: e.name.clone(),
                esp: e.is_esp(),
            });
        }
        gpt_primary = Some(p);
        gpt_backup = Some(b);
    } else {
        for e in &mbr.entries {
            if matches!(e.kind, 0x05 | 0x0F | 0x85) {
                unreadable.push(format!(
                    "extended partition in slot {}: logical partitions are not followed",
                    e.slot
                ));
                continue;
            }
            partitions.push(Partition {
                index: u32::from(e.slot),
                first_lba: u64::from(e.first_lba),
                last_lba: u64::from(e.first_lba)
                    .saturating_add(u64::from(e.sectors))
                    .saturating_sub(1),
                kind: format!("mbr:0x{:02x}", e.kind),
                name: String::new(),
                esp: e.kind == mbr::TYPE_EFI_SYSTEM,
            });
        }
    }
    let mut vbrs = Vec::new();
    let vbr_sectors = u64::try_from(VBR_BYTES)
        .unwrap_or(0)
        .div_ceil(u64::from(ss));
    for p in partitions.iter().take(MAX_PARTITIONS) {
        let count = vbr_sectors.min(p.last_lba.saturating_sub(p.first_lba).saturating_add(1));
        if p.last_lba < p.first_lba || p.first_lba == 0 {
            unreadable.push(format!("partition {}: invalid range", p.index));
            continue;
        }
        match disk.read_sectors(p.first_lba, count) {
            Ok(bytes) => {
                vbrs.push((p.index, vbr::summarize(&bytes)));
                regions.push(Region {
                    kind: RegionKind::Vbr,
                    index: p.index,
                    lba: p.first_lba,
                    bytes,
                });
            }
            Err(e) => unreadable.push(format!("partition {} boot area: {e}", p.index)),
        }
    }
    if partitions.len() > MAX_PARTITIONS {
        unreadable.push(format!(
            "only the first {MAX_PARTITIONS} partitions are examined"
        ));
    }
    let esp = partitions
        .iter()
        .find(|p| p.esp)
        .map(|p| esp::inventory(disk, p.index, p.first_lba, p.last_lba, fat_limits));
    Ok(Layout {
        sector_size: ss,
        disk_size: disk.size_bytes(),
        mbr,
        gpt_primary,
        gpt_backup,
        partitions,
        vbrs,
        esp,
        unreadable,
        regions,
    })
}
