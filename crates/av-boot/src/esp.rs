// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! EFI System Partition: location by partition type (GPT `C12A7328-…`, MBR `0xEF`) and an
//! inventory of its files (path, size, SHA-256) through the bounded FAT reader — never mounted.
//! The inventory feeds the baseline (hashes only; the files themselves are not copied, D-156)
//! and can be scanned with the static engine by the caller.

use serde::Serialize;

use crate::disk::Disk;
use crate::fat::{FatLimits, FatListing, FatVolume, FileVisitor};

/// The ESP inventory of one disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspReport {
    /// Partition index (GPT entry index or MBR slot).
    pub partition: u32,
    /// First LBA.
    pub first_lba: u64,
    /// The walk, or why the file system could not be read.
    #[serde(flatten)]
    pub result: EspResult,
}

/// Outcome of reading the ESP's file system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EspResult {
    /// The FAT file system was walked.
    Listing(FatListing),
    /// The partition does not hold a readable FAT file system.
    Unreadable(String),
}

impl EspReport {
    /// The files, if the walk succeeded.
    #[must_use]
    pub fn files(&self) -> &[crate::fat::FatFile] {
        match &self.result {
            EspResult::Listing(l) => &l.files,
            EspResult::Unreadable(_) => &[],
        }
    }
}

/// Reads the ESP at `first_lba ..= last_lba`.
pub fn inventory<D: Disk + ?Sized>(
    disk: &mut D,
    partition: u32,
    first_lba: u64,
    last_lba: u64,
    limits: &FatLimits,
) -> EspReport {
    inventory_with(disk, partition, first_lba, last_lba, limits, None)
}

/// Like [`inventory`], handing every completely read file (path, content) to `visit`.
pub fn inventory_with<D: Disk + ?Sized>(
    disk: &mut D,
    partition: u32,
    first_lba: u64,
    last_lba: u64,
    limits: &FatLimits,
    visit: Option<&mut FileVisitor<'_>>,
) -> EspReport {
    let ss = u64::from(disk.sector_size());
    let base = first_lba.saturating_mul(ss);
    let len = last_lba
        .saturating_sub(first_lba)
        .saturating_add(1)
        .saturating_mul(ss);
    let result = match FatVolume::open(disk, base, len) {
        Ok(mut v) => match v.walk_with(limits, visit) {
            Ok(l) => EspResult::Listing(l),
            Err(e) => EspResult::Unreadable(e.to_string()),
        },
        Err(e) => EspResult::Unreadable(e.to_string()),
    };
    EspReport {
        partition,
        first_lba,
        result,
    }
}
