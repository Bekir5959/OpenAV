// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Opt-in restore of saved boot sectors from an authenticated baseline (D-157).
//!
//! Only [`WritableDisk`]s can be restored, and the only one is a disk **image file**; restoring
//! a live physical disk is not offered in Phase 8. The restore refuses before writing anything
//! if the geometry (sector size, disk size) differs from the baseline or a region does not fit
//! the disk; it writes only regions whose bytes differ, reads every written region back and
//! compares it. ESP files are not restored (the baseline holds their hashes only).

use serde::Serialize;

use crate::baseline::Baseline;
use crate::disk::WritableDisk;
use crate::layout::RegionKind;

/// What happened to one region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionOutcome {
    /// Kind.
    pub kind: RegionKind,
    /// Partition index (VBRs).
    pub index: u32,
    /// LBA.
    pub lba: u64,
    /// `true` written, `false` already identical.
    pub written: bool,
}

/// Why a restore was refused or failed.
#[derive(Debug)]
pub enum RestoreError {
    /// The disk is not the one the baseline was taken from (or was resized).
    GeometryMismatch(String),
    /// A region lies outside the disk.
    OutOfRange(String),
    /// A written region did not read back identically.
    VerifyFailed(String),
    /// Nothing selected.
    NothingSelected,
    /// I/O.
    Io(std::io::Error),
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GeometryMismatch(m) => write!(f, "refused: geometry mismatch: {m}"),
            Self::OutOfRange(m) => write!(f, "refused: {m}"),
            Self::VerifyFailed(m) => write!(f, "verification after writing failed: {m}"),
            Self::NothingSelected => f.write_str("no region selected"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RestoreError {}

impl From<std::io::Error> for RestoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Restores the regions of `baseline` whose kind is in `kinds`.
///
/// # Errors
/// See [`RestoreError`]; on a refusal nothing has been written.
pub fn restore<D: WritableDisk + ?Sized>(
    disk: &mut D,
    baseline: &Baseline,
    kinds: &[RegionKind],
) -> Result<Vec<RegionOutcome>, RestoreError> {
    if disk.sector_size() != baseline.sector_size || disk.size_bytes() != baseline.disk_size {
        return Err(RestoreError::GeometryMismatch(format!(
            "disk has {} B sectors and {} B, the baseline {} B sectors and {} B",
            disk.sector_size(),
            disk.size_bytes(),
            baseline.sector_size,
            baseline.disk_size
        )));
    }
    let ss = u64::from(baseline.sector_size);
    let selected: Vec<_> = baseline
        .regions
        .iter()
        .filter(|r| kinds.contains(&r.kind))
        .collect();
    if selected.is_empty() {
        return Err(RestoreError::NothingSelected);
    }
    for r in &selected {
        let len = u64::try_from(r.bytes.len()).unwrap_or(u64::MAX);
        let fits = r
            .lba
            .checked_mul(ss)
            .and_then(|o| o.checked_add(len))
            .is_some_and(|end| end <= disk.size_bytes());
        if !fits || !len.is_multiple_of(ss) {
            return Err(RestoreError::OutOfRange(format!(
                "{:?} {} at LBA {} does not fit the disk",
                r.kind, r.index, r.lba
            )));
        }
    }
    let mut out = Vec::new();
    for r in selected {
        let offset = r.lba.saturating_mul(ss);
        let mut now = vec![0_u8; r.bytes.len()];
        disk.read_at(offset, &mut now)?;
        let written = now != r.bytes;
        if written {
            disk.write_at(offset, &r.bytes)?;
            disk.read_at(offset, &mut now)?;
            if now != r.bytes {
                return Err(RestoreError::VerifyFailed(format!(
                    "{:?} {} at LBA {}",
                    r.kind, r.index, r.lba
                )));
            }
        }
        out.push(RegionOutcome {
            kind: r.kind,
            index: r.index,
            lba: r.lba,
            written,
        });
    }
    Ok(out)
}
