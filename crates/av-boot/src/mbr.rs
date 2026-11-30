// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Master Boot Record parser (LBA 0): boot code, disk signature, the four primary partition
//! entries, and the protective-MBR form that precedes a GPT (type `0xEE`, UEFI spec §5.2.3).

use serde::Serialize;

use crate::bytes::{sha256_hex, u32_at};

/// Bytes of the MBR structure (the first 512 bytes of LBA 0 on any sector size).
pub const MBR_LEN: usize = 512;
/// Bytes of boot code before the disk signature.
pub const BOOT_CODE_LEN: usize = 440;
/// Partition type of a GPT protective entry.
pub const TYPE_GPT_PROTECTIVE: u8 = 0xEE;
/// Partition type of an EFI System Partition on an MBR disk.
pub const TYPE_EFI_SYSTEM: u8 = 0xEF;

/// One primary partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MbrEntry {
    /// Slot 0..=3.
    pub slot: u8,
    /// Boot indicator (`0x80` active, `0x00` inactive, anything else invalid).
    pub status: u8,
    /// Partition type.
    pub kind: u8,
    /// First LBA.
    pub first_lba: u32,
    /// Sectors.
    pub sectors: u32,
}

/// How the MBR relates to a GPT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MbrForm {
    /// No `0xEE` entry: a legacy MBR disk.
    Legacy,
    /// Exactly one `0xEE` entry and no other partitions: the form the UEFI spec requires.
    Protective,
    /// `0xEE` next to other partitions: a hybrid MBR (legitimate on some dual-boot setups,
    /// also a tampering technique; reported).
    Hybrid,
}

/// A parsed MBR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Mbr {
    /// `0x55AA` at offset 510.
    pub signature_ok: bool,
    /// Disk signature at offset 440.
    pub disk_signature: u32,
    /// SHA-256 of the 440 bytes of boot code.
    pub boot_code_sha256: String,
    /// Whether the boot code is all zeros.
    pub boot_code_empty: bool,
    /// Non-empty entries (type ≠ 0).
    pub entries: Vec<MbrEntry>,
    /// Relation to a GPT.
    pub form: MbrForm,
    /// Entries whose boot indicator is neither `0x00` nor `0x80`.
    pub invalid_status: u8,
}

impl Mbr {
    /// Whether a GPT is expected after this MBR.
    #[must_use]
    pub fn expects_gpt(&self) -> bool {
        matches!(self.form, MbrForm::Protective | MbrForm::Hybrid)
    }
}

/// Parses LBA 0. Returns `None` if `sector` is shorter than 512 bytes.
#[must_use]
pub fn parse(sector: &[u8]) -> Option<Mbr> {
    let s = sector.get(..MBR_LEN)?;
    let code = s.get(..BOOT_CODE_LEN)?;
    let mut entries = Vec::new();
    let mut invalid_status = 0_u8;
    for slot in 0..4_u8 {
        let at = 446_usize.checked_add(usize::from(slot).checked_mul(16)?)?;
        let e = s.get(at..at.checked_add(16)?)?;
        let kind = *e.get(4)?;
        if kind == 0 {
            continue;
        }
        let status = *e.first()?;
        if status != 0 && status != 0x80 {
            invalid_status = invalid_status.saturating_add(1);
        }
        entries.push(MbrEntry {
            slot,
            status,
            kind,
            first_lba: u32_at(e, 8)?,
            sectors: u32_at(e, 12)?,
        });
    }
    let protective = entries
        .iter()
        .filter(|e| e.kind == TYPE_GPT_PROTECTIVE)
        .count();
    let form = match (protective, entries.len()) {
        (0, _) => MbrForm::Legacy,
        (1, 1) => MbrForm::Protective,
        _ => MbrForm::Hybrid,
    };
    Some(Mbr {
        signature_ok: s.get(510..512) == Some([0x55, 0xAA].as_slice()),
        disk_signature: u32_at(s, 440)?,
        boot_code_sha256: sha256_hex(code),
        boot_code_empty: code.iter().all(|b| *b == 0),
        entries,
        form,
        invalid_status,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn entry(s: &mut [u8], slot: usize, kind: u8, first: u32, n: u32) {
        let at = 446 + slot * 16;
        s[at + 4] = kind;
        s[at + 8..at + 12].copy_from_slice(&first.to_le_bytes());
        s[at + 12..at + 16].copy_from_slice(&n.to_le_bytes());
    }

    #[test]
    fn forms() {
        let mut s = vec![0_u8; 512];
        s[510] = 0x55;
        s[511] = 0xAA;
        entry(&mut s, 0, TYPE_GPT_PROTECTIVE, 1, u32::MAX);
        let m = parse(&s).unwrap();
        assert_eq!(m.form, MbrForm::Protective);
        assert!(m.signature_ok && m.boot_code_empty && m.expects_gpt());
        entry(&mut s, 1, 0x07, 2048, 100);
        assert_eq!(parse(&s).unwrap().form, MbrForm::Hybrid);
        entry(&mut s, 0, 0x0C, 2048, 100);
        s[446] = 0x12;
        let m = parse(&s).unwrap();
        assert_eq!(m.form, MbrForm::Legacy);
        assert_eq!(m.invalid_status, 1);
        assert!(parse(&s[..511]).is_none());
    }
}
