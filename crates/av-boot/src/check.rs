// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Boot-record checks (D-156): structural checks of the current layout (no baseline needed) and
//! the diff of the current layout against a baseline.
//!
//! FAT32 keeps a free-cluster counter in its FSInfo sector, which changes with every write to
//! the ESP; the FSInfo sector and its backup copy are excluded from the boot-area comparison so
//! that ordinary updates do not look like tampering. ESP file changes are warnings, not
//! critical: Windows updates replace `bootmgfw.efi` legitimately, so a changed boot file needs
//! a human (or a signature check) to judge.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::baseline::Baseline;
use crate::bytes::u16_at;
use crate::layout::{Layout, RegionKind};
use crate::mbr::MbrForm;
use crate::vbr::{VbrKind, summarize};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational.
    Info,
    /// Needs a look (legitimate causes exist).
    Warning,
    /// Boot code or partition structures changed or are invalid.
    Critical,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// Stable code (`MBR-BOOT-CODE-CHANGED`, ...).
    pub code: &'static str,
    /// Human-readable detail.
    pub message: String,
}

fn f(severity: Severity, code: &'static str, message: String) -> Finding {
    Finding {
        severity,
        code,
        message,
    }
}

/// The most severe finding, `None` if there are none.
#[must_use]
pub fn worst(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|x| x.severity).max()
}

/// Structural checks that need no baseline.
#[must_use]
pub fn structural(layout: &Layout) -> Vec<Finding> {
    let mut out = Vec::new();
    if !layout.mbr.signature_ok {
        out.push(f(
            Severity::Critical,
            "MBR-SIGNATURE-MISSING",
            "sector 0 has no 0x55AA boot signature".into(),
        ));
    }
    if layout.mbr.invalid_status > 0 {
        out.push(f(
            Severity::Warning,
            "MBR-BAD-STATUS",
            format!(
                "{} partition entries have an invalid boot indicator",
                layout.mbr.invalid_status
            ),
        ));
    }
    if layout.mbr.form == MbrForm::Hybrid {
        out.push(f(
            Severity::Warning,
            "MBR-HYBRID",
            "hybrid MBR: a GPT protective entry next to other MBR partitions".into(),
        ));
    }
    if let (Some(p), Some(b)) = (&layout.gpt_primary, &layout.gpt_backup) {
        if layout.mbr.form == MbrForm::Legacy {
            out.push(f(
                Severity::Warning,
                "MBR-NOT-PROTECTIVE",
                "a GPT is present but the MBR has no protective entry".into(),
            ));
        }
        if let Some(e) = &p.error {
            out.push(f(
                Severity::Critical,
                "GPT-PRIMARY-INVALID",
                format!("primary GPT: {e}"),
            ));
        }
        if let Some(e) = &b.error {
            out.push(f(
                Severity::Critical,
                "GPT-BACKUP-INVALID",
                format!("backup GPT at LBA {}: {e}", b.lba),
            ));
        }
        if let (Some(ph), Some(bh)) = (&p.header, &b.header) {
            let same = ph.disk_guid == bh.disk_guid
                && ph.entries_crc == bh.entries_crc
                && ph.first_usable == bh.first_usable
                && ph.last_usable == bh.last_usable
                && ph.alternate_lba == bh.my_lba
                && bh.alternate_lba == ph.my_lba;
            if !same {
                out.push(f(Severity::Critical, "GPT-COPIES-DIFFER", "primary and backup GPT disagree (disk GUID, entries, usable range or cross references)".into()));
            }
        }
    }
    let sectors = layout
        .disk_size
        .checked_div(u64::from(layout.sector_size))
        .unwrap_or(0);
    let mut parts: Vec<_> = layout.partitions.iter().collect();
    parts.sort_by_key(|p| p.first_lba);
    for w in parts.windows(2) {
        if let [a, b] = w
            && b.first_lba <= a.last_lba
        {
            out.push(f(
                Severity::Warning,
                "PARTITIONS-OVERLAP",
                format!("partitions {} and {} overlap", a.index, b.index),
            ));
        }
    }
    for p in &layout.partitions {
        if p.last_lba >= sectors {
            out.push(f(
                Severity::Warning,
                "PARTITION-BEYOND-DISK",
                format!("partition {} ends beyond the disk", p.index),
            ));
        }
    }
    for u in &layout.unreadable {
        out.push(f(Severity::Info, "REGION-UNREADABLE", u.clone()));
    }
    if let Some(esp) = &layout.esp {
        match &esp.result {
            crate::esp::EspResult::Unreadable(m) => {
                out.push(f(
                    Severity::Warning,
                    "ESP-UNREADABLE",
                    format!("EFI System Partition: {m}"),
                ));
            }
            crate::esp::EspResult::Listing(l) => {
                if l.damaged > 0 {
                    out.push(f(
                        Severity::Warning,
                        "ESP-DAMAGED",
                        format!("{} damaged FAT entries or chains in the ESP", l.damaged),
                    ));
                }
                if let Some(h) = l.stopped_by {
                    out.push(f(
                        Severity::Info,
                        "ESP-INCOMPLETE",
                        format!("ESP walk stopped: {h}"),
                    ));
                }
            }
        }
    }
    out
}

/// Byte ranges of a FAT32 boot area that legitimately change (FSInfo and its backup).
fn volatile_ranges(area: &[u8], sector: usize) -> Vec<(usize, usize)> {
    if summarize(area).kind != VbrKind::Fat32 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let fsinfo = usize::from(u16_at(area, 0x30).unwrap_or(0));
    let backup = usize::from(u16_at(area, 0x32).unwrap_or(0));
    for s in [fsinfo, backup.saturating_add(fsinfo)] {
        if s != 0 && s != 0xFFFF {
            let start = s.saturating_mul(sector);
            out.push((start, start.saturating_add(sector)));
        }
    }
    out
}

fn diff_bytes(a: &[u8], b: &[u8], skip: &[(usize, usize)]) -> (usize, Option<usize>) {
    let mut count = a.len().abs_diff(b.len());
    let mut first = if a.len() == b.len() {
        None
    } else {
        Some(a.len().min(b.len()))
    };
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        if x != y && !skip.iter().any(|(s, e)| i >= *s && i < *e) {
            count = count.saturating_add(1);
            first = Some(first.map_or(i, |f| f.min(i)));
        }
    }
    (count, first)
}

/// Differences between `baseline` and the current `layout`.
#[must_use]
pub fn diff(baseline: &Baseline, layout: &Layout) -> Vec<Finding> {
    let mut out = Vec::new();
    if baseline.sector_size != layout.sector_size || baseline.disk_size != layout.disk_size {
        out.push(f(
            Severity::Critical,
            "GEOMETRY-CHANGED",
            format!(
                "disk geometry differs from the baseline ({} B sectors / {} B now, {} B sectors / {} B then): wrong disk or a resized one",
                layout.sector_size, layout.disk_size, baseline.sector_size, baseline.disk_size
            ),
        ));
        return out;
    }
    let sector = usize::try_from(layout.sector_size).unwrap_or(512);
    for r in &baseline.regions {
        let Some(now) = layout.region(r.kind, r.index) else {
            out.push(f(
                Severity::Critical,
                "REGION-MISSING",
                format!(
                    "{:?} {} (LBA {}) is no longer present",
                    r.kind, r.index, r.lba
                ),
            ));
            continue;
        };
        if now.lba != r.lba {
            out.push(f(
                Severity::Critical,
                "REGION-MOVED",
                format!(
                    "{:?} {} moved from LBA {} to {}",
                    r.kind, r.index, r.lba, now.lba
                ),
            ));
            continue;
        }
        match r.kind {
            RegionKind::Mbr => {
                let code = |b: &[u8]| b.get(..440).unwrap_or_default().to_vec();
                let table = |b: &[u8]| b.get(440..512).unwrap_or_default().to_vec();
                if code(&r.bytes) != code(&now.bytes) {
                    let (n, first) = diff_bytes(&code(&r.bytes), &code(&now.bytes), &[]);
                    out.push(f(
                        Severity::Critical,
                        "MBR-BOOT-CODE-CHANGED",
                        format!(
                            "{n} bytes of MBR boot code changed (first at offset {})",
                            first.unwrap_or(0)
                        ),
                    ));
                }
                if table(&r.bytes) != table(&now.bytes) {
                    out.push(f(
                        Severity::Critical,
                        "MBR-TABLE-CHANGED",
                        "MBR disk signature or partition table changed".into(),
                    ));
                }
                if r.bytes.get(512..) != now.bytes.get(512..) {
                    out.push(f(
                        Severity::Warning,
                        "MBR-SECTOR-TAIL-CHANGED",
                        "bytes after the first 512 of sector 0 changed".into(),
                    ));
                }
            }
            kind => {
                let skip = if kind == RegionKind::Vbr {
                    volatile_ranges(&r.bytes, sector)
                } else {
                    Vec::new()
                };
                let (n, first) = diff_bytes(&r.bytes, &now.bytes, &skip);
                if n > 0 {
                    let code = match kind {
                        RegionKind::GptPrimaryHeader => "GPT-PRIMARY-HEADER-CHANGED",
                        RegionKind::GptPrimaryEntries => "GPT-PRIMARY-ENTRIES-CHANGED",
                        RegionKind::GptBackupHeader => "GPT-BACKUP-HEADER-CHANGED",
                        RegionKind::GptBackupEntries => "GPT-BACKUP-ENTRIES-CHANGED",
                        RegionKind::Vbr | RegionKind::Mbr => "VBR-CHANGED",
                    };
                    out.push(f(
                        Severity::Critical,
                        code,
                        format!(
                            "{kind:?} {} at LBA {}: {n} bytes changed (first at offset {})",
                            r.index,
                            r.lba,
                            first.unwrap_or(0)
                        ),
                    ));
                }
            }
        }
    }
    for now in &layout.regions {
        if baseline.region(now.kind, now.index).is_none() {
            out.push(f(
                Severity::Info,
                "REGION-NEW",
                format!(
                    "{:?} {} (LBA {}) is not in the baseline",
                    now.kind, now.index, now.lba
                ),
            ));
        }
    }
    // ESP files.
    let then: BTreeMap<&str, _> = baseline
        .esp_files
        .iter()
        .map(|e| (e.path.as_str(), e))
        .collect();
    let current: BTreeMap<&str, _> = layout
        .esp
        .as_ref()
        .map(|e| e.files().iter().map(|x| (x.path.as_str(), x)).collect())
        .unwrap_or_default();
    let boot_file = |p: &str| p.to_ascii_lowercase().ends_with(".efi");
    for (p, e) in &then {
        match current.get(p) {
            None => out.push(f(
                if boot_file(p) {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                "ESP-FILE-REMOVED",
                format!("{p} was removed from the ESP"),
            )),
            Some(now) => {
                let now_hash = now.sha256.as_deref().map(str::to_owned);
                let then_hash = e.sha256.map(|h| crate::bytes::hex(&h));
                if now.size != e.size || now_hash != then_hash {
                    out.push(f(
                        if boot_file(p) {
                            Severity::Warning
                        } else {
                            Severity::Info
                        },
                        "ESP-FILE-CHANGED",
                        format!("{p} changed (size {} → {})", e.size, now.size),
                    ));
                }
            }
        }
    }
    for p in current.keys() {
        if !then.contains_key(p) {
            out.push(f(
                if boot_file(p) {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                "ESP-FILE-ADDED",
                format!("{p} was added to the ESP"),
            ));
        }
    }
    out
}
