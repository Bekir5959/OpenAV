// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Decisions of the early-launch anti-malware driver `openavelam.sys` (Phase 13 WP 7, D-446).
//!
//! The boot loader starts the ELAM driver before every other boot-start driver, and the kernel
//! asks it about each of them (`BdCbInitializeImage`). OpenAV has no boot-driver signature data
//! yet, so the driver classifies every image as *unknown*: Windows' default early-launch policy
//! ("good, unknown and bad but boot critical") loads unknown images, so the driver can never stop
//! the machine from booting. Its job is to *report* what was loaded: one System log record per
//! boot driver, with the facts the kernel hands over (name, publisher, whether the image failed
//! code integrity). The decision of what to log is kept here, host-tested.

use core::sync::atomic::{AtomicU32, Ordering};

/// Records written per boot at most. A Windows 10/11 boot loads about 100–200 boot-start
/// drivers; the limit keeps the driver within the early-launch time budget (0.5 ms per image,
/// 50 ms in total) even on a machine with an unusual number of them.
pub const MAX_RECORDS: u32 = 512;

/// The `BDCB_CLASSIFICATION` values (`ntddk.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Classification {
    /// `BdCbClassificationUnknownImage`.
    Unknown = 0,
    /// `BdCbClassificationKnownGoodImage`.
    KnownGood = 1,
    /// `BdCbClassificationKnownBadImage`.
    KnownBad = 2,
    /// `BdCbClassificationKnownBadImageBootCritical`.
    KnownBadBootCritical = 3,
}

/// `BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY`: the image failed the code-integrity check.
pub const IMAGEFLAGS_FAILED_CODE_INTEGRITY: u32 = 1;

/// The `BDCB_CALLBACK_TYPE` value of an image to classify (`BdCbInitializeImage`).
pub const CALLBACK_INITIALIZE_IMAGE: u32 = 1;

/// What the driver answers for a boot driver: always *unknown* (no signature data; passive mode
/// first, CLAUDE.md §5). An unknown image is loaded by every early-launch policy except
/// "good only", which an administrator sets on purpose.
#[must_use]
pub const fn classify(_image_flags: u32) -> Classification {
    Classification::Unknown
}

/// One System log record about a boot driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The classification the driver returned.
    pub classification: Classification,
    /// Whether the kernel reported a failed code-integrity check.
    pub failed_code_integrity: bool,
    /// Event ID: 3 for a boot driver, 4 for one that failed code integrity (a warning).
    pub event_id: u16,
}

/// The record for a boot driver with these flags.
#[must_use]
pub const fn record_for(image_flags: u32) -> Record {
    let failed = image_flags & IMAGEFLAGS_FAILED_CODE_INTEGRITY != 0;
    Record {
        classification: classify(image_flags),
        failed_code_integrity: failed,
        event_id: if failed { 4 } else { 3 },
    }
}

/// Counts records against [`MAX_RECORDS`]; the last admitted one says that later ones are left
/// out.
#[derive(Debug)]
pub struct RecordBudget {
    used: AtomicU32,
}

/// Whether a record may be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Write it.
    Yes,
    /// Write it and say that the limit is reached (later boot drivers are not recorded).
    Last,
    /// The limit was reached: do not write it.
    No,
}

impl RecordBudget {
    /// A fresh budget.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            used: AtomicU32::new(0),
        }
    }

    /// Takes one record from the budget.
    pub fn admit(&self) -> Admit {
        let previous = self
            .used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_RECORDS).then(|| n.saturating_add(1))
            });
        match previous {
            Ok(n) if n.saturating_add(1) == MAX_RECORDS => Admit::Last,
            Ok(_) => Admit::Yes,
            Err(_) => Admit::No,
        }
    }

    /// Records admitted so far.
    #[must_use]
    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }
}

impl Default for RecordBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// The last `max` UTF-16 units of `text` (the end of a path names the file).
#[must_use]
pub fn tail(text: &[u16], max: usize) -> &[u16] {
    text.get(text.len().saturating_sub(max)..).unwrap_or(text)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn every_image_is_unknown_so_none_is_ever_refused() {
        for flags in [0, IMAGEFLAGS_FAILED_CODE_INTEGRITY, u32::MAX] {
            assert_eq!(classify(flags), Classification::Unknown);
        }
        assert_eq!(Classification::Unknown as u32, 0);
        assert_eq!(Classification::KnownBadBootCritical as u32, 3);
    }

    #[test]
    fn failed_code_integrity_is_a_separate_event() {
        let good = record_for(0);
        assert!(!good.failed_code_integrity);
        assert_eq!(good.event_id, 3);
        let bad = record_for(IMAGEFLAGS_FAILED_CODE_INTEGRITY | 0x10);
        assert!(bad.failed_code_integrity);
        assert_eq!(bad.event_id, 4);
        assert_eq!(bad.classification, Classification::Unknown);
    }

    #[test]
    fn the_budget_admits_exactly_max_records_and_marks_the_last() {
        let budget = RecordBudget::new();
        for _ in 0..MAX_RECORDS - 1 {
            assert_eq!(budget.admit(), Admit::Yes);
        }
        assert_eq!(budget.admit(), Admit::Last);
        assert_eq!(budget.admit(), Admit::No);
        assert_eq!(budget.admit(), Admit::No);
        assert_eq!(budget.used(), MAX_RECORDS);
    }

    #[test]
    fn tail_keeps_the_end_of_a_path() {
        let path: [u16; 6] = b"a\\b.sy".map(u16::from);
        assert_eq!(tail(&path, 4), &path[2..]);
        assert_eq!(tail(&path, 10), &path[..]);
        assert_eq!(tail(&path, 0), &[] as &[u16]);
        assert_eq!(tail(&[], 3), &[] as &[u16]);
    }
}
