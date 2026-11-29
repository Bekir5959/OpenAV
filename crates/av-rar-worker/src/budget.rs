// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The worker's own budget (D-19): the limits the client announced in `Open`, enforced on the
//! bytes and entries UnRAR actually produces. Same semantics as the scanner's budget (total
//! bytes, per-entry bytes, entries, ratio above a floor, absolute deadline); the client still
//! charges everything it receives to its own budget again.

use std::time::{Duration, Instant};

use av_rar_proto::{Limit, Open};

/// Counters and limits of one walk.
#[derive(Debug, Clone)]
pub struct Budget {
    max_total: u64,
    max_entry: u64,
    max_entries: u64,
    max_ratio: u64,
    ratio_floor: u64,
    /// `None` = no deadline.
    deadline: Option<Instant>,
    unpacked: u64,
    entries: u64,
}

impl Budget {
    /// A budget for the limits of `open`; the clock starts now.
    #[must_use]
    pub fn new(open: &Open) -> Self {
        Self {
            max_total: open.max_total,
            max_entry: open.max_entry,
            max_entries: open.max_entries,
            max_ratio: open.max_ratio,
            ratio_floor: open.ratio_floor,
            deadline: open
                .deadline_ms
                .and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms))),
            unpacked: 0,
            entries: 0,
        }
    }

    /// Bytes handed out so far.
    #[must_use]
    pub fn unpacked(&self) -> u64 {
        self.unpacked
    }

    /// Entries counted so far.
    #[must_use]
    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// Per-entry byte limit.
    #[must_use]
    pub fn max_entry(&self) -> u64 {
        self.max_entry
    }

    /// Ratio limit.
    #[must_use]
    pub fn max_ratio(&self) -> u64 {
        self.max_ratio
    }

    /// Size at which the ratio check starts.
    #[must_use]
    pub fn ratio_floor(&self) -> u64 {
        self.ratio_floor
    }

    /// Remaining total byte allowance.
    #[must_use]
    pub fn remaining_bytes(&self) -> u64 {
        self.max_total.saturating_sub(self.unpacked)
    }

    /// Checks the deadline.
    ///
    /// # Errors
    /// [`Limit::Deadline`] once it has passed.
    pub fn check_deadline(&self) -> Result<(), Limit> {
        match self.deadline {
            Some(deadline) if Instant::now() > deadline => Err(Limit::Deadline),
            _ => Ok(()),
        }
    }

    /// Counts one more entry.
    ///
    /// # Errors
    /// When the entry count or the deadline is exceeded.
    pub fn charge_entry(&mut self) -> Result<(), Limit> {
        self.check_deadline()?;
        self.entries = self.entries.saturating_add(1);
        if self.entries > self.max_entries {
            Err(Limit::Entries)
        } else {
            Ok(())
        }
    }

    /// Charges handed-out bytes; they are counted even when an error is returned.
    ///
    /// # Errors
    /// When the total byte limit or the deadline is exceeded.
    pub fn charge_bytes(&mut self, n: u64) -> Result<(), Limit> {
        self.unpacked = self.unpacked.saturating_add(n);
        self.check_deadline()?;
        if self.unpacked > self.max_total {
            Err(Limit::TotalBytes)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(deadline_ms: Option<u64>) -> Open {
        Open {
            max_total: 10,
            max_entry: 4,
            max_entries: 2,
            max_ratio: 100,
            ratio_floor: 1,
            deadline_ms,
            max_dict_kb: 128,
            container_len: 0,
        }
    }

    #[test]
    fn limits_are_enforced() {
        let mut b = Budget::new(&open(None));
        assert_eq!(b.charge_entry(), Ok(()));
        assert_eq!(b.charge_entry(), Ok(()));
        assert_eq!(b.charge_entry(), Err(Limit::Entries));
        assert_eq!(b.charge_bytes(10), Ok(()));
        assert_eq!(b.remaining_bytes(), 0);
        assert_eq!(b.charge_bytes(1), Err(Limit::TotalBytes));
        assert_eq!(b.unpacked(), 11, "counted even when refused");
        assert_eq!(b.check_deadline(), Ok(()), "no deadline");
    }

    #[test]
    fn deadline_is_absolute() {
        let b = Budget::new(&open(Some(0)));
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(b.check_deadline(), Err(Limit::Deadline));
        let mut b = Budget::new(&open(Some(0)));
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(b.charge_entry(), Err(Limit::Deadline));
        assert_eq!(b.entries(), 0);
        let b = Budget::new(&open(Some(60_000)));
        assert_eq!(b.check_deadline(), Ok(()));
        // A deadline too far away to represent means none.
        let b = Budget::new(&open(Some(u64::MAX)));
        assert_eq!(b.check_deadline(), Ok(()));
    }
}
