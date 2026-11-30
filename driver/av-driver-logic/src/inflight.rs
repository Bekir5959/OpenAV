// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bound on concurrent requests waiting for user mode (D-202, T-266).
//!
//! Every waiting request holds a thread of the requesting process for up to the verdict timeout.
//! Without a bound, a flood of image mappings (or a stuck service) would pin an unbounded number
//! of threads. Over the bound the request is not sent and the mapping proceeds (fail-open,
//! counted as `Busy`).

use core::sync::atomic::{AtomicU32, Ordering};

/// Maximum number of requests waiting for a verdict at the same time.
pub const MAX_IN_FLIGHT: u32 = 64;

/// The counter of waiting requests.
#[derive(Debug)]
pub struct InFlight {
    count: AtomicU32,
    max: u32,
}

impl Default for InFlight {
    fn default() -> Self {
        Self::new(MAX_IN_FLIGHT)
    }
}

impl InFlight {
    /// A counter that admits at most `max` concurrent requests (usable in a `static`).
    #[must_use]
    pub const fn new(max: u32) -> Self {
        Self {
            count: AtomicU32::new(0),
            max,
        }
    }

    /// Takes a slot, or `None` when `max` requests are already waiting. The slot is released when
    /// the guard is dropped.
    pub fn try_enter(&self) -> Option<InFlightGuard<'_>> {
        let mut current = self.count.load(Ordering::Relaxed);
        loop {
            if current >= self.max {
                return None;
            }
            let next = current.checked_add(1)?;
            match self.count.compare_exchange_weak(
                current,
                next,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(InFlightGuard { owner: self }),
                Err(seen) => current = seen,
            }
        }
    }

    /// Number of requests waiting now.
    #[must_use]
    pub fn current(&self) -> u32 {
        self.count.load(Ordering::Relaxed)
    }
}

/// One admitted request; dropping it releases the slot.
#[derive(Debug)]
pub struct InFlightGuard<'a> {
    owner: &'a InFlight,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        // Never below zero: every guard was created by one successful increment.
        let _ = self
            .owner
            .count
            .fetch_update(Ordering::Release, Ordering::Relaxed, |c| c.checked_sub(1));
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::vec::Vec;

    #[test]
    fn admits_up_to_max_and_releases_on_drop() {
        let f = InFlight::new(2);
        let a = f.try_enter().unwrap();
        let b = f.try_enter().unwrap();
        assert!(f.try_enter().is_none());
        assert_eq!(f.current(), 2);
        drop(a);
        assert_eq!(f.current(), 1);
        let c = f.try_enter().unwrap();
        assert!(f.try_enter().is_none());
        drop(b);
        drop(c);
        assert_eq!(f.current(), 0);
    }

    #[test]
    fn zero_admits_nothing() {
        let f = InFlight::new(0);
        assert!(f.try_enter().is_none());
    }

    #[test]
    fn concurrent_entries_never_exceed_the_bound() {
        let f = Arc::new(InFlight::new(4));
        let peak = Arc::new(AtomicU32::new(0));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let f = Arc::clone(&f);
                let peak = Arc::clone(&peak);
                thread::spawn(move || {
                    for _ in 0..2_000 {
                        if let Some(_g) = f.try_enter() {
                            peak.fetch_max(f.current(), Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(peak.load(Ordering::Relaxed) <= 4);
        assert_eq!(f.current(), 0);
    }
}
