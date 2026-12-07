// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The protected-process table (D-204): a fixed number of slots holding process IDs, lock-free.
//!
//! The object-manager callbacks read it on every process/thread handle open in the system, so it
//! must be cheap and must not block; insertions and removals are rare (the client registers its
//! processes; the process-exit notification removes them). A slot holds a PID or `0` (empty; the
//! System Idle Process has PID 0 and is never registered). Each operation is a single atomic
//! compare-and-swap or load per slot; inserts additionally take a short spin flag (no
//! sleeping wait), so every operation is safe at any IRQL up to `DISPATCH_LEVEL`.
//!
//! PID reuse: an entry is removed in the process-exit notification, which the kernel delivers
//! before the process object — and with it the PID — can be freed, so a stale entry can never
//! protect an unrelated later process (T-271 covers the residual window).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Number of slots: the service, the per-session agents and the worker processes of a few
/// sessions. A full table is reported to the client, never silently ignored.
pub const PROTECTED_SLOTS: usize = av_driver_proto::PID_TABLE_SLOTS;

/// Why a PID could not be inserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectError {
    /// PID 0 is not a valid process to protect.
    InvalidPid,
    /// Every slot is in use.
    Full,
}

/// A fixed table of protected PIDs.
#[derive(Debug)]
pub struct ProtectedPids {
    slots: [AtomicU64; PROTECTED_SLOTS],
    insert_lock: AtomicBool,
}

impl Default for ProtectedPids {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtectedPids {
    /// An empty table (usable in a `static`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU64::new(0) }; PROTECTED_SLOTS],
            insert_lock: AtomicBool::new(false),
        }
    }

    /// Whether `pid` is protected.
    #[must_use]
    pub fn contains(&self, pid: u64) -> bool {
        pid != 0 && self.slots.iter().any(|s| s.load(Ordering::Acquire) == pid)
    }

    /// Adds `pid`; adding a PID that is already present succeeds without a second slot.
    ///
    /// # Errors
    /// [`ProtectError::InvalidPid`] for 0, [`ProtectError::Full`] when no slot is free.
    pub fn insert(&self, pid: u64) -> Result<(), ProtectError> {
        if pid == 0 {
            return Err(ProtectError::InvalidPid);
        }
        // Inserts are rare (client registrations) and short (one pass over the slots); they are
        // serialised so the same PID can never claim two slots. Readers and removals never wait.
        while self
            .insert_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let result = self.insert_locked(pid);
        self.insert_lock.store(false, Ordering::Release);
        result
    }

    fn insert_locked(&self, pid: u64) -> Result<(), ProtectError> {
        if self.contains(pid) {
            return Ok(());
        }
        for slot in &self.slots {
            if slot
                .compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
        Err(ProtectError::Full)
    }

    /// Removes `pid`; returns whether it was present.
    pub fn remove(&self, pid: u64) -> bool {
        if pid == 0 {
            return false;
        }
        let mut removed = false;
        for slot in &self.slots {
            if slot
                .compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                removed = true;
            }
        }
        removed
    }

    /// Empties the table (client disconnect, unload).
    pub fn clear(&self) {
        for slot in &self.slots {
            slot.store(0, Ordering::Release);
        }
    }

    /// Number of protected PIDs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.load(Ordering::Acquire) != 0)
            .count()
    }

    /// Whether no PID is protected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
    fn insert_contains_remove() {
        let t = ProtectedPids::new();
        assert!(t.is_empty());
        assert!(!t.contains(4242));
        t.insert(4242).unwrap();
        assert!(t.contains(4242));
        assert!(!t.contains(4243));
        assert_eq!(t.len(), 1);
        assert!(t.remove(4242));
        assert!(!t.remove(4242));
        assert!(!t.contains(4242));
        assert!(t.is_empty());
    }

    #[test]
    fn pid_zero_is_rejected_and_never_contained() {
        let t = ProtectedPids::new();
        assert_eq!(t.insert(0), Err(ProtectError::InvalidPid));
        assert!(!t.contains(0));
        assert!(!t.remove(0));
    }

    #[test]
    fn duplicate_insert_uses_one_slot() {
        let t = ProtectedPids::new();
        t.insert(8).unwrap();
        t.insert(8).unwrap();
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn full_table_is_an_error_not_a_silent_drop() {
        let t = ProtectedPids::new();
        for pid in 1..=PROTECTED_SLOTS as u64 {
            t.insert(pid * 4).unwrap();
        }
        assert_eq!(t.insert(9999), Err(ProtectError::Full));
        assert!(!t.contains(9999));
        // An existing PID is still accepted when full.
        assert_eq!(t.insert(4), Ok(()));
        assert!(t.remove(4));
        t.insert(9999).unwrap();
        assert!(t.contains(9999));
    }

    #[test]
    fn clear_empties_the_table() {
        let t = ProtectedPids::new();
        t.insert(12).unwrap();
        t.insert(16).unwrap();
        t.clear();
        assert!(t.is_empty());
        assert!(!t.contains(12));
    }

    #[test]
    fn concurrent_inserts_of_the_same_pid_leave_one_entry() {
        for _ in 0..200 {
            let t = Arc::new(ProtectedPids::new());
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let t = Arc::clone(&t);
                    thread::spawn(move || t.insert(77).unwrap())
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
            assert!(t.contains(77));
            assert_eq!(t.len(), 1);
            assert!(t.remove(77));
            assert!(!t.contains(77));
        }
    }

    #[test]
    fn concurrent_distinct_inserts_fill_distinct_slots() {
        let t = Arc::new(ProtectedPids::new());
        let handles: Vec<_> = (1..=PROTECTED_SLOTS as u64)
            .map(|pid| {
                let t = Arc::clone(&t);
                thread::spawn(move || t.insert(pid * 4).unwrap())
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(t.len(), PROTECTED_SLOTS);
        for pid in 1..=PROTECTED_SLOTS as u64 {
            assert!(t.contains(pid * 4));
        }
    }
}
