// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The single connected user-mode client (D-203).
//!
//! The Filter Manager port admits one connection (`MaxConnections = 1`); this cell additionally
//! records the client's process ID, captured in the connect callback, so that the I/O path can
//! pass the client's own image mappings through (no request about itself, T-268) and so that only
//! the client's process may change the mode or the protected table.

use core::sync::atomic::{AtomicU64, Ordering};

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    /// PID 0 cannot be a client.
    InvalidPid,
    /// Another client is connected.
    AlreadyConnected,
}

/// The connected client's PID, or 0.
#[derive(Debug)]
pub struct ClientCell(AtomicU64);

impl Default for ClientCell {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientCell {
    /// No client (usable in a `static`).
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Records `pid` as the client.
    ///
    /// # Errors
    /// [`ConnectError::InvalidPid`] for 0; [`ConnectError::AlreadyConnected`] when a client is
    /// recorded (the earlier client keeps the connection).
    pub fn connect(&self, pid: u64) -> Result<(), ConnectError> {
        if pid == 0 {
            return Err(ConnectError::InvalidPid);
        }
        self.0
            .compare_exchange(0, pid, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| ConnectError::AlreadyConnected)
    }

    /// Forgets the client; returns its PID (0 when none was connected).
    pub fn disconnect(&self) -> u64 {
        self.0.swap(0, Ordering::AcqRel)
    }

    /// The client's PID, if one is connected.
    #[must_use]
    pub fn pid(&self) -> Option<u64> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            pid => Some(pid),
        }
    }

    /// Whether `pid` is the connected client.
    #[must_use]
    pub fn is_client(&self, pid: u64) -> bool {
        pid != 0 && self.0.load(Ordering::Acquire) == pid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_client_at_a_time() {
        let c = ClientCell::new();
        assert_eq!(c.pid(), None);
        c.connect(100).unwrap();
        assert_eq!(c.connect(200), Err(ConnectError::AlreadyConnected));
        assert!(c.is_client(100));
        assert!(!c.is_client(200));
        assert_eq!(c.disconnect(), 100);
        assert_eq!(c.pid(), None);
        c.connect(200).unwrap();
        assert!(c.is_client(200));
    }

    #[test]
    fn pid_zero_is_never_a_client() {
        let c = ClientCell::new();
        assert_eq!(c.connect(0), Err(ConnectError::InvalidPid));
        assert!(!c.is_client(0));
        assert_eq!(c.disconnect(), 0);
    }
}
