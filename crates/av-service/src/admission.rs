// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Admission of IPC connections (D-230).
//!
//! A connection is served by one thread and may wait for its request up to the read deadline.
//! Clients are verified by their image only, so a user without administrator rights can run
//! the genuine `av-cli` or `av-agent`, connect and send nothing. Without limits per client,
//! a handful of such connections would fill every slot; the watchdog's pings would be dropped
//! and the watchdog would restart a healthy service again and again.
//!
//! * Ordinary clients (no administrator rights) share [`ORDINARY_SLOTS`]; each process may
//!   hold [`MAX_PER_PROCESS`] and each user [`MAX_PER_USER`] of them.
//! * Administrators (the watchdog runs as `SYSTEM`) use the same slots and, when those are
//!   taken, [`RESERVED_ADMIN_SLOTS`] more that ordinary clients can never occupy.
//! * An ordinary client must send its request within [`ORDINARY_READ_TIMEOUT`].
//!
//! The peer is identified by the operating system before it is admitted; nothing here depends
//! on what the client sends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use av_ipc::PeerInfo;

/// Slots every client can use.
pub const ORDINARY_SLOTS: usize = 16;
/// Further slots only administrators can use (the watchdog's pings and an administrator's
/// commands always find one, whatever ordinary clients do).
pub const RESERVED_ADMIN_SLOTS: usize = 4;
/// Connections one process without administrator rights may hold at a time.
pub const MAX_PER_PROCESS: usize = 2;
/// Connections one user without administrator rights may hold at a time (all sessions).
pub const MAX_PER_USER: usize = 4;
/// How long a client without administrator rights may take to send its request.
pub const ORDINARY_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a connection was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Every slot this client may use is taken.
    Full,
    /// This process already holds [`MAX_PER_PROCESS`] connections.
    Process,
    /// This user already holds [`MAX_PER_USER`] connections.
    User,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => write!(f, "too many concurrent IPC connections"),
            Self::Process => write!(f, "too many concurrent IPC connections of one process"),
            Self::User => write!(f, "too many concurrent IPC connections of one user"),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    /// Connections in the ordinary slots.
    ordinary: usize,
    /// Connections in the reserved slots.
    reserved: usize,
    per_process: HashMap<u32, usize>,
    per_user: HashMap<String, usize>,
}

/// The connection slots of one service.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    state: Arc<Mutex<State>>,
}

/// An admitted connection; the slot is released when the ticket is dropped.
#[derive(Debug)]
pub struct Ticket {
    state: Arc<Mutex<State>>,
    reserved: bool,
    /// Process and user counted for an ordinary client.
    counted: Option<(u32, String)>,
}

fn lock(m: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn release<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl Admission {
    /// Admits a connection of `peer`, or says why not. Check and count are one step.
    ///
    /// # Errors
    /// [`Refused`].
    pub fn admit(&self, peer: &PeerInfo) -> Result<Ticket, Refused> {
        let mut s = lock(&self.state);
        let ticket = |reserved: bool, counted: Option<(u32, String)>| Ticket {
            state: Arc::clone(&self.state),
            reserved,
            counted,
        };
        if peer.admin {
            if s.ordinary < ORDINARY_SLOTS {
                s.ordinary = s.ordinary.saturating_add(1);
                return Ok(ticket(false, None));
            }
            if s.reserved < RESERVED_ADMIN_SLOTS {
                s.reserved = s.reserved.saturating_add(1);
                return Ok(ticket(true, None));
            }
            return Err(Refused::Full);
        }
        if s.per_process.get(&peer.pid).copied().unwrap_or(0) >= MAX_PER_PROCESS {
            return Err(Refused::Process);
        }
        if s.per_user.get(&peer.user).copied().unwrap_or(0) >= MAX_PER_USER {
            return Err(Refused::User);
        }
        if s.ordinary >= ORDINARY_SLOTS {
            return Err(Refused::Full);
        }
        s.ordinary = s.ordinary.saturating_add(1);
        let n = s.per_process.entry(peer.pid).or_insert(0);
        *n = n.saturating_add(1);
        let n = s.per_user.entry(peer.user.clone()).or_insert(0);
        *n = n.saturating_add(1);
        Ok(ticket(false, Some((peer.pid, peer.user.clone()))))
    }

    /// Connections being served now.
    #[must_use]
    pub fn in_use(&self) -> usize {
        let s = lock(&self.state);
        s.ordinary.saturating_add(s.reserved)
    }

    /// The deadline for the request of `peer`.
    #[must_use]
    pub fn read_timeout(peer: &PeerInfo) -> Duration {
        if peer.admin {
            av_ipc::IO_TIMEOUT
        } else {
            ORDINARY_READ_TIMEOUT.min(av_ipc::IO_TIMEOUT)
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut s = lock(&self.state);
        if self.reserved {
            s.reserved = s.reserved.saturating_sub(1);
        } else {
            s.ordinary = s.ordinary.saturating_sub(1);
        }
        if let Some((pid, user)) = &self.counted {
            release(&mut s.per_process, pid);
            release(&mut s.per_user, user);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(pid: u32, user: &str, admin: bool) -> PeerInfo {
        PeerInfo {
            pid,
            image: "/opt/openav/av-cli".into(),
            user: user.to_string(),
            admin,
            session: Some(1),
        }
    }

    /// Ordinary clients — one process, one user with many processes, many users — can never
    /// take the slots the watchdog needs, and their limits free up when connections end.
    #[test]
    fn ordinary_clients_cannot_starve_the_watchdog() {
        let a = Admission::default();
        let mut held = Vec::new();
        // One process: two connections, then refused.
        held.push(a.admit(&peer(100, "alice", false)).unwrap());
        held.push(a.admit(&peer(100, "alice", false)).unwrap());
        assert_eq!(
            a.admit(&peer(100, "alice", false)).unwrap_err(),
            Refused::Process
        );
        // The same user with more processes: four in all.
        held.push(a.admit(&peer(101, "alice", false)).unwrap());
        held.push(a.admit(&peer(102, "alice", false)).unwrap());
        assert_eq!(
            a.admit(&peer(103, "alice", false)).unwrap_err(),
            Refused::User
        );
        // Many users fill the ordinary slots, never more.
        let mut pid = 1000;
        for user in ["bob", "carol", "dave"] {
            for _ in 0..MAX_PER_USER {
                pid += 1;
                held.push(a.admit(&peer(pid, user, false)).unwrap());
            }
        }
        assert_eq!(a.in_use(), ORDINARY_SLOTS);
        assert_eq!(
            a.admit(&peer(5000, "erin", false)).unwrap_err(),
            Refused::Full
        );
        // The watchdog (SYSTEM) and administrators still get in: the reserved slots.
        let mut admins = Vec::new();
        for i in 0..RESERVED_ADMIN_SLOTS {
            admins.push(
                a.admit(&peer(4, "S-1-5-18", true))
                    .unwrap_or_else(|e| panic!("reserved slot {i}: {e}")),
            );
        }
        assert_eq!(
            a.admit(&peer(4, "S-1-5-18", true)).unwrap_err(),
            Refused::Full
        );
        assert_eq!(a.in_use(), ORDINARY_SLOTS + RESERVED_ADMIN_SLOTS);
        // Ended connections free their slot and their per-process / per-user count.
        admins.clear();
        held.truncate(2);
        assert_eq!(a.in_use(), 2);
        assert_eq!(
            a.admit(&peer(100, "alice", false)).unwrap_err(),
            Refused::Process
        );
        held.clear();
        assert_eq!(a.in_use(), 0);
        let t = a.admit(&peer(100, "alice", false)).unwrap();
        drop(t);
        assert_eq!(a.in_use(), 0);
    }

    /// Administrators use the ordinary slots first, so the reserved ones stay free for the
    /// moment they are needed; they have no per-process limit.
    #[test]
    fn administrators_use_ordinary_slots_first() {
        let a = Admission::default();
        let held: Vec<Ticket> = (0..ORDINARY_SLOTS)
            .map(|_| a.admit(&peer(4, "S-1-5-18", true)).unwrap())
            .collect();
        assert!(held.iter().all(|t| !t.reserved));
        assert!(a.admit(&peer(4, "S-1-5-18", true)).unwrap().reserved);
        assert_eq!(
            a.admit(&peer(7, "alice", false)).unwrap_err(),
            Refused::Full
        );
    }

    #[test]
    fn ordinary_clients_get_a_short_request_deadline() {
        assert_eq!(
            Admission::read_timeout(&peer(1, "alice", false)),
            ORDINARY_READ_TIMEOUT
        );
        assert_eq!(
            Admission::read_timeout(&peer(1, "S-1-5-18", true)),
            av_ipc::IO_TIMEOUT
        );
        assert!(ORDINARY_READ_TIMEOUT < av_ipc::IO_TIMEOUT);
    }
}
