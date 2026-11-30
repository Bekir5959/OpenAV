// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Counters of the decision path (D-202): every fail-open event is counted, never silent.
//!
//! The client receives them as a `Stats` message (`av_driver_proto`); the counters saturate at
//! `u64::MAX` and never wrap, as the protocol states.

use core::sync::atomic::{AtomicU64, Ordering};

use av_driver_proto::Stats as WireStats;

use crate::control::mode_to_wire;
use crate::policy::{Action, Mode, SendOutcome, Verdict};

/// Live counters.
#[derive(Debug, Default)]
pub struct Stats {
    requests: AtomicU64,
    allowed_verdicts: AtomicU64,
    blocked_verdicts: AtomicU64,
    denied: AtomicU64,
    no_client: AtomicU64,
    timeouts: AtomicU64,
    bad_replies: AtomicU64,
    busy: AtomicU64,
    failures: AtomicU64,
    not_sent: AtomicU64,
}

/// A copy of the counters at one point in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// Decision points seen (executable section creations not passed through).
    pub requests: u64,
    /// `Allow` verdicts received.
    pub allowed_verdicts: u64,
    /// `Block` verdicts received (applied or, in `Audit`, only counted).
    pub blocked_verdicts: u64,
    /// Section creations denied (`Block` in `Enforce`).
    pub denied: u64,
    /// Fail-open: no client connected.
    pub no_client: u64,
    /// Fail-open: the client did not answer in time.
    pub timeouts: u64,
    /// Fail-open: malformed reply.
    pub bad_replies: u64,
    /// Fail-open: in-flight limit reached.
    pub busy: u64,
    /// Fail-open: a kernel API failed.
    pub failures: u64,
    /// Not sent because the mode is `Off`.
    pub not_sent: u64,
}

fn bump(counter: &AtomicU64) {
    // `fetch_update` with `checked_add`: stops at u64::MAX instead of wrapping to zero.
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_add(1));
}

impl Stats {
    /// All counters at zero (usable in a `static`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            allowed_verdicts: AtomicU64::new(0),
            blocked_verdicts: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            no_client: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            bad_replies: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            not_sent: AtomicU64::new(0),
        }
    }

    /// Records one decision point: its outcome and the action taken.
    pub fn record(&self, outcome: SendOutcome, action: Action) {
        bump(&self.requests);
        bump(match outcome {
            SendOutcome::Verdict(Verdict::Allow) => &self.allowed_verdicts,
            SendOutcome::Verdict(Verdict::Block) => &self.blocked_verdicts,
            SendOutcome::NoClient => &self.no_client,
            SendOutcome::Timeout => &self.timeouts,
            SendOutcome::BadReply => &self.bad_replies,
            SendOutcome::Busy => &self.busy,
            SendOutcome::Failed => &self.failures,
            SendOutcome::NotSent => &self.not_sent,
        });
        if action == Action::Deny {
            bump(&self.denied);
        }
    }

    /// The current values.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        StatsSnapshot {
            requests: get(&self.requests),
            allowed_verdicts: get(&self.allowed_verdicts),
            blocked_verdicts: get(&self.blocked_verdicts),
            denied: get(&self.denied),
            no_client: get(&self.no_client),
            timeouts: get(&self.timeouts),
            bad_replies: get(&self.bad_replies),
            busy: get(&self.busy),
            failures: get(&self.failures),
            not_sent: get(&self.not_sent),
        }
    }
}

impl StatsSnapshot {
    /// The wire `Stats` message for this snapshot, the current mode and the number of protected
    /// processes (at most 16, so it always fits the protocol's `u8`).
    #[must_use]
    pub fn to_wire(&self, mode: Mode, protected_pids: usize) -> WireStats {
        WireStats {
            requests: self.requests,
            allowed_verdicts: self.allowed_verdicts,
            blocked_verdicts: self.blocked_verdicts,
            denied: self.denied,
            no_client: self.no_client,
            timeouts: self.timeouts,
            bad_replies: self.bad_replies,
            busy: self.busy,
            failures: self.failures,
            not_sent: self.not_sent,
            mode: mode_to_wire(mode),
            protected_pids: u8::try_from(protected_pids).unwrap_or(u8::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Mode, apply};

    #[test]
    fn every_outcome_has_its_own_counter_and_requests_counts_all() {
        let s = Stats::new();
        let outcomes = [
            SendOutcome::Verdict(Verdict::Allow),
            SendOutcome::Verdict(Verdict::Block),
            SendOutcome::NoClient,
            SendOutcome::Timeout,
            SendOutcome::BadReply,
            SendOutcome::Busy,
            SendOutcome::Failed,
            SendOutcome::NotSent,
        ];
        for outcome in outcomes {
            s.record(outcome, apply(Mode::Enforce, outcome));
        }
        let snap = s.snapshot();
        assert_eq!(
            snap,
            StatsSnapshot {
                requests: 8,
                allowed_verdicts: 1,
                blocked_verdicts: 1,
                denied: 1,
                no_client: 1,
                timeouts: 1,
                bad_replies: 1,
                busy: 1,
                failures: 1,
                not_sent: 1,
            }
        );
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let s = Stats::new();
        s.requests.store(u64::MAX - 1, Ordering::Relaxed);
        s.record(SendOutcome::Busy, Action::Allow);
        s.record(SendOutcome::Busy, Action::Allow);
        assert_eq!(s.snapshot().requests, u64::MAX);
        assert_eq!(s.snapshot().busy, 2);
    }

    #[test]
    fn wire_stats_encode_with_the_protocol() {
        let s = Stats::new();
        s.record(SendOutcome::Timeout, Action::Allow);
        let wire = s.snapshot().to_wire(Mode::Enforce, 3);
        assert_eq!(wire.requests, 1);
        assert_eq!(wire.timeouts, 1);
        assert_eq!(wire.mode, av_driver_proto::Mode::Enforce);
        assert_eq!(wire.protected_pids, 3);
        let mut buf = [0u8; av_driver_proto::STATS_LEN];
        assert_eq!(
            av_driver_proto::encode_stats(&mut buf, &wire),
            Ok(av_driver_proto::STATS_LEN)
        );
        assert_eq!(s.snapshot().to_wire(Mode::Off, 999).protected_pids, u8::MAX);
    }

    #[test]
    fn audit_counts_a_block_verdict_without_denying() {
        let s = Stats::new();
        let outcome = SendOutcome::Verdict(Verdict::Block);
        s.record(outcome, apply(Mode::Audit, outcome));
        let snap = s.snapshot();
        assert_eq!(snap.blocked_verdicts, 1);
        assert_eq!(snap.denied, 0);
    }
}
