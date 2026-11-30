// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Policy modes and the fail-open rule (D-202).
//!
//! The driver asks user mode for a verdict and gets one [`SendOutcome`]. [`apply`] turns the mode
//! and the outcome into the one thing the kernel does: let the section creation proceed or fail
//! it with `STATUS_ACCESS_DENIED`. Only an explicit `Block` verdict in `Enforce` mode denies;
//! every failure (no client, timeout, malformed reply, in-flight limit, API error) allows — and
//! is counted in [`crate::stats`], so fail-open is never silent.

use core::sync::atomic::{AtomicU8, Ordering};

/// Wait for a verdict from user mode, in milliseconds (D-202). User mode answers well below it
/// (the client's own deadline is shorter), so a timeout means the service is stuck or starved.
pub const VERDICT_TIMEOUT_MS: u32 = 3_000;

// A zero wait would never let the client answer; a long one stalls every program start.
const _: () = assert!(VERDICT_TIMEOUT_MS > 0 && VERDICT_TIMEOUT_MS <= 5_000);

/// Operating mode of the filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No requests are sent; every section creation proceeds.
    Off,
    /// Requests are sent and verdicts recorded, but never applied (default; passive first, D-41).
    Audit,
    /// A `Block` verdict denies the section creation.
    Enforce,
}

impl Mode {
    /// The mode used at load time and after the client disconnects.
    pub const DEFAULT: Self = Self::Audit;

    const fn to_raw(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Audit => 1,
            Self::Enforce => 2,
        }
    }

    const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Off,
            2 => Self::Enforce,
            // 1 and anything a future bug might store: the safe default.
            _ => Self::Audit,
        }
    }
}

/// The mode, shared between the port callbacks (writers) and the I/O path (readers).
#[derive(Debug)]
pub struct ModeCell(AtomicU8);

impl Default for ModeCell {
    fn default() -> Self {
        Self::new()
    }
}

impl ModeCell {
    /// A cell holding [`Mode::DEFAULT`] (usable in a `static`).
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU8::new(Mode::DEFAULT.to_raw()))
    }

    /// The current mode.
    #[must_use]
    pub fn get(&self) -> Mode {
        Mode::from_raw(self.0.load(Ordering::Acquire))
    }

    /// Sets the mode.
    pub fn set(&self, mode: Mode) {
        self.0.store(mode.to_raw(), Ordering::Release);
    }
}

/// User mode's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Let the image be mapped.
    Allow,
    /// Deny the mapping (applied only in [`Mode::Enforce`]).
    Block,
}

/// What happened when the driver asked user mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// A well-formed reply for this request.
    Verdict(Verdict),
    /// No client is connected.
    NoClient,
    /// The client did not answer within [`VERDICT_TIMEOUT_MS`].
    Timeout,
    /// The reply was malformed (wrong size, version, kind or request id).
    BadReply,
    /// The in-flight limit was reached; the request was not sent.
    Busy,
    /// A kernel API failed (name query, message send, …).
    Failed,
    /// The request was not sent because the mode is [`Mode::Off`].
    NotSent,
}

/// What the kernel does with the section creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Pass the operation down.
    Allow,
    /// Complete it with `STATUS_ACCESS_DENIED`.
    Deny,
}

/// The fail-open rule: deny only on an explicit `Block` verdict in `Enforce` mode.
#[must_use]
pub const fn apply(mode: Mode, outcome: SendOutcome) -> Action {
    match (mode, outcome) {
        (Mode::Enforce, SendOutcome::Verdict(Verdict::Block)) => Action::Deny,
        _ => Action::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTCOMES: [SendOutcome; 8] = [
        SendOutcome::Verdict(Verdict::Allow),
        SendOutcome::Verdict(Verdict::Block),
        SendOutcome::NoClient,
        SendOutcome::Timeout,
        SendOutcome::BadReply,
        SendOutcome::Busy,
        SendOutcome::Failed,
        SendOutcome::NotSent,
    ];

    #[test]
    fn only_block_in_enforce_denies() {
        for mode in [Mode::Off, Mode::Audit, Mode::Enforce] {
            for outcome in OUTCOMES {
                let expected =
                    if mode == Mode::Enforce && outcome == SendOutcome::Verdict(Verdict::Block) {
                        Action::Deny
                    } else {
                        Action::Allow
                    };
                assert_eq!(apply(mode, outcome), expected, "{mode:?} / {outcome:?}");
            }
        }
    }

    #[test]
    fn every_failure_fails_open_in_enforce() {
        for outcome in [
            SendOutcome::NoClient,
            SendOutcome::Timeout,
            SendOutcome::BadReply,
            SendOutcome::Busy,
            SendOutcome::Failed,
            SendOutcome::NotSent,
        ] {
            assert_eq!(apply(Mode::Enforce, outcome), Action::Allow);
        }
    }

    #[test]
    fn mode_cell_round_trips_and_defaults_to_audit() {
        let cell = ModeCell::new();
        assert_eq!(cell.get(), Mode::Audit);
        for mode in [Mode::Off, Mode::Enforce, Mode::Audit] {
            cell.set(mode);
            assert_eq!(cell.get(), mode);
        }
    }

    #[test]
    fn unknown_raw_values_read_as_the_default() {
        for raw in 3..=u8::MAX {
            assert_eq!(Mode::from_raw(raw), Mode::DEFAULT);
        }
    }
}
