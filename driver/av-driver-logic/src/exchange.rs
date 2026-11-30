// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! One request/verdict exchange with the client, minus the kernel calls (D-202, D-205).
//!
//! The kernel crate builds the request from the file and the requestor, sends it with
//! `FltSendMessage` and maps the call's status to [`SendStatus`]; [`outcome`] then decides what
//! the reply means. A reply is only trusted when it decodes as exactly one `ExecVerdict` for the
//! request that was sent.

use av_driver_proto::{
    EXEC_VERDICT_LEN, MAX_PATH_UNITS, Verdict as WireVerdict, decode_exec_verdict,
};

use crate::policy::{SendOutcome, Verdict};

/// How `FltSendMessage` returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStatus {
    /// `STATUS_SUCCESS`; the reply buffer holds `reply_len` bytes.
    Replied {
        /// Bytes the Filter Manager wrote into the reply buffer.
        reply_len: usize,
    },
    /// `STATUS_TIMEOUT` (a *success* code that must be tested explicitly).
    Timeout,
    /// `STATUS_PORT_DISCONNECTED` or no client port: nobody to ask.
    Disconnected,
    /// Any other status.
    Failed,
}

/// The outcome of one exchange for request `request_id`, given the reply buffer.
#[must_use]
pub fn outcome(status: SendStatus, reply: &[u8], request_id: u64) -> SendOutcome {
    match status {
        SendStatus::Timeout => SendOutcome::Timeout,
        SendStatus::Disconnected => SendOutcome::NoClient,
        SendStatus::Failed => SendOutcome::Failed,
        SendStatus::Replied { reply_len } => {
            if reply_len != EXEC_VERDICT_LEN {
                return SendOutcome::BadReply;
            }
            let Some(bytes) = reply.get(..reply_len) else {
                return SendOutcome::BadReply;
            };
            match decode_exec_verdict(bytes) {
                Ok(v) if v.request_id == request_id => SendOutcome::Verdict(match v.verdict {
                    WireVerdict::Allow => Verdict::Allow,
                    WireVerdict::Block => Verdict::Block,
                }),
                _ => SendOutcome::BadReply,
            }
        }
    }
}

/// The part of an NT path that fits a request, and whether it was cut (the protocol carries at
/// most [`MAX_PATH_UNITS`] units and sets `PATH_TRUNCATED` only on a full-length cut path).
#[must_use]
pub fn fit_path(units: &[u16]) -> (&[u16], bool) {
    match units.get(..MAX_PATH_UNITS) {
        Some(head) if units.len() > MAX_PATH_UNITS => (head, true),
        _ => (units, false),
    }
}

/// Wait for the reply, as the relative 100 ns `LARGE_INTEGER` `FltSendMessage` expects
/// (negative = relative). Never zero and never "infinite" (a null timeout pointer).
#[must_use]
pub const fn relative_timeout_100ns(timeout_ms: u32) -> i64 {
    // Lossless widening; u32::MAX ms * 10_000 < i64::MAX, so neither step saturates in practice.
    (timeout_ms as i64).saturating_mul(10_000).saturating_neg()
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_driver_proto::{ExecVerdict, encode_exec_verdict};

    fn reply(id: u64, verdict: WireVerdict) -> [u8; EXEC_VERDICT_LEN] {
        let mut buf = [0u8; EXEC_VERDICT_LEN];
        let len = encode_exec_verdict(
            &mut buf,
            &ExecVerdict {
                request_id: id,
                verdict,
            },
        )
        .unwrap();
        assert_eq!(len, EXEC_VERDICT_LEN);
        buf
    }

    const FULL: SendStatus = SendStatus::Replied {
        reply_len: EXEC_VERDICT_LEN,
    };

    #[test]
    fn matching_replies_give_their_verdict() {
        assert_eq!(
            outcome(FULL, &reply(7, WireVerdict::Allow), 7),
            SendOutcome::Verdict(Verdict::Allow)
        );
        assert_eq!(
            outcome(FULL, &reply(7, WireVerdict::Block), 7),
            SendOutcome::Verdict(Verdict::Block)
        );
    }

    #[test]
    fn a_reply_for_another_request_is_bad() {
        assert_eq!(
            outcome(FULL, &reply(8, WireVerdict::Block), 7),
            SendOutcome::BadReply
        );
    }

    #[test]
    fn wrong_lengths_and_garbage_are_bad() {
        let good = reply(7, WireVerdict::Block);
        for len in [0, 1, EXEC_VERDICT_LEN - 1] {
            assert_eq!(
                outcome(SendStatus::Replied { reply_len: len }, &good, 7),
                SendOutcome::BadReply
            );
        }
        // A claimed length larger than the buffer.
        assert_eq!(
            outcome(
                SendStatus::Replied {
                    reply_len: EXEC_VERDICT_LEN
                },
                &good[..10],
                7
            ),
            SendOutcome::BadReply
        );
        let mut bad = good;
        bad[0] ^= 0xFF;
        assert_eq!(outcome(FULL, &bad, 7), SendOutcome::BadReply);
        assert_eq!(
            outcome(FULL, &[0u8; EXEC_VERDICT_LEN], 0),
            SendOutcome::BadReply
        );
    }

    #[test]
    fn send_failures_map_to_their_outcomes() {
        let good = reply(7, WireVerdict::Block);
        assert_eq!(outcome(SendStatus::Timeout, &good, 7), SendOutcome::Timeout);
        assert_eq!(
            outcome(SendStatus::Disconnected, &good, 7),
            SendOutcome::NoClient
        );
        assert_eq!(outcome(SendStatus::Failed, &good, 7), SendOutcome::Failed);
    }

    #[test]
    fn paths_are_cut_at_the_protocol_limit() {
        let short = [0x41u16; 10];
        assert_eq!(fit_path(&short), (&short[..], false));
        let exact = [0x41u16; MAX_PATH_UNITS];
        assert_eq!(fit_path(&exact), (&exact[..], false));
        let long = [0x41u16; MAX_PATH_UNITS + 5];
        let (head, cut) = fit_path(&long);
        assert!(cut);
        assert_eq!(head.len(), MAX_PATH_UNITS);
    }

    #[test]
    fn timeout_is_relative_100ns() {
        assert_eq!(relative_timeout_100ns(3_000), -30_000_000);
        assert_eq!(relative_timeout_100ns(1), -10_000);
        assert!(relative_timeout_100ns(u32::MAX) < 0);
    }
}
