// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Control messages from the service to the driver (`FilterSendMessage`, no output buffer).
//!
//! The driver answers only through the call's status (D-210): success, malformed
//! ([`PortError::Invalid`]), not the connected client ([`PortError::AccessDenied`]) or the
//! protected-PID table is full ([`PortError::ResourcesExhausted`]). Statistics are not an
//! answer: [`request_stats`] makes the driver queue a `Stats` message, which arrives through
//! `FilterGetMessage` like a request (the [`crate::Dispatcher`] hands it to
//! [`crate::ScanService::stats`]; [`read_stats`] waits for it when no dispatcher runs).

use std::fmt;
use std::time::{Duration, Instant};

use av_driver_proto::fltmgr::{FLT_HEADER_LEN, MessageHeader, ReplyHeader, USER_VERDICT_REPLY_LEN};
use av_driver_proto::{
    Control, ExecVerdict, MAX_CONTROL_LEN, Message, Mode, Stats, Verdict, encode_control,
    encode_exec_verdict,
};

use crate::port::{GET_BUFFER_LEN, Port, PortError, effective_len};

/// Why a control call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlError {
    /// The message was not encodable (a field out of its protocol range).
    Invalid(av_driver_proto::Error),
    /// The port failed or the driver refused the message.
    Port(PortError),
    /// No statistics arrived in time.
    NoStats,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::Invalid(e) => write!(f, "invalid control message: {e}"),
            ControlError::Port(e) => write!(f, "control message failed: {e}"),
            ControlError::NoStats => f.write_str("the driver sent no statistics in time"),
        }
    }
}

impl std::error::Error for ControlError {}

fn send(port: &dyn Port, control: Control) -> Result<(), ControlError> {
    let mut buf = [0u8; MAX_CONTROL_LEN];
    let n = encode_control(&mut buf, &control).map_err(ControlError::Invalid)?;
    let msg = buf.get(..n).ok_or(ControlError::Invalid(
        av_driver_proto::Error::BufferTooSmall,
    ))?;
    port.send(msg).map_err(ControlError::Port)
}

/// Sets the driver's mode.
pub fn set_mode(port: &dyn Port, mode: Mode) -> Result<(), ControlError> {
    send(port, Control::SetMode(mode))
}

/// Asks the driver to protect process `pid` (handles other processes open to it lose
/// dangerous rights, D-204).
pub fn protect_pid(port: &dyn Port, pid: u64) -> Result<(), ControlError> {
    send(port, Control::ProtectPid(pid))
}

/// Asks the driver to stop protecting process `pid`.
pub fn unprotect_pid(port: &dyn Port, pid: u64) -> Result<(), ControlError> {
    send(port, Control::UnprotectPid(pid))
}

/// Asks the driver to send a `Stats` message (it arrives through `get_message`).
pub fn request_stats(port: &dyn Port) -> Result<(), ControlError> {
    send(port, Control::QueryStats)
}

/// Sends `verdict` as the reply to the request with Filter Manager message ID `message_id`.
pub(crate) fn reply(
    port: &dyn Port,
    message_id: u64,
    verdict: ExecVerdict,
) -> Result<(), PortError> {
    let mut buf = [0u8; USER_VERDICT_REPLY_LEN];
    ReplyHeader {
        status: 0,
        message_id,
    }
    .write(&mut buf)
    .map_err(|_| PortError::BufferTooSmall)?;
    let body = buf
        .get_mut(FLT_HEADER_LEN..)
        .ok_or(PortError::BufferTooSmall)?;
    encode_exec_verdict(body, &verdict).map_err(|_| PortError::BufferTooSmall)?;
    port.reply(&buf)
}

/// What [`read_stats`] got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsReading {
    /// The driver's statistics.
    pub stats: Stats,
    /// Requests that arrived while waiting and were answered `Allow`.
    pub answered: u64,
    /// Of those, replies that could not be delivered (the driver then applied its own
    /// fail-open timeout).
    pub reply_failures: u64,
    /// Messages that did not decode (or were not driver messages) while waiting.
    pub undecodable: u64,
}

/// Requests the driver's statistics and waits up to `wait` for them, for a client that runs
/// no [`crate::Dispatcher`] (e.g. `av-cli driver status`). Requests that arrive meanwhile are
/// answered `Allow` at once, so the driver never waits for this caller; they are counted.
pub fn read_stats(port: &dyn Port, wait: Duration) -> Result<StatsReading, ControlError> {
    request_stats(port)?;
    let start = Instant::now();
    let mut buf = vec![0u8; GET_BUFFER_LEN];
    let (mut answered, mut reply_failures, mut undecodable) = (0u64, 0u64, 0u64);
    loop {
        let left = wait.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(ControlError::NoStats);
        }
        buf.fill(0);
        let Some(got) = port
            .get_message(&mut buf, left)
            .map_err(ControlError::Port)?
        else {
            continue;
        };
        let len = effective_len(&buf, got);
        let Some(bytes) = buf.get(..len) else {
            continue;
        };
        let decoded = MessageHeader::split(bytes)
            .and_then(|(header, rest)| Message::decode_from_driver(rest).map(|m| (header, m)));
        match decoded {
            Ok((_, Message::Stats(stats))) => {
                return Ok(StatsReading {
                    stats,
                    answered,
                    reply_failures,
                    undecodable,
                });
            }
            Ok((header, Message::ExecRequest(request))) => {
                answered = answered.saturating_add(1);
                let verdict = ExecVerdict {
                    request_id: request.request_id,
                    verdict: Verdict::Allow,
                };
                if reply(port, header.message_id, verdict).is_err() {
                    reply_failures = reply_failures.saturating_add(1);
                }
            }
            Ok(_) | Err(_) => undecodable = undecodable.saturating_add(1),
        }
    }
}
