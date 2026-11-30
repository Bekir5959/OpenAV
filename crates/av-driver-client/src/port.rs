// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The transport: a connected Filter Manager communication port, or a stand-in for tests.

use std::fmt;
use std::time::Duration;

use av_driver_proto::HEADER_LEN;
use av_driver_proto::fltmgr::{FLT_HEADER_LEN, USER_GET_BUFFER_LEN};

/// Buffer length for one `FilterGetMessage`: the Filter Manager header plus the longest
/// protocol message.
pub const GET_BUFFER_LEN: usize = USER_GET_BUFFER_LEN;

/// Why a port operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortError {
    /// The driver is not loaded or its port does not exist.
    NotFound,
    /// The port refused the connection (not an administrator/SYSTEM, connection limit reached,
    /// or the driver rejected the connection context).
    AccessDenied,
    /// The connection is gone (driver unloaded or the port was closed).
    Disconnected,
    /// The driver stopped waiting for this reply (its deadline passed first).
    NoWaiter,
    /// The driver refused a control message as malformed (`STATUS_INVALID_PARAMETER`).
    Invalid,
    /// The driver's table is full (`STATUS_INSUFFICIENT_RESOURCES`, protected PIDs).
    ResourcesExhausted,
    /// The message does not fit the buffer.
    BufferTooSmall,
    /// The port was closed by this process.
    Closed,
    /// Any other failure, with the `HRESULT` (or OS error) as reported.
    Os(i32),
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortError::NotFound => f.write_str("filter port not found (driver not loaded?)"),
            PortError::AccessDenied => f.write_str("filter port refused the connection"),
            PortError::Disconnected => f.write_str("filter port disconnected"),
            PortError::NoWaiter => f.write_str("the driver no longer waits for this reply"),
            PortError::Invalid => f.write_str("the driver refused the message as malformed"),
            PortError::ResourcesExhausted => f.write_str("the driver's table is full"),
            PortError::BufferTooSmall => f.write_str("message does not fit the buffer"),
            PortError::Closed => f.write_str("filter port closed"),
            PortError::Os(code) => write!(f, "filter port error {code:#010x}"),
        }
    }
}

impl std::error::Error for PortError {}

/// A connected communication port.
///
/// The three calls map to `FilterGetMessage`, `FilterReplyMessage` and `FilterSendMessage`
/// (the last one without an output buffer: the driver answers control messages only through
/// the call's status, D-210).
/// Implementations must allow `reply` and `send` from any thread while another thread waits
/// in `get_message` (an overlapped port handle on Windows: on a synchronous handle the I/O
/// manager serializes the calls and a pending get would hold every reply back).
pub trait Port: Send + Sync {
    /// Waits at most `wait` for the next driver message and writes it, preceded by the
    /// 16-byte `FILTER_MESSAGE_HEADER`, to the start of `buf` ([`GET_BUFFER_LEN`] bytes are
    /// always enough). Returns the number of valid bytes, or `None` if nothing arrived in
    /// time (no message is lost: an unanswered get leaves the message queued for the next).
    fn get_message(&self, buf: &mut [u8], wait: Duration) -> Result<Option<usize>, PortError>;

    /// Sends a reply: the 16-byte `FILTER_REPLY_HEADER` followed by the reply message.
    fn reply(&self, buf: &[u8]) -> Result<(), PortError>;

    /// Sends a control message; the driver's answer is the call's status.
    fn send(&self, input: &[u8]) -> Result<(), PortError>;
}

/// Length of the message in a `FilterGetMessage` buffer whose I/O reported `transferred`
/// bytes.
///
/// The documentation does not say whether the transferred byte count includes the 16-byte
/// Filter Manager header. Both readings are accepted, and only when they agree with the
/// message's own length field (the buffer is zeroed before every get, so nothing stale can
/// be read); anything else is returned unchanged and fails to decode.
pub fn effective_len(buf: &[u8], transferred: usize) -> usize {
    let described = buf
        .get(FLT_HEADER_LEN.saturating_add(8)..FLT_HEADER_LEN.saturating_add(12))
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
        .and_then(|body| usize::try_from(body).ok())
        .and_then(|body| body.checked_add(FLT_HEADER_LEN + HEADER_LEN));
    match described {
        Some(total) if total == transferred => transferred,
        Some(total)
            if transferred.checked_add(FLT_HEADER_LEN) == Some(total) && total <= buf.len() =>
        {
            total
        }
        _ => transferred.min(buf.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_driver_proto::fltmgr::MessageHeader;
    use av_driver_proto::{Control, Message};

    #[test]
    fn effective_len_accepts_both_readings() {
        let mut buf = vec![0u8; GET_BUFFER_LEN];
        MessageHeader {
            reply_length: 48,
            message_id: 1,
        }
        .write(&mut buf)
        .unwrap();
        let n = Message::Control(Control::QueryStats)
            .encode(&mut buf[FLT_HEADER_LEN..])
            .unwrap();
        let total = FLT_HEADER_LEN + n;
        assert_eq!(effective_len(&buf, total), total);
        assert_eq!(effective_len(&buf, n), total);
        // A count that fits neither reading is passed through (and fails to decode later).
        assert_eq!(effective_len(&buf, 5), 5);
        assert_eq!(effective_len(&buf, usize::MAX), GET_BUFFER_LEN);
        assert_eq!(effective_len(&buf[..3], 3), 3);
    }
}
