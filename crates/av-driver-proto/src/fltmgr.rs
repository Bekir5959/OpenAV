// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The Filter Manager's own headers around every message, as laid out on x64.
//!
//! `FILTER_MESSAGE_HEADER { ULONG ReplyLength; ULONGLONG MessageId; }` and
//! `FILTER_REPLY_HEADER { NTSTATUS Status; ULONGLONG MessageId; }` are both 16 bytes: a 32-bit
//! field, 4 bytes of alignment padding, then the 64-bit message ID. `FilterGetMessage` returns
//! the message header followed by the driver's message; `FilterReplyMessage` takes the reply
//! header followed by the reply. The padding is ignored when read and written as zero.
//!
//! Only the user side sees these headers; the driver sends and receives the bare messages.
//! The Windows client uses the `windows-sys` structures; this module states the same layout for
//! the mock transport, the fuzz target and tests, and a test in the client crate checks it
//! against `windows-sys` on Windows.

use crate::Error;

/// Length of `FILTER_MESSAGE_HEADER` and of `FILTER_REPLY_HEADER` on x64.
pub const FLT_HEADER_LEN: usize = 16;

/// `FILTER_MESSAGE_HEADER`: what precedes a driver message returned by `FilterGetMessage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    /// Size of the reply buffer the driver passed to `FltSendMessage` (zero: no reply wanted).
    pub reply_length: u32,
    /// Filter Manager message ID, repeated in the reply header.
    pub message_id: u64,
}

impl MessageHeader {
    /// Splits a `FilterGetMessage` buffer into the header and the message after it.
    pub fn split(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let head = buf.get(..FLT_HEADER_LEN).ok_or(Error::Truncated)?;
        let rest = buf.get(FLT_HEADER_LEN..).ok_or(Error::Truncated)?;
        let reply_length = u32::from_le_bytes(field(head, 0)?);
        let message_id = u64::from_le_bytes(field(head, 8)?);
        Ok((
            Self {
                reply_length,
                message_id,
            },
            rest,
        ))
    }

    /// Writes the header (padding zeroed) into the first [`FLT_HEADER_LEN`] bytes of `out`.
    pub fn write(&self, out: &mut [u8]) -> Result<(), Error> {
        write_header(out, &self.reply_length.to_le_bytes(), self.message_id)
    }
}

/// `FILTER_REPLY_HEADER`: what precedes a reply passed to `FilterReplyMessage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyHeader {
    /// `NTSTATUS` handed to the driver alongside the reply (the protocol always sends 0).
    pub status: i32,
    /// The message ID of the message being answered.
    pub message_id: u64,
}

impl ReplyHeader {
    /// Writes the header (padding zeroed) into the first [`FLT_HEADER_LEN`] bytes of `out`.
    pub fn write(&self, out: &mut [u8]) -> Result<(), Error> {
        write_header(out, &self.status.to_le_bytes(), self.message_id)
    }

    /// Splits a reply buffer into the header and the reply after it.
    pub fn split(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let head = buf.get(..FLT_HEADER_LEN).ok_or(Error::Truncated)?;
        let rest = buf.get(FLT_HEADER_LEN..).ok_or(Error::Truncated)?;
        Ok((
            Self {
                status: i32::from_le_bytes(field(head, 0)?),
                message_id: u64::from_le_bytes(field(head, 8)?),
            },
            rest,
        ))
    }
}

/// Length of the buffer the **user** side passes to `FilterReplyMessage` for a verdict: the
/// reply header plus an [`crate::ExecVerdict`] message. (The driver's own reply buffer is
/// [`crate::EXEC_VERDICT_LEN`]: the Filter Manager strips the reply header.)
pub const USER_VERDICT_REPLY_LEN: usize = FLT_HEADER_LEN + crate::EXEC_VERDICT_LEN;

/// Length of the buffer the user side passes to `FilterGetMessage`: the message header plus
/// the longest message.
pub const USER_GET_BUFFER_LEN: usize = FLT_HEADER_LEN + crate::MAX_MESSAGE_LEN;

fn field<const N: usize>(head: &[u8], at: usize) -> Result<[u8; N], Error> {
    let end = at.checked_add(N).ok_or(Error::Truncated)?;
    let bytes = head.get(at..end).ok_or(Error::Truncated)?;
    <[u8; N]>::try_from(bytes).map_err(|_| Error::Truncated)
}

fn write_header(out: &mut [u8], first: &[u8; 4], message_id: u64) -> Result<(), Error> {
    let head = out.get_mut(..FLT_HEADER_LEN).ok_or(Error::BufferTooSmall)?;
    let (low, high) = head.split_at_mut(8);
    let (field0, pad) = low.split_at_mut(4);
    field0.copy_from_slice(first);
    pad.fill(0);
    high.copy_from_slice(&message_id.to_le_bytes());
    Ok(())
}
