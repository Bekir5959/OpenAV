// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Length-prefixed frames with a size cap and a read deadline.

use std::io::{self, Write};
use std::time::Duration;

use crate::Conn;

/// Largest frame payload.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Writes one frame (length + payload).
///
/// # Errors
/// An oversized payload (`InvalidInput`) or I/O errors.
pub fn write_frame(w: &mut dyn Write, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut buf = Vec::with_capacity(payload.len().saturating_add(4));
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf)?;
    w.flush()
}

/// Decodes the length prefix.
///
/// # Errors
/// A length above [`MAX_FRAME`] (`InvalidData`).
pub fn frame_len(prefix: [u8; 4]) -> io::Result<usize> {
    let len = usize::try_from(u32::from_le_bytes(prefix)).unwrap_or(usize::MAX);
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    Ok(len)
}

/// Reads one frame within `timeout` for each of its two parts.
///
/// # Errors
/// `TimedOut`, an oversized length, I/O errors.
pub fn read_frame(conn: &mut Conn, timeout: Duration) -> io::Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    conn.read_exact_timeout(&mut prefix, timeout)?;
    let len = frame_len(prefix)?;
    let mut buf = vec![0u8; len];
    conn.read_exact_timeout(&mut buf, timeout)?;
    Ok(buf)
}

/// Splits a byte buffer into a frame payload and the rest (for in-memory parsing and fuzzing).
///
/// # Errors
/// A short buffer (`UnexpectedEof`) or an oversized length.
pub fn split_frame(buf: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let prefix: [u8; 4] = buf
        .get(..4)
        .and_then(|p| p.try_into().ok())
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    let len = frame_len(prefix)?;
    let rest = buf.get(4..).unwrap_or_default();
    if rest.len() < len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(rest.split_at(len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_are_bounded() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        write_frame(&mut buf, b"").unwrap();
        let (a, rest) = split_frame(&buf).unwrap();
        assert_eq!(a, b"hello");
        let (b, rest) = split_frame(rest).unwrap();
        assert!(b.is_empty() && rest.is_empty());
        assert!(split_frame(&buf[..6]).is_err());
        assert!(split_frame(&[1, 0]).is_err());
        let big = u32::try_from(MAX_FRAME + 1).unwrap().to_le_bytes();
        assert_eq!(
            split_frame(&big).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(write_frame(&mut Vec::new(), &vec![0; MAX_FRAME + 1]).is_err());
    }
}
