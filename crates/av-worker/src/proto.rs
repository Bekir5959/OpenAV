// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The worker's pipe protocol (D-169): bounded binary frames over stdin/stdout.
//!
//! ```text
//! frame    = len u32 LE (≤ MAX_BODY) ‖ body
//! request  = 1 Scan ‖ id u64 ‖ name_len u16 (≤ 1024) ‖ name UTF-8 ‖ data (rest, ≤ MAX_DATA)
//!          | 2 Shutdown
//! response = 1 Ready ‖ definitions fingerprint [32]
//!          | 2 Result ‖ id u64 ‖ WorkerReport as JSON (rest, ≤ MAX_REPORT)
//!          | 3 Failed ‖ id u64 ‖ message UTF-8 (rest, ≤ MAX_MESSAGE)
//! ```
//!
//! The worker never receives a path: only bytes and a display name. Responses are untrusted
//! input for the service (a compromised worker controls them): [`decode_response`] is strict
//! and [`crate::report::WorkerReport::validate`] bounds every field.

use std::fmt;
use std::io::{self, Read, Write};

use crate::report::WorkerReport;

/// Largest file content per request (the engine's default `max_file_size`).
pub const MAX_DATA: usize = 256 * 1024 * 1024;
/// Longest display name.
pub const MAX_NAME: usize = 1024;
/// Largest report JSON.
pub const MAX_REPORT: usize = 1024 * 1024;
/// Longest failure message.
pub const MAX_MESSAGE: usize = 4096;
/// Largest frame body.
pub const MAX_BODY: usize = MAX_DATA + MAX_NAME + 16;
/// Largest response frame body (what the service reads from a possibly compromised worker).
pub const MAX_RESPONSE: usize = MAX_REPORT + 16;

/// A request to the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Scan these bytes.
    Scan {
        /// Correlation id.
        id: u64,
        /// Display name (file name, never a path the worker would open).
        name: String,
        /// The content.
        data: Vec<u8>,
    },
    /// End the session.
    Shutdown,
}

/// A response from the worker.
#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    /// The engine is built; its definitions fingerprint.
    Ready([u8; 32]),
    /// The scan result.
    Result {
        /// Correlation id.
        id: u64,
        /// The summary.
        report: WorkerReport,
    },
    /// The request could not be served.
    Failed {
        /// Correlation id (0 for start-up failures).
        id: u64,
        /// Why.
        message: String,
    },
}

/// A protocol violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoError(pub String);

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "worker protocol: {}", self.0)
    }
}

impl std::error::Error for ProtoError {}

fn err(msg: &str) -> ProtoError {
    ProtoError(msg.to_string())
}

fn split_u64(b: &[u8]) -> Result<(u64, &[u8]), ProtoError> {
    let (head, rest) = b.split_at_checked(8).ok_or_else(|| err("truncated id"))?;
    let id = u64::from_le_bytes(head.try_into().map_err(|_| err("truncated id"))?);
    Ok((id, rest))
}

/// Encodes a request body.
///
/// # Errors
/// A name or data above the limits.
pub fn encode_request(r: &Request) -> Result<Vec<u8>, ProtoError> {
    match r {
        Request::Scan { id, name, data } => encode_scan(*id, name, data),
        Request::Shutdown => Ok(vec![2]),
    }
}

/// Encodes a `Scan` request body from borrowed parts (no copy of the content beforehand).
///
/// # Errors
/// A name or data above the limits.
pub fn encode_scan(id: u64, name: &str, data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if name.len() > MAX_NAME || data.len() > MAX_DATA {
        return Err(err("request too large"));
    }
    let name_len = u16::try_from(name.len()).map_err(|_| err("name too long"))?;
    let mut b = Vec::new();
    b.try_reserve_exact(data.len().saturating_add(name.len()).saturating_add(11))
        .map_err(|_| err("request buffer"))?;
    b.push(1);
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&name_len.to_le_bytes());
    b.extend_from_slice(name.as_bytes());
    b.extend_from_slice(data);
    Ok(b)
}

/// Decodes a request body (the worker side; the service is trusted but the parser is strict).
///
/// # Errors
/// Any malformed body.
pub fn decode_request(body: &[u8]) -> Result<Request, ProtoError> {
    match body.split_first() {
        Some((1, rest)) => {
            let (id, rest) = split_u64(rest)?;
            let (len, rest) = rest
                .split_at_checked(2)
                .ok_or_else(|| err("truncated name"))?;
            let len = usize::from(u16::from_le_bytes(
                len.try_into().map_err(|_| err("truncated name"))?,
            ));
            if len > MAX_NAME {
                return Err(err("name too long"));
            }
            let (name, data) = rest
                .split_at_checked(len)
                .ok_or_else(|| err("truncated name"))?;
            let name = std::str::from_utf8(name).map_err(|_| err("name not UTF-8"))?;
            if data.len() > MAX_DATA {
                return Err(err("data too large"));
            }
            Ok(Request::Scan {
                id,
                name: name.to_string(),
                data: data.to_vec(),
            })
        }
        Some((2, [])) => Ok(Request::Shutdown),
        _ => Err(err("unknown request")),
    }
}

/// Encodes a response body.
///
/// # Errors
/// A report or message above the limits.
pub fn encode_response(r: &Response) -> Result<Vec<u8>, ProtoError> {
    match r {
        Response::Ready(fp) => {
            let mut b = vec![1];
            b.extend_from_slice(fp);
            Ok(b)
        }
        Response::Result { id, report } => {
            let json = serde_json::to_vec(report).map_err(|e| ProtoError(e.to_string()))?;
            if json.len() > MAX_REPORT {
                return Err(err("report too large"));
            }
            let mut b = vec![2];
            b.extend_from_slice(&id.to_le_bytes());
            b.extend_from_slice(&json);
            Ok(b)
        }
        Response::Failed { id, message } => {
            let mut b = vec![3];
            b.extend_from_slice(&id.to_le_bytes());
            let cut = message.floor_char_boundary(MAX_MESSAGE);
            b.extend_from_slice(message.get(..cut).unwrap_or_default().as_bytes());
            Ok(b)
        }
    }
}

/// Decodes a response body (untrusted: the worker may be compromised).
///
/// # Errors
/// Any malformed body or a report that fails validation.
pub fn decode_response(body: &[u8]) -> Result<Response, ProtoError> {
    match body.split_first() {
        Some((1, rest)) => {
            let fp: [u8; 32] = rest.try_into().map_err(|_| err("bad ready frame"))?;
            Ok(Response::Ready(fp))
        }
        Some((2, rest)) => {
            let (id, json) = split_u64(rest)?;
            if json.len() > MAX_REPORT {
                return Err(err("report too large"));
            }
            let report: WorkerReport =
                serde_json::from_slice(json).map_err(|e| ProtoError(format!("report: {e}")))?;
            report.validate().map_err(ProtoError)?;
            Ok(Response::Result { id, report })
        }
        Some((3, rest)) => {
            let (id, msg) = split_u64(rest)?;
            if msg.len() > MAX_MESSAGE {
                return Err(err("message too long"));
            }
            let message = std::str::from_utf8(msg).map_err(|_| err("message not UTF-8"))?;
            Ok(Response::Failed {
                id,
                message: message.to_string(),
            })
        }
        _ => Err(err("unknown response")),
    }
}

/// Writes one frame.
///
/// # Errors
/// I/O errors or an oversized body.
pub fn write_frame(w: &mut dyn Write, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(body)?;
    w.flush()
}

/// Reads one frame; `Ok(None)` at a clean end of stream before the length.
///
/// # Errors
/// I/O errors, a truncated frame, an oversized length.
pub fn read_frame(r: &mut dyn Read, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let slot = len.get_mut(got..).unwrap_or_default();
        match r.read(slot) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => got = got.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = usize::try_from(u32::from_le_bytes(len)).unwrap_or(usize::MAX);
    if len > limit.min(MAX_BODY) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    // The declared length is not trusted with an allocation up front: reserve at most 1 MiB,
    // the rest grows only as bytes actually arrive.
    let mut body = Vec::new();
    body.try_reserve_exact(len.min(1024 * 1024))
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "frame buffer"))?;
    r.take(u64::try_from(len).unwrap_or(u64::MAX))
        .read_to_end(&mut body)?;
    if body.len() != len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        let r = Request::Scan {
            id: 7,
            name: "a.exe".into(),
            data: b"MZ...".to_vec(),
        };
        assert_eq!(decode_request(&encode_request(&r).unwrap()).unwrap(), r);
        assert_eq!(
            decode_request(&encode_request(&Request::Shutdown).unwrap()).unwrap(),
            Request::Shutdown
        );
        assert!(decode_request(&[]).is_err());
        assert!(decode_request(&[2, 0]).is_err());
        assert!(decode_request(&[1, 0, 0]).is_err());
        let mut long = vec![1u8];
        long.extend_from_slice(&0u64.to_le_bytes());
        long.extend_from_slice(&2000u16.to_le_bytes());
        assert!(decode_request(&long).is_err());
    }

    #[test]
    fn responses_round_trip_and_frames_are_bounded() {
        let ready = Response::Ready([9; 32]);
        assert_eq!(
            decode_response(&encode_response(&ready).unwrap()).unwrap(),
            ready
        );
        let failed = Response::Failed {
            id: 3,
            message: "boom".into(),
        };
        assert_eq!(
            decode_response(&encode_response(&failed).unwrap()).unwrap(),
            failed
        );
        let result = Response::Result {
            id: 4,
            report: WorkerReport::example(),
        };
        assert_eq!(
            decode_response(&encode_response(&result).unwrap()).unwrap(),
            result
        );
        assert!(decode_response(&[1, 0]).is_err());
        assert!(decode_response(&[9]).is_err());
        // A failure message must be UTF-8 (strict: it re-encodes to the same bytes).
        let mut bad = vec![3u8];
        bad.extend_from_slice(&5u64.to_le_bytes());
        bad.push(0xff);
        assert!(decode_response(&bad).is_err());
        // A report that fails its bounds is a protocol error, not a result.
        let mut lying = WorkerReport::example();
        lying.sha256 = "not hex".into();
        let mut body = vec![2u8];
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&serde_json::to_vec(&lying).unwrap());
        assert!(decode_response(&body).is_err());
        let mut buf = Vec::new();
        write_frame(&mut buf, b"abc").unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r, 100).unwrap().unwrap(), b"abc");
        assert!(read_frame(&mut r, 100).unwrap().is_none());
        let mut r = &buf[..5];
        assert!(read_frame(&mut r, 100).is_err());
        let mut r = &buf[..];
        assert!(read_frame(&mut r, 2).is_err());
    }
}
