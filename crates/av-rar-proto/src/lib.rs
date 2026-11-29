// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The pipe protocol between a RAR client (the scanner) and the separate RAR worker program
//! (`av-rar-worker`): **archive in, entries out** (docs/RAR_WORKER_PLAN.md, D-80).
//!
//! This crate is deliberately small, generic and permissive (`MIT OR Apache-2.0`, standard
//! library only, no `unsafe`): it knows nothing about verdicts, signals or rules. The worker
//! reports *facts* (entries, their bytes, generic events such as "encrypted" or "limit hit");
//! what they mean is decided by the client.
//!
//! # Framing
//!
//! Every message is one frame on an anonymous pipe (the worker's stdin/stdout):
//!
//! ```text
//! magic "AVR1" | u8 type | u32 LE payload length | payload
//! ```
//!
//! The payload length is capped at [`MAX_FRAME`] (1 MiB); larger entry data is sent as several
//! [`FromWorker::Data`] frames. All integers are little-endian; every variable-length field has
//! an explicit `u16` length and its own cap ([`MAX_NAME`], [`MAX_DETAIL`],
//! [`MAX_WORKER_VERSION`]); options are a `0`/`1` tag followed by the value; booleans are `0` or
//! `1`. A decoder accepts exactly one encoding per message: unknown types, unknown flag bits,
//! out-of-range values, invalid UTF-8 in text fields and trailing bytes are errors.
//!
//! # Session
//!
//! | Direction | Frames |
//! |---|---|
//! | client → worker | [`ToWorker::Hello`] |
//! | worker → client | [`FromWorker::HelloAck`] |
//! | client → worker | [`ToWorker::Open`] (limits, container length), [`ToWorker::Data`]…, [`ToWorker::End`] |
//! | worker → client | per entry: [`FromWorker::Entry`], [`FromWorker::Data`]…, [`FromWorker::EntryEnd`]; [`FromWorker::Event`] at any point outside an entry's data |
//! | client → worker | [`ToWorker::Next`] after every [`EntryEnd::Delivered`] (continue, stop, halt) |
//! | worker → client | [`FromWorker::Done`], then the worker exits |
//!
//! Both sides treat every frame they receive as hostile. This crate checks the framing and the
//! field bounds; the order of frames and the budgets are checked by each side's session logic.
//! Decoding is covered by the `rar_proto_decode` fuzz target (`fuzz/`, both directions and the
//! scanner's client against a hostile worker) and, on the worker side, by `rar_worker_serve`
//! (`crates/av-rar-worker/fuzz`).

#![forbid(unsafe_code)]
// Parses untrusted input: no indexing, checked arithmetic only.
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::io::{self, Read, Write};

/// Frame magic.
pub const MAGIC: [u8; 4] = *b"AVR1";
/// Protocol version exchanged in `Hello` / `HelloAck`.
pub const VERSION: u32 = 1;
/// Frame header length: magic, type, payload length.
pub const HEADER_LEN: usize = 9;
/// Largest payload of one frame (1 MiB).
pub const MAX_FRAME: u32 = 1 << 20;
/// Largest chunk of data carried by one `Data` frame (equal to [`MAX_FRAME`]).
pub const MAX_DATA: usize = 1 << 20;
/// Longest entry name in bytes.
pub const MAX_NAME: usize = 4096;
/// Longest event detail or entry error text in bytes.
pub const MAX_DETAIL: usize = 256;
/// Longest worker version string in bytes.
pub const MAX_WORKER_VERSION: usize = 64;
/// Largest dictionary a client may allow, in KiB (64 MiB, D-19).
pub const MAX_DICT_KB: u32 = 64 * 1024;

// The two caps describe the same bound.
const _: () = assert!(MAX_DATA as u64 == MAX_FRAME as u64);

/// Frame type codes. Client → worker types have the high bit clear, worker → client types set.
mod ty {
    pub const HELLO: u8 = 0x01;
    pub const OPEN: u8 = 0x02;
    pub const DATA_IN: u8 = 0x03;
    pub const END: u8 = 0x04;
    pub const NEXT: u8 = 0x05;
    pub const HELLO_ACK: u8 = 0x81;
    pub const ENTRY: u8 = 0x82;
    pub const DATA_OUT: u8 = 0x83;
    pub const ENTRY_END: u8 = 0x84;
    pub const EVENT: u8 = 0x85;
    pub const DONE: u8 = 0x86;
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// A framing, encoding or I/O failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// The stream ended cleanly before the first byte of a frame.
    Eof,
    /// The stream ended inside a frame.
    Truncated,
    /// Any other I/O error while reading or writing.
    Io(io::ErrorKind),
    /// The frame does not start with [`MAGIC`].
    BadMagic,
    /// A frame type that is unknown, or not valid in this direction.
    UnknownType(u8),
    /// The announced payload length is above [`MAX_FRAME`].
    FrameTooLong(u32),
    /// The payload does not match its type (wrong length, bad value, invalid UTF-8, …).
    Malformed(&'static str),
    /// Encoding refused: a field is larger than its cap.
    TooLarge(&'static str),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("end of stream"),
            Self::Truncated => f.write_str("stream ended inside a frame"),
            Self::Io(kind) => write!(f, "I/O error: {kind}"),
            Self::BadMagic => f.write_str("bad frame magic"),
            Self::UnknownType(t) => write!(f, "unexpected frame type 0x{t:02x}"),
            Self::FrameTooLong(n) => write!(f, "frame of {n} bytes is above the limit"),
            Self::Malformed(what) => write!(f, "malformed frame: {what}"),
            Self::TooLarge(what) => write!(f, "field too large: {what}"),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<io::Error> for ProtoError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Self::Truncated,
            kind => Self::Io(kind),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------

/// A budget limit, as enforced by the worker (D-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    /// Total unpacked bytes of the container.
    TotalBytes,
    /// Unpacked bytes of one entry.
    EntrySize,
    /// Number of entries.
    Entries,
    /// Unpacked/compressed ratio of one entry above the floor.
    Ratio,
    /// The deadline.
    Deadline,
}

impl Limit {
    const fn code(self) -> u8 {
        match self {
            Self::TotalBytes => 1,
            Self::EntrySize => 2,
            Self::Entries => 3,
            Self::Ratio => 4,
            Self::Deadline => 5,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::TotalBytes),
            2 => Some(Self::EntrySize),
            3 => Some(Self::Entries),
            4 => Some(Self::Ratio),
            5 => Some(Self::Deadline),
            _ => None,
        }
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TotalBytes => "total unpacked bytes limit",
            Self::EntrySize => "single entry size limit",
            Self::Entries => "entry count limit",
            Self::Ratio => "compression ratio limit",
            Self::Deadline => "time limit",
        })
    }
}

/// The limits and the container announced by [`ToWorker::Open`]. The client sends what is
/// *left* of its own budget; it still re-checks everything it receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    /// Total unpacked bytes the worker may hand out.
    pub max_total: u64,
    /// Unpacked bytes per entry.
    pub max_entry: u64,
    /// Number of entries (directories included).
    pub max_entries: u64,
    /// Ratio limit (unpacked / compressed), checked above `ratio_floor`.
    pub max_ratio: u64,
    /// Unpacked size at which the ratio check starts.
    pub ratio_floor: u64,
    /// Time left in milliseconds; `None` = no deadline.
    pub deadline_ms: Option<u64>,
    /// Largest dictionary to accept, in KiB (at most [`MAX_DICT_KB`]).
    pub max_dict_kb: u32,
    /// Exact length of the container that follows in `Data` frames.
    pub container_len: u64,
}

/// The client's answer after a delivered entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Go on with the next entry.
    Continue,
    /// The client's consumer asked to stop; the worker reports in [`Done`] whether entries
    /// remained.
    Stop,
    /// A walk-wide limit was hit on the client side: stop without looking further.
    Halt,
}

impl Next {
    const fn code(self) -> u8 {
        match self {
            Self::Continue => 0,
            Self::Stop => 1,
            Self::Halt => 2,
        }
    }
}

/// Frames from the client to the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToWorker {
    /// Session start.
    Hello {
        /// Protocol version ([`VERSION`]).
        version: u32,
    },
    /// Limits and container length.
    Open(Open),
    /// A chunk of the compressed container (1..=[`MAX_DATA`] bytes).
    Data(Vec<u8>),
    /// End of the container.
    End,
    /// Answer after a delivered entry.
    Next(Next),
}

/// One archive entry announced by the worker (after it was counted against the entry limit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// 0-based position in the order of announcement; consecutive.
    pub index: u64,
    /// Name bytes (UTF-8 as decoded by the worker, `/` separators; at most [`MAX_NAME`]).
    pub name: Vec<u8>,
    /// Directory entry.
    pub is_dir: bool,
    /// Password-protected entry.
    pub encrypted: bool,
    /// Continues from a previous volume.
    pub split_before: bool,
    /// Continues in the next volume.
    pub split_after: bool,
    /// Compressed size declared by the header.
    pub compressed_size: Option<u64>,
}

/// How an entry ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryEnd {
    /// No content is delivered for this entry (directory, encrypted, refused, …). No `Data`
    /// frame may precede it, and no `Next` follows.
    Skipped,
    /// The `Data` frames since the `Entry` frame are the entry's (possibly truncated) content.
    /// The client answers with [`ToWorker::Next`].
    Delivered {
        /// Unpacked size declared by the header, if it is meaningful.
        declared_size: Option<u64>,
        /// The limit that cut the content short, if any.
        hit: Option<Limit>,
        /// Why the content is incomplete or damaged, if it is (at most [`MAX_DETAIL`] bytes).
        error: Option<String>,
    },
}

/// What a [`FromWorker::Event`] reports. Facts only; the client decides what they mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// Nothing of the container could be read.
    Unscanned,
    /// Part of the container was not read.
    Incomplete,
    /// A worker-side limit was hit.
    Limit(Limit),
    /// Password-protected entries or headers.
    Encrypted,
    /// Damaged headers or data.
    Malformed,
    /// A method or feature that is not decoded (e.g. an over-sized dictionary).
    Unsupported,
}

/// A generic fact about the walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// What happened.
    pub kind: EventKind,
    /// Human-readable detail (at most [`MAX_DETAIL`] bytes, may be empty).
    pub detail: String,
}

/// The worker's own summary of the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoneStatus {
    /// Everything was read.
    Complete,
    /// Some of it was not read (see the events).
    Partial,
    /// Nothing was read.
    Unscanned,
}

/// End of the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Done {
    /// The worker's summary.
    pub status: DoneStatus,
    /// After [`Next::Stop`]: whether unvisited entries remained.
    pub entries_remained: bool,
    /// How often the archive was reopened after a lost read position.
    pub reopens: u32,
    /// Time spent waiting for the worker's internal UnRAR lock, in milliseconds.
    pub lock_wait_ms: u64,
}

/// Frames from the worker to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromWorker {
    /// Answer to `Hello`.
    HelloAck {
        /// Protocol version ([`VERSION`]).
        version: u32,
        /// Free-form worker version (at most [`MAX_WORKER_VERSION`] bytes).
        worker_version: String,
    },
    /// An entry starts.
    Entry(Entry),
    /// A chunk of the current entry's content (1..=[`MAX_DATA`] bytes).
    Data(Vec<u8>),
    /// The current entry ends.
    EntryEnd(EntryEnd),
    /// A fact about the walk.
    Event(Event),
    /// End of the walk.
    Done(Done),
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

/// A protocol message of one direction.
pub trait Message: Sized {
    /// Encodes the message as one complete frame.
    ///
    /// # Errors
    /// [`ProtoError::TooLarge`] when a field exceeds its cap.
    fn encode(&self) -> Result<Vec<u8>, ProtoError>;

    /// Decodes the payload of a frame of type `ty`.
    ///
    /// # Errors
    /// [`ProtoError::UnknownType`] for a type of the other direction or an unknown type,
    /// [`ProtoError::Malformed`] for a payload that does not match its type.
    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError>;
}

/// Payload builder.
struct Enc(Vec<u8>);

impl Enc {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                self.u64(v);
            }
        }
    }

    fn bytes(&mut self, v: &[u8], max: usize, what: &'static str) -> Result<(), ProtoError> {
        if v.len() > max {
            return Err(ProtoError::TooLarge(what));
        }
        let len = u16::try_from(v.len()).map_err(|_| ProtoError::TooLarge(what))?;
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(v);
        Ok(())
    }

    fn frame(self, ty: u8) -> Result<Vec<u8>, ProtoError> {
        let len = u32::try_from(self.0.len())
            .ok()
            .filter(|len| *len <= MAX_FRAME)
            .ok_or(ProtoError::TooLarge("frame payload"))?;
        let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(self.0.len()));
        out.extend_from_slice(&MAGIC);
        out.push(ty);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.0);
        Ok(out)
    }
}

/// Payload reader: every read is bounds-checked; [`Dec::finish`] rejects trailing bytes.
struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let (head, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(ProtoError::Malformed("payload too short"))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ProtoError::Malformed("payload too short"))
    }

    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    fn bool(&mut self) -> Result<bool, ProtoError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtoError::Malformed("boolean is neither 0 nor 1")),
        }
    }

    fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn opt_u64(&mut self) -> Result<Option<u64>, ProtoError> {
        if self.bool()? {
            Ok(Some(self.u64()?))
        } else {
            Ok(None)
        }
    }

    fn bytes(&mut self, max: usize) -> Result<&'a [u8], ProtoError> {
        let len = usize::from(u16::from_le_bytes(self.array()?));
        if len > max {
            return Err(ProtoError::Malformed("field longer than its cap"));
        }
        self.take(len)
    }

    fn string(&mut self, max: usize) -> Result<String, ProtoError> {
        let bytes = self.bytes(max)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| ProtoError::Malformed("invalid UTF-8"))
    }

    fn finish(self) -> Result<(), ProtoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::Malformed("trailing bytes"))
        }
    }
}

fn data_payload(data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if data.is_empty() || data.len() > MAX_DATA {
        return Err(ProtoError::Malformed(
            "data frame must carry 1..=MAX_DATA bytes",
        ));
    }
    Ok(data.to_vec())
}

impl Message for ToWorker {
    fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut e = Enc::new();
        let ty = match self {
            Self::Hello { version } => {
                e.u32(*version);
                ty::HELLO
            }
            Self::Open(open) => {
                if open.max_dict_kb > MAX_DICT_KB {
                    return Err(ProtoError::TooLarge("dictionary limit"));
                }
                e.u64(open.max_total);
                e.u64(open.max_entry);
                e.u64(open.max_entries);
                e.u64(open.max_ratio);
                e.u64(open.ratio_floor);
                e.opt_u64(open.deadline_ms);
                e.u32(open.max_dict_kb);
                e.u64(open.container_len);
                ty::OPEN
            }
            Self::Data(data) => {
                if data.is_empty() || data.len() > MAX_DATA {
                    return Err(ProtoError::TooLarge("data chunk"));
                }
                e.0.extend_from_slice(data);
                ty::DATA_IN
            }
            Self::End => ty::END,
            Self::Next(next) => {
                e.u8(next.code());
                ty::NEXT
            }
        };
        e.frame(ty)
    }

    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec(payload);
        let msg = match ty {
            ty::HELLO => Self::Hello { version: d.u32()? },
            ty::OPEN => {
                let open = Open {
                    max_total: d.u64()?,
                    max_entry: d.u64()?,
                    max_entries: d.u64()?,
                    max_ratio: d.u64()?,
                    ratio_floor: d.u64()?,
                    deadline_ms: d.opt_u64()?,
                    max_dict_kb: d.u32()?,
                    container_len: d.u64()?,
                };
                if open.max_dict_kb > MAX_DICT_KB {
                    return Err(ProtoError::Malformed("dictionary limit above 64 MiB"));
                }
                Self::Open(open)
            }
            ty::DATA_IN => return data_payload(payload).map(Self::Data),
            ty::END => Self::End,
            ty::NEXT => Self::Next(match d.u8()? {
                0 => Next::Continue,
                1 => Next::Stop,
                2 => Next::Halt,
                _ => return Err(ProtoError::Malformed("unknown next action")),
            }),
            other => return Err(ProtoError::UnknownType(other)),
        };
        d.finish()?;
        Ok(msg)
    }
}

/// Entry flag bits.
const FLAG_DIR: u8 = 0x01;
const FLAG_ENCRYPTED: u8 = 0x02;
const FLAG_SPLIT_BEFORE: u8 = 0x04;
const FLAG_SPLIT_AFTER: u8 = 0x08;
const FLAGS_KNOWN: u8 = FLAG_DIR | FLAG_ENCRYPTED | FLAG_SPLIT_BEFORE | FLAG_SPLIT_AFTER;

fn opt_limit(code: u8) -> Result<Option<Limit>, ProtoError> {
    if code == 0 {
        Ok(None)
    } else {
        Limit::from_code(code)
            .map(Some)
            .ok_or(ProtoError::Malformed("unknown limit"))
    }
}

impl Message for FromWorker {
    fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut e = Enc::new();
        let ty = match self {
            Self::HelloAck {
                version,
                worker_version,
            } => {
                e.u32(*version);
                e.bytes(
                    worker_version.as_bytes(),
                    MAX_WORKER_VERSION,
                    "worker version",
                )?;
                ty::HELLO_ACK
            }
            Self::Entry(entry) => {
                e.u64(entry.index);
                e.bytes(&entry.name, MAX_NAME, "entry name")?;
                let mut flags = 0;
                for (set, bit) in [
                    (entry.is_dir, FLAG_DIR),
                    (entry.encrypted, FLAG_ENCRYPTED),
                    (entry.split_before, FLAG_SPLIT_BEFORE),
                    (entry.split_after, FLAG_SPLIT_AFTER),
                ] {
                    if set {
                        flags |= bit;
                    }
                }
                e.u8(flags);
                e.opt_u64(entry.compressed_size);
                ty::ENTRY
            }
            Self::Data(data) => {
                if data.is_empty() || data.len() > MAX_DATA {
                    return Err(ProtoError::TooLarge("data chunk"));
                }
                e.0.extend_from_slice(data);
                ty::DATA_OUT
            }
            Self::EntryEnd(EntryEnd::Skipped) => {
                e.u8(0);
                ty::ENTRY_END
            }
            Self::EntryEnd(EntryEnd::Delivered {
                declared_size,
                hit,
                error,
            }) => {
                e.u8(1);
                e.opt_u64(*declared_size);
                e.u8(hit.map_or(0, Limit::code));
                match error {
                    None => e.u8(0),
                    Some(text) => {
                        e.u8(1);
                        e.bytes(text.as_bytes(), MAX_DETAIL, "entry error")?;
                    }
                }
                ty::ENTRY_END
            }
            Self::Event(event) => {
                let (kind, limit) = match event.kind {
                    EventKind::Unscanned => (1, 0),
                    EventKind::Incomplete => (2, 0),
                    EventKind::Limit(limit) => (3, limit.code()),
                    EventKind::Encrypted => (4, 0),
                    EventKind::Malformed => (5, 0),
                    EventKind::Unsupported => (6, 0),
                };
                e.u8(kind);
                e.u8(limit);
                e.bytes(event.detail.as_bytes(), MAX_DETAIL, "event detail")?;
                ty::EVENT
            }
            Self::Done(done) => {
                e.u8(match done.status {
                    DoneStatus::Complete => 0,
                    DoneStatus::Partial => 1,
                    DoneStatus::Unscanned => 2,
                });
                e.bool(done.entries_remained);
                e.u32(done.reopens);
                e.u64(done.lock_wait_ms);
                ty::DONE
            }
        };
        e.frame(ty)
    }

    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec(payload);
        let msg = match ty {
            ty::HELLO_ACK => Self::HelloAck {
                version: d.u32()?,
                worker_version: d.string(MAX_WORKER_VERSION)?,
            },
            ty::ENTRY => {
                let index = d.u64()?;
                let name = d.bytes(MAX_NAME)?.to_vec();
                let flags = d.u8()?;
                if flags & !FLAGS_KNOWN != 0 {
                    return Err(ProtoError::Malformed("unknown entry flags"));
                }
                Self::Entry(Entry {
                    index,
                    name,
                    is_dir: flags & FLAG_DIR != 0,
                    encrypted: flags & FLAG_ENCRYPTED != 0,
                    split_before: flags & FLAG_SPLIT_BEFORE != 0,
                    split_after: flags & FLAG_SPLIT_AFTER != 0,
                    compressed_size: d.opt_u64()?,
                })
            }
            ty::DATA_OUT => return data_payload(payload).map(Self::Data),
            ty::ENTRY_END => Self::EntryEnd(match d.u8()? {
                0 => EntryEnd::Skipped,
                1 => EntryEnd::Delivered {
                    declared_size: d.opt_u64()?,
                    hit: opt_limit(d.u8()?)?,
                    error: if d.bool()? {
                        Some(d.string(MAX_DETAIL)?)
                    } else {
                        None
                    },
                },
                _ => return Err(ProtoError::Malformed("unknown entry end")),
            }),
            ty::EVENT => {
                let kind = d.u8()?;
                let limit = d.u8()?;
                let kind = match (kind, limit) {
                    (1, 0) => EventKind::Unscanned,
                    (2, 0) => EventKind::Incomplete,
                    (3, code) => EventKind::Limit(
                        Limit::from_code(code).ok_or(ProtoError::Malformed("unknown limit"))?,
                    ),
                    (4, 0) => EventKind::Encrypted,
                    (5, 0) => EventKind::Malformed,
                    (6, 0) => EventKind::Unsupported,
                    _ => return Err(ProtoError::Malformed("unknown event")),
                };
                Self::Event(Event {
                    kind,
                    detail: d.string(MAX_DETAIL)?,
                })
            }
            ty::DONE => Self::Done(Done {
                status: match d.u8()? {
                    0 => DoneStatus::Complete,
                    1 => DoneStatus::Partial,
                    2 => DoneStatus::Unscanned,
                    _ => return Err(ProtoError::Malformed("unknown done status")),
                },
                entries_remained: d.bool()?,
                reopens: d.u32()?,
                lock_wait_ms: d.u64()?,
            }),
            other => return Err(ProtoError::UnknownType(other)),
        };
        d.finish()?;
        Ok(msg)
    }
}

// ---------------------------------------------------------------------------------------------
// Frame I/O
// ---------------------------------------------------------------------------------------------

/// Parses a frame header (exactly [`HEADER_LEN`] bytes): returns the type and payload length.
///
/// # Errors
/// [`ProtoError::BadMagic`], [`ProtoError::FrameTooLong`].
pub fn parse_header(header: &[u8; HEADER_LEN]) -> Result<(u8, u32), ProtoError> {
    let (magic, rest) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(ProtoError::BadMagic);
    }
    let (&ty, len) = rest.split_first().ok_or(ProtoError::Truncated)?;
    let len: [u8; 4] = len.try_into().map_err(|_| ProtoError::Truncated)?;
    let len = u32::from_le_bytes(len);
    if len > MAX_FRAME {
        return Err(ProtoError::FrameTooLong(len));
    }
    Ok((ty, len))
}

/// A frame split off a buffer: type, payload, bytes consumed (see [`split_frame`]).
pub type SplitFrame<'a> = (u8, &'a [u8], usize);

/// Splits the first complete frame off `buf`: `Ok(None)` when `buf` holds less than a whole
/// frame, otherwise the type, the payload and the number of bytes consumed.
///
/// # Errors
/// As [`parse_header`].
pub fn split_frame(buf: &[u8]) -> Result<Option<SplitFrame<'_>>, ProtoError> {
    let Some((header, rest)) = buf.split_first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    let (ty, len) = parse_header(header)?;
    let len = usize::try_from(len).map_err(|_| ProtoError::FrameTooLong(len))?;
    Ok(rest
        .get(..len)
        .map(|payload| (ty, payload, HEADER_LEN.saturating_add(len))))
}

/// Reads one raw frame: type and payload. At most [`MAX_FRAME`] bytes are allocated.
///
/// # Errors
/// [`ProtoError::Eof`] when the stream ends before the first byte, [`ProtoError::Truncated`]
/// inside a frame, I/O errors, and the errors of [`parse_header`].
pub fn read_frame<R: Read + ?Sized>(r: &mut R) -> Result<(u8, Vec<u8>), ProtoError> {
    let mut header = [0u8; HEADER_LEN];
    let (first, rest) = header.split_at_mut(1);
    loop {
        match r.read(first) {
            Ok(0) => return Err(ProtoError::Eof),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    r.read_exact(rest)?;
    let (ty, len) = parse_header(&header)?;
    let len = usize::try_from(len).map_err(|_| ProtoError::FrameTooLong(len))?;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok((ty, payload))
}

/// Reads and decodes one message.
///
/// # Errors
/// As [`read_frame`] and [`Message::decode`].
pub fn read_message<M: Message, R: Read + ?Sized>(r: &mut R) -> Result<M, ProtoError> {
    let (ty, payload) = read_frame(r)?;
    M::decode(ty, &payload)
}

/// Encodes and writes one message (no flush).
///
/// # Errors
/// As [`Message::encode`], and write errors.
pub fn write_message<M: Message, W: Write + ?Sized>(w: &mut W, msg: &M) -> Result<(), ProtoError> {
    let frame = msg.encode()?;
    w.write_all(&frame)?;
    Ok(())
}

/// The longest prefix of `text` that fits in `max` bytes without splitting a character. Used to
/// fit names and details into their caps before encoding.
#[must_use]
pub fn clip(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

    use super::*;

    fn to_worker_samples() -> Vec<ToWorker> {
        vec![
            ToWorker::Hello { version: VERSION },
            ToWorker::Open(Open {
                max_total: 1 << 30,
                max_entry: 1 << 20,
                max_entries: 10_000,
                max_ratio: 200,
                ratio_floor: 1 << 20,
                deadline_ms: Some(60_000),
                max_dict_kb: MAX_DICT_KB,
                container_len: 12_345,
            }),
            ToWorker::Open(Open {
                max_total: 0,
                max_entry: 0,
                max_entries: 0,
                max_ratio: 0,
                ratio_floor: 0,
                deadline_ms: None,
                max_dict_kb: 0,
                container_len: 0,
            }),
            ToWorker::Data(vec![7; 3]),
            ToWorker::Data(vec![1; MAX_DATA]),
            ToWorker::End,
            ToWorker::Next(Next::Continue),
            ToWorker::Next(Next::Stop),
            ToWorker::Next(Next::Halt),
        ]
    }

    fn from_worker_samples() -> Vec<FromWorker> {
        let mut out = vec![
            FromWorker::HelloAck {
                version: VERSION,
                worker_version: "0.0.1".to_owned(),
            },
            FromWorker::Entry(Entry {
                index: 3,
                name: "dir/ä.bin".as_bytes().to_vec(),
                is_dir: false,
                encrypted: true,
                split_before: false,
                split_after: true,
                compressed_size: Some(99),
            }),
            FromWorker::Entry(Entry {
                index: 0,
                name: vec![b'x'; MAX_NAME],
                is_dir: true,
                encrypted: false,
                split_before: true,
                split_after: false,
                compressed_size: None,
            }),
            FromWorker::Data(vec![0xAB; 17]),
            FromWorker::EntryEnd(EntryEnd::Skipped),
            FromWorker::EntryEnd(EntryEnd::Delivered {
                declared_size: Some(68),
                hit: None,
                error: None,
            }),
            FromWorker::EntryEnd(EntryEnd::Delivered {
                declared_size: None,
                hit: Some(Limit::Ratio),
                error: Some("corrupt data or checksum mismatch".to_owned()),
            }),
            FromWorker::Done(Done {
                status: DoneStatus::Partial,
                entries_remained: true,
                reopens: 7,
                lock_wait_ms: 3,
            }),
        ];
        for kind in [
            EventKind::Unscanned,
            EventKind::Incomplete,
            EventKind::Encrypted,
            EventKind::Malformed,
            EventKind::Unsupported,
            EventKind::Limit(Limit::TotalBytes),
            EventKind::Limit(Limit::EntrySize),
            EventKind::Limit(Limit::Entries),
            EventKind::Limit(Limit::Ratio),
            EventKind::Limit(Limit::Deadline),
        ] {
            out.push(FromWorker::Event(Event {
                kind,
                detail: "rar headers".to_owned(),
            }));
        }
        out
    }

    fn round_trip<M: Message + PartialEq + fmt::Debug>(msg: &M) {
        let frame = msg.encode().unwrap();
        assert!(frame.len() <= HEADER_LEN + MAX_FRAME as usize);
        let back: M = read_message(&mut frame.as_slice()).unwrap();
        assert_eq!(&back, msg);
        let (ty, payload, used) = split_frame(&frame).unwrap().unwrap();
        assert_eq!(used, frame.len());
        assert_eq!(&M::decode(ty, payload).unwrap(), msg);
        // Every strict prefix is incomplete, never a different message (for the 1 MiB frame:
        // the prefixes around the header and before the end).
        let prefixes: Vec<usize> = if frame.len() <= 8192 {
            (0..frame.len()).collect()
        } else {
            (0..64).chain(frame.len() - 64..frame.len()).collect()
        };
        for len in prefixes {
            let prefix = &frame[..len];
            assert_eq!(split_frame(prefix).unwrap(), None, "prefix {len}");
            let err = read_message::<M, _>(&mut &prefix[..]).unwrap_err();
            let want = if len == 0 {
                ProtoError::Eof
            } else {
                ProtoError::Truncated
            };
            assert_eq!(err, want, "prefix {len}");
        }
    }

    #[test]
    fn every_frame_round_trips() {
        for msg in to_worker_samples() {
            round_trip(&msg);
        }
        for msg in from_worker_samples() {
            round_trip(&msg);
        }
    }

    #[test]
    fn frames_are_rejected_in_the_wrong_direction() {
        for msg in to_worker_samples() {
            let frame = msg.encode().unwrap();
            let err = read_message::<FromWorker, _>(&mut frame.as_slice()).unwrap_err();
            assert!(matches!(err, ProtoError::UnknownType(_)), "{msg:?}: {err}");
        }
        for msg in from_worker_samples() {
            let frame = msg.encode().unwrap();
            let err = read_message::<ToWorker, _>(&mut frame.as_slice()).unwrap_err();
            assert!(matches!(err, ProtoError::UnknownType(_)), "{msg:?}: {err}");
        }
    }

    fn raw(ty: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(ty);
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn hostile_headers_are_rejected() {
        let mut bad_magic = ToWorker::End.encode().unwrap();
        bad_magic[0] = b'X';
        assert_eq!(
            read_message::<ToWorker, _>(&mut bad_magic.as_slice()),
            Err(ProtoError::BadMagic)
        );
        assert_eq!(split_frame(&bad_magic), Err(ProtoError::BadMagic));
        // An over-long frame is refused from its header alone: nothing is allocated or read.
        let mut long = MAGIC.to_vec();
        long.push(ty::DATA_OUT);
        long.extend_from_slice(&(MAX_FRAME + 1).to_le_bytes());
        assert_eq!(
            read_message::<FromWorker, _>(&mut long.as_slice()),
            Err(ProtoError::FrameTooLong(MAX_FRAME + 1))
        );
        long.truncate(5);
        long.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(split_frame(&long), Err(ProtoError::FrameTooLong(u32::MAX)));
        for unknown in [0x00, 0x06, 0x7f, 0x80, 0x87, 0xff] {
            let frame = raw(unknown, &[]);
            assert_eq!(
                read_message::<FromWorker, _>(&mut frame.as_slice()),
                Err(ProtoError::UnknownType(unknown))
            );
            assert_eq!(
                read_message::<ToWorker, _>(&mut frame.as_slice()),
                Err(ProtoError::UnknownType(unknown))
            );
        }
    }

    fn rejects_from_worker(ty: u8, payload: &[u8], why: &str) {
        let frame = raw(ty, payload);
        let err = read_message::<FromWorker, _>(&mut frame.as_slice()).unwrap_err();
        assert!(matches!(err, ProtoError::Malformed(_)), "{why}: {err}");
    }

    #[test]
    fn hostile_payloads_are_rejected() {
        // Trailing bytes after a valid message.
        let mut done = FromWorker::Done(Done {
            status: DoneStatus::Complete,
            entries_remained: false,
            reopens: 0,
            lock_wait_ms: 0,
        })
        .encode()
        .unwrap();
        done.push(0);
        let payload = done[HEADER_LEN..].to_vec();
        rejects_from_worker(ty::DONE, &payload, "trailing byte");
        rejects_from_worker(ty::DONE, &payload[..3], "short");
        rejects_from_worker(
            ty::DONE,
            &[3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "status",
        );
        rejects_from_worker(
            ty::DONE,
            &[0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "bool",
        );
        // Empty data frames carry nothing and are not produced by an encoder.
        rejects_from_worker(ty::DATA_OUT, &[], "empty data");
        // Names above the cap, invalid UTF-8 in text fields, unknown flag bits.
        let mut entry = 0u64.to_le_bytes().to_vec();
        entry.extend_from_slice(&u16::try_from(MAX_NAME + 1).unwrap().to_le_bytes());
        entry.extend_from_slice(&vec![b'a'; MAX_NAME + 1]);
        entry.extend_from_slice(&[0, 0]);
        rejects_from_worker(ty::ENTRY, &entry, "name too long");
        let mut entry = 0u64.to_le_bytes().to_vec();
        entry.extend_from_slice(&[1, 0, b'a', 0x10, 0]);
        rejects_from_worker(ty::ENTRY, &entry, "unknown flag");
        let mut entry = 0u64.to_le_bytes().to_vec();
        entry.extend_from_slice(&[1, 0, b'a', 0, 2]);
        rejects_from_worker(ty::ENTRY, &entry, "bad option tag");
        rejects_from_worker(ty::EVENT, &[5, 0, 2, 0, 0xff, 0xfe], "invalid UTF-8");
        rejects_from_worker(ty::EVENT, &[5, 1, 0, 0], "limit on a non-limit event");
        rejects_from_worker(ty::EVENT, &[3, 9, 0, 0], "unknown limit");
        rejects_from_worker(ty::EVENT, &[9, 0, 0, 0], "unknown event");
        let mut long_detail = vec![5, 0];
        long_detail.extend_from_slice(&u16::try_from(MAX_DETAIL + 1).unwrap().to_le_bytes());
        long_detail.extend_from_slice(&vec![b'd'; MAX_DETAIL + 1]);
        rejects_from_worker(ty::EVENT, &long_detail, "detail too long");
        rejects_from_worker(ty::ENTRY_END, &[2], "unknown entry end");
        rejects_from_worker(ty::ENTRY_END, &[1, 0, 6, 0], "unknown limit");
        rejects_from_worker(
            ty::HELLO_ACK,
            &[1, 0, 0, 0, 0xff, 0xff],
            "length past the end",
        );
        // Client side.
        let frame = raw(ty::NEXT, &[3]);
        assert!(matches!(
            read_message::<ToWorker, _>(&mut frame.as_slice()),
            Err(ProtoError::Malformed(_))
        ));
        let mut open = ToWorker::Open(Open {
            max_total: 1,
            max_entry: 1,
            max_entries: 1,
            max_ratio: 1,
            ratio_floor: 1,
            deadline_ms: None,
            max_dict_kb: 1,
            container_len: 1,
        })
        .encode()
        .unwrap();
        // max_dict_kb sits after five u64 and the deadline option tag.
        let at = HEADER_LEN + 5 * 8 + 1;
        open[at..at + 4].copy_from_slice(&(MAX_DICT_KB + 1).to_le_bytes());
        assert!(matches!(
            read_message::<ToWorker, _>(&mut open.as_slice()),
            Err(ProtoError::Malformed(_))
        ));
    }

    #[test]
    fn encoding_enforces_the_caps() {
        let long_name = FromWorker::Entry(Entry {
            index: 0,
            name: vec![b'n'; MAX_NAME + 1],
            is_dir: false,
            encrypted: false,
            split_before: false,
            split_after: false,
            compressed_size: None,
        });
        assert_eq!(long_name.encode(), Err(ProtoError::TooLarge("entry name")));
        assert!(FromWorker::Data(Vec::new()).encode().is_err());
        assert!(FromWorker::Data(vec![0; MAX_DATA + 1]).encode().is_err());
        assert!(ToWorker::Data(vec![0; MAX_DATA + 1]).encode().is_err());
        let detail = FromWorker::Event(Event {
            kind: EventKind::Malformed,
            detail: "x".repeat(MAX_DETAIL + 1),
        });
        assert!(detail.encode().is_err());
    }

    #[test]
    fn clip_keeps_whole_characters() {
        assert_eq!(clip("abc", 5), "abc");
        assert_eq!(clip("abc", 2), "ab");
        assert_eq!(clip("aä", 2), "a");
        assert_eq!(clip("ää", 0), "");
    }

    #[test]
    fn several_frames_in_one_stream() {
        let mut stream = Vec::new();
        let msgs = from_worker_samples();
        for m in &msgs {
            write_message(&mut stream, m).unwrap();
        }
        let mut reader = stream.as_slice();
        for m in &msgs {
            assert_eq!(&read_message::<FromWorker, _>(&mut reader).unwrap(), m);
        }
        assert_eq!(
            read_message::<FromWorker, _>(&mut reader),
            Err(ProtoError::Eof)
        );
    }
}
