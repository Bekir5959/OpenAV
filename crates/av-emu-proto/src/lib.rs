// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The pipe protocol between an emulation client (the scanner) and a separate emulator worker
//! program: **sample in, facts out** (docs/PHASE6_5_PLAN.md WP A, D-102).
//!
//! This crate is deliberately small, generic and permissive (`MIT OR Apache-2.0`, standard
//! library only, no `unsafe`): it knows nothing about verdicts, signals or rules. The worker
//! reports *facts* — "the sample executed bytes it had written itself", "the API `X` was
//! called", "these bytes were in memory at address `A`", "the instruction budget ran out" — and
//! the client decides what they mean.
//!
//! # Framing
//!
//! Every message is one frame on an anonymous pipe (the worker's stdin and a duplicated stdout
//! handle):
//!
//! ```text
//! magic "AVE1" | u8 type | u32 LE payload length | payload
//! ```
//!
//! The payload length is capped at [`MAX_FRAME`] (1 MiB); the sample and memory dumps travel in
//! several data frames. All integers are little-endian; every text field has an explicit `u16`
//! length and its own cap ([`MAX_NAME`], [`MAX_DETAIL`], [`MAX_WORKER_VERSION`]) and must be
//! UTF-8; every enumeration has a fixed set of codes; limits and lengths have protocol caps
//! ([`MAX_SAMPLE`], [`MAX_INSTRUCTIONS`], [`MAX_WALL_MS`], [`MAX_MEMORY`], [`MAX_DUMPS`],
//! [`MAX_DUMP_BYTES`], [`MAX_TRACE`]). A decoder accepts exactly one encoding per message:
//! unknown types, unknown codes, values above their caps, invalid UTF-8, empty data frames and
//! trailing bytes are errors, and an encoder refuses to produce any of them.
//!
//! # Session
//!
//! | Direction | Frames |
//! |---|---|
//! | client → worker | [`ToWorker::Hello`] |
//! | worker → client | [`FromWorker::HelloAck`] |
//! | client → worker | [`ToWorker::Request`] (kind, architecture hint, limits, sample length, optional start address), [`ToWorker::Data`]… (exactly the sample length), [`ToWorker::End`] |
//! | worker → client | any number of [`FromWorker::Event`] (at most [`MAX_EVENTS`]) and [`FromWorker::ApiCall`] (at most the trace limit); per dump [`FromWorker::DumpStart`] then [`FromWorker::DumpData`]… summing to exactly the announced length, with no other frame in between |
//! | worker → client | [`FromWorker::Done`], then the worker exits |
//!
//! One emulation per worker process. Both sides treat every frame they receive as hostile: this
//! crate checks the framing and the field bounds; the order of frames and the budgets (number
//! and size of dumps, trace entries, events, instructions, the deadline) are checked by each
//! side's session logic. Decoding is covered by the `emu_proto_decode` fuzz target (`fuzz/`,
//! both directions and the scanner's client against a hostile worker).

#![forbid(unsafe_code)]
// Parses untrusted input: no indexing, checked arithmetic only.
#![deny(clippy::indexing_slicing)]

use std::fmt;
use std::io::{self, Read, Write};

/// Frame magic.
pub const MAGIC: [u8; 4] = *b"AVE1";
/// Protocol version exchanged in `Hello` / `HelloAck`. Version 2 added
/// [`Request::start_rva`] (Phase 6.5 WP E, D-117; version 1 was never released).
pub const VERSION: u32 = 2;
/// Frame header length: magic, type, payload length.
pub const HEADER_LEN: usize = 9;
/// Largest payload of one frame (1 MiB).
pub const MAX_FRAME: u32 = 1 << 20;
/// Largest chunk carried by one data frame (equal to [`MAX_FRAME`]).
pub const MAX_DATA: usize = 1 << 20;
/// Largest sample a client may send (64 MiB).
pub const MAX_SAMPLE: u64 = 64 << 20;
/// Largest instruction limit (10^10).
pub const MAX_INSTRUCTIONS: u64 = 10_000_000_000;
/// Largest wall-clock limit in milliseconds (10 minutes).
pub const MAX_WALL_MS: u64 = 600_000;
/// Largest emulated-memory limit in bytes (4 GiB).
pub const MAX_MEMORY: u64 = 4 << 30;
/// Largest number of dumps a client may ask for.
pub const MAX_DUMPS: u32 = 256;
/// Largest total size of all dumps a client may ask for (256 MiB).
pub const MAX_DUMP_BYTES: u64 = 256 << 20;
/// Largest number of API trace entries a client may ask for.
pub const MAX_TRACE: u32 = 65_536;
/// Largest number of [`FromWorker::Event`] frames in one session. A worker that would exceed it
/// sends [`Budget::Events`] as its last event instead.
pub const MAX_EVENTS: u32 = 4_096;
/// Longest API, instruction or feature name in bytes.
pub const MAX_NAME: usize = 256;
/// Longest detail text in bytes.
pub const MAX_DETAIL: usize = 256;
/// Longest worker version string in bytes.
pub const MAX_WORKER_VERSION: usize = 64;

// The two caps describe the same bound.
const _: () = assert!(MAX_DATA as u64 == MAX_FRAME as u64);

/// Frame type codes. Client → worker types have the high bit clear, worker → client types set.
mod ty {
    pub const HELLO: u8 = 0x01;
    pub const REQUEST: u8 = 0x02;
    pub const DATA_IN: u8 = 0x03;
    pub const END: u8 = 0x04;
    pub const HELLO_ACK: u8 = 0x81;
    pub const EVENT: u8 = 0x82;
    pub const API_CALL: u8 = 0x83;
    pub const DUMP_START: u8 = 0x84;
    pub const DUMP_DATA: u8 = 0x85;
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
    /// The payload does not match its type (wrong length, bad code, value above its cap,
    /// invalid UTF-8, …).
    Malformed(&'static str),
    /// Encoding refused: a field is outside its range or above its cap.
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
            Self::TooLarge(what) => write!(f, "field out of range: {what}"),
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
// Enumerations
// ---------------------------------------------------------------------------------------------

/// Defines a fieldless enumeration with fixed wire codes (`code` / `from_code`).
macro_rules! codes {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $code:literal => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Every variant, in code order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The wire code.
            #[must_use]
            pub const fn code(self) -> u8 {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// The variant with this wire code.
            #[must_use]
            pub const fn from_code(code: u8) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $text,)+
                })
            }
        }
    };
}

codes! {
    /// What the sample is.
    SampleKind {
        /// An executable image (PE); the architecture comes from its headers unless hinted.
        Image = 0 => "executable image",
        /// Raw machine code that starts at its first byte (shellcode, an extracted stub).
        Code = 1 => "raw code",
    }
}

codes! {
    /// Architecture hint.
    Arch {
        /// The worker decides (from the image headers; for raw code its own default).
        Auto = 0 => "auto",
        /// 32-bit x86.
        X86 = 1 => "x86",
        /// x86-64.
        X64 = 2 => "x86-64",
    }
}

codes! {
    /// A budget of the request (or the protocol's event cap) that ran out.
    Budget {
        /// [`Limits::max_instructions`].
        Instructions = 1 => "instruction limit",
        /// [`Limits::max_wall_ms`].
        Time = 2 => "time limit",
        /// [`Limits::max_memory`].
        Memory = 3 => "memory limit",
        /// [`Limits::max_dumps`].
        Dumps = 4 => "dump count limit",
        /// [`Limits::max_dump_bytes`].
        DumpBytes = 5 => "dump size limit",
        /// [`Limits::max_trace`].
        Trace = 6 => "API trace limit",
        /// [`MAX_EVENTS`].
        Events = 7 => "event limit",
    }
}

codes! {
    /// What the emulator could not handle.
    Unsupported {
        /// An instruction it does not implement.
        Instruction = 1 => "instruction",
        /// An API it does not implement.
        Api = 2 => "API",
        /// A system call it does not implement.
        Syscall = 3 => "system call",
        /// A file format or image layout it cannot load.
        Format = 4 => "format",
        /// An architecture it does not emulate.
        Arch = 5 => "architecture",
        /// A file it needs that is not available (for example a system DLL); never fetched.
        MissingFile = 6 => "missing file",
    }
}

codes! {
    /// How the emulation ended.
    Status {
        /// The sample ended by itself (returned or called an exit API).
        Exited = 0 => "the sample ended",
        /// A budget ran out (see the [`Event::BudgetExhausted`] events).
        BudgetExhausted = 1 => "a budget ran out",
        /// Something unsupported stopped it (see the [`Event::Unsupported`] events).
        Unsupported = 2 => "something unsupported stopped the emulation",
        /// An exception the sample did not handle stopped it.
        Faulted = 3 => "an unhandled exception stopped the emulation",
        /// The worker itself failed (see [`Done::detail`]).
        Failed = 4 => "the emulator failed",
    }
}

// ---------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------

/// The limits of one emulation. The worker enforces them; the client re-checks everything it
/// receives against them and kills the worker at the deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Instructions to execute (1..=[`MAX_INSTRUCTIONS`]).
    pub max_instructions: u64,
    /// Wall-clock time of the emulation in milliseconds (1..=[`MAX_WALL_MS`]).
    pub max_wall_ms: u64,
    /// Emulated memory in bytes (1..=[`MAX_MEMORY`]).
    pub max_memory: u64,
    /// Number of dumps (0..=[`MAX_DUMPS`]).
    pub max_dumps: u32,
    /// Total bytes of all dumps (0..=[`MAX_DUMP_BYTES`]).
    pub max_dump_bytes: u64,
    /// Number of API trace entries (0..=[`MAX_TRACE`]).
    pub max_trace: u32,
}

impl Limits {
    /// The first field outside its range, if any.
    fn invalid(&self) -> Option<&'static str> {
        if !(1..=MAX_INSTRUCTIONS).contains(&self.max_instructions) {
            Some("instruction limit")
        } else if !(1..=MAX_WALL_MS).contains(&self.max_wall_ms) {
            Some("time limit")
        } else if !(1..=MAX_MEMORY).contains(&self.max_memory) {
            Some("memory limit")
        } else if self.max_dumps > MAX_DUMPS {
            Some("dump count limit")
        } else if self.max_dump_bytes > MAX_DUMP_BYTES {
            Some("dump size limit")
        } else if self.max_trace > MAX_TRACE {
            Some("API trace limit")
        } else {
            None
        }
    }
}

/// What to emulate and within which limits ([`ToWorker::Request`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// What the sample is.
    pub kind: SampleKind,
    /// Architecture hint.
    pub arch: Arch,
    /// The limits.
    pub limits: Limits,
    /// Exact length of the sample that follows in `Data` frames (1..=[`MAX_SAMPLE`]).
    pub sample_len: u64,
    /// Where the emulation starts (Phase 6.5 WP E): `None` is the image's entry point, or the
    /// first byte of raw code. For [`SampleKind::Image`] an RVA, which the worker validates
    /// against the mapped image and its section table; for [`SampleKind::Code`] an offset into
    /// the code, below `sample_len` (checked here). On the wire: a `u8` flag (0 or 1) and, for
    /// 1, the `u32` value.
    pub start_rva: Option<u32>,
}

impl Request {
    /// The first field outside its range, if any.
    fn invalid(&self) -> Option<&'static str> {
        if let Some(what) = self.limits.invalid() {
            return Some(what);
        }
        if !(1..=MAX_SAMPLE).contains(&self.sample_len) {
            return Some("sample length");
        }
        match (self.kind, self.start_rva) {
            (SampleKind::Code, Some(offset)) if u64::from(offset) >= self.sample_len => {
                Some("start offset")
            }
            _ => None,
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
    /// What to emulate.
    Request(Request),
    /// A chunk of the sample (1..=[`MAX_DATA`] bytes).
    Data(Vec<u8>),
    /// End of the sample.
    End,
}

/// A fact about the emulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The sample executed code at `address` inside a region of `size` bytes that it had
    /// written itself during the emulation (write → execute; reported once per region).
    WriteExecute {
        /// First executed address.
        address: u64,
        /// Size of the written region that contains it.
        size: u64,
    },
    /// The sample wrote `size` bytes at `address` into code it had already executed.
    SelfModification {
        /// Start of the write.
        address: u64,
        /// Bytes written.
        size: u64,
    },
    /// An exception (fault, breakpoint, …) at `address`; `code` is the Windows exception code
    /// when there is one.
    Exception {
        /// Faulting instruction.
        address: u64,
        /// Exception code.
        code: u32,
    },
    /// Something the emulator does not handle.
    Unsupported {
        /// What it is.
        what: Unsupported,
        /// Where it was met (0 when there is no address, e.g. a missing file). For an API
        /// that stopped the emulation: the instruction that transferred to it.
        address: u64,
        /// Its name (mnemonic, API or file name; at most [`MAX_NAME`] bytes, may be empty).
        name: String,
    },
    /// A budget ran out.
    BudgetExhausted(Budget),
}

/// One API trace entry ([`FromWorker::ApiCall`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiCall {
    /// Address of the calling instruction (or the return address).
    pub caller: u64,
    /// API name, e.g. `kernel32!VirtualAlloc` (1..=[`MAX_NAME`] bytes).
    pub name: String,
}

/// Start of a memory dump ([`FromWorker::DumpStart`]); its bytes follow in `DumpData` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpStart {
    /// Emulated address of the first byte.
    pub address: u64,
    /// Exact length of the dump (1..=[`MAX_DUMP_BYTES`]).
    pub len: u64,
}

/// End of the emulation ([`FromWorker::Done`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Done {
    /// How it ended.
    pub status: Status,
    /// Instructions executed.
    pub instructions: u64,
    /// Detail for [`Status::Failed`] (at most [`MAX_DETAIL`] bytes, may be empty).
    pub detail: String,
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
    /// A fact about the emulation.
    Event(Event),
    /// One API trace entry.
    ApiCall(ApiCall),
    /// A memory dump starts.
    DumpStart(DumpStart),
    /// A chunk of the current dump (1..=[`MAX_DATA`] bytes).
    DumpData(Vec<u8>),
    /// End of the emulation.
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
    /// [`ProtoError::TooLarge`] when a field is outside its range or above its cap.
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

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn string(&mut self, v: &str, max: usize, what: &'static str) -> Result<(), ProtoError> {
        if v.len() > max {
            return Err(ProtoError::TooLarge(what));
        }
        let len = u16::try_from(v.len()).map_err(|_| ProtoError::TooLarge(what))?;
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(v.as_bytes());
        Ok(())
    }

    fn data(&mut self, v: &[u8]) -> Result<(), ProtoError> {
        if v.is_empty() || v.len() > MAX_DATA {
            return Err(ProtoError::TooLarge("data chunk"));
        }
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

    fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn code<T>(&mut self, from: fn(u8) -> Option<T>, what: &'static str) -> Result<T, ProtoError> {
        from(self.u8()?).ok_or(ProtoError::Malformed(what))
    }

    fn string(&mut self, max: usize) -> Result<String, ProtoError> {
        let len = usize::from(u16::from_le_bytes(self.array()?));
        if len > max {
            return Err(ProtoError::Malformed("text longer than its cap"));
        }
        let bytes = self.take(len)?;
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

/// A data frame's payload: 1..=[`MAX_DATA`] bytes.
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
            Self::Request(request) => {
                if let Some(what) = request.invalid() {
                    return Err(ProtoError::TooLarge(what));
                }
                e.u8(request.kind.code());
                e.u8(request.arch.code());
                let l = &request.limits;
                e.u64(l.max_instructions);
                e.u64(l.max_wall_ms);
                e.u64(l.max_memory);
                e.u32(l.max_dumps);
                e.u64(l.max_dump_bytes);
                e.u32(l.max_trace);
                e.u64(request.sample_len);
                match request.start_rva {
                    None => e.u8(0),
                    Some(rva) => {
                        e.u8(1);
                        e.u32(rva);
                    }
                }
                ty::REQUEST
            }
            Self::Data(data) => {
                e.data(data)?;
                ty::DATA_IN
            }
            Self::End => ty::END,
        };
        e.frame(ty)
    }

    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec(payload);
        let msg = match ty {
            ty::HELLO => Self::Hello { version: d.u32()? },
            ty::REQUEST => {
                let request = Request {
                    kind: d.code(SampleKind::from_code, "unknown sample kind")?,
                    arch: d.code(Arch::from_code, "unknown architecture")?,
                    limits: Limits {
                        max_instructions: d.u64()?,
                        max_wall_ms: d.u64()?,
                        max_memory: d.u64()?,
                        max_dumps: d.u32()?,
                        max_dump_bytes: d.u64()?,
                        max_trace: d.u32()?,
                    },
                    sample_len: d.u64()?,
                    start_rva: match d.u8()? {
                        0 => None,
                        1 => Some(d.u32()?),
                        _ => return Err(ProtoError::Malformed("unknown start address flag")),
                    },
                };
                if request.limits.invalid().is_some() {
                    return Err(ProtoError::Malformed("a limit outside its range"));
                }
                if !(1..=MAX_SAMPLE).contains(&request.sample_len) {
                    return Err(ProtoError::Malformed("sample length outside its range"));
                }
                if request.invalid().is_some() {
                    return Err(ProtoError::Malformed("start offset outside the code"));
                }
                Self::Request(request)
            }
            ty::DATA_IN => return data_payload(payload).map(Self::Data),
            ty::END => Self::End,
            other => return Err(ProtoError::UnknownType(other)),
        };
        d.finish()?;
        Ok(msg)
    }
}

/// Event codes on the wire.
mod event {
    pub const WRITE_EXECUTE: u8 = 1;
    pub const SELF_MODIFICATION: u8 = 2;
    pub const EXCEPTION: u8 = 3;
    pub const UNSUPPORTED: u8 = 4;
    pub const BUDGET: u8 = 5;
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
                e.string(worker_version, MAX_WORKER_VERSION, "worker version")?;
                ty::HELLO_ACK
            }
            Self::Event(ev) => {
                match ev {
                    Event::WriteExecute { address, size } => {
                        e.u8(event::WRITE_EXECUTE);
                        e.u64(*address);
                        e.u64(*size);
                    }
                    Event::SelfModification { address, size } => {
                        e.u8(event::SELF_MODIFICATION);
                        e.u64(*address);
                        e.u64(*size);
                    }
                    Event::Exception { address, code } => {
                        e.u8(event::EXCEPTION);
                        e.u64(*address);
                        e.u32(*code);
                    }
                    Event::Unsupported {
                        what,
                        address,
                        name,
                    } => {
                        e.u8(event::UNSUPPORTED);
                        e.u8(what.code());
                        e.u64(*address);
                        e.string(name, MAX_NAME, "unsupported name")?;
                    }
                    Event::BudgetExhausted(budget) => {
                        e.u8(event::BUDGET);
                        e.u8(budget.code());
                    }
                }
                ty::EVENT
            }
            Self::ApiCall(call) => {
                if call.name.is_empty() {
                    return Err(ProtoError::TooLarge("empty API name"));
                }
                e.u64(call.caller);
                e.string(&call.name, MAX_NAME, "API name")?;
                ty::API_CALL
            }
            Self::DumpStart(start) => {
                if !(1..=MAX_DUMP_BYTES).contains(&start.len) {
                    return Err(ProtoError::TooLarge("dump length"));
                }
                e.u64(start.address);
                e.u64(start.len);
                ty::DUMP_START
            }
            Self::DumpData(data) => {
                e.data(data)?;
                ty::DUMP_DATA
            }
            Self::Done(done) => {
                e.u8(done.status.code());
                e.u64(done.instructions);
                e.string(&done.detail, MAX_DETAIL, "detail")?;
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
            ty::EVENT => Self::Event(match d.u8()? {
                event::WRITE_EXECUTE => Event::WriteExecute {
                    address: d.u64()?,
                    size: d.u64()?,
                },
                event::SELF_MODIFICATION => Event::SelfModification {
                    address: d.u64()?,
                    size: d.u64()?,
                },
                event::EXCEPTION => Event::Exception {
                    address: d.u64()?,
                    code: d.u32()?,
                },
                event::UNSUPPORTED => Event::Unsupported {
                    what: d.code(Unsupported::from_code, "unknown unsupported kind")?,
                    address: d.u64()?,
                    name: d.string(MAX_NAME)?,
                },
                event::BUDGET => {
                    Event::BudgetExhausted(d.code(Budget::from_code, "unknown budget")?)
                }
                _ => return Err(ProtoError::Malformed("unknown event")),
            }),
            ty::API_CALL => {
                let caller = d.u64()?;
                let name = d.string(MAX_NAME)?;
                if name.is_empty() {
                    return Err(ProtoError::Malformed("empty API name"));
                }
                Self::ApiCall(ApiCall { caller, name })
            }
            ty::DUMP_START => {
                let start = DumpStart {
                    address: d.u64()?,
                    len: d.u64()?,
                };
                if !(1..=MAX_DUMP_BYTES).contains(&start.len) {
                    return Err(ProtoError::Malformed("dump length outside its range"));
                }
                Self::DumpStart(start)
            }
            ty::DUMP_DATA => return data_payload(payload).map(Self::DumpData),
            ty::DONE => Self::Done(Done {
                status: d.code(Status::from_code, "unknown status")?,
                instructions: d.u64()?,
                detail: d.string(MAX_DETAIL)?,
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

    fn limits() -> Limits {
        Limits {
            max_instructions: 1_000_000,
            max_wall_ms: 5_000,
            max_memory: 256 << 20,
            max_dumps: 16,
            max_dump_bytes: 16 << 20,
            max_trace: 1_024,
        }
    }

    fn max_limits() -> Limits {
        Limits {
            max_instructions: MAX_INSTRUCTIONS,
            max_wall_ms: MAX_WALL_MS,
            max_memory: MAX_MEMORY,
            max_dumps: MAX_DUMPS,
            max_dump_bytes: MAX_DUMP_BYTES,
            max_trace: MAX_TRACE,
        }
    }

    fn to_worker_samples() -> Vec<ToWorker> {
        let mut out = vec![
            ToWorker::Hello { version: VERSION },
            ToWorker::Hello { version: u32::MAX },
            ToWorker::Data(vec![0xcc]),
            ToWorker::Data(vec![7; MAX_DATA]),
            ToWorker::End,
        ];
        for &kind in SampleKind::ALL {
            for &arch in Arch::ALL {
                out.push(ToWorker::Request(Request {
                    kind,
                    arch,
                    limits: limits(),
                    sample_len: 68,
                    start_rva: None,
                }));
                out.push(ToWorker::Request(Request {
                    kind,
                    arch,
                    limits: limits(),
                    sample_len: 68,
                    start_rva: Some(67),
                }));
            }
        }
        out.push(ToWorker::Request(Request {
            kind: SampleKind::Image,
            arch: Arch::Auto,
            limits: max_limits(),
            sample_len: MAX_SAMPLE,
            start_rva: Some(u32::MAX),
        }));
        out.push(ToWorker::Request(Request {
            kind: SampleKind::Code,
            arch: Arch::X64,
            limits: Limits {
                max_instructions: 1,
                max_wall_ms: 1,
                max_memory: 1,
                max_dumps: 0,
                max_dump_bytes: 0,
                max_trace: 0,
            },
            sample_len: 1,
            start_rva: Some(0),
        }));
        out
    }

    fn from_worker_samples() -> Vec<FromWorker> {
        let mut out = vec![
            FromWorker::HelloAck {
                version: VERSION,
                worker_version: "1.0.0".to_owned(),
            },
            FromWorker::HelloAck {
                version: 0,
                worker_version: "v".repeat(MAX_WORKER_VERSION),
            },
            FromWorker::Event(Event::WriteExecute {
                address: 0x1000_0000,
                size: 0x1000,
            }),
            FromWorker::Event(Event::SelfModification {
                address: u64::MAX,
                size: 0,
            }),
            FromWorker::Event(Event::Exception {
                address: 0x40_1000,
                code: 0xC000_0005,
            }),
            FromWorker::ApiCall(ApiCall {
                caller: 0x40_1234,
                name: "kernel32!VirtualAlloc".to_owned(),
            }),
            FromWorker::ApiCall(ApiCall {
                caller: 0,
                name: "ä".repeat(MAX_NAME / 2),
            }),
            FromWorker::DumpStart(DumpStart {
                address: 0x2000_0000,
                len: 1,
            }),
            FromWorker::DumpStart(DumpStart {
                address: 0,
                len: MAX_DUMP_BYTES,
            }),
            FromWorker::DumpData(vec![0x90]),
            FromWorker::DumpData(vec![0x41; MAX_DATA]),
        ];
        for &what in Unsupported::ALL {
            out.push(FromWorker::Event(Event::Unsupported {
                what,
                address: 0x40_2000,
                name: "vpgatherdd".to_owned(),
            }));
        }
        out.push(FromWorker::Event(Event::Unsupported {
            what: Unsupported::MissingFile,
            address: 0,
            name: String::new(),
        }));
        for &budget in Budget::ALL {
            out.push(FromWorker::Event(Event::BudgetExhausted(budget)));
        }
        for &status in Status::ALL {
            out.push(FromWorker::Done(Done {
                status,
                instructions: 12_345,
                detail: String::new(),
            }));
        }
        out.push(FromWorker::Done(Done {
            status: Status::Failed,
            instructions: u64::MAX,
            detail: "d".repeat(MAX_DETAIL),
        }));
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
        // Every strict prefix is incomplete, never a different message (for the 1 MiB frames:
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
    fn codes_are_unique_and_round_trip() {
        fn check<T: Copy + PartialEq + fmt::Debug + fmt::Display>(
            all: &[T],
            code: fn(T) -> u8,
            from: fn(u8) -> Option<T>,
        ) {
            for &v in all {
                assert_eq!(from(code(v)), Some(v));
                assert!(!v.to_string().is_empty());
            }
            let known = (0..=u8::MAX).filter(|c| from(*c).is_some()).count();
            assert_eq!(known, all.len(), "{all:?}");
        }
        check(SampleKind::ALL, SampleKind::code, SampleKind::from_code);
        check(Arch::ALL, Arch::code, Arch::from_code);
        check(Budget::ALL, Budget::code, Budget::from_code);
        check(Unsupported::ALL, Unsupported::code, Unsupported::from_code);
        check(Status::ALL, Status::code, Status::from_code);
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
        // The RAR protocol's magic is not this protocol's.
        let mut rar = ToWorker::End.encode().unwrap();
        rar[..4].copy_from_slice(b"AVR1");
        assert_eq!(
            read_message::<ToWorker, _>(&mut rar.as_slice()),
            Err(ProtoError::BadMagic)
        );
        // An over-long frame is refused from its header alone: nothing is allocated or read.
        let mut long = MAGIC.to_vec();
        long.push(ty::DUMP_DATA);
        long.extend_from_slice(&(MAX_FRAME + 1).to_le_bytes());
        assert_eq!(
            read_message::<FromWorker, _>(&mut long.as_slice()),
            Err(ProtoError::FrameTooLong(MAX_FRAME + 1))
        );
        long.truncate(5);
        long.extend_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(split_frame(&long), Err(ProtoError::FrameTooLong(u32::MAX)));
        for unknown in [0x00, 0x05, 0x7f, 0x80, 0x87, 0xff] {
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

    fn rejects_to_worker(ty: u8, payload: &[u8], why: &str) {
        let frame = raw(ty, payload);
        let err = read_message::<ToWorker, _>(&mut frame.as_slice()).unwrap_err();
        assert!(matches!(err, ProtoError::Malformed(_)), "{why}: {err}");
    }

    fn payload_of<M: Message>(msg: &M) -> Vec<u8> {
        msg.encode().unwrap()[HEADER_LEN..].to_vec()
    }

    #[test]
    fn hostile_worker_payloads_are_rejected() {
        // Trailing bytes after a valid message, and a short one.
        let mut done = payload_of(&FromWorker::Done(Done {
            status: Status::Exited,
            instructions: 1,
            detail: String::new(),
        }));
        rejects_from_worker(ty::DONE, &done[..5], "short");
        done.push(0);
        rejects_from_worker(ty::DONE, &done, "trailing byte");
        let mut status = done.clone();
        status.pop();
        status[0] = 5;
        rejects_from_worker(ty::DONE, &status, "unknown status");
        // Empty data frames carry nothing and are not produced by an encoder.
        rejects_from_worker(ty::DUMP_DATA, &[], "empty dump data");
        // Events: unknown event, unknown sub-codes, trailing bytes.
        rejects_from_worker(ty::EVENT, &[], "empty event");
        rejects_from_worker(ty::EVENT, &[0], "event code 0");
        rejects_from_worker(ty::EVENT, &[6], "unknown event");
        rejects_from_worker(ty::EVENT, &[event::BUDGET, 0], "budget 0");
        rejects_from_worker(ty::EVENT, &[event::BUDGET, 8], "unknown budget");
        rejects_from_worker(ty::EVENT, &[event::BUDGET, 1, 0], "trailing byte");
        let mut wx = vec![event::WRITE_EXECUTE];
        wx.extend_from_slice(&[0; 15]);
        rejects_from_worker(ty::EVENT, &wx, "short write-execute");
        let mut unsupported = vec![event::UNSUPPORTED, 7];
        unsupported.extend_from_slice(&[0; 8]);
        unsupported.extend_from_slice(&[0, 0]);
        rejects_from_worker(ty::EVENT, &unsupported, "unknown unsupported kind");
        // Text fields: above the cap, invalid UTF-8, length past the end.
        let mut long_name = vec![event::UNSUPPORTED, 2];
        long_name.extend_from_slice(&[0; 8]);
        long_name.extend_from_slice(&u16::try_from(MAX_NAME + 1).unwrap().to_le_bytes());
        long_name.extend_from_slice(&vec![b'n'; MAX_NAME + 1]);
        rejects_from_worker(ty::EVENT, &long_name, "name too long");
        let mut call = 0u64.to_le_bytes().to_vec();
        call.extend_from_slice(&[2, 0, 0xff, 0xfe]);
        rejects_from_worker(ty::API_CALL, &call, "invalid UTF-8");
        let mut call = 0u64.to_le_bytes().to_vec();
        call.extend_from_slice(&[0, 0]);
        rejects_from_worker(ty::API_CALL, &call, "empty API name");
        rejects_from_worker(
            ty::HELLO_ACK,
            &[1, 0, 0, 0, 0xff, 0xff],
            "length past the end",
        );
        let mut detail = vec![0];
        detail.extend_from_slice(&[0; 8]);
        detail.extend_from_slice(&u16::try_from(MAX_DETAIL + 1).unwrap().to_le_bytes());
        detail.extend_from_slice(&vec![b'd'; MAX_DETAIL + 1]);
        rejects_from_worker(ty::DONE, &detail, "detail too long");
        // Dump lengths outside 1..=MAX_DUMP_BYTES.
        for len in [0, MAX_DUMP_BYTES + 1, u64::MAX] {
            let mut start = 0u64.to_le_bytes().to_vec();
            start.extend_from_slice(&len.to_le_bytes());
            rejects_from_worker(ty::DUMP_START, &start, "dump length");
        }
    }

    #[test]
    fn hostile_client_payloads_are_rejected() {
        let request = Request {
            kind: SampleKind::Image,
            arch: Arch::Auto,
            limits: limits(),
            sample_len: 10,
            start_rva: None,
        };
        let good = payload_of(&ToWorker::Request(request));
        // kind, arch, then instructions @2, wall @10, memory @18, dumps @26 (u32),
        // dump bytes @30, trace @38 (u32), sample length @42, start flag @50 (and the
        // start address @51 when the flag is 1).
        assert_eq!(good.len(), 51);
        let patch = |at: usize, bytes: &[u8]| {
            let mut p = good.clone();
            p[at..at + bytes.len()].copy_from_slice(bytes);
            p
        };
        rejects_to_worker(ty::REQUEST, &patch(0, &[2]), "unknown kind");
        rejects_to_worker(ty::REQUEST, &patch(1, &[3]), "unknown arch");
        for (at, value, why) in [
            (2, 0, "zero instructions"),
            (2, MAX_INSTRUCTIONS + 1, "instructions above the cap"),
            (10, 0, "zero time"),
            (10, MAX_WALL_MS + 1, "time above the cap"),
            (18, 0, "zero memory"),
            (18, MAX_MEMORY + 1, "memory above the cap"),
            (30, MAX_DUMP_BYTES + 1, "dump bytes above the cap"),
            (42, 0, "empty sample"),
            (42, MAX_SAMPLE + 1, "sample above the cap"),
        ] {
            rejects_to_worker(ty::REQUEST, &patch(at, &value.to_le_bytes()), why);
        }
        rejects_to_worker(
            ty::REQUEST,
            &patch(26, &(MAX_DUMPS + 1).to_le_bytes()),
            "dumps above the cap",
        );
        rejects_to_worker(
            ty::REQUEST,
            &patch(38, &(MAX_TRACE + 1).to_le_bytes()),
            "trace above the cap",
        );
        rejects_to_worker(ty::REQUEST, &good[..50], "short");
        rejects_to_worker(ty::REQUEST, &patch(50, &[2]), "unknown start flag");
        let mut flag_without_value = good.clone();
        flag_without_value[50] = 1;
        rejects_to_worker(
            ty::REQUEST,
            &flag_without_value,
            "start flag without its value",
        );
        let with_start = payload_of(&ToWorker::Request(Request {
            start_rva: Some(0x3040),
            ..request
        }));
        assert_eq!(with_start.len(), 55);
        assert_eq!(with_start[50..], [1, 0x40, 0x30, 0, 0]);
        rejects_to_worker(ty::REQUEST, &with_start[..54], "short start address");
        let mut zero_flag_with_value = with_start.clone();
        zero_flag_with_value[50] = 0;
        rejects_to_worker(
            ty::REQUEST,
            &zero_flag_with_value,
            "flag 0 followed by a value",
        );
        // Raw code: the start offset must lie inside the sample.
        let code = |offset: u32| {
            let mut p = payload_of(&ToWorker::Request(Request {
                kind: SampleKind::Code,
                start_rva: Some(0),
                ..request
            }));
            p[51..55].copy_from_slice(&offset.to_le_bytes());
            p
        };
        assert!(ToWorker::decode(ty::REQUEST, &code(9)).is_ok());
        rejects_to_worker(
            ty::REQUEST,
            &code(10),
            "start offset at the end of the code",
        );
        rejects_to_worker(ty::REQUEST, &code(u32::MAX), "start offset beyond the code");
        let mut trailing = good.clone();
        trailing.push(0);
        rejects_to_worker(ty::REQUEST, &trailing, "trailing byte");
        rejects_to_worker(ty::DATA_IN, &[], "empty data");
        rejects_to_worker(ty::END, &[0], "trailing byte after End");
        rejects_to_worker(ty::HELLO, &[1, 0, 0], "short hello");
    }

    #[test]
    fn encoding_enforces_the_caps() {
        let base = Request {
            kind: SampleKind::Code,
            arch: Arch::X86,
            limits: limits(),
            sample_len: 1,
            start_rva: None,
        };
        let bad = |f: &dyn Fn(&mut Request)| {
            let mut r = base;
            f(&mut r);
            assert!(
                matches!(ToWorker::Request(r).encode(), Err(ProtoError::TooLarge(_))),
                "{r:?}"
            );
        };
        bad(&|r| r.sample_len = 0);
        bad(&|r| r.sample_len = MAX_SAMPLE + 1);
        bad(&|r| r.limits.max_instructions = 0);
        bad(&|r| r.limits.max_wall_ms = MAX_WALL_MS + 1);
        bad(&|r| r.limits.max_memory = 0);
        bad(&|r| r.limits.max_dumps = MAX_DUMPS + 1);
        bad(&|r| r.limits.max_dump_bytes = MAX_DUMP_BYTES + 1);
        bad(&|r| r.limits.max_trace = MAX_TRACE + 1);
        bad(&|r| r.start_rva = Some(1));
        bad(&|r| r.start_rva = Some(u32::MAX));
        assert!(ToWorker::Data(Vec::new()).encode().is_err());
        assert!(ToWorker::Data(vec![0; MAX_DATA + 1]).encode().is_err());
        assert!(FromWorker::DumpData(Vec::new()).encode().is_err());
        assert!(
            FromWorker::DumpData(vec![0; MAX_DATA + 1])
                .encode()
                .is_err()
        );
        assert!(
            FromWorker::DumpStart(DumpStart { address: 0, len: 0 })
                .encode()
                .is_err()
        );
        assert!(
            FromWorker::ApiCall(ApiCall {
                caller: 0,
                name: String::new()
            })
            .encode()
            .is_err()
        );
        assert!(
            FromWorker::ApiCall(ApiCall {
                caller: 0,
                name: "n".repeat(MAX_NAME + 1)
            })
            .encode()
            .is_err()
        );
        assert!(
            FromWorker::Event(Event::Unsupported {
                what: Unsupported::Api,
                address: 0,
                name: "n".repeat(MAX_NAME + 1)
            })
            .encode()
            .is_err()
        );
        assert!(
            FromWorker::Done(Done {
                status: Status::Failed,
                instructions: 0,
                detail: "d".repeat(MAX_DETAIL + 1)
            })
            .encode()
            .is_err()
        );
        assert!(
            FromWorker::HelloAck {
                version: VERSION,
                worker_version: "v".repeat(MAX_WORKER_VERSION + 1)
            }
            .encode()
            .is_err()
        );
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
