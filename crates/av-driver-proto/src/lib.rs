// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Messages between the OpenAV minifilter driver and the user-mode service (Phase 10,
//! `docs/PHASE10_PLAN.md` §4 WP B1, D-205, D-210).
//!
//! The driver and the service talk over one Filter Manager communication port,
//! [`PORT_NAME`]. This crate is compiled into **both** sides of that kernel boundary, so it is
//! deliberately small: `no_std`, no allocation, no dependencies, no `unsafe`, no indexing
//! (`clippy::indexing_slicing`), no arithmetic that can overflow. Both sides treat every message
//! they receive as hostile; the driver never casts a user buffer to a structure, it copies the
//! bytes into a kernel buffer and decodes them here.
//!
//! # Filter Manager headers (user side only)
//!
//! On the **user** side the Filter Manager adds its own 16-byte header: `FilterGetMessage`
//! returns `FILTER_MESSAGE_HEADER` followed by the driver's message, and `FilterReplyMessage`
//! takes `FILTER_REPLY_HEADER` followed by the reply. The Filter Manager strips the reply header,
//! so the **driver** sends and receives the bare messages of this crate. [`fltmgr`] states the x64
//! layout of both headers.
//!
//! # Layout
//!
//! Every message starts with a 16-byte header; all integers are little-endian:
//!
//! ```text
//! 0  magic "OAVD"   4  version u16   6  kind u16   8  body length u32   12  reserved u32 (zero)
//! 16 body (exactly `body length` bytes)
//! ```
//!
//! | Kind | Message | Direction | Port call | Length |
//! |---|---|---|---|---|
//! | `0x0101` | [`ExecRequest`] | driver → service | `FltSendMessage` with a reply buffer of [`EXEC_VERDICT_LEN`] | 72 + 2 × path units, at most [`MAX_EXEC_REQUEST_LEN`] |
//! | `0x0102` | [`Stats`] | driver → service | `FltSendMessage` **without** reply (answer to [`Control::QueryStats`]) | [`STATS_LEN`] |
//! | `0x0201` | [`ExecVerdict`] | service → driver | `FilterReplyMessage` (after `FILTER_REPLY_HEADER`) | [`EXEC_VERDICT_LEN`] |
//! | `0x0301` | [`Control::SetMode`] | service → driver | `FilterSendMessage`, no output buffer | 24 |
//! | `0x0302` | [`Control::ProtectPid`] | service → driver | `FilterSendMessage`, no output buffer | 24 |
//! | `0x0303` | [`Control::UnprotectPid`] | service → driver | `FilterSendMessage`, no output buffer | 24 |
//! | `0x0304` | [`Control::QueryStats`] | service → driver | `FilterSendMessage`, no output buffer | 16 |
//! | `0x0305` | [`Control::FreezePid`] | service → driver | `FilterSendMessage`, no output buffer | 24 |
//! | `0x0306` | [`Control::UnfreezePid`] | service → driver | `FilterSendMessage`, no output buffer | 24 |
//!
//! Control messages are at most [`MAX_CONTROL_LEN`] bytes, so the driver can reject longer input
//! by its length before copying it out of the raw user buffer. The driver answers a control
//! message only through the `NTSTATUS` of `FilterSendMessage`, never by writing the user's output
//! buffer.
//!
//! A decoder accepts exactly **one** encoding per message: wrong magic, an unsupported version,
//! an unknown kind, a body length that does not match the kind (or the buffer), non-zero reserved
//! fields, unknown codes, unknown flag bits, out-of-range values, paths longer than
//! [`MAX_PATH_UNITS`] or containing a NUL unit, and trailing bytes are all errors, and every
//! encoder refuses to produce any of them. Decoding is covered by the `driver_proto_decode` fuzz
//! target (`fuzz/`) and by seeded round-trip property tests.

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
// Parsed on both sides of a kernel boundary: no indexing, checked arithmetic only.
#![deny(clippy::indexing_slicing)]
#![deny(clippy::arithmetic_side_effects)]

use core::fmt;

pub mod fltmgr;

/// Message magic.
pub const MAGIC: [u8; 4] = *b"OAVD";
/// The protocol version this crate speaks.
pub const VERSION: u16 = 2;
/// Length of the message header.
pub const HEADER_LEN: usize = 16;

/// Name of the driver's communication port.
pub const PORT_NAME: &str = "\\OpenAvPort";
/// Slots of each of the driver's PID tables (protected processes, frozen processes): a
/// [`Control::ProtectPid`] or [`Control::FreezePid`] beyond it is refused. The service keeps no
/// more frozen processes than this (audit M-5 of Phase 13 WP 5–7).
pub const PID_TABLE_SLOTS: usize = 16;
/// [`PORT_NAME`] as UTF-16 code units, without a terminating NUL.
pub const PORT_NAME_UTF16: [u16; 11] = ascii_to_utf16(PORT_NAME);

/// Longest path carried in an [`ExecRequest`], in UTF-16 code units. A longer name is cut to
/// exactly this length and [`ExecFlags::PATH_TRUNCATED`] is set; never cut silently.
pub const MAX_PATH_UNITS: usize = 1024;
/// Fixed part of an [`ExecRequest`] body (the path follows).
pub const EXEC_REQUEST_FIXED_LEN: usize = 56;
/// Longest [`ExecRequest`] (the longest path).
pub const MAX_EXEC_REQUEST_LEN: usize = HEADER_LEN + EXEC_REQUEST_FIXED_LEN + 2 * MAX_PATH_UNITS;
/// Length of an [`ExecVerdict`]: the driver's `FltSendMessage` reply buffer length.
pub const EXEC_VERDICT_LEN: usize = HEADER_LEN + 16;
/// Length of a [`Stats`] message.
pub const STATS_LEN: usize = HEADER_LEN + 120;
/// Longest control message ([`Control`]).
pub const MAX_CONTROL_LEN: usize = HEADER_LEN + 8;
/// Longest message of this protocol.
pub const MAX_MESSAGE_LEN: usize = MAX_EXEC_REQUEST_LEN;
/// How long the driver waits for an [`ExecVerdict`] (`FltSendMessage` timeout, D-202), in
/// milliseconds; the user-mode client replies well before it. Without a verdict in time the
/// driver allows (fail open).
pub const DRIVER_REPLY_TIMEOUT_MS: u32 = 3_000;

// The kinds on the wire.
const KIND_EXEC_REQUEST: u16 = 0x0101;
const KIND_STATS: u16 = 0x0102;
const KIND_EXEC_VERDICT: u16 = 0x0201;
const KIND_SET_MODE: u16 = 0x0301;
const KIND_PROTECT_PID: u16 = 0x0302;
const KIND_UNPROTECT_PID: u16 = 0x0303;
const KIND_QUERY_STATS: u16 = 0x0304;
const KIND_FREEZE_PID: u16 = 0x0305;
const KIND_UNFREEZE_PID: u16 = 0x0306;

const fn ascii_to_utf16<const N: usize>(s: &str) -> [u16; N] {
    let bytes = s.as_bytes();
    let mut out = [0u16; N];
    // A length mismatch or a non-ASCII byte is a compile-time error (const evaluation fails);
    // `PORT_NAME_UTF16` is also checked against `PORT_NAME` in tests.
    assert!(bytes.len() == N);
    let mut i = 0;
    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    while i < N {
        assert!(bytes[i].is_ascii());
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

/// Why a message was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Fewer bytes than the header or the announced body.
    Truncated,
    /// More bytes than the header announced.
    TrailingBytes,
    /// The magic is not [`MAGIC`].
    BadMagic,
    /// The version is not [`VERSION`].
    UnsupportedVersion(u16),
    /// The kind is unknown.
    UnknownKind(u16),
    /// The body length does not fit the kind.
    BadLength,
    /// A reserved field or padding is not zero.
    ReservedNotZero,
    /// An enumeration field holds an unknown code.
    UnknownCode,
    /// A flags field has unknown bits set, or contradictory bits.
    BadFlags,
    /// A value lies outside its protocol range.
    OutOfRange,
    /// The path is longer than [`MAX_PATH_UNITS`].
    PathTooLong,
    /// The path contains a NUL code unit.
    PathHasNul,
    /// The output buffer is too small for the encoded message.
    BufferTooSmall,
    /// The message is valid but not one this side accepts in this place.
    UnexpectedKind(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => f.write_str("message is truncated"),
            Error::TrailingBytes => f.write_str("message has trailing bytes"),
            Error::BadMagic => f.write_str("bad message magic"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            Error::UnknownKind(k) => write!(f, "unknown message kind {k:#06x}"),
            Error::BadLength => f.write_str("body length does not fit the message kind"),
            Error::ReservedNotZero => f.write_str("reserved field is not zero"),
            Error::UnknownCode => f.write_str("unknown enumeration code"),
            Error::BadFlags => f.write_str("unknown or contradictory flag bits"),
            Error::OutOfRange => f.write_str("value out of range"),
            Error::PathTooLong => f.write_str("path is too long"),
            Error::PathHasNul => f.write_str("path contains a NUL unit"),
            Error::BufferTooSmall => f.write_str("output buffer is too small"),
            Error::UnexpectedKind(k) => write!(f, "message kind {k:#06x} is not expected here"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

// ------------------------------------------------------------------------------------------
// Enumerations and flags

/// The driver's policy mode (D-202).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No requests are sent; everything is allowed.
    Off,
    /// Requests are sent and verdicts counted, never applied (the default, D-41).
    Audit,
    /// Block verdicts fail the section creation.
    Enforce,
}

impl Mode {
    /// Every mode, in code order.
    pub const ALL: &'static [Mode] = &[Mode::Off, Mode::Audit, Mode::Enforce];

    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Mode::Off => 0,
            Mode::Audit => 1,
            Mode::Enforce => 2,
        }
    }

    /// The mode for a wire code.
    pub fn from_code(code: u32) -> Result<Self, Error> {
        match code {
            0 => Ok(Mode::Off),
            1 => Ok(Mode::Audit),
            2 => Ok(Mode::Enforce),
            _ => Err(Error::UnknownCode),
        }
    }
}

/// Allow or block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Let the mapping continue.
    Allow,
    /// Fail the mapping with `STATUS_ACCESS_DENIED` (applied in [`Mode::Enforce`] only).
    Block,
}

impl Verdict {
    const fn code(self) -> u32 {
        match self {
            Verdict::Allow => 0,
            Verdict::Block => 1,
        }
    }
    fn from_code(code: u32) -> Result<Self, Error> {
        match code {
            0 => Ok(Verdict::Allow),
            1 => Ok(Verdict::Block),
            _ => Err(Error::UnknownCode),
        }
    }
}

/// Bit flags of an [`ExecRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExecFlags(u16);

impl ExecFlags {
    /// An image section (`SEC_IMAGE`): an EXE, DLL or driver image being mapped.
    pub const IMAGE: Self = Self(1 << 0);
    /// An executable data section (not an image).
    pub const DATA: Self = Self(1 << 1);
    /// The file lives on removable media.
    pub const REMOVABLE: Self = Self(1 << 2);
    /// The path was cut to [`MAX_PATH_UNITS`].
    pub const PATH_TRUNCATED: Self = Self(1 << 3);
    /// The request comes from the process-creation notification (Phase 13 WP 5, D-440), not
    /// from a section creation: the PID is the creating process and the path the new process's
    /// image. Always together with [`ExecFlags::IMAGE`].
    pub const PROCESS: Self = Self(1 << 4);
    const KNOWN: u16 = 0x1f;

    /// No flag set.
    pub const fn empty() -> Self {
        Self(0)
    }
    /// The raw bits.
    pub const fn bits(self) -> u16 {
        self.0
    }
    /// Flags from raw bits; unknown bits are an error.
    pub fn from_bits(bits: u16) -> Result<Self, Error> {
        if bits & !Self::KNOWN != 0 {
            return Err(Error::BadFlags);
        }
        Ok(Self(bits))
    }
    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
    /// Both sets of bits.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

// ------------------------------------------------------------------------------------------
// Messages

/// A path in UTF-16 code units, little-endian on the wire. NT paths are not guaranteed to be
/// valid UTF-16 (unpaired surrogates occur), so the units are carried as they are; a NUL unit
/// is rejected.
#[derive(Debug, Clone, Copy)]
pub enum WidePath<'a> {
    /// Code units (the encoding side).
    Units(&'a [u16]),
    /// Little-endian bytes of an even length (what the decoder returns).
    Le(&'a [u8]),
}

impl<'a> WidePath<'a> {
    /// Number of code units.
    pub fn len_units(&self) -> usize {
        match self {
            WidePath::Units(units) => units.len(),
            WidePath::Le(bytes) => bytes.len() / 2,
        }
    }

    /// Whether the path is empty.
    pub fn is_empty(&self) -> bool {
        self.len_units() == 0
    }

    /// The code units.
    pub fn units(&self) -> impl Iterator<Item = u16> + 'a {
        let (units, bytes): (&'a [u16], &'a [u8]) = match *self {
            WidePath::Units(units) => (units, &[]),
            WidePath::Le(bytes) => (&[], bytes),
        };
        units.iter().copied().chain(
            bytes
                .chunks_exact(2)
                .map(|pair| <[u8; 2]>::try_from(pair).map_or(0, u16::from_le_bytes)),
        )
    }

    /// The path as text, with unpaired surrogates replaced by U+FFFD.
    pub fn chars(&self) -> impl Iterator<Item = char> + 'a {
        char::decode_utf16(self.units()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    fn validate(&self) -> Result<(), Error> {
        if self.len_units() > MAX_PATH_UNITS {
            return Err(Error::PathTooLong);
        }
        if let WidePath::Le(bytes) = self
            && bytes.len() % 2 != 0
        {
            return Err(Error::BadLength);
        }
        if self.units().any(|unit| unit == 0) {
            return Err(Error::PathHasNul);
        }
        Ok(())
    }
}

impl PartialEq for WidePath<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len_units() == other.len_units() && self.units().eq(other.units())
    }
}

impl Eq for WidePath<'_> {}

/// The driver asks whether an executable section may be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecRequest<'a> {
    /// Driver-assigned request ID (repeated in the [`ExecVerdict`]).
    pub request_id: u64,
    /// Process ID of the requestor (non-zero).
    pub pid: u64,
    /// Creation time of the requestor (`PsGetProcessCreateTimeQuadPart`, 100 ns since 1601);
    /// zero when unavailable. With the PID it guards against PID reuse.
    pub process_create_time: u64,
    /// Serial number of the file's volume (`FILE_ID_INFORMATION::VolumeSerialNumber`).
    pub volume_serial: u64,
    /// 128-bit file ID (`FILE_ID_INFORMATION::FileId`, from `FileIdInformation`; NTFS puts
    /// its 64-bit file reference in the low 8 bytes, ReFS uses all 16).
    pub file_id: [u8; 16],
    /// Exactly one of [`ExecFlags::IMAGE`] and [`ExecFlags::DATA`], plus details.
    pub flags: ExecFlags,
    /// NT path of the file (the opened name), possibly cut (see the flags).
    pub path: WidePath<'a>,
}

/// The service's answer to an [`ExecRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecVerdict {
    /// The request's ID.
    pub request_id: u64,
    /// Allow or block.
    pub verdict: Verdict,
}

/// The driver's counters and state (answer to [`Control::QueryStats`]). The driver saturates
/// its counters (they never wrap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Requests sent to the client.
    pub requests: u64,
    /// Allow verdicts received.
    pub allowed_verdicts: u64,
    /// Block verdicts received.
    pub blocked_verdicts: u64,
    /// Section creations denied (enforce mode).
    pub denied: u64,
    /// Decisions without a connected client (allowed).
    pub no_client: u64,
    /// Requests without a verdict in time (allowed).
    pub timeouts: u64,
    /// Replies that did not decode or did not match (allowed).
    pub bad_replies: u64,
    /// Decisions skipped because the in-flight limit was reached (allowed).
    pub busy: u64,
    /// Other failures (allowed).
    pub failures: u64,
    /// Requests that could not be sent (allowed).
    pub not_sent: u64,
    /// Process creations denied (enforce mode; a block verdict or a frozen creator).
    pub process_denied: u64,
    /// Writes, renames, deletions and write opens of frozen processes denied (enforce mode).
    pub frozen_denied: u64,
    /// Changes to protected registry keys denied (enforce mode, client connected).
    pub registry_denied: u64,
    /// Changes to audited registry keys (autostart and Defender policy keys) seen.
    pub registry_audited: u64,
    /// Current mode.
    pub mode: Mode,
    /// Number of protected PIDs.
    pub protected_pids: u8,
    /// Number of frozen PIDs.
    pub frozen_pids: u8,
}

/// A control message from the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Set the policy mode.
    SetMode(Mode),
    /// Protect a process (non-zero PID): handles to it lose dangerous rights (D-204).
    ProtectPid(u64),
    /// Stop protecting a process (non-zero PID).
    UnprotectPid(u64),
    /// Ask the driver to send a [`Stats`] message.
    QueryStats,
    /// Freeze a process (non-zero PID) the service convicted: in enforce mode its writes,
    /// renames, deletions, write opens and process creations are denied (Phase 13 WP 5, D-440).
    FreezePid(u64),
    /// Release a frozen process (non-zero PID).
    UnfreezePid(u64),
}

/// Any message of the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    /// Driver → service request.
    ExecRequest(ExecRequest<'a>),
    /// Driver → service statistics.
    Stats(Stats),
    /// Service → driver verdict.
    ExecVerdict(ExecVerdict),
    /// Service → driver control.
    Control(Control),
}

impl<'a> Message<'a> {
    /// The wire code of the message kind (see the table in the crate documentation).
    pub fn kind_code(&self) -> u16 {
        match self {
            Message::ExecRequest(_) => KIND_EXEC_REQUEST,
            Message::Stats(_) => KIND_STATS,
            Message::ExecVerdict(_) => KIND_EXEC_VERDICT,
            Message::Control(Control::SetMode(_)) => KIND_SET_MODE,
            Message::Control(Control::ProtectPid(_)) => KIND_PROTECT_PID,
            Message::Control(Control::UnprotectPid(_)) => KIND_UNPROTECT_PID,
            Message::Control(Control::QueryStats) => KIND_QUERY_STATS,
            Message::Control(Control::FreezePid(_)) => KIND_FREEZE_PID,
            Message::Control(Control::UnfreezePid(_)) => KIND_UNFREEZE_PID,
        }
    }

    /// Whether the driver sends this message (`true`) or the service (`false`).
    pub fn from_driver(&self) -> bool {
        matches!(self, Message::ExecRequest(_) | Message::Stats(_))
    }

    fn body_len(&self) -> usize {
        match self {
            Message::ExecRequest(r) => {
                // len_units is checked against MAX_PATH_UNITS before encoding; saturate here.
                EXEC_REQUEST_FIXED_LEN.saturating_add(r.path.len_units().saturating_mul(2))
            }
            Message::Stats(_) => STATS_LEN - HEADER_LEN,
            Message::ExecVerdict(_) => EXEC_VERDICT_LEN - HEADER_LEN,
            Message::Control(Control::QueryStats) => 0,
            Message::Control(_) => MAX_CONTROL_LEN - HEADER_LEN,
        }
    }

    /// Length of the encoded message.
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN.saturating_add(self.body_len())
    }

    /// Checks every field rule the decoder checks.
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Message::ExecRequest(r) => {
                r.path.validate()?;
                if r.pid == 0 {
                    return Err(Error::OutOfRange);
                }
                ExecFlags::from_bits(r.flags.bits())?;
                let image = r.flags.contains(ExecFlags::IMAGE);
                let data = r.flags.contains(ExecFlags::DATA);
                if image == data {
                    return Err(Error::BadFlags);
                }
                // A process creation is an image.
                if r.flags.contains(ExecFlags::PROCESS) && !image {
                    return Err(Error::BadFlags);
                }
                // A cut path is a full-length path.
                if r.flags.contains(ExecFlags::PATH_TRUNCATED)
                    && r.path.len_units() != MAX_PATH_UNITS
                {
                    return Err(Error::BadFlags);
                }
            }
            Message::Control(
                Control::ProtectPid(pid)
                | Control::UnprotectPid(pid)
                | Control::FreezePid(pid)
                | Control::UnfreezePid(pid),
            ) => {
                if *pid == 0 {
                    return Err(Error::OutOfRange);
                }
            }
            Message::Stats(_)
            | Message::ExecVerdict(_)
            | Message::Control(Control::SetMode(_) | Control::QueryStats) => {}
        }
        Ok(())
    }

    /// Encodes the message into `out` and returns the number of bytes written. Nothing that
    /// [`Message::decode`] would reject is ever written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        let len = self.encoded_len();
        let body_len = u32::try_from(self.body_len()).map_err(|_| Error::OutOfRange)?;
        let dest = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        let mut w = Writer { buf: dest, pos: 0 };
        w.bytes(&MAGIC)?;
        w.u16(VERSION)?;
        w.u16(self.kind_code())?;
        w.u32(body_len)?;
        w.u32(0)?;
        match self {
            Message::ExecRequest(r) => {
                let units = u16::try_from(r.path.len_units()).map_err(|_| Error::PathTooLong)?;
                w.u64(r.request_id)?;
                w.u64(r.pid)?;
                w.u64(r.process_create_time)?;
                w.u64(r.volume_serial)?;
                w.bytes(&r.file_id)?;
                w.u16(r.flags.bits())?;
                w.u16(units)?;
                w.u32(0)?;
                for unit in r.path.units() {
                    w.u16(unit)?;
                }
            }
            Message::Stats(s) => {
                for counter in [
                    s.requests,
                    s.allowed_verdicts,
                    s.blocked_verdicts,
                    s.denied,
                    s.no_client,
                    s.timeouts,
                    s.bad_replies,
                    s.busy,
                    s.failures,
                    s.not_sent,
                    s.process_denied,
                    s.frozen_denied,
                    s.registry_denied,
                    s.registry_audited,
                ] {
                    w.u64(counter)?;
                }
                w.bytes(&[s.mode.code(), s.protected_pids, s.frozen_pids])?;
                w.bytes(&[0; 5])?;
            }
            Message::ExecVerdict(v) => {
                w.u64(v.request_id)?;
                w.u32(v.verdict.code())?;
                w.u32(0)?;
            }
            Message::Control(Control::SetMode(mode)) => {
                w.u32(u32::from(mode.code()))?;
                w.u32(0)?;
            }
            Message::Control(
                Control::ProtectPid(pid)
                | Control::UnprotectPid(pid)
                | Control::FreezePid(pid)
                | Control::UnfreezePid(pid),
            ) => {
                w.u64(*pid)?;
            }
            Message::Control(Control::QueryStats) => {}
        }
        if w.pos != len {
            return Err(Error::BadLength);
        }
        Ok(len)
    }

    /// Decodes exactly one message occupying all of `buf`.
    pub fn decode(buf: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader { buf, pos: 0 };
        if r.bytes(4)? != MAGIC {
            return Err(Error::BadMagic);
        }
        let version = r.u16()?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let kind = r.u16()?;
        let body_len = usize::try_from(r.u32()?).map_err(|_| Error::BadLength)?;
        r.zero32()?;
        if body_len > MAX_MESSAGE_LEN {
            return Err(Error::BadLength);
        }
        let total = HEADER_LEN.checked_add(body_len).ok_or(Error::BadLength)?;
        let fixed = |expected: usize| {
            if body_len == expected {
                Ok(())
            } else {
                Err(Error::BadLength)
            }
        };
        // Check the kind and its fixed length before looking at the buffer length, so an
        // unknown kind is reported as such.
        match kind {
            KIND_EXEC_REQUEST => {
                if body_len < EXEC_REQUEST_FIXED_LEN {
                    return Err(Error::BadLength);
                }
            }
            KIND_STATS => fixed(STATS_LEN - HEADER_LEN)?,
            KIND_EXEC_VERDICT => fixed(EXEC_VERDICT_LEN - HEADER_LEN)?,
            KIND_SET_MODE | KIND_PROTECT_PID | KIND_UNPROTECT_PID | KIND_FREEZE_PID
            | KIND_UNFREEZE_PID => {
                fixed(MAX_CONTROL_LEN - HEADER_LEN)?;
            }
            KIND_QUERY_STATS => fixed(0)?,
            other => return Err(Error::UnknownKind(other)),
        }
        match buf.len().cmp(&total) {
            core::cmp::Ordering::Less => return Err(Error::Truncated),
            core::cmp::Ordering::Greater => return Err(Error::TrailingBytes),
            core::cmp::Ordering::Equal => {}
        }
        let msg = match kind {
            KIND_EXEC_REQUEST => {
                let request_id = r.u64()?;
                let pid = r.u64()?;
                let process_create_time = r.u64()?;
                let volume_serial = r.u64()?;
                let file_id = r.array::<16>()?;
                let flags = ExecFlags::from_bits(r.u16()?)?;
                let units = usize::from(r.u16()?);
                r.zero32()?;
                if units > MAX_PATH_UNITS {
                    return Err(Error::PathTooLong);
                }
                let path_bytes = units.checked_mul(2).ok_or(Error::BadLength)?;
                fixed(
                    EXEC_REQUEST_FIXED_LEN
                        .checked_add(path_bytes)
                        .ok_or(Error::BadLength)?,
                )?;
                Message::ExecRequest(ExecRequest {
                    request_id,
                    pid,
                    process_create_time,
                    volume_serial,
                    file_id,
                    flags,
                    path: WidePath::Le(r.bytes(path_bytes)?),
                })
            }
            KIND_STATS => {
                let mut counters = [0u64; 14];
                for counter in &mut counters {
                    *counter = r.u64()?;
                }
                let [
                    requests,
                    allowed_verdicts,
                    blocked_verdicts,
                    denied,
                    no_client,
                    timeouts,
                    bad_replies,
                    busy,
                    failures,
                    not_sent,
                    process_denied,
                    frozen_denied,
                    registry_denied,
                    registry_audited,
                ] = counters;
                let [mode, protected_pids, frozen_pids] = r.array::<3>()?;
                if r.array::<5>()? != [0; 5] {
                    return Err(Error::ReservedNotZero);
                }
                Message::Stats(Stats {
                    requests,
                    allowed_verdicts,
                    blocked_verdicts,
                    denied,
                    no_client,
                    timeouts,
                    bad_replies,
                    busy,
                    failures,
                    not_sent,
                    process_denied,
                    frozen_denied,
                    registry_denied,
                    registry_audited,
                    mode: Mode::from_code(u32::from(mode))?,
                    protected_pids,
                    frozen_pids,
                })
            }
            KIND_EXEC_VERDICT => {
                let request_id = r.u64()?;
                let verdict = Verdict::from_code(r.u32()?)?;
                r.zero32()?;
                Message::ExecVerdict(ExecVerdict {
                    request_id,
                    verdict,
                })
            }
            KIND_SET_MODE => {
                let mode = Mode::from_code(r.u32()?)?;
                r.zero32()?;
                Message::Control(Control::SetMode(mode))
            }
            KIND_PROTECT_PID => Message::Control(Control::ProtectPid(r.u64()?)),
            KIND_UNPROTECT_PID => Message::Control(Control::UnprotectPid(r.u64()?)),
            KIND_QUERY_STATS => Message::Control(Control::QueryStats),
            KIND_FREEZE_PID => Message::Control(Control::FreezePid(r.u64()?)),
            KIND_UNFREEZE_PID => Message::Control(Control::UnfreezePid(r.u64()?)),
            other => return Err(Error::UnknownKind(other)),
        };
        if r.pos != total {
            return Err(Error::TrailingBytes);
        }
        msg.validate()?;
        Ok(msg)
    }

    /// Decodes a message the driver sends ([`ExecRequest`] or [`Stats`]).
    pub fn decode_from_driver(buf: &'a [u8]) -> Result<Self, Error> {
        let msg = Self::decode(buf)?;
        if msg.from_driver() {
            Ok(msg)
        } else {
            Err(Error::UnexpectedKind(msg.kind_code()))
        }
    }

    /// Decodes a message the service sends ([`ExecVerdict`] or [`Control`]).
    pub fn decode_from_service(buf: &'a [u8]) -> Result<Self, Error> {
        let msg = Self::decode(buf)?;
        if msg.from_driver() {
            Err(Error::UnexpectedKind(msg.kind_code()))
        } else {
            Ok(msg)
        }
    }
}

// ------------------------------------------------------------------------------------------
// The driver's entry points (named as agreed with the driver lane)

/// Driver: encodes `request` into `out` (at most [`MAX_EXEC_REQUEST_LEN`] bytes).
pub fn encode_exec_request(out: &mut [u8], request: &ExecRequest<'_>) -> Result<usize, Error> {
    Message::ExecRequest(*request).encode(out)
}

/// Driver: encodes `stats` into `out` ([`STATS_LEN`] bytes).
pub fn encode_stats(out: &mut [u8], stats: &Stats) -> Result<usize, Error> {
    Message::Stats(*stats).encode(out)
}

/// Driver: decodes the reply to an [`ExecRequest`] (exactly [`EXEC_VERDICT_LEN`] bytes).
pub fn decode_exec_verdict(buf: &[u8]) -> Result<ExecVerdict, Error> {
    match Message::decode(buf)? {
        Message::ExecVerdict(v) => Ok(v),
        other => Err(Error::UnexpectedKind(other.kind_code())),
    }
}

/// Driver: decodes a control message (at most [`MAX_CONTROL_LEN`] bytes; check the length
/// before copying the user buffer).
pub fn decode_control(buf: &[u8]) -> Result<Control, Error> {
    if buf.len() > MAX_CONTROL_LEN {
        return Err(Error::BadLength);
    }
    match Message::decode(buf)? {
        Message::Control(c) => Ok(c),
        other => Err(Error::UnexpectedKind(other.kind_code())),
    }
}

/// Service: encodes `verdict` into `out` ([`EXEC_VERDICT_LEN`] bytes).
pub fn encode_exec_verdict(out: &mut [u8], verdict: &ExecVerdict) -> Result<usize, Error> {
    Message::ExecVerdict(*verdict).encode(out)
}

/// Service: encodes `control` into `out` (at most [`MAX_CONTROL_LEN`] bytes).
pub fn encode_control(out: &mut [u8], control: &Control) -> Result<usize, Error> {
    Message::Control(*control).encode(out)
}

// ------------------------------------------------------------------------------------------
// Byte cursors (no indexing, no overflow)

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(out)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        <[u8; N]>::try_from(self.bytes(N)?).map_err(|_| Error::Truncated)
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn zero32(&mut self) -> Result<(), Error> {
        if self.u32()? == 0 {
            Ok(())
        } else {
            Err(Error::ReservedNotZero)
        }
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(Error::BufferTooSmall)?;
        self.buf
            .get_mut(self.pos..end)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(data);
        self.pos = end;
        Ok(())
    }
    fn u16(&mut self, v: u16) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }
    fn u32(&mut self, v: u32) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }
    fn u64(&mut self, v: u64) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }
}

#[cfg(test)]
mod tests;
