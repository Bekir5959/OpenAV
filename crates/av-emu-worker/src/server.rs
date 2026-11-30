// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The worker side of a session (D-102, D-107): handshake, request, sample, one emulation,
//! facts, `Done`. Every frame from the client is checked for its place in the session;
//! anything unexpected ends the session with an error (the program then exits with a non-zero
//! status and the client reports it). Every frame the worker sends stays within the request's
//! limits (the client checks them again).

use std::fmt;
use std::io::{self, BufWriter, Read, Write};

use av_emu_proto::{
    DumpStart, FromWorker, MAX_DATA, MAX_WORKER_VERSION, ProtoError, ToWorker, VERSION, clip,
    read_message, write_message,
};

use crate::emulator::{Outcome, emulate_from};

/// Version string sent in `HelloAck` (worker and emulator versions).
pub const WORKER_VERSION: &str = concat!(
    "av-emu-worker ",
    env!("CARGO_PKG_VERSION"),
    " (libmwemu 1.0.2)"
);

/// Why a session ended early.
#[derive(Debug)]
pub enum ServeError {
    /// A frame could not be read, decoded or encoded.
    Protocol(ProtoError),
    /// A frame arrived out of order or with an unacceptable value.
    Unexpected(&'static str),
    /// Writing to the client failed.
    Io(io::Error),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "protocol error: {e}"),
            Self::Unexpected(what) => write!(f, "unexpected frame: {what}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for ServeError {}

impl From<ProtoError> for ServeError {
    fn from(e: ProtoError) -> Self {
        Self::Protocol(e)
    }
}

impl From<io::Error> for ServeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Runs one session: reads the client's frames from `input`, writes the worker's frames to
/// `output`. One emulation per session (and per process).
///
/// # Errors
/// When the client breaks the protocol or the pipes fail; nothing more is sent then.
pub fn serve<R: Read, W: Write>(mut input: R, output: W) -> Result<(), ServeError> {
    let mut output = BufWriter::new(output);
    let ToWorker::Hello { version } = read_message::<ToWorker, _>(&mut input)? else {
        return Err(ServeError::Unexpected("the session must start with Hello"));
    };
    // Always answer with our version; a client that speaks another one hangs up.
    let ack = FromWorker::HelloAck {
        version: VERSION,
        worker_version: clip(WORKER_VERSION, MAX_WORKER_VERSION).to_owned(),
    };
    write_message(&mut output, &ack)?;
    output.flush()?;
    if version != VERSION {
        return Err(ServeError::Unexpected("unsupported protocol version"));
    }
    let ToWorker::Request(request) = read_message::<ToWorker, _>(&mut input)? else {
        return Err(ServeError::Unexpected("expected Request after Hello"));
    };
    // The decoder already enforced 1..=MAX_SAMPLE; the buffer grows only with received data.
    let want = usize::try_from(request.sample_len)
        .map_err(|_| ServeError::Unexpected("sample too large"))?;
    let mut sample = Vec::new();
    loop {
        match read_message::<ToWorker, _>(&mut input)? {
            ToWorker::Data(chunk) => {
                if chunk.len() > want.saturating_sub(sample.len()) {
                    return Err(ServeError::Unexpected("more sample data than announced"));
                }
                sample.extend_from_slice(&chunk);
            }
            ToWorker::End => break,
            _ => return Err(ServeError::Unexpected("expected Data or End")),
        }
    }
    if sample.len() != want {
        return Err(ServeError::Unexpected("less sample data than announced"));
    }
    let outcome = emulate_from(
        &sample,
        request.kind,
        request.arch,
        &request.limits,
        request.start_rva,
    );
    drop(sample);
    send_outcome(&mut output, &outcome)?;
    output.flush()?;
    Ok(())
}

/// Sends the facts, the trace, the dumps and `Done`.
///
/// # Errors
/// When a frame cannot be encoded or written.
pub fn send_outcome<W: Write>(output: &mut W, outcome: &Outcome) -> Result<(), ServeError> {
    for event in &outcome.events {
        write_message(output, &FromWorker::Event(event.clone()))?;
    }
    for call in &outcome.trace {
        write_message(output, &FromWorker::ApiCall(call.clone()))?;
    }
    for dump in &outcome.dumps {
        let len = u64::try_from(dump.data.len()).unwrap_or(u64::MAX);
        write_message(
            output,
            &FromWorker::DumpStart(DumpStart {
                address: dump.address,
                len,
            }),
        )?;
        for chunk in dump.data.chunks(MAX_DATA) {
            write_message(output, &FromWorker::DumpData(chunk.to_vec()))?;
        }
    }
    write_message(output, &FromWorker::Done(outcome.done.clone()))?;
    Ok(())
}
