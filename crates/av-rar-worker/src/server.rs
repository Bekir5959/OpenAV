// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The worker side of the session (docs/RAR_WORKER_PLAN.md): handshake, limits, the container
//! streamed into the private spool file, the walk, `Done`. Every frame from the client is
//! checked for its place in the session; anything unexpected ends the session with an error
//! (the program then exits with a non-zero status and the client reports it).

use std::fmt;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use av_rar_proto::{
    FromWorker, Next, Open, ProtoError, ToWorker, VERSION, read_message, write_message,
};

use crate::budget::Budget;
use crate::rar;
use crate::walker::{Channel, Walker};

/// Version string sent in `HelloAck`.
pub const WORKER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Why a session ended early.
#[derive(Debug)]
pub enum ServeError {
    /// A frame could not be read or decoded.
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

/// The program's channel: frames out on `output` (buffered), `Next` answers in on `input`.
struct PipeChannel<R, W: Write> {
    input: R,
    output: BufWriter<W>,
}

impl<R: Read, W: Write> Channel for PipeChannel<R, W> {
    fn send(&mut self, frame: &FromWorker) -> io::Result<()> {
        write_message(&mut self.output, frame).map_err(to_io)
    }

    fn next(&mut self) -> io::Result<Next> {
        self.output.flush()?;
        match read_message::<ToWorker, _>(&mut self.input).map_err(to_io)? {
            ToWorker::Next(next) => Ok(next),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected a Next frame",
            )),
        }
    }
}

fn to_io(e: ProtoError) -> io::Error {
    match e {
        ProtoError::Io(kind) => io::Error::from(kind),
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

/// Runs one session: reads the client's frames from `input`, writes the worker's frames to
/// `output`. One archive per session (and per process). The container is spooled into the
/// temporary directory; see [`serve_in`] for a client-provided spool directory.
///
/// # Errors
/// When the client breaks the protocol or the pipes fail; nothing more is sent then.
pub fn serve<R: Read, W: Write>(input: R, output: W) -> Result<(), ServeError> {
    serve_in(input, output, None)
}

/// [`serve`] with the private spool file created in `spool_dir` when given (the program's
/// `--spool-dir DIR` argument, D-89): the client creates that directory for this one worker,
/// private to its user, and removes it after the worker has ended, so a spool file left behind
/// by a worker that was killed (deadline, protocol violation, the client stopping early) never
/// outlives the scan.
///
/// # Errors
/// When the client breaks the protocol or the pipes fail; nothing more is sent then.
pub fn serve_in<R: Read, W: Write>(
    mut input: R,
    output: W,
    spool_dir: Option<&Path>,
) -> Result<(), ServeError> {
    let mut output = BufWriter::new(output);
    let ToWorker::Hello { version } = read_message::<ToWorker, _>(&mut input)? else {
        return Err(ServeError::Unexpected("the session must start with Hello"));
    };
    // Always answer with our version; a client that speaks another one hangs up.
    let ack = FromWorker::HelloAck {
        version: VERSION,
        worker_version: WORKER_VERSION.to_owned(),
    };
    write_message(&mut output, &ack)?;
    output.flush()?;
    if version != VERSION {
        return Err(ServeError::Unexpected("unsupported protocol version"));
    }
    let ToWorker::Open(open) = read_message::<ToWorker, _>(&mut input)? else {
        return Err(ServeError::Unexpected("expected Open after Hello"));
    };
    // The container goes straight into the private spool file; it is never held in memory.
    // A spool that cannot be created or written is reported (`Unscanned`), but the container is
    // still read to its end so that the client is never left blocked on a full pipe.
    let mut spool = rar::private_spool(spool_dir);
    let mut received = 0u64;
    loop {
        match read_message::<ToWorker, _>(&mut input)? {
            ToWorker::Data(chunk) => {
                received = received.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if received > open.container_len {
                    return Err(ServeError::Unexpected("more container data than announced"));
                }
                if let Ok(file) = &mut spool
                    && let Err(e) = file.as_file_mut().write_all(&chunk)
                {
                    spool = Err(e);
                }
            }
            ToWorker::End => break,
            _ => return Err(ServeError::Unexpected("expected Data or End")),
        }
    }
    if received != open.container_len {
        return Err(ServeError::Unexpected("less container data than announced"));
    }
    if let Ok(file) = &mut spool
        && let Err(e) = file.as_file_mut().flush()
    {
        spool = Err(e);
    }
    let mut channel = PipeChannel { input, output };
    let done = walk_spooled(spool, &open, &mut channel)?;
    let mut output = channel.output;
    write_message(&mut output, &FromWorker::Done(done))?;
    output.flush()?;
    Ok(())
}

/// Walks a spooled container (or reports why there is none) and returns the summary.
fn walk_spooled(
    spool: io::Result<tempfile::NamedTempFile>,
    open: &Open,
    channel: &mut dyn Channel,
) -> io::Result<av_rar_proto::Done> {
    let mut walker = Walker::new(
        Budget::new(open),
        open.container_len,
        open.max_dict_kb,
        channel,
    );
    match spool {
        Ok(file) => {
            rar::walk(&mut walker, file.path());
            // Dropping the spool file deletes it.
            drop(file);
        }
        Err(e) => walker.unscanned(format!("rar: cannot create the private spool file: {e}")),
    }
    walker.finish()
}

/// Walks `data` (a complete compressed container) with the limits of `open`, sending every
/// frame of the walk except `Done` through `channel`, and returns the `Done` summary. This is
/// the worker's library entry point for tests and fuzzing; the program uses [`serve`].
///
/// # Errors
/// When `channel` fails.
pub fn walk_container(
    data: &[u8],
    open: &Open,
    channel: &mut dyn Channel,
) -> io::Result<av_rar_proto::Done> {
    walk_spooled(rar::spool_container(data), open, channel)
}
