// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ACL'd IPC between the service and its clients (Phase 9 WP C, D-168).
//!
//! * [`frame`]: one request and one response per connection, each a 4-byte little-endian
//!   length followed by a JSON document of at most [`frame::MAX_FRAME`] bytes, read with a
//!   deadline.
//! * [`message`]: the closed verb list ([`Request`]) and the responses — no "run this" or "load
//!   that" verb exists (THREAT_MODEL T-…: Bring Your Own EDR).
//! * [`policy`]: who may call what. A client is identified by the operating system (process id
//!   of the peer → image path → SHA-256 of the image, compared with the images the service
//!   allows; token user, administrator membership, session), never by anything it says about
//!   itself. Administrative verbs need an administrator *and* the CLI or watchdog image; the
//!   session agent can only read.
//! * transport: on Windows a named pipe with a protected DACL (SYSTEM and Administrators full
//!   access, interactive users read/write), remote clients rejected, the first instance created
//!   with `FILE_FLAG_FIRST_PIPE_INSTANCE` (a squatter that created the name first makes
//!   [`Server::bind`] fail with [`BindError::Squatted`]); clients open it with
//!   `SECURITY_IDENTIFICATION` (the service cannot impersonate them) and verify the *server's*
//!   image before sending anything. On Unix (development and tests) a Unix-domain socket in a
//!   private directory with `SO_PEERCRED`.

// Crate parses untrusted input (frames from other processes): use `get` instead of indexing.
#![deny(clippy::indexing_slicing)]

pub mod app;
pub mod checks;
pub mod frame;
pub mod message;
pub mod policy;
pub mod trust;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as imp;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use message::{Request, Response, ServiceStatus};
pub use policy::{AllowedImage, ClientIdentity, ClientRole, Denied, Verifier};

/// Default deadline for reading a whole frame.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the service listens: a pipe name (`\\.\pipe\…`) on Windows, a socket path on Unix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint(pub String);

impl Endpoint {
    /// The production endpoint: `\\.\pipe\OpenAV.Service` on Windows; on Unix the socket
    /// `ipc.sock` in `data_dir/run`.
    #[must_use]
    pub fn default_for(data_dir: &Path) -> Self {
        if cfg!(windows) {
            let _ = data_dir;
            Self(r"\\.\pipe\OpenAV.Service".to_string())
        } else {
            Self(data_dir.join("run").join("ipc.sock").display().to_string())
        }
    }
}

/// What the operating system says about the other end of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// Process id.
    pub pid: u32,
    /// Full path of the process image.
    pub image: PathBuf,
    /// User: a SID string on Windows, the uid on Unix.
    pub user: String,
    /// Administrator: on Windows SYSTEM or an enabled `BUILTIN\Administrators` membership
    /// (elevated); on Unix root or the service's own uid (development transport).
    pub admin: bool,
    /// Terminal-services session (Windows).
    pub session: Option<u32>,
}

/// Why the server could not start listening.
#[derive(Debug)]
pub enum BindError {
    /// Another process already serves this endpoint (pipe squatting, or a second service).
    Squatted(String),
    /// Any other error.
    Io(io::Error),
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Squatted(e) => write!(f, "endpoint already served by another process: {e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BindError {}

/// A listening endpoint.
#[derive(Debug)]
pub struct Server {
    inner: imp::Server,
}

/// Unblocks [`Server::accept`] from another thread (shutdown).
#[derive(Debug, Clone)]
pub struct Waker {
    endpoint: Endpoint,
}

impl Waker {
    /// Makes a pending `accept` return (with a connection the caller drops after seeing its
    /// stop flag).
    pub fn wake(&self) {
        imp::wake(&self.endpoint);
    }
}

impl Server {
    /// Starts listening on `endpoint`.
    ///
    /// # Errors
    /// [`BindError::Squatted`] when another process serves the endpoint already.
    pub fn bind(endpoint: &Endpoint) -> Result<Self, BindError> {
        imp::Server::bind(endpoint).map(|inner| Self { inner })
    }

    /// Waits for the next client.
    ///
    /// # Errors
    /// I/O errors.
    pub fn accept(&self) -> io::Result<Conn> {
        self.inner.accept().map(|inner| Conn { inner })
    }

    /// A handle that can unblock [`Server::accept`].
    #[must_use]
    pub fn waker(&self) -> Waker {
        Waker {
            endpoint: self.inner.endpoint().clone(),
        }
    }
}

/// One connection.
#[derive(Debug)]
pub struct Conn {
    inner: imp::Conn,
}

impl Conn {
    /// The process at the other end (the client for a server connection, the server for a
    /// client connection).
    ///
    /// # Errors
    /// The peer cannot be identified (it is then treated as unverified).
    pub fn peer(&self) -> io::Result<PeerInfo> {
        self.inner.peer()
    }

    /// Reads exactly `buf.len()` bytes before `deadline` elapses.
    ///
    /// # Errors
    /// `TimedOut`, `UnexpectedEof`, other I/O errors.
    pub fn read_exact_timeout(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<()> {
        self.inner.read_exact_timeout(buf, timeout)
    }

    /// Writes everything.
    ///
    /// # Errors
    /// I/O errors.
    pub fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Why a client call failed.
#[derive(Debug)]
pub enum CallError {
    /// The endpoint is not served (service not running) or not reachable.
    Connect(io::Error),
    /// The process serving the endpoint is not the expected service image (fake server).
    WrongServer(String),
    /// Transport or framing error.
    Io(io::Error),
    /// The response is not a valid message.
    Protocol(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot connect to the service: {e}"),
            Self::WrongServer(e) => write!(f, "refusing to talk to an unexpected server: {e}"),
            Self::Io(e) => write!(f, "IPC: {e}"),
            Self::Protocol(e) => write!(f, "IPC protocol: {e}"),
        }
    }
}

impl std::error::Error for CallError {}

/// Connects to `endpoint`, verifies that the serving process runs `expected_server` (when
/// given; compared as canonical paths), sends `request` and returns the response.
///
/// # Errors
/// See [`CallError`].
pub fn call(
    endpoint: &Endpoint,
    expected_server: Option<&Path>,
    request: &Request,
) -> Result<Response, CallError> {
    call_with_timeout(endpoint, expected_server, request, IO_TIMEOUT)
}

/// As [`call`] with `timeout` for connecting, writing and reading the answer (the watchdog
/// uses a short one: a frozen service must not stall its probes).
///
/// # Errors
/// See [`CallError`].
pub fn call_with_timeout(
    endpoint: &Endpoint,
    expected_server: Option<&Path>,
    request: &Request,
    timeout: Duration,
) -> Result<Response, CallError> {
    let mut conn = Conn {
        inner: imp::connect(endpoint, timeout).map_err(CallError::Connect)?,
    };
    if let Some(expected) = expected_server {
        // Only the server's image: its token is not readable from a standard user's client
        // (the service runs as SYSTEM, after a restart also protected; D-481).
        let (pid, image) = conn.inner.peer_image().map_err(CallError::Io)?;
        if !policy::same_image(&image, expected) {
            return Err(CallError::WrongServer(format!(
                "pid {pid} runs {}",
                image.display()
            )));
        }
    }
    let body = message::encode_request(request).map_err(CallError::Protocol)?;
    frame::write_frame(&mut conn, &body).map_err(CallError::Io)?;
    let reply = frame::read_frame(&mut conn, timeout).map_err(CallError::Io)?;
    message::decode_response(&reply).map_err(CallError::Protocol)
}
