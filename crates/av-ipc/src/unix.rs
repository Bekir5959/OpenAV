// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Unix-domain socket transport (development and tests; not a production security boundary).
//!
//! The socket lives in a directory the caller keeps private (mode `0700`), so only the
//! service's own user (and root) can connect. Peers are identified with `SO_PEERCRED` and
//! `/proc/<pid>/exe`. Residual: the process id can be reused between the connect and the
//! lookup (the Windows transport has the same window; both are documented in THREAT_MODEL).

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::{BindError, Endpoint, PeerInfo};

#[derive(Debug)]
pub(crate) struct Server {
    listener: UnixListener,
    endpoint: Endpoint,
}

impl Server {
    pub(crate) fn bind(endpoint: &Endpoint) -> Result<Self, BindError> {
        let path = PathBuf::from(&endpoint.0);
        if path.exists() {
            // Someone serves it already (a second service or a squatter), or a stale socket.
            if UnixStream::connect(&path).is_ok() {
                return Err(BindError::Squatted(endpoint.0.clone()));
            }
            std::fs::remove_file(&path).map_err(BindError::Io)?;
        }
        let listener = UnixListener::bind(&path).map_err(BindError::Io)?;
        Ok(Self {
            listener,
            endpoint: endpoint.clone(),
        })
    }

    pub(crate) fn accept(&self) -> io::Result<Conn> {
        let (stream, _) = self.listener.accept()?;
        Ok(Conn { stream })
    }

    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.endpoint.0);
    }
}

pub(crate) fn wake(endpoint: &Endpoint) {
    let _ = UnixStream::connect(&endpoint.0);
}

pub(crate) fn connect(endpoint: &Endpoint, timeout: Duration) -> io::Result<Conn> {
    let stream = UnixStream::connect(&endpoint.0)?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(Conn { stream })
}

#[derive(Debug)]
pub(crate) struct Conn {
    stream: UnixStream,
}

impl Conn {
    pub(crate) fn peer_image(&self) -> io::Result<(u32, std::path::PathBuf)> {
        let peer = self.peer()?;
        Ok((peer.pid, peer.image))
    }

    pub(crate) fn peer(&self) -> io::Result<PeerInfo> {
        let cred = rustix::net::sockopt::socket_peercred(&self.stream)?;
        let pid = u32::try_from(cred.pid.as_raw_nonzero().get())
            .map_err(|_| io::Error::other("bad peer pid"))?;
        let image = std::fs::read_link(format!("/proc/{pid}/exe"))?;
        let uid = cred.uid.as_raw();
        let me = rustix::process::geteuid().as_raw();
        Ok(PeerInfo {
            pid,
            image,
            user: uid.to_string(),
            admin: uid == 0 || uid == me,
            session: None,
        })
    }

    pub(crate) fn read_exact_timeout(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut done = 0usize;
        while done < buf.len() {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            self.stream.set_read_timeout(Some(left))?;
            let slot = buf.get_mut(done..).unwrap_or_default();
            match self.stream.read(slot) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(n) => done = done.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock) => {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(crate) fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.stream.write_all(buf)
    }

    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }

    pub(crate) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{self, Request, Response};
    use crate::{IO_TIMEOUT, call, frame};

    #[test]
    fn round_trip_with_peer_identity_and_squatting() {
        let d = tempfile::tempdir().unwrap();
        let ep = Endpoint(d.path().join("s.sock").display().to_string());
        // A stale socket file (no server behind it) is replaced on bind.
        drop(UnixListener::bind(&ep.0).unwrap());
        assert!(std::path::Path::new(&ep.0).exists());
        let server = crate::Server::bind(&ep).unwrap();
        let t = std::thread::spawn(move || {
            let mut conn = server.accept().unwrap();
            let peer = conn.peer().unwrap();
            assert_eq!(peer.pid, std::process::id());
            assert_eq!(peer.image, std::env::current_exe().unwrap());
            assert!(peer.admin);
            let req = message::decode_request(&frame::read_frame(&mut conn, IO_TIMEOUT).unwrap())
                .unwrap();
            assert_eq!(req, Request::Ping);
            frame::write_frame(
                &mut conn,
                &message::encode_response(&Response::Pong {
                    progress: 5,
                    pid: peer.pid,
                }),
            )
            .unwrap();
            server
        });
        let me = std::env::current_exe().unwrap();
        let r = call(&ep, Some(&me), &Request::Ping).unwrap();
        assert_eq!(
            r,
            Response::Pong {
                progress: 5,
                pid: std::process::id()
            }
        );
        let server = t.join().unwrap();
        // The client refuses a server that runs another image.
        let t = std::thread::spawn(move || {
            let _ = server.accept();
            server
        });
        let e = call(&ep, Some(std::path::Path::new("/bin/sh")), &Request::Ping).unwrap_err();
        assert!(matches!(e, crate::CallError::WrongServer(_)), "{e}");
        let server = t.join().unwrap();
        assert!(matches!(
            crate::Server::bind(&ep),
            Err(BindError::Squatted(_))
        ));
        drop(server);
    }

    #[test]
    fn read_deadline() {
        let d = tempfile::tempdir().unwrap();
        let ep = Endpoint(d.path().join("t.sock").display().to_string());
        let server = crate::Server::bind(&ep).unwrap();
        let _client = UnixStream::connect(&ep.0).unwrap();
        let mut conn = server.accept().unwrap();
        let mut buf = [0u8; 4];
        let e = conn
            .read_exact_timeout(&mut buf, Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}
