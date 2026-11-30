// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The plain HTTP/1.1 client over `std::net` (D-181): one request per connection
//! (`Connection: close`), bounded reads, an overall deadline, no redirects, no proxies, no TLS.
//!
//! It serves `http://` endpoints only — loopback servers (a local CAPE, a local model server, the
//! mock servers of the tests) and lab hosts the configuration explicitly allows. `https://`
//! endpoints get [`HttpError::TlsUnavailable`]; on Windows the WinHTTP transport handles them.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::endpoint::{Endpoint, Scheme};
use crate::http::{HttpError, HttpLimits, HttpTransport, Request, Response, parse_response};

/// The plain HTTP/1.1 transport.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlainHttp;

/// The `User-Agent` sent by every transport (no host or user details).
pub const USER_AGENT: &str = concat!("OpenAV/", env!("CARGO_PKG_VERSION"));

/// Serializes the request line and headers (the body follows them unchanged).
#[must_use]
pub fn request_head(endpoint: &Endpoint, request: &Request) -> String {
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: {USER_AGENT}\r\nAccept-Encoding: identity\r\n",
        request.method.as_str(),
        request.path,
        endpoint.host_header()
    );
    if request.method == crate::http::Method::Post || !request.body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    for h in &request.headers {
        head.push_str(&h.name);
        head.push_str(": ");
        head.push_str(&h.value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head
}

fn remaining(deadline: Instant) -> Result<Duration, HttpError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(HttpError::Timeout)
    } else {
        Ok(left)
    }
}

fn io_error(e: &std::io::Error) -> HttpError {
    if matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        HttpError::Timeout
    } else {
        HttpError::Io(e.kind().to_string())
    }
}

fn connect(
    endpoint: &Endpoint,
    limits: &HttpLimits,
    deadline: Instant,
) -> Result<TcpStream, HttpError> {
    let addrs: Vec<SocketAddr> = if let Some(ip) = endpoint.loopback_addr() {
        vec![SocketAddr::new(ip, endpoint.port())]
    } else {
        (endpoint.host(), endpoint.port())
            .to_socket_addrs()
            .map_err(|e| HttpError::Connect(format!("cannot resolve host: {}", e.kind())))?
            .take(8)
            .collect()
    };
    let mut last = HttpError::Connect("host has no address".to_string());
    for addr in addrs {
        let timeout = limits.connect_timeout.min(remaining(deadline)?);
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                last = match io_error(&e) {
                    HttpError::Timeout => HttpError::Timeout,
                    _ => HttpError::Connect(e.kind().to_string()),
                }
            }
        }
    }
    Err(last)
}

impl HttpTransport for PlainHttp {
    fn send(
        &self,
        endpoint: &Endpoint,
        request: &Request,
        limits: &HttpLimits,
    ) -> Result<Response, HttpError> {
        if endpoint.scheme() == Scheme::Https {
            return Err(HttpError::TlsUnavailable);
        }
        request.validate()?;
        let deadline = Instant::now()
            .checked_add(limits.timeout)
            .ok_or(HttpError::Timeout)?;
        let mut stream = connect(endpoint, limits, deadline)?;
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|e| io_error(&e))?;
        let head = request_head(endpoint, request);
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(&request.body))
            .and_then(|()| stream.flush())
            .map_err(|e| io_error(&e))?;

        // Header block + body + chunk framing overhead (at most a few bytes per chunk; servers
        // that send tiny chunks hit the cap and fail closed).
        let cap = limits
            .max_header_bytes
            .saturating_add(limits.max_body_bytes)
            .saturating_add(limits.max_body_bytes / 8)
            .saturating_add(64 * 1024);
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            stream
                .set_read_timeout(Some(remaining(deadline)?))
                .map_err(|e| io_error(&e))?;
            let n = match stream.read(&mut chunk) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(&e)),
            };
            if n == 0 {
                break;
            }
            let data = chunk.get(..n).unwrap_or_default();
            if buf.len().saturating_add(n) > cap {
                return Err(HttpError::BodyTooLarge);
            }
            buf.try_reserve(n).map_err(|_| HttpError::BodyTooLarge)?;
            buf.extend_from_slice(data);
        }
        parse_response(&buf, limits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Header;

    #[test]
    fn https_is_refused_without_tls() {
        let e = Endpoint::parse("https://api.example.com", false).unwrap();
        let r = PlainHttp.send(
            &e,
            &Request::get("/".into(), vec![]),
            &HttpLimits::default(),
        );
        assert_eq!(r, Err(HttpError::TlsUnavailable));
    }

    #[test]
    fn head_has_host_length_and_headers() {
        let e = Endpoint::parse("http://127.0.0.1:8000/apiv2", false).unwrap();
        let r = Request::post(
            e.request_path("/tasks/create/file/"),
            vec![Header::secret("Authorization", "Token t")],
            b"abc".to_vec(),
        );
        let head = request_head(&e, &r);
        assert!(
            head.starts_with("POST /apiv2/tasks/create/file/ HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n")
        );
        assert!(head.contains("Content-Length: 3\r\n"));
        assert!(head.ends_with("Authorization: Token t\r\n\r\n"));
    }
}
