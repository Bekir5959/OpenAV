// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded HTTP request/response types, the transport trait and the HTTP/1.1 response parser
//! (D-181).
//!
//! The parser is used by the plain-HTTP client on the bytes of a whole `Connection: close`
//! response. It is strict about framing (no `Transfer-Encoding` together with `Content-Length`, no
//! differing duplicate lengths, no obsolete line folding, no codings other than `chunked`), caps the
//! header block, the header count and the decoded body, and is covered by the
//! `http_response_parse` fuzz target. Redirects are never followed by any transport: a 3xx answer
//! is returned as is and the callers treat every non-2xx status as an error.

use std::fmt;
use std::time::Duration;

use crate::endpoint::Endpoint;

/// Request method (only what the clients need).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// GET.
    Get,
    /// POST.
    Post,
}

impl Method {
    /// The method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// One request header. Values marked `sensitive` (credentials) are redacted in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// Header name (an HTTP token).
    pub name: String,
    /// Header value (visible ASCII, space and tab).
    pub value: String,
    /// Redact the value in `Debug` output and error text.
    pub sensitive: bool,
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.sensitive {
            "<redacted>"
        } else {
            self.value.as_str()
        };
        write!(f, "{}: {value}", self.name)
    }
}

impl Header {
    /// A non-sensitive header.
    #[must_use]
    pub fn new(name: &str, value: &str) -> Self {
        Self {
            name: name.to_string(),
            value: value.to_string(),
            sensitive: false,
        }
    }

    /// A credential header (redacted in `Debug`).
    #[must_use]
    pub fn secret(name: &str, value: &str) -> Self {
        Self {
            name: name.to_string(),
            value: value.to_string(),
            sensitive: true,
        }
    }
}

/// An HTTP request against an [`Endpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Method.
    pub method: Method,
    /// Absolute request path including the endpoint's base path (see
    /// [`Endpoint::request_path`]).
    pub path: String,
    /// Extra headers (`Host`, `Connection`, `Content-Length` and `User-Agent` are set by the
    /// transport).
    pub headers: Vec<Header>,
    /// Request body (empty for GET).
    pub body: Vec<u8>,
}

impl Request {
    /// A GET request.
    #[must_use]
    pub fn get(path: String, headers: Vec<Header>) -> Self {
        Self {
            method: Method::Get,
            path,
            headers,
            body: Vec::new(),
        }
    }

    /// A POST request.
    #[must_use]
    pub fn post(path: String, headers: Vec<Header>, body: Vec<u8>) -> Self {
        Self {
            method: Method::Post,
            path,
            headers,
            body,
        }
    }

    /// Checks the path and headers so that nothing can inject a second line or request.
    ///
    /// # Errors
    /// [`HttpError::InvalidRequest`] naming the offending part (never a header value).
    pub fn validate(&self) -> Result<(), HttpError> {
        let path_ok = self.path.starts_with('/')
            && self.path.len() <= 2048
            && self.path.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~')
            });
        if !path_ok {
            return Err(HttpError::InvalidRequest("request path".to_string()));
        }
        if self.headers.len() > 32 {
            return Err(HttpError::InvalidRequest("too many headers".to_string()));
        }
        for h in &self.headers {
            let name_ok = !h.name.is_empty()
                && h.name.len() <= 64
                && h.name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !name_ok {
                return Err(HttpError::InvalidRequest("header name".to_string()));
            }
            let reserved = ["host", "connection", "content-length", "transfer-encoding"];
            if reserved.iter().any(|r| h.name.eq_ignore_ascii_case(r)) {
                return Err(HttpError::InvalidRequest(format!(
                    "header {} is set by the transport",
                    h.name
                )));
            }
            let value_ok = h.value.len() <= 8192
                && h.value
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..0x7f).contains(&b));
            if !value_ok {
                return Err(HttpError::InvalidRequest(format!(
                    "value of header {}",
                    h.name
                )));
            }
        }
        Ok(())
    }
}

/// A parsed response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Header name (lower case) and value pairs, in order.
    pub headers: Vec<(String, String)>,
    /// Decoded body.
    pub body: Vec<u8>,
}

impl Response {
    /// The first header with this (case-insensitive) name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Whether the status is 2xx.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// Size and time limits of one exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Time to establish the connection.
    pub connect_timeout: Duration,
    /// Time for the whole exchange (connect, send, receive).
    pub timeout: Duration,
    /// Largest status line plus header block.
    pub max_header_bytes: usize,
    /// Largest decoded body.
    pub max_body_bytes: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(60),
            max_header_bytes: 64 * 1024,
            max_body_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Most header lines accepted in one response.
pub const MAX_HEADERS: usize = 100;
/// Interim (1xx) responses skipped before the final one.
const MAX_INTERIM: usize = 4;

/// Why an exchange failed. The text never contains header values or bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The request would be malformed (see [`Request::validate`]).
    InvalidRequest(String),
    /// HTTPS is not available with this transport (Linux development builds, D-181).
    TlsUnavailable,
    /// Name resolution or connection failed.
    Connect(String),
    /// Sending or receiving failed.
    Io(String),
    /// The exchange took longer than [`HttpLimits::timeout`].
    Timeout,
    /// The header block is larger than [`HttpLimits::max_header_bytes`].
    HeaderTooLarge,
    /// The body is larger than [`HttpLimits::max_body_bytes`].
    BodyTooLarge,
    /// The response is not valid HTTP/1.1.
    Malformed(String),
    /// A platform transport error (WinHTTP error code).
    Backend(String),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(what) => write!(f, "invalid request: {what}"),
            Self::TlsUnavailable => f.write_str(
                "https endpoints need the Windows transport (WinHTTP); this build has only plain HTTP",
            ),
            Self::Connect(e) => write!(f, "connection failed: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Timeout => f.write_str("timed out"),
            Self::HeaderTooLarge => f.write_str("response header block too large"),
            Self::BodyTooLarge => f.write_str("response body too large"),
            Self::Malformed(e) => write!(f, "malformed response: {e}"),
            Self::Backend(e) => write!(f, "transport error: {e}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Sends one request and returns the whole response. Implementations never follow redirects,
/// enforce [`HttpLimits`] and never put header values into error text.
pub trait HttpTransport: Send + Sync {
    /// Performs the exchange.
    ///
    /// # Errors
    /// Any [`HttpError`].
    fn send(
        &self,
        endpoint: &Endpoint,
        request: &Request,
        limits: &HttpLimits,
    ) -> Result<Response, HttpError>;
}

/// The default transport of this platform: WinHTTP on Windows (http and https), the plain
/// HTTP/1.1 client elsewhere (http only).
#[must_use]
pub fn system_transport() -> Box<dyn HttpTransport> {
    #[cfg(windows)]
    {
        Box::new(crate::winhttp::WinHttp)
    }
    #[cfg(not(windows))]
    {
        Box::new(crate::plain::PlainHttp)
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn malformed(what: &str) -> HttpError {
    HttpError::Malformed(what.to_string())
}

/// Parses a complete HTTP/1.1 response (the connection was closed by the server after it).
///
/// # Errors
/// [`HttpError::HeaderTooLarge`], [`HttpError::BodyTooLarge`] or [`HttpError::Malformed`].
pub fn parse_response(mut buf: &[u8], limits: &HttpLimits) -> Result<Response, HttpError> {
    for _ in 0..=MAX_INTERIM {
        let window = buf
            .get(..limits.max_header_bytes.min(buf.len()))
            .unwrap_or(buf);
        let Some(head_end) = find_subslice(window, b"\r\n\r\n") else {
            return Err(if buf.len() >= limits.max_header_bytes {
                HttpError::HeaderTooLarge
            } else {
                malformed("incomplete header block")
            });
        };
        let head = buf.get(..head_end).unwrap_or_default();
        let rest = buf.get(head_end.saturating_add(4)..).unwrap_or_default();
        let (status, headers) = parse_head(head)?;
        if (100..200).contains(&status) {
            if status == 101 {
                return Err(malformed("protocol switch"));
            }
            buf = rest;
            continue;
        }
        let body = parse_body(status, &headers, rest, limits)?;
        return Ok(Response {
            status,
            headers,
            body,
        });
    }
    Err(malformed("too many interim responses"))
}

fn parse_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>), HttpError> {
    let text = std::str::from_utf8(head).map_err(|_| malformed("header block is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(malformed("status line version"));
    }
    let code = parts.next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(malformed("status code"));
    }
    let status: u16 = code.parse().map_err(|_| malformed("status code"))?;
    if !(100..600).contains(&status) {
        return Err(malformed("status code"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(malformed("too many header lines"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(malformed("obsolete header line folding"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| malformed("header line"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(malformed("header name"));
        }
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(malformed("control character in header value"));
        }
        headers.push((
            name.to_ascii_lowercase(),
            value.trim_matches([' ', '\t']).to_string(),
        ));
    }
    Ok((status, headers))
}

fn parse_body(
    status: u16,
    headers: &[(String, String)],
    rest: &[u8],
    limits: &HttpLimits,
) -> Result<Vec<u8>, HttpError> {
    if status == 204 || status == 304 {
        return Ok(Vec::new());
    }
    let te: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "transfer-encoding")
        .map(|(_, v)| v.as_str())
        .collect();
    let cl: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .map(|(_, v)| v.as_str())
        .collect();
    if !te.is_empty() {
        if !cl.is_empty() {
            return Err(malformed("both Transfer-Encoding and Content-Length"));
        }
        let codings: Vec<String> = te
            .iter()
            .flat_map(|v| v.split(','))
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if codings.as_slice() != ["chunked"] {
            return Err(malformed("unsupported transfer coding"));
        }
        return decode_chunked(rest, limits.max_body_bytes);
    }
    if let Some(first) = cl.first() {
        if cl.iter().any(|v| v != first) {
            return Err(malformed("conflicting Content-Length values"));
        }
        if first.is_empty() || first.len() > 19 || !first.bytes().all(|b| b.is_ascii_digit()) {
            return Err(malformed("Content-Length"));
        }
        let len: u64 = first.parse().map_err(|_| malformed("Content-Length"))?;
        let len = usize::try_from(len).map_err(|_| HttpError::BodyTooLarge)?;
        if len > limits.max_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }
        let body = rest.get(..len).ok_or_else(|| malformed("truncated body"))?;
        return Ok(body.to_vec());
    }
    if rest.len() > limits.max_body_bytes {
        return Err(HttpError::BodyTooLarge);
    }
    Ok(rest.to_vec())
}

fn decode_chunked(mut rest: &[u8], max_body: usize) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let line_end = find_subslice(rest.get(..rest.len().min(1024)).unwrap_or(rest), b"\r\n")
            .ok_or_else(|| malformed("chunk size line"))?;
        let line = rest.get(..line_end).unwrap_or_default();
        let size_text = line.split(|&b| b == b';').next().unwrap_or_default();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| malformed("chunk size"))?
            .trim_matches([' ', '\t']);
        if size_text.is_empty()
            || size_text.len() > 15
            || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(malformed("chunk size"));
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| malformed("chunk size"))?;
        rest = rest.get(line_end.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            // Trailer section (ignored) up to the final empty line; tolerate a missing final
            // CRLF at EOF.
            return Ok(body);
        }
        if size > max_body.saturating_sub(body.len()) {
            return Err(HttpError::BodyTooLarge);
        }
        let data = rest
            .get(..size)
            .ok_or_else(|| malformed("truncated chunk"))?;
        body.try_reserve(size)
            .map_err(|_| HttpError::BodyTooLarge)?;
        body.extend_from_slice(data);
        let after = rest.get(size..).unwrap_or_default();
        if !after.starts_with(b"\r\n") {
            return Err(malformed("chunk terminator"));
        }
        rest = after.get(2..).unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lim() -> HttpLimits {
        HttpLimits {
            max_header_bytes: 256,
            max_body_bytes: 32,
            ..HttpLimits::default()
        }
    }

    #[test]
    fn content_length_body() {
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            &lim(),
        )
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{}");
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert!(r.is_success());
    }

    #[test]
    fn chunked_body_and_interim_response() {
        let r = parse_response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n",
            &lim(),
        )
        .unwrap();
        assert_eq!(r.body, b"abcde");
    }

    #[test]
    fn eof_delimited_body_and_redirect_is_not_followed() {
        let r = parse_response(
            b"HTTP/1.0 302 Found\r\nLocation: http://169.254.169.254/\r\n\r\nmoved",
            &lim(),
        )
        .unwrap();
        assert_eq!(r.status, 302);
        assert!(!r.is_success());
        assert_eq!(r.body, b"moved");
    }

    #[test]
    fn limits_are_enforced() {
        let big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 33\r\n\r\n{}",
            "a".repeat(33)
        );
        assert_eq!(
            parse_response(big.as_bytes(), &lim()),
            Err(HttpError::BodyTooLarge)
        );
        let chunks = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n20\r\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n1\r\nb\r\n0\r\n\r\n";
        assert_eq!(
            parse_response(chunks.as_bytes(), &lim()),
            Err(HttpError::BodyTooLarge)
        );
        let eof = format!("HTTP/1.1 200 OK\r\n\r\n{}", "a".repeat(33));
        assert_eq!(
            parse_response(eof.as_bytes(), &lim()),
            Err(HttpError::BodyTooLarge)
        );
        let head = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(300));
        assert_eq!(
            parse_response(head.as_bytes(), &lim()),
            Err(HttpError::HeaderTooLarge)
        );
        let many: String = (0..=MAX_HEADERS).map(|i| format!("X{i}: 1\r\n")).collect();
        let many = format!("HTTP/1.1 200 OK\r\n{many}\r\n");
        let big_head = HttpLimits {
            max_header_bytes: 1 << 20,
            ..lim()
        };
        assert!(matches!(
            parse_response(many.as_bytes(), &big_head),
            Err(HttpError::Malformed(_))
        ));
    }

    #[test]
    fn ambiguous_framing_is_refused() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                [..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\na",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 101 Switching\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n",
        ] {
            assert!(
                matches!(parse_response(raw, &lim()), Err(HttpError::Malformed(_))),
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn request_validation_blocks_injection_and_redacts_secrets() {
        let ok = Request::get(
            "/apiv2/tasks/status/1/".into(),
            vec![Header::secret("Authorization", "Token s3cr3t")],
        );
        assert!(ok.validate().is_ok());
        assert!(!format!("{ok:?}").contains("s3cr3t"));
        let bad_path = Request::get("/a b".into(), vec![]);
        assert!(bad_path.validate().is_err());
        let bad_path = Request::get("/a?x=1".into(), vec![]);
        assert!(bad_path.validate().is_err());
        let crlf = Request::get("/".into(), vec![Header::new("X", "a\r\nHost: evil")]);
        let err = crlf.validate().unwrap_err();
        assert!(!err.to_string().contains("evil"));
        let reserved = Request::get("/".into(), vec![Header::new("Host", "evil")]);
        assert!(reserved.validate().is_err());
        let bad_name = Request::get("/".into(), vec![Header::new("X:Y", "1")]);
        assert!(bad_name.validate().is_err());
    }
}
