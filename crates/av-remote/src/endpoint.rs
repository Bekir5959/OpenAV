// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Remote endpoints (D-181, T-238): a strict parser for the base URL of a CAPE server or an LLM
//! provider taken from configuration.
//!
//! Only `https://host[:port][/base]` is accepted, plus `http://` for loopback hosts or when the
//! configuration explicitly opts into plain HTTP (a host-only lab network). User information,
//! queries, fragments, whitespace and control characters are refused, so a configuration value can
//! never smuggle credentials or a second request into the URL. Request paths are appended by our
//! own code only (never taken from a remote response), and redirects are never followed.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Plain HTTP (loopback or explicit opt-in only).
    Http,
    /// HTTP over TLS.
    Https,
}

impl Scheme {
    /// `http` or `https`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Why an endpoint was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointError {
    /// Longer than [`MAX_ENDPOINT_LEN`].
    TooLong,
    /// Whitespace, control or non-ASCII characters.
    BadCharacters,
    /// Not `http://` or `https://`.
    Scheme,
    /// `user@host` is not allowed (credentials come from the secret store, never the URL).
    UserInfo,
    /// `?query` or `#fragment` are not allowed.
    QueryOrFragment,
    /// Missing or malformed host.
    Host,
    /// Malformed or zero port.
    Port,
    /// Malformed base path (`..`, `//`, `%` escapes, characters outside the allowed set).
    Path,
    /// Plain HTTP to a non-loopback host without `allow_insecure_http`.
    InsecureHttp,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "endpoint URL too long",
            Self::BadCharacters => {
                "endpoint URL contains whitespace, control or non-ASCII characters"
            }
            Self::Scheme => "endpoint URL must start with https:// (or http:// for loopback)",
            Self::UserInfo => "endpoint URL must not contain user information (user@host)",
            Self::QueryOrFragment => "endpoint URL must not contain a query or fragment",
            Self::Host => "endpoint URL has a missing or malformed host",
            Self::Port => "endpoint URL has a malformed port",
            Self::Path => "endpoint URL has a malformed base path",
            Self::InsecureHttp => {
                "plain http:// is only allowed for loopback hosts unless allow_insecure_http is set"
            }
        })
    }
}

impl std::error::Error for EndpointError {}

/// Longest accepted endpoint URL.
pub const MAX_ENDPOINT_LEN: usize = 512;
/// Longest accepted host name (RFC 1035 limit).
const MAX_HOST_LEN: usize = 253;

/// A validated base URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    scheme: Scheme,
    /// Host name or IP literal as written (IPv6 without brackets), lower case.
    host: String,
    port: u16,
    /// Base path without a trailing slash; empty or starting with `/`.
    base_path: String,
}

fn is_host_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

fn is_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
}

impl Endpoint {
    /// Parses and validates `text`.
    ///
    /// # Errors
    /// The first rule the text breaks.
    pub fn parse(text: &str, allow_insecure_http: bool) -> Result<Self, EndpointError> {
        if text.len() > MAX_ENDPOINT_LEN {
            return Err(EndpointError::TooLong);
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(EndpointError::BadCharacters);
        }
        let lower_prefix = text.get(..8).unwrap_or(text).to_ascii_lowercase();
        let (scheme, rest) = if lower_prefix.starts_with("https://") {
            (Scheme::Https, text.get(8..).unwrap_or_default())
        } else if lower_prefix.starts_with("http://") {
            (Scheme::Http, text.get(7..).unwrap_or_default())
        } else {
            return Err(EndpointError::Scheme);
        };
        if rest.contains('?') || rest.contains('#') {
            return Err(EndpointError::QueryOrFragment);
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (
                rest.get(..i).unwrap_or_default(),
                rest.get(i..).unwrap_or_default(),
            ),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(EndpointError::UserInfo);
        }
        let (host, port) = split_host_port(authority, scheme)?;
        let base_path = normalize_path(path)?;
        let endpoint = Self {
            scheme,
            host,
            port,
            base_path,
        };
        if scheme == Scheme::Http && !allow_insecure_http && !endpoint.is_loopback() {
            return Err(EndpointError::InsecureHttp);
        }
        Ok(endpoint)
    }

    /// The scheme.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The host (IPv6 literals without brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The base path (empty or starting with `/`, never ending with `/`).
    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// The `Host` header value.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Whether the host is `localhost` or a loopback IP literal.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        if self.host == "localhost" {
            return true;
        }
        self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// The full request path for `path` (which must start with `/`) under the base path.
    #[must_use]
    pub fn request_path(&self, path: &str) -> String {
        format!("{}{path}", self.base_path)
    }

    /// The loopback address to connect to when the host is `localhost` (no resolver involved).
    #[must_use]
    pub fn loopback_addr(&self) -> Option<IpAddr> {
        if self.host == "localhost" {
            return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        self.host.parse::<IpAddr>().ok().filter(IpAddr::is_loopback)
    }
}

impl fmt::Display for Endpoint {
    /// `scheme://host[:port]/base` — never contains secrets (the parser refuses user info).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme.as_str(),
            self.host_header(),
            self.base_path
        )
    }
}

fn split_host_port(authority: &str, scheme: Scheme) -> Result<(String, u16), EndpointError> {
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or(EndpointError::Host)?;
        let literal = inner.get(..end).unwrap_or_default();
        literal
            .parse::<Ipv6Addr>()
            .map_err(|_| EndpointError::Host)?;
        let after = inner.get(end.saturating_add(1)..).unwrap_or_default();
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(EndpointError::Port)?),
        };
        (literal.to_ascii_lowercase(), port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h.to_ascii_lowercase(), Some(p)),
            None => (authority.to_ascii_lowercase(), None),
        }
    };
    if !host.contains(':')
        && (host.is_empty()
            || host.len() > MAX_HOST_LEN
            || !host.bytes().all(is_host_char)
            || host.starts_with('.')
            || host.starts_with('-')
            || host.contains(".."))
    {
        return Err(EndpointError::Host);
    }
    let port = match port_text {
        None => scheme.default_port(),
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(EndpointError::Port);
            }
            let n: u16 = p.parse().map_err(|_| EndpointError::Port)?;
            if n == 0 {
                return Err(EndpointError::Port);
            }
            n
        }
    };
    Ok((host, port))
}

fn normalize_path(path: &str) -> Result<String, EndpointError> {
    if path.is_empty() || path == "/" {
        return Ok(String::new());
    }
    if !path.bytes().all(is_path_char) {
        return Err(EndpointError::Path);
    }
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    let segments = trimmed.split('/').skip(1);
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(EndpointError::Path);
        }
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_with_port_and_base_path() {
        let e = Endpoint::parse("https://CAPE.lab.example:8443/apiv2/", false).unwrap();
        assert_eq!(e.scheme(), Scheme::Https);
        assert_eq!(e.host(), "cape.lab.example");
        assert_eq!(e.port(), 8443);
        assert_eq!(e.base_path(), "/apiv2");
        assert_eq!(e.request_path("/tasks/status/1/"), "/apiv2/tasks/status/1/");
        assert_eq!(e.to_string(), "https://cape.lab.example:8443/apiv2");
        assert_eq!(e.host_header(), "cape.lab.example:8443");
    }

    #[test]
    fn default_ports_and_ipv6() {
        let e = Endpoint::parse("https://api.example.com", false).unwrap();
        assert_eq!(e.port(), 443);
        assert_eq!(e.host_header(), "api.example.com");
        let e = Endpoint::parse("http://[::1]:11434", false).unwrap();
        assert_eq!(e.host(), "::1");
        assert!(e.is_loopback());
        assert_eq!(e.host_header(), "[::1]:11434");
        assert_eq!(e.loopback_addr(), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn plain_http_needs_loopback_or_opt_in() {
        assert!(Endpoint::parse("http://127.0.0.1:8000", false).is_ok());
        assert!(Endpoint::parse("http://localhost:8000", false).is_ok());
        assert_eq!(
            Endpoint::parse("http://192.168.56.10:8000", false),
            Err(EndpointError::InsecureHttp)
        );
        assert!(Endpoint::parse("http://192.168.56.10:8000", true).is_ok());
        // A name that merely starts with "localhost" is not loopback.
        assert_eq!(
            Endpoint::parse("http://localhost.evil.example", false),
            Err(EndpointError::InsecureHttp)
        );
    }

    #[test]
    fn refuses_dangerous_forms() {
        let cases = [
            ("ftp://x.example", EndpointError::Scheme),
            ("file:///etc/passwd", EndpointError::Scheme),
            ("https://user:pw@x.example", EndpointError::UserInfo),
            ("https://x.example/?a=b", EndpointError::QueryOrFragment),
            ("https://x.example/#f", EndpointError::QueryOrFragment),
            ("https://x.example/a b", EndpointError::BadCharacters),
            (
                "https://x.example/\r\nHost: y",
                EndpointError::BadCharacters,
            ),
            ("https://x.exämple", EndpointError::BadCharacters),
            ("https://", EndpointError::Host),
            ("https://x..example", EndpointError::Host),
            ("https://x.example:0", EndpointError::Port),
            ("https://x.example:99999", EndpointError::Port),
            ("https://x.example:", EndpointError::Port),
            ("https://x.example/a/../b", EndpointError::Path),
            ("https://x.example/a//b", EndpointError::Path),
            ("https://x.example/a%2e", EndpointError::Path),
            ("https://[::1", EndpointError::Host),
            ("https://[zz]", EndpointError::Host),
            ("https://[::1]x", EndpointError::Port),
        ];
        for (text, want) in cases {
            assert_eq!(Endpoint::parse(text, true), Err(want), "{text}");
        }
        let long = format!("https://{}.example", "a".repeat(MAX_ENDPOINT_LEN));
        assert_eq!(Endpoint::parse(&long, false), Err(EndpointError::TooLong));
    }
}
