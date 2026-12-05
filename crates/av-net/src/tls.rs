// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded parser for the TLS ClientHello (RFC 8446 §4.1.2, RFC 5246 §7.4.1.2).
//!
//! Input is the client-to-server byte stream of a TCP connection from its first byte: one or
//! more TLS records of content type `handshake` whose fragments together carry the ClientHello.
//! Only the cleartext ClientHello is read (no interception, P-HD-5). The parser distinguishes
//! [`TlsError::Incomplete`] (more stream bytes may complete the message; the flow tracker waits)
//! from [`TlsError::NotTls`] and [`TlsError::Malformed`] (give up on the flow).
//!
//! Limits: the handshake message is at most [`MAX_HELLO_LEN`] bytes, at most [`MAX_CIPHERS`]
//! cipher suites, [`MAX_EXTENSIONS`] extensions and [`MAX_LIST`] entries in any value list the
//! fingerprints use; anything larger is `Malformed` (a real client never comes close).

use serde::Serialize;

use crate::reader::Reader;

/// Largest ClientHello handshake message accepted (body, without the 4-byte header). Clients
/// with post-quantum key shares send about 2 KiB.
pub const MAX_HELLO_LEN: usize = 16 * 1024;
/// Most cipher suites accepted.
pub const MAX_CIPHERS: usize = 512;
/// Most extensions accepted.
pub const MAX_EXTENSIONS: usize = 128;
/// Most entries kept in a value list (groups, signature algorithms, versions, ALPN, formats).
pub const MAX_LIST: usize = 256;
/// Largest TLS plaintext record fragment (RFC 8446 §5.1: 2^14).
const MAX_RECORD: usize = 1 << 14;

/// Extension type: server_name.
pub const EXT_SERVER_NAME: u16 = 0x0000;
/// Extension type: supported_groups (elliptic_curves).
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
/// Extension type: ec_point_formats.
pub const EXT_EC_POINT_FORMATS: u16 = 0x000b;
/// Extension type: signature_algorithms.
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
/// Extension type: application_layer_protocol_negotiation.
pub const EXT_ALPN: u16 = 0x0010;
/// Extension type: supported_versions.
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

/// Why a stream is not (yet) a ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    /// More bytes are needed; the prefix seen so far is consistent with a ClientHello.
    Incomplete,
    /// The stream does not start with a TLS handshake record carrying a ClientHello.
    NotTls,
    /// A ClientHello that violates the format or a limit (the reason is static text).
    Malformed(&'static str),
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete ClientHello"),
            Self::NotTls => f.write_str("not a TLS ClientHello"),
            Self::Malformed(why) => write!(f, "malformed ClientHello: {why}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// The ClientHello fields the fingerprints and reports use. GREASE values are kept here exactly
/// as sent; the fingerprint functions drop them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ClientHello {
    /// `legacy_version` of the ClientHello body.
    pub legacy_version: u16,
    /// Cipher suites in the order sent.
    pub cipher_suites: Vec<u16>,
    /// Extension types in the order sent (duplicates kept as sent).
    pub extensions: Vec<u16>,
    /// The first `host_name` of the server_name extension, if it is printable ASCII.
    pub server_name: Option<String>,
    /// supported_groups (first occurrence of the extension).
    pub supported_groups: Vec<u16>,
    /// ec_point_formats (first occurrence).
    pub ec_point_formats: Vec<u8>,
    /// ALPN protocol names (first occurrence), raw bytes.
    pub alpn: Vec<Vec<u8>>,
    /// supported_versions (first occurrence).
    pub supported_versions: Vec<u16>,
    /// signature_algorithms (first occurrence).
    pub signature_algorithms: Vec<u16>,
}

/// Whether `v` is a GREASE value (RFC 8701: `0x?a?a` with equal bytes).
#[must_use]
pub fn is_grease(v: u16) -> bool {
    let [hi, lo] = v.to_be_bytes();
    hi == lo && lo & 0x0f == 0x0a
}

/// Quick check whether `stream` can start a TLS handshake record (content type 22, major
/// version 3). Used to give up early on non-TLS flows.
#[must_use]
pub fn looks_like_tls(stream: &[u8]) -> bool {
    match stream {
        [] => true,
        [t] => *t == 22,
        [t, major, ..] => *t == 22 && *major == 3,
    }
}

/// Parses the ClientHello at the start of a client-to-server stream.
///
/// # Errors
/// [`TlsError`]: `Incomplete` when more bytes could complete it.
pub fn parse_client_hello(stream: &[u8]) -> Result<ClientHello, TlsError> {
    let msg = collect_handshake(stream)?;
    parse_hello_message(&msg)
}

/// Reassembles the first handshake message from the records at the start of `stream`.
fn collect_handshake(stream: &[u8]) -> Result<Vec<u8>, TlsError> {
    let mut r = Reader::new(stream);
    let mut msg: Vec<u8> = Vec::new();
    let mut needed: Option<usize> = None;
    loop {
        if let Some(n) = needed
            && msg.len() >= n
        {
            msg.truncate(n);
            return Ok(msg);
        }
        if r.is_empty() {
            return Err(if looks_like_tls(stream) {
                TlsError::Incomplete
            } else {
                TlsError::NotTls
            });
        }
        let Some(header) = r.bytes(5) else {
            return Err(if looks_like_tls(stream) {
                TlsError::Incomplete
            } else {
                TlsError::NotTls
            });
        };
        let mut h = Reader::new(header);
        let (Some(ctype), Some(version), Some(len)) = (h.u8(), h.u16(), h.u16()) else {
            return Err(TlsError::Incomplete);
        };
        if ctype != 22 || version >> 8 != 3 {
            return Err(if msg.is_empty() {
                TlsError::NotTls
            } else {
                TlsError::Malformed("non-handshake record inside the ClientHello")
            });
        }
        let len = usize::from(len);
        if len == 0 || len > MAX_RECORD {
            return Err(TlsError::Malformed("record length"));
        }
        let fragment = match r.bytes(len) {
            Some(f) => f,
            // Partial record: use what is there so far; the message may still be incomplete.
            None => {
                let rest = stream.get(r.pos()..).unwrap_or_default();
                msg.extend_from_slice(rest);
                return finish_partial(&msg, needed);
            }
        };
        msg.extend_from_slice(fragment);
        if needed.is_none() && msg.len() >= 4 {
            needed = Some(hello_len(&msg)?);
        }
        if msg.len() > MAX_HELLO_LEN.saturating_add(4).saturating_add(MAX_RECORD) {
            return Err(TlsError::Malformed("ClientHello too large"));
        }
    }
}

/// Decides on a message prefix that ended inside a record.
fn finish_partial(msg: &[u8], needed: Option<usize>) -> Result<Vec<u8>, TlsError> {
    if needed.is_none() && msg.len() >= 4 {
        hello_len(msg)?;
    }
    Err(TlsError::Incomplete)
}

/// Total length (header included) of the handshake message whose header starts `msg`.
fn hello_len(msg: &[u8]) -> Result<usize, TlsError> {
    let mut r = Reader::new(msg);
    let (Some(kind), Some(len)) = (r.u8(), r.u24()) else {
        return Err(TlsError::Incomplete);
    };
    if kind != 1 {
        return Err(TlsError::NotTls);
    }
    let len = usize::try_from(len).map_err(|_| TlsError::Malformed("length"))?;
    if len > MAX_HELLO_LEN {
        return Err(TlsError::Malformed("ClientHello too large"));
    }
    Ok(len.saturating_add(4))
}

/// Parses one complete handshake message (header included).
fn parse_hello_message(msg: &[u8]) -> Result<ClientHello, TlsError> {
    const M: fn(&'static str) -> TlsError = TlsError::Malformed;
    let mut r = Reader::new(msg);
    r.skip(4).ok_or(M("header"))?;
    let mut hello = ClientHello {
        legacy_version: r.u16().ok_or(M("version"))?,
        ..ClientHello::default()
    };
    r.skip(32).ok_or(M("random"))?;
    let sid = r.u8().ok_or(M("session id"))?;
    if sid > 32 {
        return Err(M("session id length"));
    }
    r.skip(usize::from(sid)).ok_or(M("session id"))?;
    let cs_len = usize::from(r.u16().ok_or(M("cipher suites"))?);
    if cs_len == 0 || !cs_len.is_multiple_of(2) {
        return Err(M("cipher suites length"));
    }
    if cs_len / 2 > MAX_CIPHERS {
        return Err(M("too many cipher suites"));
    }
    let mut cs = r.sub(cs_len).ok_or(M("cipher suites"))?;
    while !cs.is_empty() {
        hello
            .cipher_suites
            .push(cs.u16().ok_or(M("cipher suites"))?);
    }
    let comp = r.u8().ok_or(M("compression methods"))?;
    if comp == 0 {
        return Err(M("compression methods length"));
    }
    r.skip(usize::from(comp)).ok_or(M("compression methods"))?;
    if r.is_empty() {
        // No extensions at all (TLS 1.0-era clients).
        return Ok(hello);
    }
    let ext_len = usize::from(r.u16().ok_or(M("extensions"))?);
    let mut exts = r.sub(ext_len).ok_or(M("extensions length"))?;
    if !r.is_empty() {
        return Err(M("trailing bytes after the extensions"));
    }
    while !exts.is_empty() {
        let kind = exts.u16().ok_or(M("extension header"))?;
        let len = usize::from(exts.u16().ok_or(M("extension header"))?);
        let body = exts.sub(len).ok_or(M("extension length"))?;
        if hello.extensions.len() >= MAX_EXTENSIONS {
            return Err(M("too many extensions"));
        }
        let first = !hello.extensions.contains(&kind);
        hello.extensions.push(kind);
        if first {
            parse_extension(&mut hello, kind, body)?;
        }
    }
    Ok(hello)
}

fn parse_extension(
    hello: &mut ClientHello,
    kind: u16,
    mut body: Reader<'_>,
) -> Result<(), TlsError> {
    const M: fn(&'static str) -> TlsError = TlsError::Malformed;
    match kind {
        EXT_SERVER_NAME => {
            if body.is_empty() {
                // Allowed in a ServerHello; tolerated here (no name).
                return Ok(());
            }
            let len = usize::from(body.u16().ok_or(M("server_name"))?);
            let mut list = body.sub(len).ok_or(M("server_name"))?;
            while !list.is_empty() {
                let name_type = list.u8().ok_or(M("server_name"))?;
                let n = usize::from(list.u16().ok_or(M("server_name"))?);
                let name = list.bytes(n).ok_or(M("server_name"))?;
                if name_type == 0 && hello.server_name.is_none() {
                    hello.server_name = printable_host(name);
                }
            }
        }
        EXT_SUPPORTED_GROUPS => {
            hello.supported_groups = u16_list(&mut body, 2, "supported_groups")?
        }
        EXT_SIGNATURE_ALGORITHMS => {
            hello.signature_algorithms = u16_list(&mut body, 2, "signature_algorithms")?;
        }
        EXT_SUPPORTED_VERSIONS => {
            hello.supported_versions = u16_list(&mut body, 1, "supported_versions")?;
        }
        EXT_EC_POINT_FORMATS => {
            let n = usize::from(body.u8().ok_or(M("ec_point_formats"))?);
            if n > MAX_LIST {
                return Err(M("ec_point_formats"));
            }
            hello.ec_point_formats = body.bytes(n).ok_or(M("ec_point_formats"))?.to_vec();
        }
        EXT_ALPN => {
            let len = usize::from(body.u16().ok_or(M("alpn"))?);
            let mut list = body.sub(len).ok_or(M("alpn"))?;
            while !list.is_empty() {
                let n = usize::from(list.u8().ok_or(M("alpn"))?);
                let proto = list.bytes(n).ok_or(M("alpn"))?;
                if hello.alpn.len() >= MAX_LIST {
                    return Err(M("alpn"));
                }
                hello.alpn.push(proto.to_vec());
            }
        }
        _ => {}
    }
    Ok(())
}

/// A list of u16 values with a length prefix of `prefix` bytes (1 or 2).
fn u16_list(body: &mut Reader<'_>, prefix: u8, what: &'static str) -> Result<Vec<u16>, TlsError> {
    let len = if prefix == 1 {
        body.u8().map(usize::from)
    } else {
        body.u16().map(usize::from)
    }
    .ok_or(TlsError::Malformed(what))?;
    if !len.is_multiple_of(2) || len / 2 > MAX_LIST {
        return Err(TlsError::Malformed(what));
    }
    let mut list = body.sub(len).ok_or(TlsError::Malformed(what))?;
    let mut out = Vec::with_capacity(len / 2);
    while !list.is_empty() {
        out.push(list.u16().ok_or(TlsError::Malformed(what))?);
    }
    Ok(out)
}

/// The host name if it is 1..=255 bytes of printable ASCII (lower-cased); otherwise `None`.
fn printable_host(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.len() > 255 || !name.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let s = std::str::from_utf8(name).ok()?;
    Some(s.to_ascii_lowercase())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_testkit::net::{HelloBuilder, alpn, sni, u16s};

    use super::*;

    fn sample() -> HelloBuilder {
        HelloBuilder {
            version: 0x0303,
            ciphers: vec![0x1a1a, 0x1301, 0xc02b],
            extensions: vec![
                (0x2a2a, vec![]),
                (EXT_SERVER_NAME, sni("Example.COM")),
                (EXT_SUPPORTED_GROUPS, u16s(true, &[0x0a0a, 0x001d, 0x0017])),
                (EXT_EC_POINT_FORMATS, vec![1, 0]),
                (EXT_ALPN, alpn(&[b"h2", b"http/1.1"])),
                (
                    EXT_SUPPORTED_VERSIONS,
                    u16s(false, &[0x3a3a, 0x0304, 0x0303]),
                ),
                (EXT_SIGNATURE_ALGORITHMS, u16s(true, &[0x0403, 0x0804])),
            ],
        }
    }

    #[test]
    fn grease_values() {
        for g in [0x0a0a, 0x1a1a, 0xfafa] {
            assert!(is_grease(g));
        }
        for v in [0x0a0b, 0x1a2a, 0x0000, 0x1301] {
            assert!(!is_grease(v));
        }
    }

    #[test]
    fn parses_every_field() {
        let h = parse_client_hello(&sample().records(16_384)).unwrap();
        assert_eq!(h.legacy_version, 0x0303);
        assert_eq!(h.cipher_suites, vec![0x1a1a, 0x1301, 0xc02b]);
        assert_eq!(h.extensions, vec![0x2a2a, 0, 0x0a, 0x0b, 0x10, 0x2b, 0x0d]);
        assert_eq!(h.server_name.as_deref(), Some("example.com"));
        assert_eq!(h.supported_groups, vec![0x0a0a, 0x001d, 0x0017]);
        assert_eq!(h.ec_point_formats, vec![0]);
        assert_eq!(h.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(h.supported_versions, vec![0x3a3a, 0x0304, 0x0303]);
        assert_eq!(h.signature_algorithms, vec![0x0403, 0x0804]);
    }

    #[test]
    fn reassembles_records_and_reports_incomplete_prefixes() {
        let whole = parse_client_hello(&sample().records(16_384)).unwrap();
        let split = sample().records(7);
        assert_eq!(parse_client_hello(&split).unwrap(), whole);
        // Every strict prefix is incomplete, never malformed or not-TLS.
        for n in 0..split.len() {
            assert_eq!(
                parse_client_hello(&split[..n]),
                Err(TlsError::Incomplete),
                "prefix {n}"
            );
        }
        // Bytes after the message (the next record) are ignored.
        let mut more = sample().records(16_384);
        more.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        assert_eq!(parse_client_hello(&more).unwrap(), whole);
    }

    #[test]
    fn rejects_non_tls_and_malformed() {
        assert_eq!(
            parse_client_hello(b"GET / HTTP/1.1\r\n"),
            Err(TlsError::NotTls)
        );
        assert_eq!(parse_client_hello(&[22, 4, 0]), Err(TlsError::NotTls));
        // ServerHello (type 2) is not a ClientHello.
        assert_eq!(
            parse_client_hello(&[22, 3, 3, 0, 4, 2, 0, 0, 0]),
            Err(TlsError::NotTls)
        );
        // Oversized handshake length.
        assert_eq!(
            parse_client_hello(&[22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff]),
            Err(TlsError::Malformed("ClientHello too large"))
        );
        // Zero-length record.
        assert!(matches!(
            parse_client_hello(&[22, 3, 1, 0, 0]),
            Err(TlsError::Malformed(_))
        ));
        // Odd cipher-suite length.
        let mut b = sample();
        b.ciphers.clear();
        let mut msg = b.message();
        // cipher length at 4 + 2 + 32 + 1 + 32 = 71
        msg[71..73].copy_from_slice(&1u16.to_be_bytes());
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(&msg);
        assert!(matches!(
            parse_client_hello(&rec),
            Err(TlsError::Malformed(_))
        ));
        // An extension whose length runs past the extension block.
        let mut b = sample();
        b.extensions = vec![(EXT_SUPPORTED_GROUPS, vec![0, 8, 0, 1])];
        assert!(matches!(
            parse_client_hello(&b.records(16_384)),
            Err(TlsError::Malformed("supported_groups"))
        ));
    }

    #[test]
    fn limits_are_enforced() {
        let mut b = sample();
        b.ciphers = vec![0x1301; MAX_CIPHERS + 1];
        assert_eq!(
            parse_client_hello(&b.records(16_384)),
            Err(TlsError::Malformed("too many cipher suites"))
        );
        let mut b = sample();
        b.extensions = (0..=u16::try_from(MAX_EXTENSIONS).unwrap())
            .map(|i| (0x7000 + i, vec![]))
            .collect();
        assert_eq!(
            parse_client_hello(&b.records(16_384)),
            Err(TlsError::Malformed("too many extensions"))
        );
    }

    #[test]
    fn duplicate_extension_keeps_the_first_value_and_both_types() {
        let mut b = sample();
        b.extensions.push((EXT_SERVER_NAME, sni("other.test")));
        let h = parse_client_hello(&b.records(16_384)).unwrap();
        assert_eq!(h.server_name.as_deref(), Some("example.com"));
        assert_eq!(h.extensions.iter().filter(|t| **t == 0).count(), 2);
    }

    #[test]
    fn single_byte_mutations_never_panic() {
        let base = sample().records(40);
        for i in 0..base.len() {
            for v in [0u8, 1, 0x7f, 0x80, 0xff] {
                let mut m = base.clone();
                m[i] = v;
                let _ = parse_client_hello(&m);
            }
        }
    }

    #[test]
    fn unprintable_server_name_is_dropped() {
        let mut b = sample();
        b.extensions[1] = (EXT_SERVER_NAME, sni("bad\u{1}name"));
        let h = parse_client_hello(&b.records(16_384)).unwrap();
        assert_eq!(h.server_name, None);
        assert!(h.extensions.contains(&EXT_SERVER_NAME));
    }
}
