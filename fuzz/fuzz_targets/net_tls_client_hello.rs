// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_net::tls::parse_client_hello` over an arbitrary client-to-server stream —
//! never panics, respects its limits, is deterministic, and a prefix of a parsed stream is
//! never `NotTls`/`Malformed` when the whole stream parsed (the flow tracker relies on
//! `Incomplete` being reported for every prefix). Fingerprints are computed for every hello.
#![no_main]

use av_net::fingerprint::fingerprints;
use av_net::tls::{MAX_CIPHERS, MAX_EXTENSIONS, MAX_LIST, TlsError, parse_client_hello};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let result = parse_client_hello(data);
    assert_eq!(parse_client_hello(data), result);
    if let Ok(hello) = &result {
        assert!(hello.cipher_suites.len() <= MAX_CIPHERS);
        assert!(hello.extensions.len() <= MAX_EXTENSIONS);
        assert!(hello.alpn.len() <= MAX_LIST);
        assert!(hello.signature_algorithms.len() <= MAX_LIST);
        if let Some(name) = &hello.server_name {
            assert!(!name.is_empty() && name.len() <= 255);
            assert!(name.bytes().all(|b| b.is_ascii_graphic()));
        }
        let f = fingerprints(hello);
        assert_eq!(f.ja3.len(), 32);
        let parts: Vec<&str> = f.ja4.split('_').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].len(), 10);
        assert!(parts[1].len() == 12 && parts[2].len() == 12);
        // Every strict prefix of a parsed stream is incomplete.
        let cut = data.len() / 2;
        if let Some(prefix) = data.get(..cut) {
            let p = parse_client_hello(prefix);
            assert!(
                p == Err(TlsError::Incomplete) || p.is_ok(),
                "prefix of a valid stream gave {p:?}"
            );
        }
    }
});
