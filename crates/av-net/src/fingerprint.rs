// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! JA3 and JA4 (client) fingerprints of a [`ClientHello`].
//!
//! - **JA3** (Salesforce, BSD-3-Clause specification): `SSLVersion,Ciphers,Extensions,
//!   EllipticCurves,EllipticCurvePointFormats` with decimal values joined by `-`, GREASE values
//!   removed, the `legacy_version` as the version; the fingerprint is the MD5 of that string.
//! - **JA4** (FoxIO, `technical_details/JA4.md`, BSD-3-Clause): `ja4` for TLS over TCP only
//!   (protocol `t`). The JA4+ family (JA4S, JA4H, JA4X, …) is under the FoxIO licence and is not
//!   implemented (P-HD-10).

use md5::{Digest as _, Md5};
use serde::Serialize;
use sha2::Sha256;

use crate::tls::{ClientHello, EXT_ALPN, EXT_SERVER_NAME, EXT_SUPPORTED_VERSIONS, is_grease};

/// Both fingerprints of one ClientHello.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fingerprints {
    /// The JA3 string.
    pub ja3_string: String,
    /// MD5 of the JA3 string (32 lower-case hex digits).
    pub ja3: String,
    /// The JA4 fingerprint (`t13d1516h2_8daaf6152771_e5627efa2ab1` form).
    pub ja4: String,
}

/// Computes JA3 and JA4.
#[must_use]
pub fn fingerprints(hello: &ClientHello) -> Fingerprints {
    let ja3_string = ja3_string(hello);
    let ja3 = hex(&Md5::digest(ja3_string.as_bytes()));
    Fingerprints {
        ja3,
        ja3_string,
        ja4: ja4(hello),
    }
}

fn join_dec<T: ToString>(vals: impl Iterator<Item = T>) -> String {
    vals.map(|v| v.to_string()).collect::<Vec<_>>().join("-")
}

/// The JA3 string (before hashing).
#[must_use]
pub fn ja3_string(h: &ClientHello) -> String {
    let no_grease = |v: &&u16| !is_grease(**v);
    format!(
        "{},{},{},{},{}",
        h.legacy_version,
        join_dec(h.cipher_suites.iter().filter(no_grease)),
        join_dec(h.extensions.iter().filter(no_grease)),
        join_dec(h.supported_groups.iter().filter(no_grease)),
        join_dec(h.ec_point_formats.iter()),
    )
}

/// The JA4 (client) fingerprint for TLS over TCP.
#[must_use]
pub fn ja4(h: &ClientHello) -> String {
    let ciphers: Vec<u16> = h
        .cipher_suites
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .collect();
    let exts: Vec<u16> = h
        .extensions
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .collect();
    let version = if h.extensions.contains(&EXT_SUPPORTED_VERSIONS) {
        h.supported_versions
            .iter()
            .copied()
            .filter(|v| !is_grease(*v))
            .max()
            .unwrap_or(0)
    } else {
        h.legacy_version
    };
    let sni = if h.extensions.contains(&EXT_SERVER_NAME) {
        'd'
    } else {
        'i'
    };
    let a = format!(
        "t{}{}{:02}{:02}{}",
        version_code(version),
        sni,
        ciphers.len().min(99),
        exts.len().min(99),
        alpn_code(h.alpn.first().map(Vec::as_slice))
    );
    let mut sorted_ciphers = ciphers;
    sorted_ciphers.sort_unstable();
    let b = if sorted_ciphers.is_empty() {
        "000000000000".to_owned()
    } else {
        sha12(&join_hex(&sorted_ciphers))
    };
    let mut sorted_exts: Vec<u16> = exts
        .into_iter()
        .filter(|e| *e != EXT_SERVER_NAME && *e != EXT_ALPN)
        .collect();
    sorted_exts.sort_unstable();
    let sigs: Vec<u16> = h
        .signature_algorithms
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .collect();
    let c = if sorted_exts.is_empty() {
        "000000000000".to_owned()
    } else if sigs.is_empty() {
        sha12(&join_hex(&sorted_exts))
    } else {
        sha12(&format!("{}_{}", join_hex(&sorted_exts), join_hex(&sigs)))
    };
    format!("{a}_{b}_{c}")
}

fn version_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// First and last character of the first ALPN value (JA4 spec "ALPN Extension Value").
fn alpn_code(first: Option<&[u8]>) -> String {
    let Some(v) = first else {
        return "00".to_owned();
    };
    let (Some(&f), Some(&l)) = (v.first(), v.last()) else {
        return "00".to_owned();
    };
    if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
        return [char::from(f), char::from(l)].iter().collect();
    }
    let h = hex(v);
    let mut chars = h.chars();
    match (chars.next(), h.chars().last()) {
        (Some(a), Some(b)) => [a, b].iter().collect(),
        _ => "00".to_owned(),
    }
}

fn join_hex(vals: &[u16]) -> String {
    vals.iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn sha12(s: &str) -> String {
    let mut h = hex(&Sha256::digest(s.as_bytes()));
    h.truncate(12);
    h
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_testkit::net::{CHROME_EXAMPLE_JA4, chrome_example};

    use super::*;
    use crate::tls::{EXT_SIGNATURE_ALGORITHMS, parse_client_hello};

    /// The example of the JA3 specification (README of salesforce/ja3).
    #[test]
    fn ja3_specification_example() {
        let hello = ClientHello {
            legacy_version: 769,
            cipher_suites: vec![47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
            extensions: vec![0, 10, 11],
            supported_groups: vec![23, 24, 25],
            ec_point_formats: vec![0],
            ..ClientHello::default()
        };
        let f = fingerprints(&hello);
        assert_eq!(
            f.ja3_string,
            "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
        );
        assert_eq!(f.ja3, "ada70206e40642a3e4461f35503241d5");
    }

    #[test]
    fn ja4_specification_example() {
        let hello = parse_client_hello(&chrome_example("example.com").records(512)).unwrap();
        assert_eq!(ja4(&hello), CHROME_EXAMPLE_JA4);
        assert_eq!(CHROME_EXAMPLE_JA4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        // JA3 of the same hello: GREASE removed, legacy version 771.
        assert_eq!(
            ja3_string(&hello),
            "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,\
             27-0-51-16-17513-23-45-13-5-35-18-43-65281-11-10-21,29-23-24,0"
        );
    }

    #[test]
    fn ja4_without_signature_algorithms_and_without_extensions() {
        let mut b = chrome_example("example.com");
        b.extensions.retain(|(t, _)| *t != EXT_SIGNATURE_ALGORITHMS);
        let hello = parse_client_hello(&b.records(16_384)).unwrap();
        // The extension list of the spec minus 000d; with no signature algorithms there is no
        // underscore before hashing.
        let expected_c = sha12("0005,000a,000b,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01");
        assert_eq!(ja4(&hello), format!("t13d1515h2_8daaf6152771_{expected_c}"));
        // The spec's own value for its 14-extension list without signature algorithms.
        assert_eq!(
            sha12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"),
            "6d807ffa2a79"
        );
        let bare = ClientHello {
            legacy_version: 0x0301,
            cipher_suites: vec![0x002f],
            ..ClientHello::default()
        };
        assert_eq!(
            ja4(&bare),
            format!("t10i010000_{}_000000000000", sha12("002f"))
        );
        let none = ClientHello::default();
        assert_eq!(ja4(&none), "t00i000000_000000000000_000000000000");
    }

    #[test]
    fn ja4_version_and_sni_rules() {
        // supported_versions wins over legacy_version; only GREASE in it gives "00".
        let mut h = ClientHello {
            legacy_version: 0x0303,
            cipher_suites: vec![0x1301],
            extensions: vec![EXT_SUPPORTED_VERSIONS],
            supported_versions: vec![0x0a0a],
            ..ClientHello::default()
        };
        assert!(ja4(&h).starts_with("t00i0101"));
        h.supported_versions = vec![0x0303, 0x0304, 0x7a7a];
        assert!(ja4(&h).starts_with("t13i0101"));
        h.extensions = vec![];
        assert!(ja4(&h).starts_with("t12i0100"));
        h.extensions = vec![EXT_SERVER_NAME];
        // The SNI extension marks a domain even when its name was unusable.
        assert!(ja4(&h).starts_with("t12d0101"));
        // Counts are capped at 99.
        h.cipher_suites = (0..150u16).map(|i| 0x0100 + i).collect();
        assert!(ja4(&h).starts_with("t12d9901"));
    }

    #[test]
    fn alpn_rules_of_the_specification() {
        let cases: [(&[u8], &str); 11] = [
            (b"h2", "h2"),
            (b"http/1.1", "h1"),
            (b"h", "hh"),
            (&[0xab], "ab"),
            (&[0x20], "20"),
            (&[0xab, 0xcd], "ad"),
            (&[0x20, 0x61], "21"),
            (&[0x30, 0xab], "3b"),
            (&[0x61, 0x20], "60"),
            (&[0x30, 0x31, 0xab, 0xcd], "3d"),
            (&[0x30, 0xab, 0xcd, 0x31], "01"),
        ];
        for (v, want) in cases {
            assert_eq!(alpn_code(Some(v)), want, "{v:02x?}");
        }
        assert_eq!(alpn_code(Some(&[])), "00");
        assert_eq!(alpn_code(None), "00");
    }
}
