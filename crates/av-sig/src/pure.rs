// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Pure-Rust inspection of an embedded Authenticode signature (every platform).
//!
//! The input is hostile. Nothing here verifies a certificate chain or a signature value; the
//! result is metadata plus an integrity check (does the digest stored in the signature match the
//! file).

use std::panic::{AssertUnwindSafe, catch_unwind};

use authenticode::{
    AttributeCertificateIterator, AuthenticodeSignature, PeTrait, WIN_CERT_TYPE_PKCS_SIGNED_DATA,
    authenticode_digest,
};
use cms::cert::CertificateChoices;
use cms::cert::x509::Certificate;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::{Decode, SliceReader};
use object::pe::{IMAGE_DIRECTORY_ENTRY_SECURITY, ImageNtHeaders32, ImageNtHeaders64};
use object::read::pe::{ImageNtHeaders, PeFile};
use object::{FileKind, LittleEndian};
use serde::{Deserialize, Serialize};
use sha2::Digest;

/// Inputs larger than this are not inspected (`parse_error` is set). The caller's own file size
/// limit is normally far lower; this only bounds the hashing work of a single call.
pub const MAX_INSPECT_SIZE: usize = 512 * 1024 * 1024;

/// At most this many entries of the certificate table are looked at.
const MAX_TABLE_ENTRIES: usize = 16;
/// At most this many certificates of one signature are searched for the signer certificate.
const MAX_CERTIFICATES: usize = 64;
/// Attacker-controlled strings (names, error texts) are cut to this many characters.
const MAX_TEXT_CHARS: usize = 256;
/// Serial numbers are at most 20 bytes (RFC 5280); longer ones are cut.
const MAX_SERIAL_BYTES: usize = 32;

/// Longest certificate whose thumbprint is computed (real signer certificates are 1–3 KiB).
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// Identity **claimed** by an embedded signature (not verified).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerMeta {
    /// Subject of the signer certificate (RFC 4514 string, sanitized). Empty when the certificate
    /// named by the signer info is not included in the signature.
    pub subject: String,
    /// Issuer of the signer certificate (RFC 4514 string, sanitized).
    pub issuer: String,
    /// Serial number of the signer certificate, lowercase hex.
    pub serial_hex: String,
    /// SHA-256 of the signer certificate's **original DER bytes** (lower-case hex, 64
    /// characters): the only key signer lists match on (D-64). `None` when the certificate named
    /// by the signer info is not included in the signature, is not plain DER, or is larger than
    /// [`MAX_CERTIFICATE_BYTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
    /// Whether **this** signature's Authenticode digest matches the file: `Some(true)` /
    /// `Some(false)`, or `None` when it could not be checked (unsupported algorithm, invalid PE
    /// offsets). [`SigInfo::digest_match`] combines all signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_match: Option<bool>,
}

/// Result of [`inspect_embedded`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SigInfo {
    /// The PE has a non-empty certificate table (security data directory).
    pub present: bool,
    /// Digest algorithm of the first parseable signature (`sha1`, `sha256`, `sha384`, `sha512`,
    /// or the dotted OID of an unsupported algorithm).
    pub digest_alg: Option<String>,
    /// `Some(true)`: every checked signature's digest matches the file. `Some(false)`: at least
    /// one does not. `None`: nothing could be checked (no signature, unsupported algorithm,
    /// malformed input).
    pub digest_match: Option<bool>,
    /// One entry per parseable signature in the certificate table (nested signatures stored as
    /// unsigned attributes are not listed).
    pub signers: Vec<SignerMeta>,
    /// Why the inspection was incomplete: not a PE, malformed certificate table or signature.
    /// With `present == true` it means "a signature blob is there but could not be parsed".
    pub parse_error: Option<String>,
}

impl SigInfo {
    fn error(present: bool, message: impl AsRef<str>) -> Self {
        Self {
            present,
            parse_error: Some(sanitize(message.as_ref())),
            ..Self::default()
        }
    }

    fn set_error(&mut self, message: impl AsRef<str>) {
        // Keep the first error: it is the one closest to the cause.
        if self.parse_error.is_none() {
            self.parse_error = Some(sanitize(message.as_ref()));
        }
    }
}

/// Inspects the embedded Authenticode signature of a PE image held in memory.
///
/// Never panics: third-party parser code runs inside `catch_unwind` and every failure is
/// reported through [`SigInfo::parse_error`]. Work is bounded by [`MAX_INSPECT_SIZE`] (hashing is
/// linear in the input, at most once per digest algorithm).
///
/// A `digest_match` of `Some(true)` only says that the file was not modified after it was signed
/// *by whoever signed it*; it is not a trust decision (see [`crate::to_signals`]).
#[must_use]
pub fn inspect_embedded(data: &[u8]) -> SigInfo {
    if data.len() > MAX_INSPECT_SIZE {
        return SigInfo::error(false, "input larger than the inspection limit");
    }
    match catch_unwind(|| inspect_kind(data)) {
        Ok(info) => info,
        Err(_) => SigInfo::error(false, "internal error: PE parser panicked"),
    }
}

fn inspect_kind(data: &[u8]) -> SigInfo {
    match FileKind::parse(data) {
        Ok(FileKind::Pe32) => inspect_pe::<ImageNtHeaders32>(data),
        Ok(FileKind::Pe64) => inspect_pe::<ImageNtHeaders64>(data),
        Ok(_) | Err(_) => SigInfo::error(false, "not a PE image"),
    }
}

fn inspect_pe<Pe: ImageNtHeaders>(data: &[u8]) -> SigInfo {
    let pe = match PeFile::<Pe>::parse(data) {
        Ok(pe) => pe,
        Err(e) => return SigInfo::error(false, format!("malformed PE: {e}")),
    };
    let present = pe
        .data_directory(IMAGE_DIRECTORY_ENTRY_SECURITY)
        .is_some_and(|dir| dir.size.get(LittleEndian) != 0);
    if !present {
        return SigInfo::default();
    }
    // Second panic boundary so that `present` survives a panic in the signature parsers.
    match catch_unwind(AssertUnwindSafe(|| inspect_table(&pe))) {
        Ok(info) => info,
        Err(_) => SigInfo::error(true, "internal error: signature parser panicked"),
    }
}

/// Walks the certificate table of a PE that has one.
fn inspect_table(pe: &dyn PeTrait) -> SigInfo {
    let mut info = SigInfo {
        present: true,
        ..SigInfo::default()
    };
    let table = match AttributeCertificateIterator::new(pe) {
        Ok(Some(table)) => table,
        Ok(None) => {
            info.set_error("certificate table not found");
            return info;
        }
        Err(e) => {
            info.set_error(format!("malformed certificate table: {e}"));
            return info;
        }
    };

    let mut digests = DigestCache::default();
    let mut any_mismatch = false;
    let mut matches = 0_usize;
    let mut signatures = 0_usize;

    for entry in table.take(MAX_TABLE_ENTRIES) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                info.set_error(format!("malformed certificate table: {e}"));
                break;
            }
        };
        if entry.certificate_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
            // X.509 / TS stack entries are not Authenticode signatures; Windows ignores them too.
            continue;
        }
        let signature = match entry.get_authenticode_signature() {
            Ok(signature) => signature,
            Err(e) => {
                info.set_error(format!("malformed signature: {e}"));
                continue;
            }
        };
        signatures = signatures.saturating_add(1);

        let alg = DigestAlg::from_oid(&signature.digest_algorithm().oid.to_string());
        if info.digest_alg.is_none() {
            info.digest_alg = Some(alg.name());
        }
        let own_match = match digests.compute(pe, &alg) {
            DigestOutcome::Value(computed) => {
                if computed == signature.digest() {
                    matches = matches.saturating_add(1);
                    Some(true)
                } else {
                    any_mismatch = true;
                    Some(false)
                }
            }
            DigestOutcome::Unsupported => None,
            DigestOutcome::Failed => {
                info.set_error("cannot compute the Authenticode digest: PE offsets are invalid");
                None
            }
        };
        let mut meta = signer_meta(entry.data, &signature);
        meta.digest_match = own_match;
        info.signers.push(meta);
    }

    if signatures == 0 {
        info.set_error("certificate table contains no Authenticode signature");
    }
    info.digest_match = if any_mismatch {
        Some(false)
    } else if matches > 0 {
        Some(true)
    } else {
        None
    };
    info
}

/// Digest algorithms Windows accepts for Authenticode (MD5 is deliberately not computed).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DigestAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Other(String),
}

impl DigestAlg {
    fn from_oid(oid: &str) -> Self {
        match oid {
            "1.3.14.3.2.26" => Self::Sha1,
            "2.16.840.1.101.3.4.2.1" => Self::Sha256,
            "2.16.840.1.101.3.4.2.2" => Self::Sha384,
            "2.16.840.1.101.3.4.2.3" => Self::Sha512,
            other => Self::Other(sanitize(other)),
        }
    }

    fn name(&self) -> String {
        match self {
            Self::Sha1 => "sha1".into(),
            Self::Sha256 => "sha256".into(),
            Self::Sha384 => "sha384".into(),
            Self::Sha512 => "sha512".into(),
            Self::Other(oid) => oid.clone(),
        }
    }
}

enum DigestOutcome<'a> {
    Value(&'a [u8]),
    Unsupported,
    Failed,
}

/// Computes the Authenticode digest at most once per algorithm (several signatures may share it).
#[derive(Default)]
struct DigestCache {
    computed: Vec<(DigestAlg, Option<Vec<u8>>)>,
}

impl DigestCache {
    fn compute(&mut self, pe: &dyn PeTrait, alg: &DigestAlg) -> DigestOutcome<'_> {
        if matches!(alg, DigestAlg::Other(_)) {
            return DigestOutcome::Unsupported;
        }
        let index = match self.computed.iter().position(|(a, _)| a == alg) {
            Some(index) => index,
            None => {
                let value = match alg {
                    DigestAlg::Sha1 => hash_with::<sha1::Sha1>(pe),
                    DigestAlg::Sha256 => hash_with::<sha2::Sha256>(pe),
                    DigestAlg::Sha384 => hash_with::<sha2::Sha384>(pe),
                    DigestAlg::Sha512 => hash_with::<sha2::Sha512>(pe),
                    DigestAlg::Other(_) => None,
                };
                self.computed.push((alg.clone(), value));
                self.computed.len().saturating_sub(1)
            }
        };
        match self.computed.get(index) {
            Some((_, Some(value))) => DigestOutcome::Value(value),
            _ => DigestOutcome::Failed,
        }
    }
}

fn hash_with<D: Digest + sha2::digest::Update>(pe: &dyn PeTrait) -> Option<Vec<u8>> {
    let mut hasher = D::new();
    authenticode_digest(pe, &mut hasher).ok()?;
    Some(hasher.finalize().to_vec())
}

/// Reads who the signature claims to be signed by.
///
/// `raw` is the DER blob `signature` was parsed from. The certificates are listed by decoding the
/// `SignedData` again instead of calling `AuthenticodeSignature::certificates`, which panics when
/// the signature carries no certificates or a non-X.509 certificate choice.
fn signer_meta(raw: &[u8], signature: &AuthenticodeSignature) -> SignerMeta {
    let (issuer, serial) = match &signature.signer_info().sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => (&id.issuer, &id.serial_number),
        SignerIdentifier::SubjectKeyIdentifier(_) => {
            // Not valid for Authenticode; there is no name to report.
            return SignerMeta {
                subject: String::new(),
                issuer: String::new(),
                serial_hex: String::new(),
                cert_sha256: None,
                digest_match: None,
            };
        }
    };
    let subject = signed_data(raw)
        .and_then(|sd| {
            let certificates = sd.certificates?;
            certificates
                .0
                .iter()
                .take(MAX_CERTIFICATES)
                .find_map(|choice| match choice {
                    CertificateChoices::Certificate(cert)
                        if cert.tbs_certificate.issuer == *issuer
                            && cert.tbs_certificate.serial_number == *serial =>
                    {
                        Some(sanitize(&cert.tbs_certificate.subject.to_string()))
                    }
                    _ => None,
                })
        })
        .unwrap_or_default();
    // The thumbprint is computed over the certificate's bytes exactly as they appear in the
    // blob (sliced by their DER headers), never over a re-encoding.
    let cert_sha256 = certificate_slices(raw).and_then(|slices| {
        slices.into_iter().find_map(|bytes| {
            let cert = Certificate::from_der(bytes).ok()?;
            (cert.tbs_certificate.issuer == *issuer
                && cert.tbs_certificate.serial_number == *serial)
                .then(|| hex_all(&sha2::Sha256::digest(bytes)))
        })
    });
    SignerMeta {
        subject,
        issuer: sanitize(&issuer.to_string()),
        serial_hex: hex(serial.as_bytes()),
        cert_sha256,
        digest_match: None,
    }
}

fn signed_data(raw: &[u8]) -> Option<SignedData> {
    // A reader instead of `from_der`: the blob may be followed by padding.
    let mut reader = SliceReader::new(raw).ok()?;
    let content_info = ContentInfo::decode(&mut reader).ok()?;
    content_info.content.decode_as::<SignedData>().ok()
}

/// One DER element: its tag, its content and the whole element (header + content).
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
}

/// Reads one DER element (single-byte tag, definite length of at most four length bytes) from
/// the start of `input`; returns it and the bytes after it. `None` for anything else (BER
/// indefinite lengths, truncation): such certificates get no thumbprint.
fn read_tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1F == 0x1F {
        return None; // multi-byte tag numbers never occur on this path
    }
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, after) = rest.split_at_checked(count)?;
        rest = after;
        bytes.iter().try_fold(0usize, |acc, &b| {
            acc.checked_mul(256)?.checked_add(usize::from(b))
        })?
    };
    let (content, after) = rest.split_at_checked(len)?;
    let header = input.len().checked_sub(rest.len())?;
    let whole = input.get(..header.checked_add(len)?)?;
    Some((
        Tlv {
            tag,
            content,
            whole,
        },
        after,
    ))
}

/// The raw DER bytes of the certificates in a PKCS#7 `ContentInfo` wrapping `SignedData`
/// (at most [`MAX_CERTIFICATES`], each at most [`MAX_CERTIFICATE_BYTES`] and tagged as a plain
/// `Certificate`). `None` when the structure cannot be walked.
fn certificate_slices(raw: &[u8]) -> Option<Vec<&[u8]>> {
    const SEQUENCE: u8 = 0x30;
    const SET: u8 = 0x31;
    const OID: u8 = 0x06;
    const INTEGER: u8 = 0x02;
    const CONTEXT_0: u8 = 0xA0;
    fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (tlv, rest) = read_tlv(input)?;
        (tlv.tag == tag).then_some((tlv.content, rest))
    }
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let (content_info, _) = expect(raw, SEQUENCE)?;
    let (_, rest) = expect(content_info, OID)?;
    let (explicit, _) = expect(rest, CONTEXT_0)?;
    // SignedData ::= SEQUENCE { version, digestAlgorithms SET, encapContentInfo SEQUENCE,
    //                           certificates [0] IMPLICIT CertificateSet OPTIONAL, … }
    let (signed, _) = expect(explicit, SEQUENCE)?;
    let (_, rest) = expect(signed, INTEGER)?;
    let (_, rest) = expect(rest, SET)?;
    let (_, rest) = expect(rest, SEQUENCE)?;
    let (mut set, _) = expect(rest, CONTEXT_0)?;
    let mut out = Vec::new();
    while !set.is_empty() && out.len() < MAX_CERTIFICATES {
        let (tlv, rest) = read_tlv(set)?;
        set = rest;
        // Other `CertificateChoices` (attribute and "other" certificates) are tagged [1]..[3].
        if tlv.tag == SEQUENCE && tlv.whole.len() <= MAX_CERTIFICATE_BYTES {
            out.push(tlv.whole);
        }
    }
    Some(out)
}

/// Lower-case hex of all of `bytes` (digests; [`hex`] bounds serial numbers instead).
pub(crate) fn hex_all(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in bytes.iter().take(MAX_SERIAL_BYTES) {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Makes an attacker-controlled string safe for logs and reports: control characters and Unicode
/// bidirectional/format controls are replaced, and the length is bounded.
pub(crate) fn sanitize(text: &str) -> String {
    text.chars()
        .take(MAX_TEXT_CHARS)
        .map(|c| {
            let bidi_or_format = matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            );
            if c.is_control() || bidi_or_format {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
// Test code: plain arithmetic and casts on small constants keep the builders readable.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use av_testkit::authenticode::{self as testpe, Bits};

    #[test]
    fn unsigned_minimal_pe_has_no_signature() {
        for bits in [Bits::Pe32, Bits::Pe64] {
            let pe = testpe::minimal_pe(bits);
            assert_eq!(inspect_embedded(&pe), SigInfo::default(), "{bits:?}");
        }
    }

    #[test]
    fn non_pe_input_is_an_error_not_a_signature() {
        for data in [
            &b""[..],
            b"MZ",
            b"hello world",
            &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0],
        ] {
            let info = inspect_embedded(data);
            assert!(!info.present);
            assert!(info.parse_error.is_some());
            assert_eq!(info.digest_match, None);
        }
    }

    #[test]
    fn garbage_certificate_table_is_reported() {
        for bits in [Bits::Pe32, Bits::Pe64] {
            // A well-formed WIN_CERTIFICATE header around garbage DER.
            let mut entry = Vec::new();
            entry.extend_from_slice(&24_u32.to_le_bytes());
            entry.extend_from_slice(&0x0200_u16.to_le_bytes());
            entry.extend_from_slice(&2_u16.to_le_bytes());
            entry.extend_from_slice(&[0xAA; 16]);
            let info = inspect_embedded(&testpe::with_certificate_table(bits, &entry));
            assert!(info.present);
            assert!(
                info.parse_error
                    .as_deref()
                    .is_some_and(|e| e.contains("malformed signature")),
                "{info:?}"
            );
            assert_eq!(info.digest_match, None);
            assert!(info.signers.is_empty());

            // Pure garbage: the entry sizes do not add up.
            let info = inspect_embedded(&testpe::with_certificate_table(bits, &[0xFF; 40]));
            assert!(info.present);
            assert!(
                info.parse_error
                    .as_deref()
                    .is_some_and(|e| e.contains("malformed certificate table")),
                "{info:?}"
            );
        }
    }

    #[test]
    fn certificate_table_outside_the_file_is_reported() {
        let mut pe = testpe::with_certificate_table(Bits::Pe64, &[0; 16]);
        let dir = testpe::security_dir_offset(Bits::Pe64);
        pe[dir..dir + 4].copy_from_slice(&0xFFFF_FF00_u32.to_le_bytes());
        let info = inspect_embedded(&pe);
        assert!(info.present);
        assert!(info.parse_error.is_some());
    }

    #[test]
    fn non_authenticode_entries_only() {
        // One X.509-typed entry (type 1): present, but no Authenticode signature.
        let mut entry = Vec::new();
        entry.extend_from_slice(&16_u32.to_le_bytes());
        entry.extend_from_slice(&0x0200_u16.to_le_bytes());
        entry.extend_from_slice(&1_u16.to_le_bytes());
        entry.extend_from_slice(&[0; 8]);
        let info = inspect_embedded(&testpe::with_certificate_table(Bits::Pe32, &entry));
        assert!(info.present);
        assert!(
            info.parse_error
                .as_deref()
                .is_some_and(|e| e.contains("no Authenticode signature"))
        );
    }

    #[test]
    fn synthetic_signature_digest_matches_and_metadata_is_read() {
        for bits in [Bits::Pe32, Bits::Pe64] {
            for alg in [testpe::Alg::Sha1, testpe::Alg::Sha256] {
                let pe = testpe::signed_pe(bits, alg, true);
                let info = inspect_embedded(&pe);
                assert_eq!(info.parse_error, None, "{bits:?}");
                assert!(info.present);
                assert_eq!(info.digest_match, Some(true));
                assert_eq!(info.digest_alg.as_deref(), Some(alg.name()));
                // D-64: the new `cert_sha256` / per-signature `digest_match` fields are checked
                // exactly as well (thumbprint of the builder's certificate DER).
                let spec = testpe::SignerSpec {
                    alg,
                    ..testpe::SignerSpec::default()
                };
                assert_eq!(
                    info.signers,
                    [SignerMeta {
                        subject: "CN=av-sig test signer".into(),
                        issuer: "CN=av-sig test CA".into(),
                        serial_hex: "0102030405".into(),
                        cert_sha256: Some(spec.thumbprint_hex()),
                        digest_match: Some(true),
                    }]
                );
            }
        }
    }

    /// D-64: the thumbprint is the SHA-256 of the signer certificate's own DER bytes; signers
    /// that share subject, issuer and serial but not the key have different thumbprints; each
    /// signature carries its own digest result.
    #[test]
    fn thumbprints_and_per_signature_digests() {
        let a = testpe::SignerSpec::default();
        let b = testpe::SignerSpec {
            public_key: vec![0x24; 16],
            ..testpe::SignerSpec::default()
        };
        let copied = testpe::SignerSpec {
            subject: "CN=copied".into(),
            serial: vec![9],
            wrong_digest: true,
            ..testpe::SignerSpec::default()
        };
        let (pe, thumbprints) =
            testpe::pe_authenticode_multi(Bits::Pe64, &[a.clone(), b.clone(), copied.clone()]);
        let info = inspect_embedded(&pe);
        assert_eq!(info.parse_error, None);
        assert_eq!(info.digest_match, Some(false), "one signature mismatches");
        let got: Vec<_> = info
            .signers
            .iter()
            .map(|s| (s.cert_sha256.clone(), s.digest_match))
            .collect();
        assert_eq!(
            got,
            [
                (Some(hex_all(&thumbprints[0])), Some(true)),
                (Some(hex_all(&thumbprints[1])), Some(true)),
                (Some(hex_all(&thumbprints[2])), Some(false)),
            ]
        );
        assert_ne!(thumbprints[0], thumbprints[1]);
        assert_eq!(info.signers[0].subject, info.signers[1].subject);
        assert_eq!(info.signers[0].serial_hex, info.signers[1].serial_hex);
        assert_eq!(a.thumbprint(), thumbprints[0]);
    }

    #[test]
    fn certificate_slices_reject_malformed_structures() {
        assert!(certificate_slices(&[]).is_none());
        assert!(
            certificate_slices(&[0x30, 0x80, 0, 0]).is_none(),
            "indefinite"
        );
        assert!(certificate_slices(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_none());
        assert!(certificate_slices(&[0x30, 0x05, 1]).is_none(), "truncated");
        assert!(read_tlv(&[0x1F, 0x01, 0x00]).is_none(), "multi-byte tag");
        let (tlv, rest) = read_tlv(&[0x04, 0x01, 0xAA, 0xBB]).unwrap();
        assert_eq!(
            (tlv.tag, tlv.content, tlv.whole, rest),
            (4, &[0xAA][..], &[4, 1, 0xAA][..], &[0xBB][..])
        );
        let (tlv, _) = read_tlv(&[0x04, 0x81, 0x01, 0xCC]).unwrap();
        assert_eq!(tlv.whole, &[0x04, 0x81, 0x01, 0xCC]);
    }

    #[test]
    fn modified_signed_pe_is_a_digest_mismatch() {
        for bits in [Bits::Pe32, Bits::Pe64] {
            let mut pe = testpe::signed_pe(bits, testpe::Alg::Sha256, true);
            // Inside the section data.
            pe[testpe::SECTION_OFFSET + 7] ^= 0x01;
            let info = inspect_embedded(&pe);
            assert!(info.present);
            assert_eq!(info.digest_match, Some(false));
            assert_eq!(info.parse_error, None);
            assert_eq!(info.signers.len(), 1);
        }
    }

    #[test]
    fn signature_without_certificates_does_not_panic() {
        // `AuthenticodeSignature::certificates` would panic here; we must not call it.
        let pe = testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, false);
        let info = inspect_embedded(&pe);
        assert_eq!(info.digest_match, Some(true));
        assert_eq!(info.signers.len(), 1);
        assert_eq!(info.signers[0].subject, "");
        assert_eq!(info.signers[0].issuer, "CN=av-sig test CA");
        assert_eq!(
            info.signers[0].cert_sha256, None,
            "no certificate, no thumbprint"
        );
    }

    #[test]
    fn truncation_never_panics() {
        for bits in [Bits::Pe32, Bits::Pe64] {
            let pe = testpe::signed_pe(bits, testpe::Alg::Sha256, true);
            for len in 0..pe.len() {
                let info = inspect_embedded(&pe[..len]);
                assert_ne!(info.digest_match, Some(true), "truncated at {len}");
            }
        }
    }

    #[test]
    fn bit_flips_never_panic() {
        for bits in [Bits::Pe32, Bits::Pe64] {
            let original = testpe::signed_pe(bits, testpe::Alg::Sha256, true);
            let mut pe = original.clone();
            // Every byte of the headers and of the signature, one bit pattern per byte.
            let interesting = (0..0x200).chain(testpe::SECTION_OFFSET + 0x200..original.len());
            for (round, i) in interesting.enumerate() {
                pe[i] ^= 1 << (round % 8);
                let info = inspect_embedded(&pe);
                if info.digest_match == Some(true) {
                    assert!(info.present);
                }
                pe[i] = original[i];
            }
            for i in (0..original.len()).step_by(7) {
                pe[i] = 0xFF;
                let _ = inspect_embedded(&pe);
                pe[i] = original[i];
            }
        }
    }

    #[test]
    fn oversized_input_is_rejected_without_reading_it() {
        // A zero-filled allocation is not touched by the size check (no real memory use).
        let big = vec![0_u8; MAX_INSPECT_SIZE + 1];
        let info = inspect_embedded(&big);
        assert!(!info.present);
        assert!(info.parse_error.is_some());
    }

    #[test]
    fn sanitize_replaces_controls_and_bounds_length() {
        assert_eq!(sanitize("a\nb\u{202e}c\x1b"), "a\u{FFFD}b\u{FFFD}c\u{FFFD}");
        assert_eq!(
            sanitize(&"x".repeat(10_000)).chars().count(),
            MAX_TEXT_CHARS
        );
        assert_eq!(hex(&[0x00, 0xAB, 0x10]), "00ab10");
    }

    /// Writes the synthetic fixtures as fuzz seeds when `AV_SIG_WRITE_SEEDS` names a directory
    /// (used to seed `fuzz/corpus/sig_inspect`; the corpus itself is git-ignored).
    #[test]
    fn write_fuzz_seeds_on_request() {
        let Some(dir) = std::env::var_os("AV_SIG_WRITE_SEEDS") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seeds = [
            ("pe32_unsigned", testpe::minimal_pe(Bits::Pe32)),
            ("pe64_unsigned", testpe::minimal_pe(Bits::Pe64)),
            (
                "pe32_sha1",
                testpe::signed_pe(Bits::Pe32, testpe::Alg::Sha1, true),
            ),
            (
                "pe64_sha256",
                testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, true),
            ),
            (
                "pe64_nocert",
                testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, false),
            ),
            (
                "pe32_three_signers",
                testpe::pe_authenticode_multi(
                    Bits::Pe32,
                    &[
                        testpe::SignerSpec::default(),
                        testpe::SignerSpec {
                            alg: testpe::Alg::Sha1,
                            public_key: vec![0x24; 16],
                            ..testpe::SignerSpec::default()
                        },
                        testpe::SignerSpec {
                            wrong_digest: true,
                            serial: vec![7],
                            ..testpe::SignerSpec::default()
                        },
                    ],
                )
                .0,
            ),
        ];
        for (name, data) in seeds {
            std::fs::write(dir.join(name), data).unwrap();
        }
    }
}
