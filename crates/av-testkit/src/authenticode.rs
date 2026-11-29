// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Test-only builders: a minimal PE32/PE32+ image and a **synthetic** Authenticode signature
//! (moved here from `av-sig` so that engine and CLI tests can use it too, D-64).
//!
//! The "signature" is structurally valid CMS with the right Authenticode digest, but its
//! certificate and signature value are meaningless bytes: it exercises the pure parser and would
//! be rejected by any real verifier. Nothing here is executable code or a real sample. The
//! certificate's subject, issuer, serial number and public-key bytes are chosen by the caller
//! ([`SignerSpec`]), so tests can build signers that differ only in their key (and therefore in
//! their SHA-256 thumbprint).
//!
//! This module deliberately does not depend on `av-sig` (which dev-depends on this crate).

use std::str::FromStr;

use authenticode::{
    DigestInfo, SPC_INDIRECT_DATA_OBJID, SpcAttributeTypeAndOptionalValue, SpcIndirectDataContent,
    authenticode_digest,
};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, OctetString, SetOfVec, UtcTime};
use der::{Any, Encode};
use object::read::pe::{PeFile32, PeFile64};
use sha2::Digest;
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

/// File offset of the only section's raw data (and its size).
pub const SECTION_OFFSET: usize = 0x200;
const SECTION_SIZE: usize = 0x200;
const PE_OFFSET: usize = 0x40;
const OPTIONAL_HEADER_OFFSET: usize = PE_OFFSET + 4 + 20;

/// PE flavour of the images built here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bits {
    /// PE32 (i386).
    Pe32,
    /// PE32+ (AMD64).
    Pe64,
}

/// Authenticode digest algorithm of a synthetic signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
}

impl Alg {
    /// The name `av_sig::SigInfo::digest_alg` reports for it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha1 => ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
            Self::Sha256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
        }
    }
}

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Offset of the security (certificate table) data directory entry in the file.
#[must_use]
pub fn security_dir_offset(bits: Bits) -> usize {
    let dirs = match bits {
        Bits::Pe32 => 96,
        Bits::Pe64 => 112,
    };
    OPTIONAL_HEADER_OFFSET + dirs + 4 * 8
}

/// A minimal, unsigned PE with one `.text` section filled with a byte pattern (never executed).
#[must_use]
pub fn minimal_pe(bits: Bits) -> Vec<u8> {
    let mut pe = vec![0_u8; SECTION_OFFSET + SECTION_SIZE];
    // DOS header.
    pe[0..2].copy_from_slice(b"MZ");
    put32(&mut pe, 0x3c, PE_OFFSET as u32);
    // NT signature + COFF file header.
    pe[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
    let coff = PE_OFFSET + 4;
    let (machine, opt_size, characteristics, magic) = match bits {
        Bits::Pe32 => (0x014c_u16, 224_u16, 0x0102_u16, 0x010b_u16),
        Bits::Pe64 => (0x8664, 240, 0x0022, 0x020b),
    };
    put16(&mut pe, coff, machine);
    put16(&mut pe, coff + 2, 1); // NumberOfSections
    put16(&mut pe, coff + 16, opt_size);
    put16(&mut pe, coff + 18, characteristics);
    // Optional header (fields shared by PE32 and PE32+ sit at the same offsets up to CheckSum).
    let opt = OPTIONAL_HEADER_OFFSET;
    put16(&mut pe, opt, magic);
    put32(&mut pe, opt + 4, SECTION_SIZE as u32); // SizeOfCode
    put32(&mut pe, opt + 16, 0x1000); // AddressOfEntryPoint
    put32(&mut pe, opt + 20, 0x1000); // BaseOfCode
    match bits {
        Bits::Pe32 => put32(&mut pe, opt + 28, 0x0040_0000),
        Bits::Pe64 => pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes()),
    }
    put32(&mut pe, opt + 32, 0x1000); // SectionAlignment
    put32(&mut pe, opt + 36, 0x200); // FileAlignment
    put16(&mut pe, opt + 40, 6); // MajorOperatingSystemVersion
    put16(&mut pe, opt + 48, 6); // MajorSubsystemVersion
    put32(&mut pe, opt + 56, 0x2000); // SizeOfImage
    put32(&mut pe, opt + 60, SECTION_OFFSET as u32); // SizeOfHeaders
    put16(&mut pe, opt + 68, 3); // Subsystem: console
    let number_of_rva_and_sizes = match bits {
        Bits::Pe32 => opt + 92,
        Bits::Pe64 => opt + 108,
    };
    put32(&mut pe, number_of_rva_and_sizes, 16);
    // Section header.
    let section = opt + usize::from(opt_size);
    pe[section..section + 5].copy_from_slice(b".text");
    put32(&mut pe, section + 8, SECTION_SIZE as u32); // VirtualSize
    put32(&mut pe, section + 12, 0x1000); // VirtualAddress
    put32(&mut pe, section + 16, SECTION_SIZE as u32); // SizeOfRawData
    put32(&mut pe, section + 20, SECTION_OFFSET as u32); // PointerToRawData
    put32(&mut pe, section + 36, 0x6000_0020); // code | execute | read
    for (i, b) in pe[SECTION_OFFSET..].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    pe
}

/// A minimal PE whose certificate table is `table` (appended, padded to 8 bytes).
#[must_use]
pub fn with_certificate_table(bits: Bits, table: &[u8]) -> Vec<u8> {
    append_certificate_table(bits, minimal_pe(bits), table)
}

/// `image` (laid out like [`minimal_pe`]) with `table` appended as its certificate table.
fn append_certificate_table(bits: Bits, mut pe: Vec<u8>, table: &[u8]) -> Vec<u8> {
    let start = pe.len();
    pe.extend_from_slice(table);
    while !pe.len().is_multiple_of(8) {
        pe.push(0);
    }
    let size = pe.len() - start;
    let dir = security_dir_offset(bits);
    put32(&mut pe, dir, start as u32);
    put32(&mut pe, dir + 4, size as u32);
    pe
}

fn file_digest(bits: Bits, alg: Alg, pe: &[u8]) -> Vec<u8> {
    fn run<D: Digest + sha2::digest::Update>(bits: Bits, pe: &[u8]) -> Vec<u8> {
        let mut hasher = D::new();
        match bits {
            Bits::Pe32 => authenticode_digest(&PeFile32::parse(pe).unwrap(), &mut hasher),
            Bits::Pe64 => authenticode_digest(&PeFile64::parse(pe).unwrap(), &mut hasher),
        }
        .unwrap();
        hasher.finalize().to_vec()
    }
    match alg {
        Alg::Sha1 => run::<sha1::Sha1>(bits, pe),
        Alg::Sha256 => run::<sha2::Sha256>(bits, pe),
    }
}

/// Who a synthetic signature claims to be signed by, and how it is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSpec {
    /// Digest algorithm of the signature.
    pub alg: Alg,
    /// Subject of the signer certificate (RFC 4514 string).
    pub subject: String,
    /// Issuer of the signer certificate (RFC 4514 string).
    pub issuer: String,
    /// Serial number of the signer certificate (big-endian bytes, first byte below 0x80).
    pub serial: Vec<u8>,
    /// "Public key" bytes of the certificate: meaningless, but part of the certificate DER, so
    /// two specs that differ only here have different thumbprints.
    pub public_key: Vec<u8>,
    /// Include the signer certificate in the `SignedData` (otherwise there is no certificate
    /// set at all).
    pub include_certificate: bool,
    /// Store a wrong Authenticode digest (one bit flipped), as a signature copied from another
    /// file would carry.
    pub wrong_digest: bool,
    /// Give the signer certificate this SubjectKeyIdentifier extension and name the signer by
    /// it (`SignerIdentifier::SubjectKeyIdentifier`) instead of by issuer and serial number.
    pub subject_key_id: Option<Vec<u8>>,
    /// Further certificates (built from these specs; only their certificate fields are used)
    /// in the signature's certificate set, next to the signer certificate. The set is a DER
    /// `SET OF`, so the certificates are stored sorted by their encoding, not in this order.
    pub decoys: Vec<SignerSpec>,
}

impl Default for SignerSpec {
    /// The signer `av-sig`'s own tests always used: `CN=av-sig test signer`, issued by
    /// `CN=av-sig test CA`, serial `0102030405`, SHA-256.
    fn default() -> Self {
        Self {
            alg: Alg::Sha256,
            subject: "CN=av-sig test signer".to_owned(),
            issuer: "CN=av-sig test CA".to_owned(),
            serial: vec![1, 2, 3, 4, 5],
            public_key: vec![0x42; 16],
            include_certificate: true,
            wrong_digest: false,
            subject_key_id: None,
            decoys: Vec::new(),
        }
    }
}

impl SignerSpec {
    /// The DER encoding of the spec's signer certificate.
    #[must_use]
    pub fn certificate_der(&self) -> Vec<u8> {
        self.certificate().to_der().expect("certificate DER")
    }

    /// SHA-256 of [`SignerSpec::certificate_der`]: the thumbprint signer lists match on.
    #[must_use]
    pub fn thumbprint(&self) -> [u8; 32] {
        sha2::Sha256::digest(self.certificate_der()).into()
    }

    /// [`SignerSpec::thumbprint`] as lower-case hex.
    #[must_use]
    pub fn thumbprint_hex(&self) -> String {
        self.thumbprint()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn certificate(&self) -> Certificate {
        let rsa = rsa();
        let time = Time::UtcTime(
            UtcTime::from_unix_duration(core::time::Duration::from_secs(1_700_000_000)).unwrap(),
        );
        Certificate {
            tbs_certificate: TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&self.serial).unwrap(),
                signature: rsa.clone(),
                issuer: Name::from_str(&self.issuer).unwrap(),
                validity: Validity {
                    not_before: time,
                    not_after: time,
                },
                subject: Name::from_str(&self.subject).unwrap(),
                subject_public_key_info: SubjectPublicKeyInfoOwned {
                    algorithm: rsa.clone(),
                    subject_public_key: BitString::from_bytes(&self.public_key).unwrap(),
                },
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: self.subject_key_id.as_ref().map(|ski| {
                    vec![Extension {
                        extn_id: ObjectIdentifier::new_unwrap("2.5.29.14"),
                        critical: false,
                        extn_value: OctetString::new(
                            SubjectKeyIdentifier(OctetString::new(ski.clone()).unwrap())
                                .to_der()
                                .unwrap(),
                        )
                        .unwrap(),
                    }]
                }),
            },
            signature_algorithm: rsa,
            signature: BitString::from_bytes(&[0x43; 16]).unwrap(),
        }
    }
}

/// A minimal PE carrying a synthetic Authenticode signature whose digest matches the image
/// (signer: [`SignerSpec::default`]). With `include_certificate == false` the `SignedData` has
/// no certificate set at all.
#[must_use]
pub fn signed_pe(bits: Bits, alg: Alg, include_certificate: bool) -> Vec<u8> {
    let spec = SignerSpec {
        alg,
        include_certificate,
        ..SignerSpec::default()
    };
    pe_authenticode(bits, &spec).0
}

/// A minimal PE ([`minimal_pe`]) signed with one synthetic signature described by `spec`.
/// Returns the image and the SHA-256 thumbprint of the signer certificate (computed also when
/// the certificate is not included).
#[must_use]
pub fn pe_authenticode(bits: Bits, spec: &SignerSpec) -> (Vec<u8>, [u8; 32]) {
    let (pe, thumbprints) = pe_authenticode_multi(bits, std::slice::from_ref(spec));
    (pe, thumbprints[0])
}

/// A minimal PE whose certificate table holds one synthetic signature per spec (one
/// `WIN_CERTIFICATE` entry each, in order). Returns the image and the thumbprints.
#[must_use]
pub fn pe_authenticode_multi(bits: Bits, specs: &[SignerSpec]) -> (Vec<u8>, Vec<[u8; 32]>) {
    sign_image(bits, &minimal_pe(bits), specs)
}

/// A low-entropy variant of [`minimal_pe`]: the same headers, with the `.text` section filled
/// with a four-byte pattern instead of the high-entropy counter (so the image carries no
/// packed-code heuristics). For tests that need a signed image without any harmful signal.
#[must_use]
pub fn minimal_pe_low_entropy(bits: Bits) -> Vec<u8> {
    let mut pe = minimal_pe(bits);
    for (i, b) in pe[SECTION_OFFSET..].iter_mut().enumerate() {
        *b = [0x90, 0x90, 0xCC, 0xC3][i % 4];
    }
    pe
}

/// Like [`pe_authenticode_multi`], but signs `unsigned`, an image laid out like [`minimal_pe`]
/// (same headers and section table, e.g. [`minimal_pe_low_entropy`]).
#[must_use]
pub fn sign_image(bits: Bits, unsigned: &[u8], specs: &[SignerSpec]) -> (Vec<u8>, Vec<[u8; 32]>) {
    // The Authenticode digest excludes the certificate table and its directory entry, so the
    // digest of the unsigned image is the digest of the signed one.
    let mut table = Vec::new();
    for spec in specs {
        let mut digest = file_digest(bits, spec.alg, unsigned);
        if spec.wrong_digest {
            digest[0] ^= 0x01;
        }
        let blob = signature_blob(spec, &digest);
        let mut entry = Vec::new();
        entry.extend_from_slice(&((blob.len() + 8) as u32).to_le_bytes());
        entry.extend_from_slice(&0x0200_u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
        entry.extend_from_slice(&0x0002_u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        entry.extend_from_slice(&blob);
        while !entry.len().is_multiple_of(8) {
            entry.push(0);
        }
        table.extend_from_slice(&entry);
    }
    let thumbprints = specs.iter().map(SignerSpec::thumbprint).collect();
    (
        append_certificate_table(bits, unsigned.to_vec(), &table),
        thumbprints,
    )
}

/// `signed` (an image built by [`sign_image`] / [`pe_authenticode_multi`], its certificate
/// table at the end) with `pad` bytes of `byte` appended **inside the certificate table**: the
/// security directory size and the last `WIN_CERTIFICATE`'s `dwLength` grow by `pad` (a
/// multiple of 8). The Authenticode digest excludes the certificate table, so every signature
/// still binds the padded image (the evasion of audit finding H-1, D-88).
#[must_use]
pub fn pad_certificate_table(bits: Bits, signed: &[u8], pad: usize, byte: u8) -> Vec<u8> {
    assert!(pad.is_multiple_of(8), "the table stays 8-byte aligned");
    let dir = security_dir_offset(bits);
    let start = u32::from_le_bytes(signed[dir..dir + 4].try_into().unwrap()) as usize;
    let size = u32::from_le_bytes(signed[dir + 4..dir + 8].try_into().unwrap()) as usize;
    assert_eq!(start + size, signed.len(), "the table must end the image");
    // Find the last entry.
    let mut at = start;
    let mut last = start;
    while at < start + size {
        last = at;
        let len = u32::from_le_bytes(signed[at..at + 4].try_into().unwrap()) as usize;
        at += len.div_ceil(8) * 8;
    }
    let mut out = signed.to_vec();
    let entry_len = u32::from_le_bytes(out[last..last + 4].try_into().unwrap()) as usize;
    // The entry's own alignment padding becomes part of it, then the new padding.
    let new_len = entry_len.div_ceil(8) * 8 + pad;
    put32(&mut out, last, new_len as u32);
    put32(&mut out, dir + 4, (size + pad) as u32);
    out.resize(signed.len() + pad, byte);
    out
}

fn rsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
        parameters: Some(Any::null()),
    }
}

fn signature_blob(spec: &SignerSpec, digest: &[u8]) -> Vec<u8> {
    let digest_alg = AlgorithmIdentifierOwned {
        oid: spec.alg.oid(),
        parameters: Some(Any::null()),
    };
    let certificate = spec.certificate();
    let issuer = certificate.tbs_certificate.issuer.clone();
    let serial = certificate.tbs_certificate.serial_number.clone();

    let indirect = SpcIndirectDataContent {
        data: SpcAttributeTypeAndOptionalValue {
            // SPC_PE_IMAGE_DATA_OBJID
            value_type: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.15"),
            value: Any::null(),
        },
        message_digest: DigestInfo {
            digest_algorithm: digest_alg.clone(),
            digest: OctetString::new(digest).unwrap(),
        },
    };

    let sid = match &spec.subject_key_id {
        Some(ski) => SignerIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(
            OctetString::new(ski.clone()).unwrap(),
        )),
        None => SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer,
            serial_number: serial,
        }),
    };
    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: digest_alg.clone(),
        signed_attrs: None,
        signature_algorithm: rsa(),
        signature: OctetString::new([0x44_u8; 16]).unwrap(),
        unsigned_attrs: None,
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg]).unwrap(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: SPC_INDIRECT_DATA_OBJID,
            econtent: Some(Any::encode_from(&indirect).unwrap()),
        },
        certificates: (spec.include_certificate || !spec.decoys.is_empty()).then(|| {
            let mut set: Vec<CertificateChoices> = spec
                .decoys
                .iter()
                .map(|decoy| CertificateChoices::Certificate(decoy.certificate()))
                .collect();
            if spec.include_certificate {
                set.push(CertificateChoices::Certificate(certificate));
            }
            CertificateSet(SetOfVec::try_from(set).unwrap())
        }),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![signer_info]).unwrap()),
    };

    ContentInfo {
        content_type: const_oid::db::rfc6268::ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprints_depend_on_the_key_and_the_names() {
        let base = SignerSpec::default();
        let other_key = SignerSpec {
            public_key: vec![0x24; 16],
            ..base.clone()
        };
        assert_ne!(base.thumbprint(), other_key.thumbprint());
        assert_eq!(base.thumbprint(), SignerSpec::default().thumbprint());
        assert_eq!(base.thumbprint_hex().len(), 64);
        let (pe, t) = pe_authenticode(Bits::Pe64, &base);
        assert_eq!(t, base.thumbprint());
        assert!(pe.starts_with(b"MZ"));
        let (_, ts) = pe_authenticode_multi(Bits::Pe32, &[base.clone(), other_key.clone()]);
        assert_eq!(ts, vec![base.thumbprint(), other_key.thumbprint()]);
    }
}
