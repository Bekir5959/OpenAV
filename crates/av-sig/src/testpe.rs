// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Test-only builders: a minimal PE32/PE32+ image and a **synthetic** Authenticode signature.
//!
//! The "signature" is structurally valid CMS with the right Authenticode digest, but its
//! certificate and signature value are meaningless bytes: it exercises the pure parser and would
//! be rejected by any real verifier. Nothing here is executable code or a real sample.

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
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

/// File offset of the only section's raw data (and its size).
pub(crate) const SECTION_OFFSET: usize = 0x200;
const SECTION_SIZE: usize = 0x200;
const PE_OFFSET: usize = 0x40;
const OPTIONAL_HEADER_OFFSET: usize = PE_OFFSET + 4 + 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bits {
    Pe32,
    Pe64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Sha1,
    Sha256,
}

impl Alg {
    pub(crate) fn name(self) -> &'static str {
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
pub(crate) fn security_dir_offset(bits: Bits) -> usize {
    let dirs = match bits {
        Bits::Pe32 => 96,
        Bits::Pe64 => 112,
    };
    OPTIONAL_HEADER_OFFSET + dirs + 4 * 8
}

/// A minimal, unsigned PE with one `.text` section filled with a byte pattern (never executed).
pub(crate) fn minimal_pe(bits: Bits) -> Vec<u8> {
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
pub(crate) fn with_certificate_table(bits: Bits, table: &[u8]) -> Vec<u8> {
    let mut pe = minimal_pe(bits);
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

/// A minimal PE carrying a synthetic Authenticode signature whose digest matches the image.
/// With `include_certificate == false` the `SignedData` has no certificate set at all.
pub(crate) fn signed_pe(bits: Bits, alg: Alg, include_certificate: bool) -> Vec<u8> {
    // The Authenticode digest excludes the certificate table and its directory entry, so the
    // digest of the unsigned image is the digest of the signed one.
    let digest = file_digest(bits, alg, &minimal_pe(bits));
    let blob = signature_blob(alg, &digest, include_certificate);

    let mut entry = Vec::new();
    entry.extend_from_slice(&((blob.len() + 8) as u32).to_le_bytes());
    entry.extend_from_slice(&0x0200_u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
    entry.extend_from_slice(&0x0002_u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
    entry.extend_from_slice(&blob);
    with_certificate_table(bits, &entry)
}

fn signature_blob(alg: Alg, digest: &[u8], include_certificate: bool) -> Vec<u8> {
    let digest_alg = AlgorithmIdentifierOwned {
        oid: alg.oid(),
        parameters: Some(Any::null()),
    };
    let rsa = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
        parameters: Some(Any::null()),
    };
    let issuer = Name::from_str("CN=av-sig test CA").unwrap();
    let serial = SerialNumber::new(&[1, 2, 3, 4, 5]).unwrap();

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

    let time = Time::UtcTime(
        UtcTime::from_unix_duration(core::time::Duration::from_secs(1_700_000_000)).unwrap(),
    );
    let certificate = Certificate {
        tbs_certificate: TbsCertificate {
            version: Version::V3,
            serial_number: serial.clone(),
            signature: rsa.clone(),
            issuer: issuer.clone(),
            validity: Validity {
                not_before: time,
                not_after: time,
            },
            subject: Name::from_str("CN=av-sig test signer").unwrap(),
            subject_public_key_info: SubjectPublicKeyInfoOwned {
                algorithm: rsa.clone(),
                subject_public_key: BitString::from_bytes(&[0x42; 16]).unwrap(),
            },
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        },
        signature_algorithm: rsa.clone(),
        signature: BitString::from_bytes(&[0x43; 16]).unwrap(),
    };

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer,
            serial_number: serial,
        }),
        digest_alg: digest_alg.clone(),
        signed_attrs: None,
        signature_algorithm: rsa,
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
        certificates: include_certificate.then(|| {
            CertificateSet(
                SetOfVec::try_from(vec![CertificateChoices::Certificate(certificate)]).unwrap(),
            )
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
