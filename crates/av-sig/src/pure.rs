// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Pure-Rust inspection of an embedded Authenticode signature (every platform).
//!
//! The input is hostile. Nothing here verifies a certificate chain or a signature value; the
//! result is metadata plus an integrity check (does the digest stored in the signature match the
//! file). Two entry points share one table walk: [`inspect_embedded`] for an image in memory and
//! [`inspect_embedded_reader`] for an image read by offset through a reader (D-88).

use std::borrow::Cow;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};

use authenticode::{
    AttributeCertificate, AttributeCertificateError, AuthenticodeSignature, PeTrait,
    WIN_CERT_TYPE_PKCS_SIGNED_DATA, authenticode_digest,
};
use cms::cert::CertificateChoices;
use cms::cert::x509::Certificate;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, SliceReader};
use object::pe::{IMAGE_DIRECTORY_ENTRY_SECURITY, ImageNtHeaders32, ImageNtHeaders64};
use object::read::pe::{ImageNtHeaders, PeFile};
use object::{FileKind, LittleEndian};
use serde::{Deserialize, Serialize};
use sha2::Digest;

/// Inputs larger than this are not inspected (`parse_error` is set). The caller's own file size
/// limit is normally far lower; this only bounds the hashing work of a single call.
pub const MAX_INSPECT_SIZE: usize = 512 * 1024 * 1024;

/// Inputs of [`inspect_embedded_reader`] larger than this are not inspected. The reader path
/// hashes in chunks and stops whenever its caller says so (a deadline); this bounds a single
/// call's work only as a last resort.
pub const MAX_READER_INSPECT_SIZE: u64 = 16 * 1024 * 1024 * 1024;

/// Bytes at the start of the image [`inspect_embedded_reader`] parses the PE headers from.
pub const READER_HEAD_BYTES: usize = 1024 * 1024;

/// Largest certificate table entry [`inspect_embedded_reader`] reads in full; of a larger one
/// only its first DER element (the signature) is read, and it must not be larger than this.
pub const MAX_READER_ENTRY_BYTES: usize = 1024 * 1024;

/// Most `WIN_CERTIFICATE` headers walked to check that the entry sizes add up to the table size
/// (both entry points). A table with more entries is reported as malformed (D-88).
pub const MAX_TABLE_WALK: usize = 4096;

/// Chunk size of the reader path's digest pass (the caller's stop check runs once per chunk).
const READ_CHUNK: usize = 1024 * 1024;

/// At most this many entries of the certificate table are looked at.
const MAX_TABLE_ENTRIES: usize = 16;
/// At most this many certificates of one signature are searched for the signer certificate.
const MAX_CERTIFICATES: usize = 64;
/// At most this many extensions of one certificate are searched for a SubjectKeyIdentifier.
const MAX_EXTENSIONS: usize = 64;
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
    /// by the signer info is not included in the signature, is not plain DER, is larger than
    /// [`MAX_CERTIFICATE_BYTES`], or when several different certificates match the signer
    /// identifier ([`SignerMeta::ambiguous_cert_sha256`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
    /// Thumbprints of **all** certificates the signer identifier names when that is more than
    /// one (the same issuer and serial number, or the same SubjectKeyIdentifier, on different
    /// certificates — a decoy next to the real signer certificate). The pure path cannot tell
    /// which one signed, so signer lists check every one of them, but none counts as bound
    /// (audit finding L-2, D-92). Empty otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_cert_sha256: Vec<String>,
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
    /// Why [`inspect_embedded_reader`] stopped before it finished (the caller's deadline, a read
    /// error): an operational gap, never evidence about the file. Never set by
    /// [`inspect_embedded`] (D-88).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<String>,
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

    fn set_incomplete(&mut self, message: impl AsRef<str>) {
        if self.incomplete.is_none() {
            self.incomplete = Some(sanitize(message.as_ref()));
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

/// [`inspect_embedded`] for an image that is **not** held in memory: `reader` holds `len`
/// bytes (D-88; the engine's large-file path, where only a bounded part of a file is read).
///
/// The headers are parsed from the first [`READER_HEAD_BYTES`] bytes; every certificate table
/// entry is read by its offset (in full up to [`MAX_READER_ENTRY_BYTES`], a larger one — a
/// signature followed by padding inside its `WIN_CERTIFICATE` — only up to the end of its first
/// DER element, which is the signature); the Authenticode digest is computed in one pass over
/// the hashed ranges for all algorithms at once, in chunks, asking `keep_going` before each
/// chunk. For an image of at most [`READER_HEAD_BYTES`] bytes whose entries are at most
/// [`MAX_READER_ENTRY_BYTES`] the result equals [`inspect_embedded`]'s (fuzz target
/// `sig_inspect`).
///
/// `keep_going` returning `Err(reason)` (a deadline) or a read error stops the inspection: the
/// result then has [`SigInfo::incomplete`] set — an operational gap, never evidence — and no
/// digest result. Never panics. Inputs larger than [`MAX_READER_INSPECT_SIZE`] are not
/// inspected.
pub fn inspect_embedded_reader<R: Read + Seek + ?Sized>(
    reader: &mut R,
    len: u64,
    keep_going: &mut dyn FnMut() -> Result<(), String>,
) -> SigInfo {
    if len > MAX_READER_INSPECT_SIZE {
        return SigInfo::error(false, "input larger than the inspection limit");
    }
    let mut stream = Stream {
        reader,
        len,
        keep_going,
    };
    let head_len = usize::try_from(len.min(READER_HEAD_BYTES as u64)).unwrap_or(0);
    let head = match stream.read(0, head_len) {
        Ok(head) => head.into_owned(),
        Err(e) => {
            let mut info = SigInfo::default();
            info.set_incomplete(format!("the headers could not be read: {e}"));
            return info;
        }
    };
    match catch_unwind(AssertUnwindSafe(|| inspect_stream_kind(&head, &mut stream))) {
        Ok(info) => info,
        Err(_) => SigInfo::error(false, "internal error: PE parser panicked"),
    }
}

fn inspect_kind(data: &[u8]) -> SigInfo {
    match FileKind::parse(data) {
        Ok(FileKind::Pe32) => inspect_pe::<ImageNtHeaders32>(data, &mut Memory(data)),
        Ok(FileKind::Pe64) => inspect_pe::<ImageNtHeaders64>(data, &mut Memory(data)),
        Ok(_) | Err(_) => SigInfo::error(false, "not a PE image"),
    }
}

fn inspect_stream_kind(head: &[u8], stream: &mut dyn Bytes) -> SigInfo {
    match FileKind::parse(head) {
        Ok(FileKind::Pe32) => inspect_pe::<ImageNtHeaders32>(head, stream),
        Ok(FileKind::Pe64) => inspect_pe::<ImageNtHeaders64>(head, stream),
        Ok(_) | Err(_) => SigInfo::error(false, "not a PE image"),
    }
}

/// `headers` holds the image (memory path) or its first bytes (reader path); `bytes` reads the
/// certificate table and computes the digests.
fn inspect_pe<Pe: ImageNtHeaders>(headers: &[u8], bytes: &mut dyn Bytes) -> SigInfo {
    let pe = match PeFile::<Pe>::parse(headers) {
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
    match catch_unwind(AssertUnwindSafe(|| inspect_table(&pe, bytes))) {
        Ok(info) => info,
        Err(_) => SigInfo::error(true, "internal error: signature parser panicked"),
    }
}

/// Why bytes of the image could not be had.
enum ReadFail {
    /// A certificate table entry is larger than the reader path reads
    /// ([`MAX_READER_ENTRY_BYTES`]).
    TooLarge,
    /// An I/O error or a file shorter than announced (operational).
    Stopped(String),
}

impl std::fmt::Display for ReadFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(
                f,
                "signature larger than {MAX_READER_ENTRY_BYTES} bytes (read by offset)"
            ),
            Self::Stopped(why) => f.write_str(why),
        }
    }
}

/// Why a digest is missing.
enum DigestFail {
    /// The PE offsets the digest needs are invalid (malformed input).
    Offsets,
    /// The pass was stopped (deadline, read error): operational.
    Stopped(String),
}

/// Random access to the image under inspection: the whole image in memory, or a reader.
trait Bytes {
    /// Length of the image.
    fn len(&self) -> u64;
    /// Exactly `len` bytes at `offset`.
    fn read(&mut self, offset: u64, len: usize) -> Result<Cow<'_, [u8]>, ReadFail>;
    /// The data of a certificate table entry (`len` bytes at `offset`, both inside the table):
    /// all of it, or (reader path, large entries) its first DER element.
    fn entry_data(&mut self, offset: u64, len: u64) -> Result<Cow<'_, [u8]>, ReadFail>;
    /// The Authenticode digest for each of `algs` (all supported), in order.
    fn digests(&mut self, pe: &dyn PeTrait, algs: &[DigestAlg])
    -> Vec<Result<Vec<u8>, DigestFail>>;
}

/// The whole image in memory; the digest is the `authenticode` crate's.
struct Memory<'a>(&'a [u8]);

impl Bytes for Memory<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read(&mut self, offset: u64, len: usize) -> Result<Cow<'_, [u8]>, ReadFail> {
        usize::try_from(offset)
            .ok()
            .and_then(|start| self.0.get(start..start.checked_add(len)?))
            .map(Cow::Borrowed)
            .ok_or_else(|| ReadFail::Stopped("read outside the image".to_owned()))
    }

    fn entry_data(&mut self, offset: u64, len: u64) -> Result<Cow<'_, [u8]>, ReadFail> {
        let len = usize::try_from(len).map_err(|_| ReadFail::TooLarge)?;
        self.read(offset, len)
    }

    fn digests(
        &mut self,
        pe: &dyn PeTrait,
        algs: &[DigestAlg],
    ) -> Vec<Result<Vec<u8>, DigestFail>> {
        algs.iter()
            .map(|alg| {
                match alg {
                    DigestAlg::Sha1 => hash_with::<sha1::Sha1>(pe),
                    DigestAlg::Sha256 => hash_with::<sha2::Sha256>(pe),
                    DigestAlg::Sha384 => hash_with::<sha2::Sha384>(pe),
                    DigestAlg::Sha512 => hash_with::<sha2::Sha512>(pe),
                    DigestAlg::Other(_) => None,
                }
                .ok_or(DigestFail::Offsets)
            })
            .collect()
    }
}

/// An image behind a reader ([`inspect_embedded_reader`]).
struct Stream<'r, 'k, R: Read + Seek + ?Sized> {
    reader: &'r mut R,
    len: u64,
    keep_going: &'k mut dyn FnMut() -> Result<(), String>,
}

impl<R: Read + Seek + ?Sized> Stream<'_, '_, R> {
    /// Hashes `plan` with every hasher, in chunks, asking `keep_going` before each chunk.
    fn hash_plan(
        &mut self,
        plan: &[Range<u64>],
        hashers: &mut [AnyHasher],
    ) -> Result<(), DigestFail> {
        let mut buf = vec![0u8; READ_CHUNK];
        for range in plan {
            let mut pos = range.start;
            while pos < range.end {
                (self.keep_going)().map_err(DigestFail::Stopped)?;
                let n = usize::try_from(range.end.saturating_sub(pos).min(READ_CHUNK as u64))
                    .unwrap_or(READ_CHUNK);
                let chunk = buf.get_mut(..n).ok_or(DigestFail::Offsets)?;
                self.reader
                    .seek(SeekFrom::Start(pos))
                    .and_then(|_| self.reader.read_exact(chunk))
                    .map_err(|e| DigestFail::Stopped(format!("read error at offset {pos}: {e}")))?;
                for hasher in hashers.iter_mut() {
                    hasher.update(chunk);
                }
                pos = pos.saturating_add(n as u64);
            }
        }
        Ok(())
    }
}

impl<R: Read + Seek + ?Sized> Bytes for Stream<'_, '_, R> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&mut self, offset: u64, len: usize) -> Result<Cow<'_, [u8]>, ReadFail> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.len)
        {
            return Err(ReadFail::Stopped("read outside the image".to_owned()));
        }
        let mut buf = vec![0u8; len];
        self.reader
            .seek(SeekFrom::Start(offset))
            .and_then(|_| self.reader.read_exact(&mut buf))
            .map_err(|e| ReadFail::Stopped(format!("read error at offset {offset}: {e}")))?;
        Ok(Cow::Owned(buf))
    }

    fn entry_data(&mut self, offset: u64, len: u64) -> Result<Cow<'_, [u8]>, ReadFail> {
        if len <= MAX_READER_ENTRY_BYTES as u64 {
            return self.read(offset, usize::try_from(len).unwrap_or(0));
        }
        // A large entry: the signature is its first DER element (padding may follow it inside
        // the entry). Read the element's header, then the element.
        let prefix = self.read(offset, DER_HEADER_MAX)?;
        let element = der_element_len(&prefix).ok_or(ReadFail::TooLarge)?;
        if element > MAX_READER_ENTRY_BYTES as u64 || element > len {
            return Err(ReadFail::TooLarge);
        }
        self.read(offset, usize::try_from(element).unwrap_or(0))
    }

    fn digests(
        &mut self,
        pe: &dyn PeTrait,
        algs: &[DigestAlg],
    ) -> Vec<Result<Vec<u8>, DigestFail>> {
        let mut hashers: Vec<AnyHasher> = algs.iter().filter_map(AnyHasher::new).collect();
        let outcome = match digest_plan(pe, self.len) {
            Some(plan) if hashers.len() == algs.len() => self.hash_plan(&plan, &mut hashers),
            _ => Err(DigestFail::Offsets),
        };
        match outcome {
            Ok(()) => hashers.into_iter().map(|h| Ok(h.finish())).collect(),
            Err(DigestFail::Offsets) => algs.iter().map(|_| Err(DigestFail::Offsets)).collect(),
            Err(DigestFail::Stopped(why)) => algs
                .iter()
                .map(|_| Err(DigestFail::Stopped(why.clone())))
                .collect(),
        }
    }
}

/// Longest DER element header [`der_element_len`] reads (tag, length byte, four length bytes).
const DER_HEADER_MAX: usize = 6;

/// Total length (header + content) of the DER element at the start of `prefix`: one-byte tag,
/// definite length of at most four length bytes. `None` for anything else.
fn der_element_len(prefix: &[u8]) -> Option<u64> {
    let (&tag, rest) = prefix.split_first()?;
    if tag & 0x1F == 0x1F {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    if first < 0x80 {
        return Some(2_u64.saturating_add(u64::from(first)));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 {
        return None;
    }
    let content = rest
        .get(..count)?
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    content.checked_add(2_u64.saturating_add(count as u64))
}

/// The byte ranges the Authenticode digest covers, exactly as `authenticode::authenticode_digest`
/// hashes them (headers without the checksum and the security directory entry, the sections
/// sorted by file offset, then the rest of the file without the certificate table), for an image
/// of `len` bytes whose headers `pe` describes. `None` where that function fails.
fn digest_plan(pe: &dyn PeTrait, len: u64) -> Option<Vec<Range<u64>>> {
    let within = |start: usize, end: usize| -> Option<Range<u64>> {
        let (start, end) = (start as u64, end as u64);
        (start <= end && end <= len).then_some(start..end)
    };
    let offsets = pe.offsets().ok()?;
    let mut plan = vec![
        within(0, offsets.check_sum)?,
        within(offsets.after_check_sum, offsets.security_data_dir)?,
        within(offsets.after_security_data_dir, offsets.after_header)?,
    ];
    // Same arithmetic as the crate: the bytes hashed so far start at `after_header` and grow by
    // each section's size (not its end).
    let mut hashed = u64::from(u32::try_from(offsets.after_header).ok()?);
    let mut sections = (1..=pe.num_sections())
        .map(|i| pe.section_data_range(i))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    sections.sort_unstable_by_key(|r| r.start);
    for section in sections {
        let range = within(section.start, section.end)?;
        hashed = hashed.checked_add(range.end.checked_sub(range.start)?)?;
        plan.push(range);
    }
    let mut extra = len.checked_sub(hashed)?;
    if let Some(table) = pe.certificate_table_range().ok()? {
        let size = table.end.checked_sub(table.start)? as u64;
        extra = extra.checked_sub(size)?;
    }
    plan.push(hashed..hashed.checked_add(extra)?);
    Some(plan)
}

/// One running hash of a supported Authenticode algorithm.
enum AnyHasher {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
}

impl AnyHasher {
    fn new(alg: &DigestAlg) -> Option<Self> {
        match alg {
            DigestAlg::Sha1 => Some(Self::Sha1(sha1::Sha1::new())),
            DigestAlg::Sha256 => Some(Self::Sha256(sha2::Sha256::new())),
            DigestAlg::Sha384 => Some(Self::Sha384(sha2::Sha384::new())),
            DigestAlg::Sha512 => Some(Self::Sha512(sha2::Sha512::new())),
            DigestAlg::Other(_) => None,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(h) => Digest::update(h, bytes),
            Self::Sha256(h) => Digest::update(h, bytes),
            Self::Sha384(h) => Digest::update(h, bytes),
            Self::Sha512(h) => Digest::update(h, bytes),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// One `WIN_CERTIFICATE` header of the certificate table.
struct EntryHeader {
    /// File offset of the entry's data (after the 8-byte header).
    data_offset: u64,
    data_len: u64,
    revision: u16,
    certificate_type: u16,
}

/// Why the certificate table cannot be walked.
enum TableFail {
    /// Malformed (the text is shown after "malformed certificate table: ").
    Format(String),
    /// A header could not be read (operational).
    Stopped(String),
}

/// Walks the `WIN_CERTIFICATE` headers of the certificate table at `table` with the semantics
/// of `authenticode::AttributeCertificateIterator` (the sizes of all entries must add up to the
/// table size; an invalid entry size ends the walk with an error), but over at most
/// [`MAX_TABLE_WALK`] entries. Returns the first [`MAX_TABLE_ENTRIES`] items.
fn table_entries(
    bytes: &mut dyn Bytes,
    table: Range<u64>,
) -> Result<Vec<Result<EntryHeader, AttributeCertificateError>>, TableFail> {
    const HEADER: u64 = 8;
    let table_len = table.end.saturating_sub(table.start);
    let mut items = Vec::new();
    let mut pos = 0u64;
    let mut emptied = false;
    let mut walked = 0usize;
    while table_len.saturating_sub(pos) >= HEADER {
        walked = walked.saturating_add(1);
        if walked > MAX_TABLE_WALK {
            return Err(TableFail::Format(format!(
                "more than {MAX_TABLE_WALK} entries"
            )));
        }
        let at = table.start.saturating_add(pos);
        let header = bytes
            .read(at, 8)
            .map_err(|e| TableFail::Stopped(e.to_string()))?;
        let field = |i: usize| header.get(i).copied().unwrap_or(0);
        let size = u32::from_le_bytes([field(0), field(1), field(2), field(3)]);
        let revision = u16::from_le_bytes([field(4), field(5)]);
        let certificate_type = u16::from_le_bytes([field(6), field(7)]);
        let invalid = AttributeCertificateError::InvalidCertificateSize { size };
        let size = u64::from(size);
        let left = table_len.saturating_sub(pos);
        if size < HEADER || size > left {
            // The crate returns the error and ends the walk with nothing left.
            if items.len() < MAX_TABLE_ENTRIES {
                items.push(Err(invalid));
            }
            emptied = true;
            break;
        }
        let rounded = size.div_ceil(8).saturating_mul(8);
        if rounded > left {
            // The crate ends the walk without consuming the entry: the sizes do not add up.
            break;
        }
        if items.len() < MAX_TABLE_ENTRIES {
            items.push(Ok(EntryHeader {
                data_offset: at.saturating_add(HEADER),
                data_len: size.saturating_sub(HEADER),
                revision,
                certificate_type,
            }));
        }
        pos = pos.saturating_add(rounded);
    }
    if !emptied && pos != table_len {
        return Err(TableFail::Format(
            AttributeCertificateError::InvalidSize.to_string(),
        ));
    }
    Ok(items)
}

/// Walks the certificate table of a PE that has one.
fn inspect_table(pe: &dyn PeTrait, bytes: &mut dyn Bytes) -> SigInfo {
    let mut info = SigInfo {
        present: true,
        ..SigInfo::default()
    };
    let out_of_bounds = || {
        format!(
            "malformed certificate table: {}",
            AttributeCertificateError::OutOfBounds
        )
    };
    let table = match pe.certificate_table_range() {
        Ok(Some(table)) => table.start as u64..table.end as u64,
        Ok(None) => {
            info.set_error("certificate table not found");
            return info;
        }
        Err(_) => {
            info.set_error(out_of_bounds());
            return info;
        }
    };
    if table.end > bytes.len() {
        info.set_error(out_of_bounds());
        return info;
    }
    let items = match table_entries(bytes, table) {
        Ok(items) => items,
        Err(TableFail::Format(e)) => {
            info.set_error(format!("malformed certificate table: {e}"));
            return info;
        }
        Err(TableFail::Stopped(e)) => {
            info.set_incomplete(format!("certificate table not read: {e}"));
            return info;
        }
    };

    // Expected digest per signature: (index into `info.signers`, algorithm, digest).
    let mut checks: Vec<(usize, DigestAlg, Vec<u8>)> = Vec::new();
    let mut signatures = 0_usize;
    for item in items {
        let header = match item {
            Ok(header) => header,
            Err(e) => {
                info.set_error(format!("malformed certificate table: {e}"));
                break;
            }
        };
        if header.certificate_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA {
            // X.509 / TS stack entries are not Authenticode signatures; Windows ignores them too.
            continue;
        }
        let data = match bytes.entry_data(header.data_offset, header.data_len) {
            Ok(data) => data,
            Err(e @ ReadFail::TooLarge) => {
                info.set_error(format!("malformed signature: {e}"));
                continue;
            }
            Err(ReadFail::Stopped(e)) => {
                info.set_incomplete(format!("signature not read: {e}"));
                break;
            }
        };
        let entry = AttributeCertificate {
            revision: header.revision,
            certificate_type: header.certificate_type,
            data: &data,
        };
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
        checks.push((info.signers.len(), alg, signature.digest().to_vec()));
        info.signers.push(signer_meta(&data, &signature));
    }

    if signatures == 0 && info.incomplete.is_none() {
        info.set_error("certificate table contains no Authenticode signature");
    }

    // Each supported algorithm is computed once (several signatures may share it).
    let mut algs: Vec<DigestAlg> = Vec::new();
    for (_, alg, _) in &checks {
        if !matches!(alg, DigestAlg::Other(_)) && !algs.contains(alg) {
            algs.push(alg.clone());
        }
    }
    let values = if algs.is_empty() {
        Vec::new()
    } else {
        bytes.digests(pe, &algs)
    };
    let mut any_mismatch = false;
    let mut matches = 0_usize;
    for (index, alg, expected) in checks {
        let computed = algs
            .iter()
            .position(|a| *a == alg)
            .and_then(|i| values.get(i));
        let own = match computed {
            // Unsupported algorithm.
            None => None,
            Some(Ok(value)) => {
                if *value == expected {
                    matches = matches.saturating_add(1);
                    Some(true)
                } else {
                    any_mismatch = true;
                    Some(false)
                }
            }
            Some(Err(DigestFail::Offsets)) => {
                info.set_error("cannot compute the Authenticode digest: PE offsets are invalid");
                None
            }
            Some(Err(DigestFail::Stopped(why))) => {
                info.set_incomplete(format!("Authenticode digest not computed: {why}"));
                None
            }
        };
        if let Some(meta) = info.signers.get_mut(index) {
            meta.digest_match = own;
        }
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

fn hash_with<D: Digest + sha2::digest::Update>(pe: &dyn PeTrait) -> Option<Vec<u8>> {
    let mut hasher = D::new();
    authenticode_digest(pe, &mut hasher).ok()?;
    Some(hasher.finalize().to_vec())
}

/// `id-ce-subjectKeyIdentifier` (RFC 5280 §4.2.1.2).
const SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

/// Whether `cert` is the certificate the signer identifier names: the same issuer and serial
/// number, or (an identifier by key) the same SubjectKeyIdentifier extension value.
fn names_certificate(sid: &SignerIdentifier, cert: &Certificate) -> bool {
    let tbs = &cert.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            tbs.issuer == id.issuer && tbs.serial_number == id.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => {
            tbs.extensions.as_ref().is_some_and(|extensions| {
                extensions.iter().take(MAX_EXTENSIONS).any(|e| {
                    e.extn_id == SUBJECT_KEY_IDENTIFIER
                        && OctetString::from_der(e.extn_value.as_bytes())
                            .is_ok_and(|value| value.as_bytes() == ski.0.as_bytes())
                })
            })
        }
    }
}

/// Reads who the signature claims to be signed by.
///
/// `raw` is the DER blob `signature` was parsed from. The certificates are listed by decoding the
/// `SignedData` again instead of calling `AuthenticodeSignature::certificates`, which panics when
/// the signature carries no certificates or a non-X.509 certificate choice.
///
/// Thumbprints (audit finding L-2, D-92): **every** certificate the signer identifier names is
/// found (by issuer and serial number, or by SubjectKeyIdentifier). Exactly one →
/// [`SignerMeta::cert_sha256`]; several different ones (a decoy with the same issuer and serial
/// number next to the real signer certificate) → all of them in
/// [`SignerMeta::ambiguous_cert_sha256`] and no `cert_sha256`: without verifying the signature
/// value the pure path cannot tell which one signed, so signer lists check them all but none of
/// them counts as bound.
fn signer_meta(raw: &[u8], signature: &AuthenticodeSignature) -> SignerMeta {
    let sid = &signature.signer_info().sid;
    // The first named certificate in the set, for the names shown.
    let named = signed_data(raw).and_then(|sd| {
        let certificates = sd.certificates?;
        certificates
            .0
            .iter()
            .take(MAX_CERTIFICATES)
            .find_map(|choice| match choice {
                CertificateChoices::Certificate(cert) if names_certificate(sid, cert) => {
                    let tbs = &cert.tbs_certificate;
                    Some((
                        sanitize(&tbs.subject.to_string()),
                        sanitize(&tbs.issuer.to_string()),
                        hex(tbs.serial_number.as_bytes()),
                    ))
                }
                _ => None,
            })
    });
    let (issuer, serial_hex) = match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => (
            sanitize(&id.issuer.to_string()),
            hex(id.serial_number.as_bytes()),
        ),
        // Not used by Authenticode; the names come from the certificate it identifies.
        SignerIdentifier::SubjectKeyIdentifier(_) => named
            .as_ref()
            .map(|(_, issuer, serial)| (issuer.clone(), serial.clone()))
            .unwrap_or_default(),
    };
    // The thumbprint is computed over the certificate's bytes exactly as they appear in the
    // blob (sliced by their DER headers), never over a re-encoding.
    let mut thumbprints: Vec<String> = Vec::new();
    for bytes in certificate_slices(raw).unwrap_or_default() {
        let Ok(cert) = Certificate::from_der(bytes) else {
            continue;
        };
        if names_certificate(sid, &cert) {
            let thumbprint = hex_all(&sha2::Sha256::digest(bytes));
            if !thumbprints.contains(&thumbprint) {
                thumbprints.push(thumbprint);
            }
        }
    }
    let (cert_sha256, ambiguous_cert_sha256) = if thumbprints.len() == 1 {
        (thumbprints.pop(), Vec::new())
    } else {
        (None, thumbprints)
    };
    SignerMeta {
        subject: named.map(|(subject, _, _)| subject).unwrap_or_default(),
        issuer,
        serial_hex,
        cert_sha256,
        ambiguous_cert_sha256,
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
                        ambiguous_cert_sha256: Vec::new(),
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

    /// The reader path of `data` with no stop request.
    fn via_reader(data: &[u8]) -> SigInfo {
        let mut cursor = std::io::Cursor::new(data);
        inspect_embedded_reader(&mut cursor, data.len() as u64, &mut || Ok(()))
    }

    fn entry(len: u32, kind: u16, body: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&len.to_le_bytes());
        e.extend_from_slice(&0x0200_u16.to_le_bytes());
        e.extend_from_slice(&kind.to_le_bytes());
        e.extend_from_slice(body);
        e
    }

    /// D-88: both entry points share the table walk; for small images their results are equal
    /// (the fuzz target `sig_inspect` checks the same on every input).
    #[test]
    fn reader_path_equals_memory_path() {
        let mut fixtures = vec![
            testpe::minimal_pe(Bits::Pe32),
            testpe::minimal_pe(Bits::Pe64),
            testpe::signed_pe(Bits::Pe32, testpe::Alg::Sha1, true),
            testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, true),
            testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, false),
            testpe::with_certificate_table(Bits::Pe64, &entry(24, 2, &[0xAA; 16])),
            testpe::with_certificate_table(Bits::Pe64, &[0xFF; 40]),
            testpe::with_certificate_table(Bits::Pe32, &entry(16, 1, &[0; 8])),
            testpe::pe_authenticode_multi(
                Bits::Pe64,
                &[
                    testpe::SignerSpec::default(),
                    testpe::SignerSpec {
                        alg: testpe::Alg::Sha1,
                        wrong_digest: true,
                        ..testpe::SignerSpec::default()
                    },
                ],
            )
            .0,
            b"not a PE".to_vec(),
            Vec::new(),
        ];
        let mut modified = testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, true);
        modified[testpe::SECTION_OFFSET + 3] ^= 0x10;
        fixtures.push(modified);
        let mut outside = testpe::with_certificate_table(Bits::Pe64, &[0; 16]);
        let dir = testpe::security_dir_offset(Bits::Pe64);
        outside[dir..dir + 4].copy_from_slice(&0xFFFF_FF00_u32.to_le_bytes());
        fixtures.push(outside);
        let signed = testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, true);
        for len in (0..signed.len()).step_by(13) {
            fixtures.push(signed[..len].to_vec());
        }
        for data in &fixtures {
            assert_eq!(
                via_reader(data),
                inspect_embedded(data),
                "{} bytes",
                data.len()
            );
        }
    }

    /// H-1 (D-88): padding inside the certificate table (security directory size and
    /// `dwLength` enlarged) leaves the digest binding; the reader path reads only the
    /// signature's DER element of the oversized entry and agrees with the memory path.
    #[test]
    fn padded_certificate_table_still_binds_on_both_paths() {
        let spec = testpe::SignerSpec::default();
        let (signed, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
        let pad = 2 * MAX_READER_ENTRY_BYTES;
        let padded = testpe::pad_certificate_table(Bits::Pe64, &signed, pad, 0);
        let memory = inspect_embedded(&padded);
        assert_eq!(memory.parse_error, None);
        assert_eq!(memory.digest_match, Some(true));
        assert_eq!(
            memory.signers[0].cert_sha256.as_deref(),
            Some(spec.thumbprint_hex().as_str())
        );
        assert_eq!(via_reader(&padded), memory);
    }

    /// A stop request or a read error is an operational gap (`incomplete`), never a parse
    /// error and never a digest result.
    #[test]
    fn reader_stop_and_read_errors_are_incomplete() {
        let signed = testpe::signed_pe(Bits::Pe64, testpe::Alg::Sha256, true);
        let mut cursor = std::io::Cursor::new(&signed[..]);
        let info = inspect_embedded_reader(&mut cursor, signed.len() as u64, &mut || {
            Err("time limit exceeded".to_owned())
        });
        assert!(info.present);
        assert_eq!(info.parse_error, None);
        assert_eq!(info.digest_match, None);
        assert!(
            info.incomplete
                .as_deref()
                .is_some_and(|w| w.contains("time limit exceeded")),
            "{info:?}"
        );
        assert_eq!(info.signers.len(), 1, "the signer is still read");

        // The file is shorter than announced (it changed, or the reader fails).
        let mut cursor = std::io::Cursor::new(&signed[..]);
        let info = inspect_embedded_reader(&mut cursor, signed.len() as u64 + 64, &mut || Ok(()));
        assert!(info.incomplete.is_some(), "{info:?}");
        assert_ne!(info.digest_match, Some(true));
    }

    #[test]
    fn oversized_entry_that_is_not_der_is_malformed_on_the_reader_path() {
        let mut body = vec![0x80; 16];
        body.resize(MAX_READER_ENTRY_BYTES + 64, 0);
        let len = u32::try_from(body.len() + 8).unwrap();
        let pe = testpe::with_certificate_table(Bits::Pe64, &entry(len, 2, &body));
        let info = via_reader(&pe);
        assert!(info.present);
        assert!(
            info.parse_error
                .as_deref()
                .is_some_and(|e| e.contains("malformed signature")),
            "{info:?}"
        );
        assert_eq!(info.incomplete, None);
    }

    #[test]
    fn table_with_too_many_entries_is_malformed_on_both_paths() {
        let mut table = Vec::new();
        for _ in 0..=MAX_TABLE_WALK {
            table.extend_from_slice(&entry(8, 1, &[]));
        }
        let pe = testpe::with_certificate_table(Bits::Pe32, &table);
        let info = inspect_embedded(&pe);
        assert!(
            info.parse_error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("more than {MAX_TABLE_WALK} entries"))),
            "{info:?}"
        );
        assert_eq!(via_reader(&pe), info);
        // At the limit the walk is fine.
        let pe = testpe::with_certificate_table(Bits::Pe32, &table[8..]);
        assert!(
            inspect_embedded(&pe)
                .parse_error
                .as_deref()
                .is_some_and(|e| e.contains("no Authenticode signature"))
        );
    }

    /// L-2 (D-92): a decoy certificate with the signer's issuer and serial number, stored
    /// before the real one, no longer steers the thumbprint: both are reported as ambiguous and
    /// none as the signer's.
    #[test]
    fn decoy_with_the_same_issuer_and_serial_makes_the_signer_ambiguous() {
        let real = testpe::SignerSpec::default();
        let decoy = testpe::SignerSpec {
            public_key: vec![0x01; 16],
            ..testpe::SignerSpec::default()
        };
        let spec = testpe::SignerSpec {
            decoys: vec![decoy.clone()],
            ..real.clone()
        };
        let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
        // The decoy really is the first certificate of the set (sorted by encoding).
        let table_at = testpe::SECTION_OFFSET + 0x200 + 8;
        let slices = certificate_slices(&pe[table_at..]).unwrap();
        assert_eq!(slices.len(), 2);
        assert_eq!(slices[0], decoy.certificate_der());
        let info = inspect_embedded(&pe);
        assert_eq!(info.digest_match, Some(true));
        let signer = &info.signers[0];
        assert_eq!(signer.cert_sha256, None);
        assert_eq!(
            signer.ambiguous_cert_sha256,
            [decoy.thumbprint_hex(), real.thumbprint_hex()]
        );
        assert_eq!(signer.serial_hex, "0102030405");
        assert_eq!(via_reader(&pe), info);

        // A certificate with other names next to the signer's is no decoy.
        let other = testpe::SignerSpec {
            serial: vec![9],
            public_key: vec![0x01; 16],
            ..testpe::SignerSpec::default()
        };
        let (pe, _) = testpe::pe_authenticode(
            Bits::Pe64,
            &testpe::SignerSpec {
                decoys: vec![other],
                ..real.clone()
            },
        );
        let signer = &inspect_embedded(&pe).signers[0];
        assert_eq!(signer.cert_sha256, Some(real.thumbprint_hex()));
        assert!(signer.ambiguous_cert_sha256.is_empty());
    }

    /// L-2 (D-92): a signer named by SubjectKeyIdentifier gets the thumbprint (and names) of
    /// the certificate with that key identifier; two such certificates are ambiguous.
    #[test]
    fn subject_key_identifier_signers_are_resolved() {
        let spec = testpe::SignerSpec {
            subject_key_id: Some(vec![0x5A; 20]),
            ..testpe::SignerSpec::default()
        };
        let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
        let info = inspect_embedded(&pe);
        assert_eq!(info.parse_error, None);
        assert_eq!(info.digest_match, Some(true));
        assert_eq!(
            info.signers,
            [SignerMeta {
                subject: "CN=av-sig test signer".into(),
                issuer: "CN=av-sig test CA".into(),
                serial_hex: "0102030405".into(),
                cert_sha256: Some(spec.thumbprint_hex()),
                ambiguous_cert_sha256: Vec::new(),
                digest_match: Some(true),
            }]
        );
        let decoy = testpe::SignerSpec {
            public_key: vec![0x01; 16],
            serial: vec![7],
            ..spec.clone()
        };
        let (pe, _) = testpe::pe_authenticode(
            Bits::Pe64,
            &testpe::SignerSpec {
                decoys: vec![decoy.clone()],
                ..spec.clone()
            },
        );
        let signer = &inspect_embedded(&pe).signers[0];
        assert_eq!(signer.cert_sha256, None);
        assert_eq!(signer.ambiguous_cert_sha256.len(), 2);
        assert!(
            signer
                .ambiguous_cert_sha256
                .contains(&decoy.thumbprint_hex())
        );
        assert!(
            signer
                .ambiguous_cert_sha256
                .contains(&spec.thumbprint_hex())
        );
        // Another key identifier names nothing.
        let (pe, _) = testpe::pe_authenticode(
            Bits::Pe64,
            &testpe::SignerSpec {
                decoys: vec![testpe::SignerSpec {
                    subject_key_id: Some(vec![0x11; 20]),
                    ..decoy
                }],
                include_certificate: false,
                ..spec
            },
        );
        let signer = &inspect_embedded(&pe).signers[0];
        assert_eq!(signer.cert_sha256, None);
        assert!(signer.ambiguous_cert_sha256.is_empty());
        assert_eq!(signer.subject, "");
    }

    #[test]
    fn der_element_lengths() {
        assert_eq!(der_element_len(&[0x30, 0x05]), Some(7));
        assert_eq!(der_element_len(&[0x30, 0x82, 0x01, 0x00]), Some(260));
        assert_eq!(der_element_len(&[0x30, 0x80]), None, "indefinite");
        assert_eq!(der_element_len(&[0x30, 0x85, 1, 1, 1, 1, 1]), None);
        assert_eq!(der_element_len(&[0x1F, 0x01]), None, "multi-byte tag");
        assert_eq!(der_element_len(&[0x30, 0x82, 0x01]), None, "truncated");
        assert_eq!(der_element_len(&[]), None);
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
