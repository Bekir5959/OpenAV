// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `AVHASHDB` v2: the binary hash database format, its validation and lookups (D-72; design
//! `docs/PHASE1_5_DESIGN_CDE.md` §2.2–§2.4).
//!
//! Little-endian; sections are 8-byte aligned and follow each other in this fixed order with
//! nothing but zero padding between them; the file ends exactly after the signature slot.
//!
//! | Offset | Field | Notes |
//! |---|---|---|
//! | 0 | `magic[8]` | `AVHASHDB` |
//! | 8 | `version u32`, `header_len u32` | 2, 192 |
//! | 16 | `kind u32`, `flags u32` | 1 malicious, 2 clean; bit 0 labels, bit 1 signature |
//! | 24 | `db_version u64`, `created_unix u64` | monotonic version (anti-rollback in Phase 9) |
//! | 40 | `record_count u64`, `record_size u32`, `filter_kind u32` | ≤ 100,000,000; 32; 1 BinaryFuse16, 0 none (≤ 65,536 records) |
//! | 56 | `seed u64`, `segment_length u32`, `segment_length_mask u32`, `segment_count_length u32`, `fingerprint_count u32` | filter descriptor |
//! | 80 | `offset u64` + `length u64` for fan-out, filter, records, labels, signature | |
//! | 160 | `body_sha256[32]` | SHA-256 of `[header_len, signature_offset)` |
//!
//! Sections: fan-out (65,537 × `u32`: `fanout[p]` = index of the first record whose first two
//! bytes, big-endian, are ≥ `p`; `fanout[65536]` = record count), filter (`fingerprint_count` ×
//! `u16`), records (`record_count` × 32 bytes, strictly ascending), labels (optional:
//! `record_count` × `u16` label id, 0 = none, then `u32` label count and that many labels, each
//! a `u8` length 1..=64 and UTF-8 without control characters), signature slot (`key_id[8]` +
//! Ed25519 `sig[64]`, all zero until Phase 9).
//!
//! The header is 192 bytes, not the 160 of the design brief: the brief's own field list adds up
//! to 192 (D-72).
//!
//! [`HashDbV2::open`] validates **everything** before the database is used (§2.3) and rejects
//! the whole file on the first problem; there is no partial database. The filter is queried
//! with our own bounds-checked code ([`fuse16_contains`]); `xorf` is used only by the builder
//! (K-7), and an equivalence test pins the two together.

use std::fmt;
use std::fs::File;
use std::io;

use sha2::{Digest, Sha256};

use super::{DbKind, Sha256Digest};

/// File magic.
pub const MAGIC: &[u8; 8] = b"AVHASHDB";
/// Format version.
pub const VERSION: u32 = 2;
/// Header length in bytes.
pub const HEADER_LEN: u32 = 192;
/// Record size in bytes (one SHA-256 digest).
pub const RECORD_SIZE: u32 = 32;
/// Entries in the fan-out table.
pub const FANOUT_ENTRIES: usize = 65_537;
/// Most records a database may hold.
pub const MAX_RECORDS: u64 = 100_000_000;
/// Most records a database without a front filter may hold (every lookup then reads a bucket).
pub const MAX_UNFILTERED_RECORDS: u64 = 65_536;
/// Largest filter segment length (`xorf` caps it at 2^18).
pub const MAX_SEGMENT_LENGTH: u32 = 1 << 18;
/// Most distinct labels.
pub const MAX_LABELS: u32 = 65_535;
/// Longest label in bytes.
pub const MAX_LABEL_LEN: usize = 64;
/// Size of the signature slot (`key_id[8]` + Ed25519 `sig[64]`).
pub const SIGNATURE_LEN: u64 = SIGNATURE_BYTES as u64;
/// Size of the signature slot in bytes, as a buffer length.
pub const SIGNATURE_BYTES: usize = 72;
/// No front filter.
pub const FILTER_NONE: u32 = 0;
/// BinaryFuse16 front filter over `u64::from_le_bytes(digest[0..8])`.
pub const FILTER_BINARY_FUSE16: u32 = 1;
/// Header flag: the label section is present.
pub const FLAG_LABELS: u32 = 1;
/// Header flag: the signature slot holds a signature (not accepted before Phase 9).
pub const FLAG_SIGNATURE: u32 = 2;

const FANOUT_LEN: u64 = 65_537 * 4;
/// Chunk size of the validation pass (a multiple of every element size).
const CHUNK: usize = 1 << 20;
/// Buckets of at most this many records are read with one positioned read (16 KiB).
const BULK_RECORDS: usize = 512;
const LABEL_TABLE_MAX: u64 = 4 + (MAX_LABELS as u64) * (1 + MAX_LABEL_LEN as u64);

/// Positioned reads from a database source: a file handle, or bytes in memory (tests,
/// fuzzing). Implementations never depend on or change a shared cursor that other readers use.
pub trait ReadAt {
    /// Reads exactly `buf.len()` bytes at `offset`.
    ///
    /// # Errors
    /// I/O errors; [`io::ErrorKind::UnexpectedEof`] if the source ends first.
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;

    /// Total size in bytes.
    ///
    /// # Errors
    /// I/O errors.
    fn size(&self) -> io::Result<u64>;
}

fn eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "read past the end of the data",
    )
}

impl ReadAt for [u8] {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(|_| eof())?;
        let end = start.checked_add(buf.len()).ok_or_else(eof)?;
        buf.copy_from_slice(self.get(start..end).ok_or_else(eof)?);
        Ok(())
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len() as u64)
    }
}

impl ReadAt for &[u8] {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        (**self).read_exact_at(buf, offset)
    }

    fn size(&self) -> io::Result<u64> {
        (**self).size()
    }
}

impl ReadAt for Vec<u8> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.as_slice().read_exact_at(buf, offset)
    }

    fn size(&self) -> io::Result<u64> {
        self.as_slice().size()
    }
}

impl ReadAt for File {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        av_fs::read_exact_at(self, buf, offset)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.metadata()?.len())
    }
}

impl ReadAt for av_fs::SafeFile {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        av_fs::read_exact_at(self.file(), buf, offset)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.file().metadata()?.len())
    }
}

impl ReadAt for Box<dyn ReadAt + Send + Sync> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        (**self).read_exact_at(buf, offset)
    }

    fn size(&self) -> io::Result<u64> {
        (**self).size()
    }
}

/// Why a v2 database was rejected. Every variant rejects the whole file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2Error {
    /// The source could not be read.
    Io(String),
    /// Magic, version, header length, record size, kind, flags or record count.
    Header(String),
    /// The filter descriptor breaks an invariant.
    Descriptor(String),
    /// Section offsets/lengths, padding or the file length.
    Layout(String),
    /// `body_sha256` does not match the body.
    Checksum,
    /// The fan-out table is not monotone or does not span the records.
    FanOut(String),
    /// Records out of order, duplicated, or outside their fan-out bucket.
    Records(String),
    /// A record does not pass the front filter (a false negative).
    Filter(String),
    /// The label section.
    Labels(String),
    /// The signature slot.
    Signature(String),
}

impl fmt::Display for V2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "read error: {e}"),
            Self::Header(e) => write!(f, "header: {e}"),
            Self::Descriptor(e) => write!(f, "filter descriptor: {e}"),
            Self::Layout(e) => write!(f, "layout: {e}"),
            Self::Checksum => f.write_str("body SHA-256 does not match the header"),
            Self::FanOut(e) => write!(f, "fan-out table: {e}"),
            Self::Records(e) => write!(f, "records: {e}"),
            Self::Filter(e) => write!(f, "filter: {e}"),
            Self::Labels(e) => write!(f, "labels: {e}"),
            Self::Signature(e) => write!(f, "signature slot: {e}"),
        }
    }
}

impl std::error::Error for V2Error {}

fn io_err(e: &io::Error) -> V2Error {
    V2Error::Io(e.to_string())
}

/// The BinaryFuse16 filter descriptor (header fields 56..80).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilterParams {
    /// [`FILTER_NONE`] or [`FILTER_BINARY_FUSE16`].
    pub kind: u32,
    /// Hash seed.
    pub seed: u64,
    /// Segment length (a power of two ≤ [`MAX_SEGMENT_LENGTH`]).
    pub segment_length: u32,
    /// `segment_length - 1`.
    pub segment_length_mask: u32,
    /// Segment count × segment length.
    pub segment_count_length: u32,
    /// Number of `u16` fingerprints (`segment_count_length + 2 * segment_length`).
    pub fingerprint_count: u32,
}

/// One section: offset and length in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Section {
    /// Offset from the start of the file.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
}

impl Section {
    fn end(self) -> Option<u64> {
        self.offset.checked_add(self.len)
    }
}

/// The sections of a v2 file, in file order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layout {
    /// Fan-out table.
    pub fanout: Section,
    /// Filter fingerprints.
    pub filter: Section,
    /// Records.
    pub records: Section,
    /// Labels (length 0 when absent).
    pub labels: Section,
    /// Signature slot.
    pub signature: Section,
}

fn align8(x: u64) -> Option<u64> {
    x.checked_add(7).map(|v| v & !7)
}

impl Layout {
    /// The only layout a file with these counts may have (sections back to back, 8-byte
    /// aligned). `None` on arithmetic overflow.
    #[must_use]
    pub fn compute(record_count: u64, fingerprint_count: u32, labels_len: u64) -> Option<Self> {
        let fanout = Section {
            offset: u64::from(HEADER_LEN),
            len: FANOUT_LEN,
        };
        let filter = Section {
            offset: align8(fanout.end()?)?,
            len: u64::from(fingerprint_count).checked_mul(2)?,
        };
        let records = Section {
            offset: align8(filter.end()?)?,
            len: record_count.checked_mul(u64::from(RECORD_SIZE))?,
        };
        let labels = Section {
            offset: align8(records.end()?)?,
            len: labels_len,
        };
        let signature = Section {
            offset: align8(labels.end()?)?,
            len: SIGNATURE_LEN,
        };
        signature.end()?;
        Some(Self {
            fanout,
            filter,
            records,
            labels,
            signature,
        })
    }

    /// Total file size.
    #[must_use]
    pub fn file_len(&self) -> u64 {
        self.signature.end().unwrap_or(u64::MAX)
    }
}

/// The decoded header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// What the database is for.
    pub kind: DbKind,
    /// [`FLAG_LABELS`], [`FLAG_SIGNATURE`].
    pub flags: u32,
    /// Monotonic database version.
    pub db_version: u64,
    /// Build time (Unix seconds).
    pub created_unix: u64,
    /// Number of records.
    pub record_count: u64,
    /// Filter descriptor.
    pub filter: FilterParams,
    /// Section table.
    pub layout: Layout,
    /// SHA-256 of `[header_len, signature.offset)`.
    pub body_sha256: [u8; 32],
}

/// Little-endian field reader over the fixed-size header.
struct Fields<'a>(&'a [u8; HEADER_LEN as usize]);

impl Fields<'_> {
    fn bytes<const N: usize>(&self, at: usize) -> [u8; N] {
        let mut out = [0u8; N];
        if let Some(src) = at.checked_add(N).and_then(|end| self.0.get(at..end)) {
            out.copy_from_slice(src);
        }
        out
    }
    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.bytes(at))
    }
    fn u64(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.bytes(at))
    }
    fn section(&self, at: usize) -> Section {
        Section {
            offset: self.u64(at),
            len: self.u64(at.saturating_add(8)),
        }
    }
}

impl Header {
    /// Encodes the header.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN as usize] {
        let mut out = [0u8; HEADER_LEN as usize];
        let mut parts: Vec<&[u8]> = Vec::with_capacity(32);
        let version = VERSION.to_le_bytes();
        let header_len = HEADER_LEN.to_le_bytes();
        let kind = self.kind.code().to_le_bytes();
        let flags = self.flags.to_le_bytes();
        let db_version = self.db_version.to_le_bytes();
        let created = self.created_unix.to_le_bytes();
        let count = self.record_count.to_le_bytes();
        let record_size = RECORD_SIZE.to_le_bytes();
        let f = &self.filter;
        let fkind = f.kind.to_le_bytes();
        let seed = f.seed.to_le_bytes();
        let sl = f.segment_length.to_le_bytes();
        let mask = f.segment_length_mask.to_le_bytes();
        let scl = f.segment_count_length.to_le_bytes();
        let fc = f.fingerprint_count.to_le_bytes();
        let l = &self.layout;
        let sections: Vec<[u8; 8]> = [l.fanout, l.filter, l.records, l.labels, l.signature]
            .iter()
            .flat_map(|s| [s.offset.to_le_bytes(), s.len.to_le_bytes()])
            .collect();
        parts.extend([
            &MAGIC[..],
            &version,
            &header_len,
            &kind,
            &flags,
            &db_version,
            &created,
            &count,
            &record_size,
            &fkind,
            &seed,
            &sl,
            &mask,
            &scl,
            &fc,
        ]);
        parts.extend(sections.iter().map(|s| &s[..]));
        parts.push(&self.body_sha256);
        let mut at = 0usize;
        for part in parts {
            let end = at.saturating_add(part.len());
            if let Some(dst) = out.get_mut(at..end) {
                dst.copy_from_slice(part);
            }
            at = end;
        }
        out
    }

    /// Decodes and checks the header fields on their own (§2.3 step 2 and 3; the layout is
    /// compared with the file by [`HashDbV2::open`]).
    ///
    /// # Errors
    /// [`V2Error::Header`], [`V2Error::Descriptor`], [`V2Error::Layout`].
    pub fn decode(raw: &[u8; HEADER_LEN as usize]) -> Result<Self, V2Error> {
        let h = Fields(raw);
        if &h.bytes::<8>(0) != MAGIC {
            return Err(V2Error::Header("bad magic".into()));
        }
        if h.u32(8) != VERSION {
            return Err(V2Error::Header(format!("unsupported version {}", h.u32(8))));
        }
        if h.u32(12) != HEADER_LEN {
            return Err(V2Error::Header(format!(
                "header length {} (expected {HEADER_LEN})",
                h.u32(12)
            )));
        }
        let kind = DbKind::from_code(h.u32(16))
            .ok_or_else(|| V2Error::Header(format!("unknown kind {}", h.u32(16))))?;
        let flags = h.u32(20);
        if flags & !(FLAG_LABELS | FLAG_SIGNATURE) != 0 {
            return Err(V2Error::Header(format!("unknown flags {flags:#x}")));
        }
        if flags & FLAG_SIGNATURE != 0 {
            return Err(V2Error::Signature(
                "signed databases are not accepted before Phase 9".into(),
            ));
        }
        let record_count = h.u64(40);
        if record_count > MAX_RECORDS {
            return Err(V2Error::Header(format!(
                "{record_count} records (at most {MAX_RECORDS})"
            )));
        }
        if h.u32(48) != RECORD_SIZE {
            return Err(V2Error::Header(format!(
                "record size {} (expected {RECORD_SIZE})",
                h.u32(48)
            )));
        }
        let filter = FilterParams {
            kind: h.u32(52),
            seed: h.u64(56),
            segment_length: h.u32(64),
            segment_length_mask: h.u32(68),
            segment_count_length: h.u32(72),
            fingerprint_count: h.u32(76),
        };
        check_descriptor(&filter, record_count)?;
        let layout = Layout {
            fanout: h.section(80),
            filter: h.section(96),
            records: h.section(112),
            labels: h.section(128),
            signature: h.section(144),
        };
        let labels_present = flags & FLAG_LABELS != 0;
        if labels_present != (layout.labels.len > 0) {
            return Err(V2Error::Layout(
                "label flag and label section length disagree".into(),
            ));
        }
        let expected = Layout::compute(record_count, filter.fingerprint_count, layout.labels.len)
            .ok_or_else(|| V2Error::Layout("section sizes overflow".into()))?;
        if layout != expected {
            return Err(V2Error::Layout(
                "sections are not back to back in the fixed order".into(),
            ));
        }
        Ok(Self {
            kind,
            flags,
            db_version: h.u64(24),
            created_unix: h.u64(32),
            record_count,
            filter,
            layout,
            body_sha256: h.bytes(160),
        })
    }
}

/// The descriptor invariants (§2.3 step 3) that make the three probe indexes provably in range:
/// `h0 < segment_count_length`, and `h1`, `h2` stay inside the next two segments.
fn check_descriptor(f: &FilterParams, record_count: u64) -> Result<(), V2Error> {
    let bad = |m: &str| Err(V2Error::Descriptor(m.into()));
    match f.kind {
        FILTER_NONE => {
            if record_count > MAX_UNFILTERED_RECORDS {
                return bad("a database without filter may hold at most 65,536 records");
            }
            if (
                f.seed,
                f.segment_length,
                f.segment_length_mask,
                f.segment_count_length,
                f.fingerprint_count,
            ) != (0, 0, 0, 0, 0)
            {
                return bad("descriptor fields must be zero without a filter");
            }
            Ok(())
        }
        FILTER_BINARY_FUSE16 => {
            if record_count == 0 {
                return bad("an empty database has no filter");
            }
            let sl = f.segment_length;
            if !sl.is_power_of_two() || sl > MAX_SEGMENT_LENGTH {
                return bad("segment length is not a power of two ≤ 2^18");
            }
            if f.segment_length_mask != sl.wrapping_sub(1) {
                return bad("segment length mask is not segment length - 1");
            }
            if f.segment_count_length == 0 || !f.segment_count_length.is_multiple_of(sl) {
                return bad(
                    "segment count length is not a non-zero multiple of the segment length",
                );
            }
            let total = sl
                .checked_mul(2)
                .and_then(|two| two.checked_add(f.segment_count_length));
            if total != Some(f.fingerprint_count) {
                return bad("fingerprint count is not segment count length + 2 segments");
            }
            // xorf sizes the filter at ≈ 1.13–6 fingerprints per key plus at most three
            // segments; anything far larger is not a filter it built (and would only cost
            // memory).
            let cap = record_count
                .saturating_mul(8)
                .saturating_add(u64::from(sl).saturating_mul(6));
            if u64::from(f.fingerprint_count) > cap {
                return bad("filter is far larger than the record count needs");
            }
            Ok(())
        }
        other => Err(V2Error::Descriptor(format!("unknown filter kind {other}"))),
    }
}

/// murmur3 `fmix64`, as used by `xorf` to mix keys.
#[must_use]
pub const fn mix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^= k >> 33;
    k
}

/// The filter key of a digest: its first eight bytes, little-endian.
#[must_use]
pub fn filter_key(digest: &Sha256Digest) -> u64 {
    let [a, b, c, d, e, f, g, h, ..] = *digest;
    u64::from_le_bytes([a, b, c, d, e, f, g, h])
}

/// BinaryFuse16 membership test, bit-for-bit what `xorf::BinaryFuse16::contains` computes, but
/// without panics: an index outside `fingerprints` (impossible once the descriptor invariants
/// checked by [`HashDbV2::open`] hold) answers "maybe present", which only costs an exact record
/// check.
#[must_use]
pub fn fuse16_contains(f: &FilterParams, fingerprints: &[u16], key: u64) -> bool {
    let hash = mix64(key.wrapping_add(f.seed));
    // Truncations below are the algorithm: the fingerprint is the low 16 bits of the folded
    // hash, the indexes are 32-bit.
    #[allow(clippy::cast_possible_truncation)]
    let fingerprint = (hash ^ (hash >> 32)) as u16;
    #[allow(clippy::cast_possible_truncation)]
    let h0 = (u128::from(hash).wrapping_mul(u128::from(f.segment_count_length)) >> 64) as u32;
    let h1 = h0.wrapping_add(f.segment_length);
    let h2 = h1.wrapping_add(f.segment_length);
    #[allow(clippy::cast_possible_truncation)]
    let h1 = h1 ^ (((hash >> 18) as u32) & f.segment_length_mask);
    #[allow(clippy::cast_possible_truncation)]
    let h2 = h2 ^ ((hash as u32) & f.segment_length_mask);
    let at = |i: u32| {
        usize::try_from(i)
            .ok()
            .and_then(|i| fingerprints.get(i))
            .copied()
    };
    match (at(h0), at(h1), at(h2)) {
        (Some(a), Some(b), Some(c)) => fingerprint ^ a ^ b ^ c == 0,
        _ => true,
    }
}

/// A validated v2 database. The fan-out table, the filter and the label strings live on the
/// heap; records and label ids are read from `source` on a filter hit.
pub struct HashDbV2<R> {
    source: R,
    header: Header,
    fanout: Vec<u32>,
    filter: Vec<u16>,
    labels: Vec<Box<str>>,
}

impl<R> fmt::Debug for HashDbV2<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashDbV2")
            .field("header", &self.header)
            .field("labels", &self.labels.len())
            .finish_non_exhaustive()
    }
}

/// Sequential, hashing reader of the body for the validation pass.
struct Body<'a, R: ?Sized> {
    source: &'a R,
    hasher: Sha256,
    buf: Vec<u8>,
}

impl<R: ReadAt + ?Sized> Body<'_, R> {
    /// Reads `section` in chunks of at most [`CHUNK`] bytes (chunk starts are multiples of every
    /// element size from the section start), hashes them and passes them to `f`.
    fn stream(
        &mut self,
        section: Section,
        mut f: impl FnMut(&[u8]) -> Result<(), V2Error>,
    ) -> Result<(), V2Error> {
        let mut pos = section.offset;
        let end = section
            .end()
            .ok_or_else(|| V2Error::Layout("section end overflows".into()))?;
        while pos < end {
            let n = usize::try_from(end.saturating_sub(pos))
                .unwrap_or(CHUNK)
                .min(CHUNK);
            let chunk = self
                .buf
                .get_mut(..n)
                .ok_or_else(|| V2Error::Io("chunk buffer".into()))?;
            self.source
                .read_exact_at(chunk, pos)
                .map_err(|e| io_err(&e))?;
            self.hasher.update(&*chunk);
            f(chunk)?;
            pos = pos.saturating_add(n as u64);
        }
        Ok(())
    }

    /// Hashes the gap `[from, to)` and checks that it is zero padding.
    fn padding(&mut self, from: u64, to: u64) -> Result<(), V2Error> {
        let gap = Section {
            offset: from,
            len: to.saturating_sub(from),
        };
        self.stream(gap, |c| {
            if c.iter().all(|b| *b == 0) {
                Ok(())
            } else {
                Err(V2Error::Layout("non-zero padding between sections".into()))
            }
        })
    }
}

impl<R: ReadAt> HashDbV2<R> {
    /// Validates the whole database (design §2.3) and keeps `source` for lookups:
    ///
    /// 1. header fields, the filter descriptor invariants and the exact section layout,
    ///    including the file length (no trailing bytes);
    /// 2. one streaming pass over the body that computes its SHA-256 and checks it against the
    ///    header, and checks that the fan-out table is monotone and spans the records, that the
    ///    records are strictly ascending and each lies in its fan-out bucket, that **every
    ///    record passes the filter** (no false negatives), that padding is zero, and that the
    ///    label ids and strings are well-formed;
    /// 3. the signature slot is all zero (signatures arrive in Phase 9).
    ///
    /// Memory: the fan-out table (256 KiB), the filter (2 bytes per fingerprint, ≈ 23 MB at
    /// 10 M records), at most ≈ 4.3 MB of label strings and a 1 MiB read buffer.
    ///
    /// # Errors
    /// The first violated rule; the database is never used partially.
    pub fn open(source: R) -> Result<Self, V2Error> {
        let size = source.size().map_err(|e| io_err(&e))?;
        let mut raw = [0u8; HEADER_LEN as usize];
        if size < u64::from(HEADER_LEN) {
            return Err(V2Error::Header("file is shorter than the header".into()));
        }
        source.read_exact_at(&mut raw, 0).map_err(|e| io_err(&e))?;
        let header = Header::decode(&raw)?;
        let layout = header.layout;
        if size != layout.file_len() {
            return Err(V2Error::Layout(format!(
                "file is {size} bytes, its sections end at {}",
                layout.file_len()
            )));
        }
        let count = header.record_count;
        let labels_present = layout.labels.len > 0;
        let ids_len = count.saturating_mul(2);
        if labels_present {
            let table = layout.labels.len.saturating_sub(ids_len);
            if layout.labels.len < ids_len.saturating_add(4) || table > LABEL_TABLE_MAX {
                return Err(V2Error::Labels(
                    "label section length does not fit the record count".into(),
                ));
            }
        }

        let mut body = Body {
            source: &source,
            hasher: Sha256::new(),
            buf: vec![0u8; CHUNK],
        };

        // Fan-out.
        let mut fanout = Vec::with_capacity(FANOUT_ENTRIES);
        body.stream(layout.fanout, |c| {
            fanout.extend(
                c.chunks_exact(4)
                    .map(|b| u32::from_le_bytes(<[u8; 4]>::try_from(b).unwrap_or_default())),
            );
            Ok(())
        })?;
        check_fanout(&fanout, count)?;
        body.padding(
            layout.fanout.end().unwrap_or(u64::MAX),
            layout.filter.offset,
        )?;

        // Filter.
        let fc = usize::try_from(header.filter.fingerprint_count)
            .map_err(|_| V2Error::Descriptor("filter too large".into()))?;
        let mut filter = Vec::with_capacity(fc);
        body.stream(layout.filter, |c| {
            filter.extend(
                c.chunks_exact(2)
                    .map(|b| u16::from_le_bytes(<[u8; 2]>::try_from(b).unwrap_or_default())),
            );
            Ok(())
        })?;
        body.padding(
            layout.filter.end().unwrap_or(u64::MAX),
            layout.records.offset,
        )?;

        // Records.
        let mut index: u64 = 0;
        let mut prev: Option<[u8; 32]> = None;
        let params = header.filter;
        body.stream(layout.records, |c| {
            for rec in c.chunks_exact(32) {
                let rec = <[u8; 32]>::try_from(rec).unwrap_or_default();
                if let Some(p) = prev
                    && rec <= p
                {
                    return Err(V2Error::Records(format!(
                        "record {index} is not greater than its predecessor"
                    )));
                }
                let [a, b, ..] = rec;
                let bucket = usize::from(u16::from_be_bytes([a, b]));
                let lo = fanout.get(bucket).copied().map(u64::from);
                let hi = fanout.get(bucket.saturating_add(1)).copied().map(u64::from);
                match (lo, hi) {
                    (Some(lo), Some(hi)) if lo <= index && index < hi => {}
                    _ => {
                        return Err(V2Error::Records(format!(
                            "record {index} lies outside its fan-out bucket"
                        )));
                    }
                }
                if params.kind == FILTER_BINARY_FUSE16
                    && !fuse16_contains(&params, &filter, filter_key(&rec))
                {
                    return Err(V2Error::Filter(format!(
                        "record {index} does not pass the filter"
                    )));
                }
                prev = Some(rec);
                index = index.saturating_add(1);
            }
            Ok(())
        })?;

        // Labels.
        let mut labels = Vec::new();
        if labels_present {
            let mut max_id: u16 = 0;
            let ids = Section {
                offset: layout.labels.offset,
                len: ids_len,
            };
            body.stream(ids, |c| {
                for b in c.chunks_exact(2) {
                    max_id = max_id.max(u16::from_le_bytes(
                        <[u8; 2]>::try_from(b).unwrap_or_default(),
                    ));
                }
                Ok(())
            })?;
            let table = Section {
                offset: ids.end().unwrap_or(u64::MAX),
                len: layout.labels.len.saturating_sub(ids_len),
            };
            let mut raw_table = Vec::with_capacity(usize::try_from(table.len).unwrap_or_default());
            body.stream(table, |c| {
                raw_table.extend_from_slice(c);
                Ok(())
            })?;
            labels = parse_label_table(&raw_table)?;
            if usize::from(max_id) > labels.len() {
                return Err(V2Error::Labels(format!(
                    "label id {max_id} but only {} labels",
                    labels.len()
                )));
            }
        }
        body.padding(
            layout.labels.end().unwrap_or(u64::MAX),
            layout.signature.offset,
        )?;

        let digest: [u8; 32] = std::mem::take(&mut body.hasher).finalize().into();
        if digest != header.body_sha256 {
            return Err(V2Error::Checksum);
        }

        // Signature slot (not part of the body hash; must be empty until Phase 9).
        let mut slot = [0u8; SIGNATURE_BYTES];
        source
            .read_exact_at(&mut slot, layout.signature.offset)
            .map_err(|e| io_err(&e))?;
        if slot.iter().any(|b| *b != 0) {
            return Err(V2Error::Signature(
                "the signature slot must be zero while the signature flag is clear".into(),
            ));
        }

        Ok(Self {
            source,
            header,
            fanout,
            filter,
            labels,
        })
    }

    /// The validated header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The database kind.
    #[must_use]
    pub fn kind(&self) -> DbKind {
        self.header.kind
    }

    /// Number of distinct labels.
    #[must_use]
    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// Whether the front filter lets `digest` through (always true without a filter).
    #[must_use]
    pub fn filter_passes(&self, digest: &Sha256Digest) -> bool {
        self.header.filter.kind != FILTER_BINARY_FUSE16
            || fuse16_contains(&self.header.filter, &self.filter, filter_key(digest))
    }

    /// Reads record `index`.
    ///
    /// # Errors
    /// `index` out of range, or a read error.
    pub fn record(&self, index: u64) -> io::Result<Sha256Digest> {
        if index >= self.header.record_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "record index out of range",
            ));
        }
        let mut rec = [0u8; 32];
        self.source
            .read_exact_at(&mut rec, self.record_offset(index)?)?;
        Ok(rec)
    }

    fn record_offset(&self, index: u64) -> io::Result<u64> {
        index
            .checked_mul(u64::from(RECORD_SIZE))
            .and_then(|o| o.checked_add(self.header.layout.records.offset))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "record offset overflows"))
    }

    /// The index of `digest`, or `None`. A filter miss costs no I/O; a filter hit reads the
    /// digest's fan-out bucket (one positioned read for up to 512 records, else a binary search
    /// with single-record reads down to that size). The full 32 bytes are compared, so there
    /// are no false matches.
    ///
    /// # Errors
    /// A read error (the caller reports the object as incomplete; never a silent miss).
    pub fn find(&self, digest: &Sha256Digest) -> io::Result<Option<u64>> {
        if !self.filter_passes(digest) {
            return Ok(None);
        }
        let [a, b, ..] = *digest;
        let bucket = usize::from(u16::from_be_bytes([a, b]));
        let (Some(lo), Some(hi)) = (
            self.fanout.get(bucket).copied(),
            self.fanout.get(bucket.saturating_add(1)).copied(),
        ) else {
            return Err(io::Error::other("fan-out table is incomplete"));
        };
        let (mut lo, mut hi) = (u64::from(lo), u64::from(hi));
        let bulk = BULK_RECORDS as u64;
        while hi.saturating_sub(lo) > bulk {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            match self.record(mid)?.cmp(digest) {
                std::cmp::Ordering::Equal => return Ok(Some(mid)),
                std::cmp::Ordering::Less => lo = mid.saturating_add(1),
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        let n = usize::try_from(hi.saturating_sub(lo)).unwrap_or(0);
        if n == 0 {
            return Ok(None);
        }
        let mut buf = [0u8; BULK_RECORDS * 32];
        let slice = buf
            .get_mut(..n.saturating_mul(32))
            .ok_or_else(|| io::Error::other("bucket larger than the read buffer"))?;
        self.source.read_exact_at(slice, self.record_offset(lo)?)?;
        Ok(slice
            .chunks_exact(32)
            .position(|rec| rec == digest)
            .map(|i| lo.saturating_add(i as u64)))
    }

    /// The label of record `index` (`None` when it has none or the database has no labels).
    ///
    /// # Errors
    /// A read error, or a label id that no longer fits the table (the file changed).
    pub fn label(&self, index: u64) -> io::Result<Option<&str>> {
        if self.labels.is_empty() {
            return Ok(None);
        }
        let offset = index
            .checked_mul(2)
            .and_then(|o| o.checked_add(self.header.layout.labels.offset))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "label offset overflows"))?;
        let mut id = [0u8; 2];
        self.source.read_exact_at(&mut id, offset)?;
        match usize::from(u16::from_le_bytes(id)) {
            0 => Ok(None),
            id => self
                .labels
                .get(id.saturating_sub(1))
                .map(|s| Some(&**s))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "label id out of range")),
        }
    }
}

fn check_fanout(fanout: &[u32], count: u64) -> Result<(), V2Error> {
    if fanout.len() != FANOUT_ENTRIES {
        return Err(V2Error::FanOut("wrong number of entries".into()));
    }
    if fanout.first() != Some(&0) {
        return Err(V2Error::FanOut("first entry is not 0".into()));
    }
    if fanout.last().map(|v| u64::from(*v)) != Some(count) {
        return Err(V2Error::FanOut("last entry is not the record count".into()));
    }
    if fanout.windows(2).any(|w| matches!(w, [a, b] if a > b)) {
        return Err(V2Error::FanOut("entries decrease".into()));
    }
    Ok(())
}

fn parse_label_table(raw: &[u8]) -> Result<Vec<Box<str>>, V2Error> {
    let bad = |m: String| Err(V2Error::Labels(m));
    let (count, mut rest) = match raw.split_first_chunk::<4>() {
        Some((c, rest)) => (u32::from_le_bytes(*c), rest),
        None => return bad("missing label count".into()),
    };
    if count > MAX_LABELS {
        return bad(format!("{count} labels (at most {MAX_LABELS})"));
    }
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or_default());
    for i in 0..count {
        let Some((&len, tail)) = rest.split_first() else {
            return bad(format!("label {i} is truncated"));
        };
        let len = usize::from(len);
        if len == 0 || len > MAX_LABEL_LEN {
            return bad(format!("label {i} has length {len} (1..={MAX_LABEL_LEN})"));
        }
        let Some((text, tail)) = tail.split_at_checked(len) else {
            return bad(format!("label {i} is truncated"));
        };
        let Ok(text) = std::str::from_utf8(text) else {
            return bad(format!("label {i} is not UTF-8"));
        };
        if text.chars().any(char::is_control) {
            return bad(format!("label {i} contains control characters"));
        }
        out.push(text.into());
        rest = tail;
    }
    if !rest.is_empty() {
        return bad("bytes after the last label".into());
    }
    Ok(out)
}
