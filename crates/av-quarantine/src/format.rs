// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The on-disk format of a quarantined item (`<id>.q`) and its strict parser.
//!
//! ```text
//! offset  size  field
//! 0       4     magic "AVQ1"
//! 4       1     format version (1)
//! 5       1     algorithm id (1 = AES-256-GCM with an HKDF-SHA256 per-item key)
//! 6       32    salt (random per item, HKDF salt)
//! 38      12    nonce (96 bits, random per item)
//! 50      n     ciphertext of the plaintext below
//! 50+n    16    authentication tag
//!
//! plaintext:  u32 LE metadata length | metadata (JSON, UTF-8) | file bytes
//! ```
//!
//! The whole 50-byte header — magic, format version, algorithm id, salt and nonce — is the AEAD
//! associated data, so it is authenticated together with the content.
//!
//! # Cryptography
//!
//! * **Purpose:** neutralisation (a stored sample cannot be executed or re-detected by other
//!   scanners) and integrity (tampering is detected). It is **not** confidentiality against a
//!   local administrator, who can read the master key.
//! * **Per-item key:** `HKDF-SHA256(ikm = store master key, salt = the item's random 32-byte
//!   salt, info = "av-quarantine v1 item")` (RFC 5869, NIST SP 800-56C two-step derivation)
//!   yields a fresh 256-bit key for every item.
//! * **AEAD:** AES-256-GCM (NIST SP 800-38D) with a random 96-bit nonce from the operating
//!   system CSPRNG. Because every item has its own key, each key is used for exactly one GCM
//!   invocation and the SP 800-38D §8.3 limit of 2^32 random-nonce invocations per key is never
//!   approached; no item counter is needed. One invocation covers at most 2^39 - 256 bits (about
//!   64 GiB) of plaintext, far above the store's file size cap.
//! * **Crypto agility:** the algorithm id selects the KDF + AEAD pair; unknown ids are rejected.
//!   Id 2 is reserved for XChaCha20-Poly1305 and is **not implemented**. AES-GCM is the default
//!   because it is NIST-approved, because RustCrypto's software AES (fixsliced) is constant-time
//!   on CPUs without AES-NI — including older pre-2011-class CPUs — and because quarantine
//!   volume is small, so the speed of software AES does not matter.
//! * **Standards wording:** this code *uses NIST-approved algorithms*. The implementations
//!   (RustCrypto `aes-gcm`, `hkdf`, `sha2`) are not FIPS 140-3 validated modules and nothing
//!   here may be described as "FIPS validated".
//! * Derived keys are zeroized after use; the cipher's key schedule is zeroized on drop.
//!
//! A `.q` file is **untrusted input** (anyone who can write to the store directory can plant
//! one): every length is checked, nothing is indexed without bounds checks, and nothing here
//! panics. Fuzz target: `quarantine_parse`.

use std::fmt;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// File magic.
pub const MAGIC: [u8; 4] = *b"AVQ1";
/// Current (and only) format version.
pub const VERSION: u8 = 1;
/// Algorithm id 1: AES-256-GCM (NIST SP 800-38D) under a per-item key derived with HKDF-SHA256.
pub const ALG_AES_256_GCM_HKDF_SHA256: u8 = 1;
/// Algorithm id 2 is reserved for XChaCha20-Poly1305. Not implemented: such items are rejected
/// with [`FormatError::UnsupportedAlgorithm`].
pub const ALG_RESERVED_XCHACHA20_POLY1305: u8 = 2;
/// HKDF `info` for item keys (domain separation from any other use of the master key).
pub const HKDF_INFO: &[u8] = b"av-quarantine v1 item";
/// Per-item HKDF salt length in bytes.
pub const SALT_LEN: usize = 32;
/// Master key and item key length in bytes.
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Authentication tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Length of the authenticated clear-text header (magic + version + algorithm id + salt +
/// nonce).
pub const HEADER_LEN: usize = 4 + 1 + 1 + SALT_LEN + NONCE_LEN;
/// Upper bound for the metadata JSON.
pub const MAX_METADATA_LEN: usize = 1024 * 1024;
/// Bytes a container adds around the payload, not counting the metadata JSON itself.
pub const OVERHEAD: usize = HEADER_LEN + 4 + TAG_LEN;

/// Why a container was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// Shorter than header + tag.
    Truncated,
    /// Does not start with `AVQ1`.
    BadMagic,
    /// A format version this build does not understand.
    UnsupportedVersion(u8),
    /// An AEAD algorithm id this build does not understand.
    UnsupportedAlgorithm(u8),
    /// Authentication failed: the file was modified, truncated, or sealed with another key.
    Integrity,
    /// The metadata length field is missing, larger than [`MAX_METADATA_LEN`] or runs past the
    /// end of the plaintext.
    MetadataLength,
    /// The metadata is not valid JSON of the expected shape.
    MetadataJson(String),
    /// A metadata field has an invalid value.
    MetadataField(&'static str),
    /// The payload length differs from the size recorded in the metadata.
    SizeMismatch,
    /// The payload's SHA-256 differs from the one recorded in the metadata.
    HashMismatch,
    /// The item id in the metadata is not the id the item is stored under.
    IdMismatch,
    /// The metadata is too large to seal.
    MetadataTooLarge,
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("quarantine item is truncated"),
            Self::BadMagic => f.write_str("not a quarantine item (bad magic)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported quarantine format version {v}"),
            Self::UnsupportedAlgorithm(a) => {
                write!(f, "unsupported quarantine encryption algorithm id {a}")
            }
            Self::Integrity => f.write_str(
                "integrity check failed: the item was modified or sealed with another key",
            ),
            Self::MetadataLength => f.write_str("invalid metadata length"),
            Self::MetadataJson(e) => write!(f, "invalid metadata: {e}"),
            Self::MetadataField(name) => write!(f, "invalid metadata field `{name}`"),
            Self::SizeMismatch => f.write_str("payload size does not match the metadata"),
            Self::HashMismatch => f.write_str("payload SHA-256 does not match the metadata"),
            Self::IdMismatch => f.write_str("item id does not match its file name"),
            Self::MetadataTooLarge => f.write_str("metadata too large"),
        }
    }
}

impl std::error::Error for FormatError {}

/// Which platform's path encoding [`OriginalPath::raw_hex`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathPlatform {
    /// Raw bytes of a Unix path.
    Unix,
    /// UTF-16 code units (little endian) of a Windows path.
    Windows,
}

/// The original location of a quarantined file, stored losslessly (paths need not be valid
/// Unicode on either platform).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalPath {
    /// Lossy, human-readable form. For display only; may contain replacement characters and
    /// attacker-chosen control/bidi characters — escape before printing (D-34).
    pub display: String,
    /// Encoding of `raw_hex`.
    pub platform: PathPlatform,
    /// Hex of the exact path: bytes (Unix) or UTF-16LE code units (Windows).
    pub raw_hex: String,
}

impl OriginalPath {
    /// Records `path` losslessly for the current platform.
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        #[cfg(unix)]
        let (platform, raw) = {
            use std::os::unix::ffi::OsStrExt;
            (PathPlatform::Unix, path.as_os_str().as_bytes().to_vec())
        };
        #[cfg(windows)]
        let (platform, raw) = {
            use std::os::windows::ffi::OsStrExt;
            let raw: Vec<u8> = path
                .as_os_str()
                .encode_wide()
                .flat_map(u16::to_le_bytes)
                .collect();
            (PathPlatform::Windows, raw)
        };
        Self {
            display: path.to_string_lossy().into_owned(),
            platform,
            raw_hex: hex_encode(&raw),
        }
    }

    /// The exact original path, or `None` if it was recorded on another platform or is
    /// malformed.
    #[must_use]
    pub fn to_path(&self) -> Option<PathBuf> {
        let raw = hex_decode(&self.raw_hex)?;
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            (self.platform == PathPlatform::Unix && !raw.contains(&0))
                .then(|| PathBuf::from(std::ffi::OsString::from_vec(raw)))
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            if self.platform != PathPlatform::Windows {
                return None;
            }
            let mut wide = Vec::with_capacity(raw.len() / 2);
            let mut chunks = raw.chunks_exact(2);
            for pair in &mut chunks {
                let unit = u16::from_le_bytes(<[u8; 2]>::try_from(pair).ok()?);
                if unit == 0 {
                    return None;
                }
                wide.push(unit);
            }
            if !chunks.remainder().is_empty() {
                return None;
            }
            Some(PathBuf::from(std::ffi::OsString::from_wide(&wide)))
        }
    }
}

/// Identity of the original file at quarantine time (for audit; ids are reused by the file
/// system after deletion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFileId {
    /// Device number / volume serial number.
    pub volume: u64,
    /// Inode number / 128-bit file id, as 32 hex digits (JSON numbers cannot hold 128 bits).
    pub index_hex: String,
}

/// Everything recorded about a quarantined file. Stored encrypted and authenticated inside the
/// item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Item id: 32 lowercase hex digits (128 random bits).
    pub id: String,
    /// Where the file was.
    pub original_path: OriginalPath,
    /// File size in bytes.
    pub size: u64,
    /// SHA-256 of the file content, 64 lowercase hex digits.
    pub sha256: String,
    /// File identity at quarantine time.
    pub file_id: StoredFileId,
    /// Last modification time, seconds since the Unix epoch (negative before 1970).
    pub modified_unix: Option<i64>,
    /// Creation time, seconds since the Unix epoch, where the platform records it.
    pub created_unix: Option<i64>,
    /// When the file was quarantined: UTC, RFC 3339 (`2026-11-28T09:30:00Z`).
    pub quarantined_at: String,
    /// Verdict from the scan report, if the caller supplied one.
    pub verdict: Option<String>,
    /// Why the file was quarantined (free text / reasons from the scan report).
    pub reason: String,
    /// Version of the tool that created the item.
    pub tool_version: String,
}

/// Whether `id` is a well-formed item id (exactly 32 lowercase hex digits). This is also what
/// keeps ids safe to use as file names.
#[must_use]
pub fn is_valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            out.push(
                DIGITS
                    .get(usize::from(nibble))
                    .copied()
                    .map_or('0', char::from),
            );
        }
    }
    out
}

/// Strict hex decoding (even length, hex digits only).
#[must_use]
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut chunks = bytes.chunks_exact(2);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in &mut chunks {
        let hi = char::from(*pair.first()?).to_digit(16)?;
        let lo = char::from(*pair.get(1)?).to_digit(16)?;
        out.push(u8::try_from((hi << 4) | lo).ok()?);
    }
    chunks.remainder().is_empty().then_some(out)
}

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A decrypted, verified item: its metadata and the original file bytes.
pub struct Unsealed {
    /// The item's metadata.
    pub metadata: Metadata,
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl Unsealed {
    /// The original file content.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.buf.get(self.start..self.end).unwrap_or_default()
    }
}

impl fmt::Debug for Unsealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never dump quarantined content into logs.
        f.debug_struct("Unsealed")
            .field("metadata", &self.metadata)
            .field("payload_len", &self.payload().len())
            .finish()
    }
}

/// Encrypts `payload` with its `metadata` into a container.
///
/// `key` is the store master key; `salt` and `nonce` must be fresh random bytes for every item.
///
/// # Errors
/// [`FormatError::MetadataTooLarge`] if the metadata exceeds [`MAX_METADATA_LEN`];
/// [`FormatError::MetadataJson`] if it cannot be serialized; [`FormatError::Integrity`] if the
/// cipher refuses the input (larger than GCM's limit of about 64 GiB).
pub fn seal(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    metadata: &Metadata,
    payload: &[u8],
) -> Result<Vec<u8>, FormatError> {
    let meta =
        serde_json::to_vec(metadata).map_err(|e| FormatError::MetadataJson(e.to_string()))?;
    if meta.len() > MAX_METADATA_LEN {
        return Err(FormatError::MetadataTooLarge);
    }
    let meta_len = u32::try_from(meta.len()).map_err(|_| FormatError::MetadataTooLarge)?;
    seal_parts(key, salt, nonce, &[&meta_len.to_le_bytes(), &meta, payload])
}

/// Seals arbitrary bytes as the plaintext of a container, without checking that they form a
/// valid `length | metadata | payload` plaintext. For tests and the fuzz target only (it lets
/// the fuzzer reach the plaintext parser behind the authentication tag).
///
/// # Errors
/// See [`seal`].
#[doc(hidden)]
pub fn seal_raw(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, FormatError> {
    seal_parts(key, salt, nonce, &[plaintext])
}

/// Derives the item key (HKDF-SHA256, RFC 5869) and sets up AES-256-GCM with it. The derived
/// key is wiped when this function returns; the cipher wipes its key schedule on drop.
fn item_cipher(master: &[u8; KEY_LEN], salt: &[u8; SALT_LEN]) -> Result<Aes256Gcm, FormatError> {
    let mut item_key = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(salt), master)
        .expand(HKDF_INFO, item_key.as_mut_slice())
        .map_err(|_| FormatError::Integrity)?;
    Aes256Gcm::new_from_slice(item_key.as_slice()).map_err(|_| FormatError::Integrity)
}

/// Whether `s` has the shape of an RFC 3339 UTC timestamp as written by [`rfc3339_utc`]
/// (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b.iter().enumerate().all(|(i, &c)| match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// Formats seconds since the Unix epoch as an RFC 3339 UTC timestamp (`2026-11-28T09:30:00Z`).
/// Times outside the years 1970..=9999 are clamped.
#[must_use]
// All intermediate values are bounded by the clamp below (days < 3 million), so none of the
// additions or multiplications can overflow an i64, and every divisor is a non-zero constant.
#[allow(clippy::arithmetic_side_effects)]
pub fn rfc3339_utc(unix_secs: i64) -> String {
    let secs = unix_secs.clamp(0, 253_402_300_799);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil-from-days (proleptic Gregorian calendar), after Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// Header + encrypted concatenation of `parts` + tag, built in a single allocation.
fn seal_parts(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    parts: &[&[u8]],
) -> Result<Vec<u8>, FormatError> {
    let total = parts
        .iter()
        .try_fold(HEADER_LEN.saturating_add(TAG_LEN), |n, p| {
            n.checked_add(p.len())
        })
        .ok_or(FormatError::MetadataTooLarge)?;

    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| FormatError::MetadataTooLarge)?;
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(ALG_AES_256_GCM_HKDF_SHA256);
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    for part in parts {
        out.extend_from_slice(part);
    }

    let (header, body) = out
        .split_at_mut_checked(HEADER_LEN)
        .ok_or(FormatError::Truncated)?;
    let cipher = item_cipher(key, salt)?;
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(*nonce), header, body)
        .map_err(|_| FormatError::Integrity)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypts and fully verifies a container: header, AEAD tag, metadata shape, payload size and
/// payload SHA-256. Takes the buffer by value and decrypts in place (no second copy).
///
/// # Errors
/// A [`FormatError`] describing the first check that failed. Any modification of the file shows
/// up as [`FormatError::Integrity`].
pub fn open(key: &[u8; KEY_LEN], mut container: Vec<u8>) -> Result<Unsealed, FormatError> {
    let total = container.len();
    if total < HEADER_LEN.saturating_add(TAG_LEN) {
        // Report a wrong magic as such when there is enough of it to tell.
        if container.get(..MAGIC.len()).is_some_and(|m| m != MAGIC) {
            return Err(FormatError::BadMagic);
        }
        return Err(FormatError::Truncated);
    }
    let tag_at = total.saturating_sub(TAG_LEN);
    let (front, tag_bytes) = container
        .split_at_mut_checked(tag_at)
        .ok_or(FormatError::Truncated)?;
    let (header, body) = front
        .split_at_mut_checked(HEADER_LEN)
        .ok_or(FormatError::Truncated)?;

    if header.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
        return Err(FormatError::BadMagic);
    }
    match header.get(MAGIC.len()) {
        Some(&VERSION) => {}
        Some(&v) => return Err(FormatError::UnsupportedVersion(v)),
        None => return Err(FormatError::Truncated),
    }
    match header.get(MAGIC.len().saturating_add(1)) {
        Some(&ALG_AES_256_GCM_HKDF_SHA256) => {}
        Some(&a) => return Err(FormatError::UnsupportedAlgorithm(a)),
        None => return Err(FormatError::Truncated),
    }
    let salt_at = MAGIC.len().saturating_add(2);
    let nonce_at = salt_at.saturating_add(SALT_LEN);
    let salt: [u8; SALT_LEN] = header
        .get(salt_at..nonce_at)
        .and_then(|n| n.try_into().ok())
        .ok_or(FormatError::Truncated)?;
    let nonce: [u8; NONCE_LEN] = header
        .get(nonce_at..)
        .and_then(|n| n.try_into().ok())
        .ok_or(FormatError::Truncated)?;
    let tag: [u8; TAG_LEN] = (&*tag_bytes)
        .try_into()
        .map_err(|_| FormatError::Truncated)?;

    let cipher = item_cipher(key, &salt)?;
    // The tag is verified before any plaintext is released; on failure `body` is left encrypted.
    cipher
        .decrypt_in_place_detached(&Nonce::from(nonce), header, body, &Tag::from(tag))
        .map_err(|_| FormatError::Integrity)?;

    let (metadata, payload) = parse_plaintext(body)?;
    let payload_len = payload.len();
    let start = tag_at.saturating_sub(payload_len);
    Ok(Unsealed {
        metadata,
        buf: container,
        start,
        end: tag_at,
    })
}

/// Parses and validates decrypted plaintext (`u32 LE length | metadata JSON | payload`).
///
/// Although the plaintext is authenticated, it is still validated strictly: the key lives next
/// to the items, so "authenticated" only means "written by someone who could read the key".
///
/// # Errors
/// A [`FormatError`] for a bad length, malformed metadata, or a payload that does not match the
/// recorded size or SHA-256.
pub fn parse_plaintext(plaintext: &[u8]) -> Result<(Metadata, &[u8]), FormatError> {
    let (len_bytes, rest) = plaintext
        .split_at_checked(4)
        .ok_or(FormatError::MetadataLength)?;
    let len_bytes: [u8; 4] = len_bytes
        .try_into()
        .map_err(|_| FormatError::MetadataLength)?;
    let meta_len =
        usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|_| FormatError::MetadataLength)?;
    if meta_len > MAX_METADATA_LEN {
        return Err(FormatError::MetadataLength);
    }
    let (meta_bytes, payload) = rest
        .split_at_checked(meta_len)
        .ok_or(FormatError::MetadataLength)?;
    let metadata: Metadata =
        serde_json::from_slice(meta_bytes).map_err(|e| FormatError::MetadataJson(e.to_string()))?;

    if !is_valid_id(&metadata.id) {
        return Err(FormatError::MetadataField("id"));
    }
    let recorded = hex_decode(&metadata.sha256)
        .and_then(|h| <[u8; 32]>::try_from(h).ok())
        .ok_or(FormatError::MetadataField("sha256"))?;
    if hex_decode(&metadata.file_id.index_hex).is_none_or(|h| h.len() != 16) {
        return Err(FormatError::MetadataField("file_id"));
    }
    if hex_decode(&metadata.original_path.raw_hex).is_none() {
        return Err(FormatError::MetadataField("original_path"));
    }
    if !is_rfc3339_utc(&metadata.quarantined_at) {
        return Err(FormatError::MetadataField("quarantined_at"));
    }
    if u64::try_from(payload.len()).ok() != Some(metadata.size) {
        return Err(FormatError::SizeMismatch);
    }
    if sha256(payload) != recorded {
        return Err(FormatError::HashMismatch);
    }
    Ok((metadata, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    const SALT: [u8; SALT_LEN] = [3; SALT_LEN];
    const NONCE: [u8; NONCE_LEN] = [9; NONCE_LEN];

    fn meta(payload: &[u8]) -> Metadata {
        Metadata {
            id: "00112233445566778899aabbccddeeff".into(),
            original_path: OriginalPath::from_path(Path::new("/tmp/some file.bin")),
            size: payload.len() as u64,
            sha256: hex_encode(&sha256(payload)),
            file_id: StoredFileId {
                volume: 1,
                index_hex: hex_encode(&2u128.to_be_bytes()),
            },
            modified_unix: Some(-5),
            created_unix: None,
            quarantined_at: rfc3339_utc(1_800_000_000),
            verdict: Some("Malicious".into()),
            reason: "unit test".into(),
            tool_version: "0.0.1".into(),
        }
    }

    #[test]
    fn seal_open_round_trip() {
        for payload in [&b""[..], b"x", &[0xAB; 100_000]] {
            let m = meta(payload);
            let sealed = seal(&KEY, &SALT, &NONCE, &m, payload).unwrap();
            assert_eq!(sealed.get(..4), Some(&MAGIC[..]));
            let un = open(&KEY, sealed).unwrap();
            assert_eq!(un.metadata, m);
            assert_eq!(un.payload(), payload);
        }
    }

    #[test]
    fn ciphertext_does_not_contain_the_payload() {
        let payload = b"VERY-RECOGNIZABLE-PAYLOAD-0123456789";
        let sealed = seal(&KEY, &SALT, &NONCE, &meta(payload), payload).unwrap();
        assert!(!sealed.windows(payload.len()).any(|w| w == payload));
        assert!(!sealed.windows(9).any(|w| w == b"unit test"));
    }

    #[test]
    fn every_single_byte_flip_is_detected() {
        let payload = b"payload";
        let sealed = seal(&KEY, &SALT, &NONCE, &meta(payload), payload).unwrap();
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            let err = open(&KEY, bad).unwrap_err();
            match i {
                0..4 => assert_eq!(err, FormatError::BadMagic, "byte {i}"),
                4 => assert!(
                    matches!(err, FormatError::UnsupportedVersion(_)),
                    "byte {i}"
                ),
                5 => assert!(
                    matches!(err, FormatError::UnsupportedAlgorithm(_)),
                    "byte {i}"
                ),
                _ => assert_eq!(err, FormatError::Integrity, "byte {i}"),
            }
        }
    }

    #[test]
    fn truncation_and_extension_are_detected() {
        let payload = b"payload";
        let sealed = seal(&KEY, &SALT, &NONCE, &meta(payload), payload).unwrap();
        for n in 0..sealed.len() {
            let err = open(&KEY, sealed[..n].to_vec()).unwrap_err();
            assert!(
                matches!(err, FormatError::Truncated | FormatError::Integrity),
                "len {n}: {err:?}"
            );
        }
        let mut longer = sealed;
        longer.push(0);
        assert_eq!(open(&KEY, longer).unwrap_err(), FormatError::Integrity);
    }

    #[test]
    fn rfc3339_formatting() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(rfc3339_utc(1_800_000_000), "2027-01-15T08:00:00Z");
        assert_eq!(rfc3339_utc(4_102_444_800), "2100-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(-5), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(i64::MAX), "9999-12-31T23:59:59Z");
        for t in [0, 1, 86_399, 86_400, 1_800_000_000, i64::MAX] {
            assert!(is_rfc3339_utc(&rfc3339_utc(t)));
        }
        for bad in [
            "",
            "2026-11-28",
            "2026-11-28T09:30:00+01:00",
            "2026-11-28 09:30:00Z",
        ] {
            assert!(!is_rfc3339_utc(bad), "{bad}");
        }
    }

    /// The container must be exactly what the documented construction produces: HKDF-SHA256
    /// item key, AES-256-GCM, whole header as associated data. Checked against the primitives
    /// used directly, so a silent change of construction fails this test.
    #[test]
    fn construction_matches_the_documented_one() {
        use aes_gcm::aead::Aead;
        let payload = b"payload";
        let sealed = seal(&KEY, &SALT, &NONCE, &meta(payload), payload).unwrap();
        let mut header = b"AVQ1\x01\x01".to_vec();
        header.extend_from_slice(&SALT);
        header.extend_from_slice(&NONCE);
        assert_eq!(header.len(), HEADER_LEN);
        assert_eq!(&sealed[..HEADER_LEN], header.as_slice());

        let mut item_key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&SALT), &KEY)
            .expand(b"av-quarantine v1 item", &mut item_key)
            .unwrap();
        assert_ne!(item_key, KEY);
        let plain = Aes256Gcm::new_from_slice(&item_key)
            .unwrap()
            .decrypt(
                &Nonce::from(NONCE),
                aes_gcm::aead::Payload {
                    msg: &sealed[HEADER_LEN..],
                    aad: &header,
                },
            )
            .unwrap();
        assert!(plain.ends_with(payload));
        // A different salt gives a different key, hence a different ciphertext for the same
        // master key and nonce.
        let other = seal(&KEY, &[4; SALT_LEN], &NONCE, &meta(payload), payload).unwrap();
        assert_ne!(sealed[HEADER_LEN..], other[HEADER_LEN..]);
    }

    #[test]
    fn reserved_and_unknown_algorithm_ids_are_rejected() {
        let mut sealed = seal(&KEY, &SALT, &NONCE, &meta(b"p"), b"p").unwrap();
        for id in [0u8, ALG_RESERVED_XCHACHA20_POLY1305, 3, 255] {
            sealed[5] = id;
            assert_eq!(
                open(&KEY, sealed.clone()).unwrap_err(),
                FormatError::UnsupportedAlgorithm(id)
            );
        }
    }

    #[test]
    fn wrong_key_fails() {
        let sealed = seal(&KEY, &SALT, &NONCE, &meta(b"p"), b"p").unwrap();
        assert_eq!(
            open(&[8; KEY_LEN], sealed).unwrap_err(),
            FormatError::Integrity
        );
    }

    #[test]
    fn short_inputs_with_wrong_magic_report_bad_magic() {
        assert_eq!(
            open(&KEY, b"ZIP!".to_vec()).unwrap_err(),
            FormatError::BadMagic
        );
        assert_eq!(open(&KEY, Vec::new()).unwrap_err(), FormatError::Truncated);
        assert_eq!(
            open(&KEY, b"AVQ1".to_vec()).unwrap_err(),
            FormatError::Truncated
        );
    }

    fn plaintext(meta_json: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut v = u32::try_from(meta_json.len())
            .unwrap()
            .to_le_bytes()
            .to_vec();
        v.extend_from_slice(meta_json);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn plaintext_parser_validates_lengths() {
        assert_eq!(
            parse_plaintext(b"").unwrap_err(),
            FormatError::MetadataLength
        );
        assert_eq!(
            parse_plaintext(b"\x01\x00\x00").unwrap_err(),
            FormatError::MetadataLength
        );
        // Length runs past the end.
        assert_eq!(
            parse_plaintext(b"\x10\x00\x00\x00{}").unwrap_err(),
            FormatError::MetadataLength
        );
        // Length above the limit, even if the data were there.
        assert_eq!(
            parse_plaintext(b"\xff\xff\xff\xff").unwrap_err(),
            FormatError::MetadataLength
        );
        assert!(matches!(
            parse_plaintext(&plaintext(b"{}", b"")).unwrap_err(),
            FormatError::MetadataJson(_)
        ));
    }

    #[test]
    fn plaintext_parser_validates_fields() {
        let payload = b"data";
        let good = meta(payload);
        let check = |m: &Metadata, p: &[u8]| {
            parse_plaintext(&plaintext(&serde_json::to_vec(m).unwrap(), p)).map(|(m, _)| m)
        };
        assert_eq!(check(&good, payload).unwrap(), good);

        let mut m = good.clone();
        m.id = "../../etc/passwd".into();
        assert_eq!(
            check(&m, payload).unwrap_err(),
            FormatError::MetadataField("id")
        );
        let mut m = good.clone();
        m.sha256 = "zz".into();
        assert_eq!(
            check(&m, payload).unwrap_err(),
            FormatError::MetadataField("sha256")
        );
        let mut m = good.clone();
        m.file_id.index_hex = "00".into();
        assert_eq!(
            check(&m, payload).unwrap_err(),
            FormatError::MetadataField("file_id")
        );
        let mut m = good.clone();
        m.original_path.raw_hex = "abc".into();
        assert_eq!(
            check(&m, payload).unwrap_err(),
            FormatError::MetadataField("original_path")
        );
        assert_eq!(check(&good, b"dat").unwrap_err(), FormatError::SizeMismatch);
        assert_eq!(
            check(&good, b"dat4").unwrap_err(),
            FormatError::HashMismatch
        );
    }

    #[test]
    fn hex_round_trip_and_strictness() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(hex_decode("000fa5FF").unwrap(), [0x00, 0x0f, 0xa5, 0xff]);
        assert!(hex_decode("abc").is_none());
        assert!(hex_decode("zz").is_none());
        assert!(hex_decode("+1").is_none());
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn id_validation() {
        assert!(is_valid_id("00112233445566778899aabbccddeeff"));
        assert!(!is_valid_id("00112233445566778899AABBCCDDEEFF"));
        assert!(!is_valid_id("0011"));
        assert!(!is_valid_id("../112233445566778899aabbccddeeff"));
        assert!(!is_valid_id(""));
    }

    #[test]
    fn original_path_is_lossless() {
        let p = Path::new("/tmp/a b/c");
        let o = OriginalPath::from_path(p);
        assert_eq!(o.to_path().unwrap(), p);

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let odd = std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe.bin");
            let o = OriginalPath::from_path(Path::new(odd));
            assert_eq!(o.to_path().unwrap().as_os_str(), odd);
            // A path recorded on Windows cannot be restored implicitly here.
            let foreign = OriginalPath {
                display: "C:\\x".into(),
                platform: PathPlatform::Windows,
                raw_hex: "4300".into(),
            };
            assert!(foreign.to_path().is_none());
        }
    }

    #[test]
    fn debug_output_omits_the_payload() {
        let payload = b"SECRET-PAYLOAD";
        let un = open(
            &KEY,
            seal(&KEY, &SALT, &NONCE, &meta(payload), payload).unwrap(),
        )
        .unwrap();
        assert!(!format!("{un:?}").contains("SECRET"));
    }
}
