// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The boot-record baseline file and its key (D-155).
//!
//! # Format `OAVBOOT1` (all integers little-endian)
//!
//! ```text
//! magic        8   "OAVBOOT\x01"
//! version      u32 1
//! sector_size  u32 512 | 4096
//! disk_size    u64 bytes
//! created      u64 Unix seconds
//! regions      u32 count (≤ 512), then per region:
//!                u8 kind (1 MBR, 2/3 primary GPT header/entries, 4/5 backup header/entries,
//!                6 partition boot area), 3 zero bytes, u32 partition index, u64 LBA,
//!                u32 length (a multiple of sector_size, ≤ 1 MiB), length bytes
//! esp_files    u32 count (≤ 10,000), then per file:
//!                u16 path length (1..=1024), UTF-8 path, u64 size, u8 hashed (0/1),
//!                32 bytes SHA-256 (zero when not hashed)
//! tag          32  HMAC-SHA256(key, every byte before the tag)
//! ```
//!
//! The file is at most 64 MiB. [`Baseline::load`] checks the tag (constant time) **before**
//! parsing anything else; [`decode_unverified`] exists for fuzzing and for diagnosing a damaged
//! file. The key is 32 random bytes in its own file: on Windows wrapped with DPAPI (machine
//! scope, `CRYPTPROTECT_LOCAL_MACHINE`) in a file with a protected owner/SYSTEM/Administrators
//! DACL (D-258), on Unix a mode-0600 file whose permissions are checked on load. The tag detects corruption and tampering by anyone who cannot read the key; an
//! administrator-level attacker can read the key, so the baseline and key are also meant to be
//! copied to offline media (stated in the CLI output and `docs/`).

use std::io::{self, Write};
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::bytes::{u16_at, u32_at, u64_at};
use crate::layout::{Layout, Region, RegionKind};

/// File magic.
pub const MAGIC: &[u8; 8] = b"OAVBOOT\x01";
/// Format version.
pub const VERSION: u32 = 1;
/// Largest baseline file.
pub const MAX_FILE: usize = 64 * 1024 * 1024;
/// Regions per baseline.
pub const MAX_REGIONS: u32 = 512;
/// Bytes per region.
pub const MAX_REGION: u32 = 1024 * 1024;
/// ESP files per baseline.
pub const MAX_ESP_FILES: u32 = 10_000;
/// Bytes of an ESP path.
pub const MAX_PATH: u16 = 1024;
/// Tag length.
pub const TAG_LEN: usize = 32;
/// Key length.
pub const KEY_LEN: usize = 32;

/// The baseline key, wiped on drop.
pub type BaselineKey = Zeroizing<[u8; KEY_LEN]>;

/// An ESP file recorded in the baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspEntry {
    /// Path from the ESP root.
    pub path: String,
    /// Size.
    pub size: u64,
    /// SHA-256, `None` if the file could not be hashed when the baseline was taken.
    pub sha256: Option<[u8; 32]>,
}

/// A decoded baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    /// Logical sector size of the disk.
    pub sector_size: u32,
    /// Disk size in bytes.
    pub disk_size: u64,
    /// When the baseline was taken (Unix seconds).
    pub created: u64,
    /// Saved regions.
    pub regions: Vec<Region>,
    /// ESP inventory (hashes only).
    pub esp_files: Vec<EspEntry>,
}

/// Why a baseline file was rejected.
#[derive(Debug)]
pub enum BaselineError {
    /// The authentication tag does not match (tampered, damaged, or another key).
    BadTag,
    /// The structure is malformed (message says where).
    Format(&'static str),
    /// Key file problems.
    Key(String),
    /// I/O.
    Io(io::Error),
}

impl std::fmt::Display for BaselineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadTag => f.write_str(
                "baseline authentication failed: the file was modified, damaged, or belongs to another key",
            ),
            Self::Format(m) => write!(f, "baseline format: {m}"),
            Self::Key(m) => write!(f, "baseline key: {m}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for BaselineError {}

impl From<io::Error> for BaselineError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let a = i.checked_mul(2)?;
        *slot = u8::from_str_radix(s.get(a..a.checked_add(2)?)?, 16).ok()?;
    }
    Some(out)
}

impl Baseline {
    /// Builds a baseline from a layout.
    #[must_use]
    pub fn from_layout(layout: &Layout, created: u64) -> Self {
        let esp_files = layout
            .esp
            .as_ref()
            .map(|e| {
                e.files()
                    .iter()
                    .take(usize::try_from(MAX_ESP_FILES).unwrap_or(usize::MAX))
                    .map(|f| EspEntry {
                        path: f.path.clone(),
                        size: f.size,
                        sha256: f.sha256.as_deref().and_then(hex_to_32),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            sector_size: layout.sector_size,
            disk_size: layout.disk_size,
            created,
            regions: layout
                .regions
                .iter()
                .take(usize::try_from(MAX_REGIONS).unwrap_or(usize::MAX))
                .cloned()
                .collect(),
            esp_files,
        }
    }

    /// The region of `kind` / `index`.
    #[must_use]
    pub fn region(&self, kind: RegionKind, index: u32) -> Option<&Region> {
        self.regions
            .iter()
            .find(|r| r.kind == kind && r.index == index)
    }

    /// Encodes and authenticates the baseline.
    ///
    /// # Errors
    /// [`BaselineError::Format`] if a field exceeds the format's limits.
    pub fn encode(&self, key: &BaselineKey) -> Result<Vec<u8>, BaselineError> {
        let bad = BaselineError::Format;
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.sector_size.to_le_bytes());
        out.extend_from_slice(&self.disk_size.to_le_bytes());
        out.extend_from_slice(&self.created.to_le_bytes());
        let n = u32::try_from(self.regions.len()).map_err(|_| bad("too many regions"))?;
        if n > MAX_REGIONS {
            return Err(bad("too many regions"));
        }
        out.extend_from_slice(&n.to_le_bytes());
        for r in &self.regions {
            let len = u32::try_from(r.bytes.len()).map_err(|_| bad("region too large"))?;
            if len > MAX_REGION {
                return Err(bad("region too large"));
            }
            out.push(r.kind.code());
            out.extend_from_slice(&[0, 0, 0]);
            out.extend_from_slice(&r.index.to_le_bytes());
            out.extend_from_slice(&r.lba.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&r.bytes);
        }
        let n = u32::try_from(self.esp_files.len()).map_err(|_| bad("too many ESP files"))?;
        if n > MAX_ESP_FILES {
            return Err(bad("too many ESP files"));
        }
        out.extend_from_slice(&n.to_le_bytes());
        for f in &self.esp_files {
            let len = u16::try_from(f.path.len()).map_err(|_| bad("ESP path too long"))?;
            if len == 0 || len > MAX_PATH {
                return Err(bad("ESP path length"));
            }
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(f.path.as_bytes());
            out.extend_from_slice(&f.size.to_le_bytes());
            out.push(u8::from(f.sha256.is_some()));
            out.extend_from_slice(&f.sha256.unwrap_or([0; 32]));
        }
        if out.len().saturating_add(TAG_LEN) > MAX_FILE {
            return Err(bad("baseline larger than the format limit"));
        }
        let tag = mac(key)?.chain_update(&out).finalize().into_bytes();
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Verifies the tag of `bytes` with `key`, then decodes.
    ///
    /// # Errors
    /// [`BaselineError::BadTag`] before anything is parsed if authentication fails;
    /// [`BaselineError::Format`] for a malformed (but authentic) file.
    pub fn load(bytes: &[u8], key: &BaselineKey) -> Result<Self, BaselineError> {
        if bytes.len() > MAX_FILE || bytes.len() < TAG_LEN {
            return Err(BaselineError::Format("file size"));
        }
        let body_len = bytes.len().saturating_sub(TAG_LEN);
        let (body, tag) = (
            bytes
                .get(..body_len)
                .ok_or(BaselineError::Format("file size"))?,
            bytes
                .get(body_len..)
                .ok_or(BaselineError::Format("file size"))?,
        );
        mac(key)?
            .chain_update(body)
            .verify_slice(tag)
            .map_err(|_| BaselineError::BadTag)?;
        decode_body(body)
    }
}

fn mac(key: &BaselineKey) -> Result<Hmac<Sha256>, BaselineError> {
    <Hmac<Sha256> as Mac>::new_from_slice(key.as_slice())
        .map_err(|_| BaselineError::Key("invalid key length".to_owned()))
}

/// Decodes a baseline **without** checking its tag (fuzzing, diagnostics). Never use the result
/// to restore anything.
///
/// # Errors
/// [`BaselineError::Format`] for any malformed field.
pub fn decode_unverified(bytes: &[u8]) -> Result<Baseline, BaselineError> {
    if bytes.len() > MAX_FILE || bytes.len() < TAG_LEN {
        return Err(BaselineError::Format("file size"));
    }
    decode_body(
        bytes
            .get(..bytes.len().saturating_sub(TAG_LEN))
            .unwrap_or_default(),
    )
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BaselineError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(BaselineError::Format("length overflows"))?;
        let s = self
            .b
            .get(self.at..end)
            .ok_or(BaselineError::Format("truncated"))?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, BaselineError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(BaselineError::Format("truncated"))
    }
    fn u16(&mut self) -> Result<u16, BaselineError> {
        u16_at(self.take(2)?, 0).ok_or(BaselineError::Format("truncated"))
    }
    fn u32(&mut self) -> Result<u32, BaselineError> {
        u32_at(self.take(4)?, 0).ok_or(BaselineError::Format("truncated"))
    }
    fn u64(&mut self) -> Result<u64, BaselineError> {
        u64_at(self.take(8)?, 0).ok_or(BaselineError::Format("truncated"))
    }
}

fn decode_body(body: &[u8]) -> Result<Baseline, BaselineError> {
    let bad = BaselineError::Format;
    let mut c = Cursor { b: body, at: 0 };
    if c.take(8)? != MAGIC.as_slice() {
        return Err(bad("not an OpenAV boot baseline"));
    }
    if c.u32()? != VERSION {
        return Err(bad("unsupported version"));
    }
    let sector_size = c.u32()?;
    if sector_size != 512 && sector_size != 4096 {
        return Err(bad("sector size"));
    }
    let disk_size = c.u64()?;
    let created = c.u64()?;
    let n = c.u32()?;
    if n > MAX_REGIONS {
        return Err(bad("too many regions"));
    }
    let mut regions = Vec::new();
    for _ in 0..n {
        let kind = RegionKind::from_code(c.u8()?).ok_or(bad("unknown region kind"))?;
        if c.take(3)? != [0, 0, 0] {
            return Err(bad("reserved bytes not zero"));
        }
        let index = c.u32()?;
        let lba = c.u64()?;
        let len = c.u32()?;
        if len == 0 || len > MAX_REGION || !len.is_multiple_of(sector_size) {
            return Err(bad("region length"));
        }
        let bytes = c
            .take(usize::try_from(len).map_err(|_| bad("region length"))?)?
            .to_vec();
        if lba
            .checked_mul(u64::from(sector_size))
            .and_then(|o| o.checked_add(u64::from(len)))
            .is_none_or(|end| end > disk_size)
        {
            return Err(bad("region outside the disk"));
        }
        if regions
            .iter()
            .any(|r: &Region| r.kind == kind && r.index == index)
        {
            return Err(bad("duplicate region"));
        }
        regions.push(Region {
            kind,
            index,
            lba,
            bytes,
        });
    }
    let n = c.u32()?;
    if n > MAX_ESP_FILES {
        return Err(bad("too many ESP files"));
    }
    let mut esp_files = Vec::new();
    for _ in 0..n {
        let len = c.u16()?;
        if len == 0 || len > MAX_PATH {
            return Err(bad("ESP path length"));
        }
        let path = std::str::from_utf8(c.take(usize::from(len))?)
            .map_err(|_| bad("ESP path is not UTF-8"))?
            .to_owned();
        let size = c.u64()?;
        let hashed = c.u8()?;
        let hash: [u8; 32] = c.take(32)?.try_into().map_err(|_| bad("truncated"))?;
        let sha256 = match hashed {
            0 => None,
            1 => Some(hash),
            _ => return Err(bad("hash flag")),
        };
        esp_files.push(EspEntry { path, size, sha256 });
    }
    if c.at != body.len() {
        return Err(bad("trailing bytes"));
    }
    Ok(Baseline {
        sector_size,
        disk_size,
        created,
        regions,
        esp_files,
    })
}

/// Writes `bytes` to the new file `path` (create-new: never overwrites).
///
/// # Errors
/// I/O errors, including an existing file.
pub fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Reads a baseline file (bounded).
///
/// # Errors
/// I/O errors or a file over [`MAX_FILE`].
pub fn read_file(path: &Path) -> Result<Vec<u8>, BaselineError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > u64::try_from(MAX_FILE).unwrap_or(u64::MAX) {
        return Err(BaselineError::Format("file size"));
    }
    Ok(std::fs::read(path)?)
}

/// Creates a new random key and stores it at `path` (create-new; DPAPI on Windows, mode 0600
/// on Unix).
///
/// # Errors
/// Randomness, I/O or DPAPI failures; an existing file.
pub fn create_key(path: &Path) -> Result<BaselineKey, BaselineError> {
    let mut key: BaselineKey = Zeroizing::new([0_u8; KEY_LEN]);
    getrandom::fill(key.as_mut_slice()).map_err(|e| BaselineError::Key(e.to_string()))?;
    let stored = keyfile::encode(&key)?;
    #[cfg(windows)]
    {
        // The DPAPI blob is machine-scope (any process of the machine can unwrap it), so the
        // file itself must be readable only by SYSTEM, Administrators and its creator: a
        // protected DACL set on the new file through its creating handle (D-258).
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| BaselineError::Key("key path has no file name".into()))?;
        let dir =
            av_fs::open_dir_no_follow(parent).map_err(|e| BaselineError::Key(e.to_string()))?;
        let f = dir.create_new(name)?;
        f.make_private()?;
        let mut w = f.file();
        w.write_all(&stored)?;
        w.sync_all()?;
    }
    #[cfg(not(windows))]
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path)?;
        f.write_all(&stored)?;
        f.sync_all()?;
    }
    Ok(key)
}

/// Loads the key stored at `path`.
///
/// # Errors
/// Missing file, wrong size, group/other permissions (Unix), DPAPI failure (Windows).
pub fn load_key(path: &Path) -> Result<BaselineKey, BaselineError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > 16 * 1024 {
        return Err(BaselineError::Key("not a regular key file".to_owned()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(BaselineError::Key(
                "key file is readable or writable by group/other (expected mode 0600)".to_owned(),
            ));
        }
    }
    let raw = Zeroizing::new(std::fs::read(path)?);
    keyfile::decode(&raw)
}

#[cfg(unix)]
mod keyfile {
    use zeroize::Zeroizing;

    use super::{BaselineError, BaselineKey, KEY_LEN};

    #[allow(clippy::unnecessary_wraps)] // same signature as the Windows version
    pub(super) fn encode(key: &BaselineKey) -> Result<Zeroizing<Vec<u8>>, BaselineError> {
        Ok(Zeroizing::new(key.to_vec()))
    }

    pub(super) fn decode(raw: &[u8]) -> Result<BaselineKey, BaselineError> {
        let k: [u8; KEY_LEN] = raw
            .try_into()
            .map_err(|_| BaselineError::Key("wrong key size".to_owned()))?;
        Ok(Zeroizing::new(k))
    }
}

#[cfg(windows)]
mod keyfile {
    use std::io;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    };
    use zeroize::Zeroizing;

    use super::{BaselineError, BaselineKey, KEY_LEN};

    /// Marks a DPAPI-wrapped key file.
    const MAGIC: &[u8] = b"OAVBK-DPAPI-1\n";
    /// Domain separation from other DPAPI users (not a secret).
    const ENTROPY: &[u8] = b"openav boot baseline key v1";

    /// A DPAPI output blob, wiped and freed on drop.
    struct OutBlob(CRYPT_INTEGER_BLOB);

    impl OutBlob {
        fn empty() -> Self {
            Self(CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            })
        }

        fn as_slice(&self) -> &[u8] {
            if self.0.pbData.is_null() {
                return &[];
            }
            let len = usize::try_from(self.0.cbData).unwrap_or(0);
            // SAFETY: after a successful DPAPI call `pbData` points to `cbData` initialized,
            // OS-allocated bytes owned by this value until drop; the slice borrows `self`.
            unsafe { std::slice::from_raw_parts(self.0.pbData, len) }
        }
    }

    impl Drop for OutBlob {
        fn drop(&mut self) {
            if self.0.pbData.is_null() {
                return;
            }
            let len = usize::try_from(self.0.cbData).unwrap_or(0);
            // SAFETY: `pbData` points to `len` writable bytes owned by this value.
            unsafe { std::ptr::write_bytes(self.0.pbData, 0, len) };
            // SAFETY: DPAPI allocated the buffer with LocalAlloc; it is freed exactly once here.
            unsafe { LocalFree(self.0.pbData.cast()) };
        }
    }

    fn in_blob(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(io::Error::other)?,
            // The API declares the pointer mutable but only reads input blobs.
            pbData: data.as_ptr().cast_mut(),
        })
    }

    pub(super) fn encode(key: &BaselineKey) -> Result<Zeroizing<Vec<u8>>, BaselineError> {
        let input = in_blob(key.as_slice())?;
        let entropy = in_blob(ENTROPY)?;
        let mut out = OutBlob::empty();
        // SAFETY: `input` and `entropy` describe live slices and are only read; optional
        // parameters are null; `out.0` receives an OS-allocated buffer owned by `OutBlob`.
        let ok = unsafe {
            CryptProtectData(
                &raw const input,
                std::ptr::null(),
                &raw const entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out.0,
            )
        };
        if ok == 0 || out.0.pbData.is_null() {
            return Err(BaselineError::Io(io::Error::last_os_error()));
        }
        let mut v = MAGIC.to_vec();
        v.extend_from_slice(out.as_slice());
        Ok(Zeroizing::new(v))
    }

    pub(super) fn decode(raw: &[u8]) -> Result<BaselineKey, BaselineError> {
        let blob = raw
            .strip_prefix(MAGIC)
            .ok_or_else(|| BaselineError::Key("not a DPAPI-wrapped key file".to_owned()))?;
        let input = in_blob(blob)?;
        let entropy = in_blob(ENTROPY)?;
        let mut out = OutBlob::empty();
        // SAFETY: as in `encode`; the description output pointer is null.
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input,
                std::ptr::null_mut(),
                &raw const entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out.0,
            )
        };
        if ok == 0 || out.0.pbData.is_null() {
            return Err(BaselineError::Key(
                "DPAPI could not unwrap the key (damaged, or wrapped on another machine)"
                    .to_owned(),
            ));
        }
        let k: [u8; KEY_LEN] = out
            .as_slice()
            .try_into()
            .map_err(|_| BaselineError::Key("wrong key size".to_owned()))?;
        Ok(Zeroizing::new(k))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn sample() -> Baseline {
        Baseline {
            sector_size: 512,
            disk_size: 1 << 20,
            created: 1_767_225_600,
            regions: vec![Region {
                kind: RegionKind::Mbr,
                index: 0,
                lba: 0,
                bytes: vec![7; 512],
            }],
            esp_files: vec![EspEntry {
                path: "/EFI/Boot/BOOTX64.EFI".into(),
                size: 10,
                sha256: Some([1; 32]),
            }],
        }
    }

    #[test]
    fn round_trip_and_tamper_detection() {
        let key: BaselineKey = Zeroizing::new([9; 32]);
        let b = sample();
        let enc = b.encode(&key).unwrap();
        assert_eq!(Baseline::load(&enc, &key).unwrap(), b);
        assert_eq!(decode_unverified(&enc).unwrap(), b);
        for i in [0, 20, 60, enc.len() - 1] {
            let mut t = enc.clone();
            t[i] ^= 1;
            assert!(
                matches!(Baseline::load(&t, &key), Err(BaselineError::BadTag)),
                "byte {i}"
            );
        }
        let other: BaselineKey = Zeroizing::new([8; 32]);
        assert!(matches!(
            Baseline::load(&enc, &other),
            Err(BaselineError::BadTag)
        ));
    }

    #[test]
    fn rejects_malformed_bodies() {
        let mut b = sample();
        b.regions[0].lba = 1 << 40;
        let key: BaselineKey = Zeroizing::new([9; 32]);
        let enc = b.encode(&key).unwrap();
        assert!(matches!(
            Baseline::load(&enc, &key),
            Err(BaselineError::Format(_))
        ));
        let mut b = sample();
        b.regions[0].bytes.pop();
        let enc = b.encode(&key).unwrap();
        assert!(matches!(
            Baseline::load(&enc, &key),
            Err(BaselineError::Format(_))
        ));
        assert!(decode_unverified(&[0; 10]).is_err());
    }

    #[test]
    fn key_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("boot.key");
        let k = create_key(&p).unwrap();
        assert_eq!(load_key(&p).unwrap(), k);
        assert!(create_key(&p).is_err(), "never overwrites");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_key(&p).is_err());
        }
    }
}
