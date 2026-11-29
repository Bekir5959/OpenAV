// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! SHA-256 hash databases: known-malicious files (signal `HASH-SHA256`) and the clean-hash list
//! (reputation only, D-64).
//!
//! Two on-disk formats are accepted; [`HashDb::open`] tells them apart by the first eight bytes:
//!
//! * **Text** (one entry per line, UTF-8), converted on load into a sorted in-memory table
//!   (the *memory backend*, at most [`MAX_TEXT_ENTRIES`] entries):
//!
//!   ```text
//!   # comment
//!   <64 hex chars>  <optional free-text name>
//!   ```
//!
//! * **`AVHASHDB` v2** ([`v2`], D-72): sorted 32-byte records behind a 65,537-entry fan-out
//!   table and a BinaryFuse16 front filter, built offline by [`build`] (`av-cli hashdb build`).
//!   Only the filter and the fan-out table live on the heap (≈ 23 MB at 10 M entries); a filter
//!   hit reads the record bucket with positioned reads. No memory mapping (K-3).
//!
//! Only SHA-256 is used for verdicts (MD5/SHA-1 collisions make them unsuitable, THREAT_MODEL
//! T-35). Signal ID: `HASH-SHA256`.
//!
//! Parser of untrusted input (hash DB files come from updates): covered by the `hashdb_parse`
//! (text) and `hashdb_v2_open` (binary) fuzz targets.

pub mod build;
pub mod v2;

use std::fmt;
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use av_core::{Signal, SignalSource};
use serde::Serialize;
use sha2::{Digest, Sha256};

use self::v2::{HashDbV2, ReadAt, V2Error};

/// Signal ID for a hash database match.
pub const HASH_SHA256: &str = "HASH-SHA256";

/// Maximum accepted name length per entry (longer names are truncated).
const MAX_NAME_LEN: usize = 256;

/// Most entries the text format may hold (D-72): larger lists must be converted with
/// `av-cli hashdb build`, so that they do not cost ≈ 50 bytes of heap per entry.
pub const MAX_TEXT_ENTRIES: usize = 1_000_000;

/// Longest line the streaming text reader ([`HashDb::read_text`], the builder) accepts, without
/// the line break.
pub const MAX_TEXT_LINE: usize = 4096;

/// A 32-byte SHA-256 digest.
pub type Sha256Digest = [u8; 32];

/// Computes the SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Sha256Digest {
    Sha256::digest(data).into()
}

/// Lower-case hex encoding.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(char::from(
            HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        s.push(char::from(
            HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    s
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Parses exactly 64 hex characters into a digest.
#[must_use]
pub fn parse_sha256_hex(s: &str) -> Option<Sha256Digest> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let (hi, lo) = match pair {
            [h, l] => (hex_val(*h)?, hex_val(*l)?),
            _ => return None,
        };
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// What a database is for. A v2 file records it in its header and is refused in the other slot
/// (`--hashdb` takes `malicious`, `--clean-hashdb` takes `clean`; D-72).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DbKind {
    /// Known-malicious files: a match is a decisive `HASH-SHA256` signal.
    Malicious,
    /// Known-clean files: a match makes the object `Known` (reputation only, D-64).
    Clean,
}

impl DbKind {
    /// The header value (`1` malicious, `2` clean).
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            Self::Malicious => 1,
            Self::Clean => 2,
        }
    }

    /// The kind for a header value.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Malicious),
            2 => Some(Self::Clean),
            _ => None,
        }
    }

    /// Lower-case name (`malicious` / `clean`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Clean => "clean",
        }
    }
}

impl fmt::Display for DbKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error while loading a hash database in the text format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDbError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for HashDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hash database line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for HashDbError {}

/// Error while opening a hash database file ([`HashDb::open`]).
#[derive(Debug)]
pub enum LoadError {
    /// The file could not be opened or read.
    Io(String),
    /// A malformed text database (the whole file is rejected).
    Text(HashDbError),
    /// A malformed or inconsistent v2 database (the whole file is rejected).
    V2(V2Error),
    /// The file is empty, or shorter than the v2 magic while starting like it: a truncated
    /// copy or download, never a valid (empty) database (audit finding L-4, D-93).
    Truncated(String),
    /// A v2 database of the other kind (for example a clean list given as `--hashdb`).
    WrongKind {
        /// The slot it was opened for.
        expected: DbKind,
        /// The kind its header names.
        found: DbKind,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => f.write_str(e),
            Self::Text(e) => e.fmt(f),
            Self::V2(e) => write!(f, "hash database v2: {e}"),
            Self::Truncated(e) => f.write_str(e),
            Self::WrongKind { expected, found } => write!(
                f,
                "hash database v2 of kind `{found}` cannot be used as a {expected} database"
            ),
        }
    }
}

impl std::error::Error for LoadError {}

/// Result of a malicious-database lookup ([`HashDb::lookup`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Lookup {
    /// The digest is listed: a decisive `Malicious` signal.
    Hit(Signal),
    /// The digest is not listed.
    Miss,
    /// The database could not be read: the caller must report the object as incomplete
    /// (never treat this as a miss).
    Error(String),
}

/// A v2 database opened for lookups, over any [`ReadAt`] source.
pub type FileDb = HashDbV2<Box<dyn ReadAt + Send + Sync>>;

/// The sorted in-memory table behind the text format and [`HashDb::insert`].
#[derive(Debug, Clone, Default)]
struct MemoryDb {
    /// Sorted by digest, unique.
    entries: Vec<(Sha256Digest, Box<str>)>,
}

impl MemoryDb {
    /// Builds the table; for repeated digests the last name wins (as the text format always
    /// behaved).
    fn from_entries(mut entries: Vec<(Sha256Digest, Box<str>)>) -> Self {
        entries.reverse();
        // Stable: among equal digests the reversed input order (last line first) is kept.
        entries.sort_by_key(|e| e.0);
        entries.dedup_by(|later, kept| later.0 == kept.0);
        Self { entries }
    }

    fn get(&self, digest: &Sha256Digest) -> Option<&str> {
        self.entries
            .binary_search_by(|(d, _)| d.cmp(digest))
            .ok()
            .and_then(|i| self.entries.get(i))
            .map(|(_, name)| &**name)
    }

    fn insert(&mut self, digest: Sha256Digest, name: Box<str>) {
        match self.entries.binary_search_by(|(d, _)| d.cmp(&digest)) {
            Ok(i) => {
                if let Some(slot) = self.entries.get_mut(i) {
                    slot.1 = name;
                }
            }
            Err(i) => self.entries.insert(i, (digest, name)),
        }
    }
}

/// A set of SHA-256 digests with optional names: the in-memory table (text format, entries
/// added with [`HashDb::insert`]) plus, optionally, a v2 database file.
///
/// Lookups consult the in-memory table first, then the file. A v2 database remembers the kind
/// it was opened as ([`HashDb::kind`]); using it for the other purpose fails every lookup
/// (never silently).
#[derive(Debug, Clone, Default)]
pub struct HashDb {
    memory: MemoryDb,
    file: Option<Arc<FileDb>>,
}

impl HashDb {
    /// An empty database.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses the text format. Rejects the whole file on the first malformed line (a partially
    /// loaded signature database would silently weaken detection) and on more than
    /// [`MAX_TEXT_ENTRIES`] entries.
    ///
    /// # Errors
    /// The first malformed line, or the first entry beyond the cap.
    pub fn parse(text: &str) -> Result<Self, HashDbError> {
        let mut entries = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx.saturating_add(1);
            if let Some((digest, name)) = parse_line(raw).map_err(|message| HashDbError {
                line: line_no,
                message: message.to_string(),
            })? {
                push_capped(&mut entries, digest, name, line_no)?;
            }
        }
        Ok(Self {
            memory: MemoryDb::from_entries(entries),
            file: None,
        })
    }

    /// Reads the text format from a stream (lines of at most [`MAX_TEXT_LINE`] bytes, at most
    /// [`MAX_TEXT_ENTRIES`] entries); otherwise like [`HashDb::parse`].
    ///
    /// # Errors
    /// The first malformed, overlong or non-UTF-8 line, a read error (reported with the line
    /// it happened on), or the first entry beyond the cap.
    pub fn read_text<R: BufRead>(reader: R) -> Result<Self, HashDbError> {
        let mut entries = Vec::new();
        for_each_text_entry(reader, |line_no, digest, name| {
            push_capped(&mut entries, digest, name, line_no)
        })?;
        Ok(Self {
            memory: MemoryDb::from_entries(entries),
            file: None,
        })
    }

    /// Opens a database file, telling the formats apart by the magic `AVHASHDB` (v2) — anything
    /// else is read as text. An empty file, or one shorter than the magic that starts like it,
    /// is rejected ([`LoadError::Truncated`], D-93). The file is opened without following links
    /// ([`av_fs::open_file_deny_write`]: on Windows nobody can write, rename or delete it while
    /// it is open); a v2 file keeps that handle for the database's lifetime and is fully
    /// validated first ([`v2::HashDbV2::open`]). A v2 file whose kind differs from `slot` is
    /// rejected; the text format has no kind and fits either slot.
    ///
    /// # Errors
    /// See [`LoadError`].
    pub fn open(path: &Path, slot: DbKind) -> Result<Self, LoadError> {
        let shown = path.display();
        let file = av_fs::open_file_deny_write(path)
            .map_err(|e| LoadError::Io(format!("cannot open {shown}: {e}")))?;
        let size = file
            .file()
            .metadata()
            .map_err(|e| LoadError::Io(format!("cannot read {shown}: {e}")))?
            .len();
        let mut magic = [0u8; 8];
        // L-4 (D-93): an empty file or the start of a v2 file cut short is never read as an
        // empty text database.
        if size == 0 {
            return Err(LoadError::Truncated(format!("{shown} is empty")));
        }
        if size < magic.len() as u64 {
            let mut head = vec![0u8; usize::try_from(size).unwrap_or(0)];
            av_fs::read_exact_at(file.file(), &mut head, 0)
                .map_err(|e| LoadError::Io(format!("cannot read {shown}: {e}")))?;
            if v2::MAGIC.starts_with(&head) {
                return Err(LoadError::Truncated(format!(
                    "{shown} is a truncated hash database v2 ({size} bytes)"
                )));
            }
        }
        let is_v2 = size >= magic.len() as u64
            && av_fs::read_exact_at(file.file(), &mut magic, 0)
                .map_err(|e| LoadError::Io(format!("cannot read {shown}: {e}")))
                .map(|()| &magic == v2::MAGIC)?;
        if is_v2 {
            return Self::from_v2(Box::new(file), slot);
        }
        // Windows positioned reads move the file position: start the text read at 0.
        let mut handle = file.file();
        handle
            .seek(SeekFrom::Start(0))
            .map_err(|e| LoadError::Io(format!("cannot read {shown}: {e}")))?;
        Self::read_text(std::io::BufReader::new(handle)).map_err(LoadError::Text)
    }

    /// Validates a v2 database from `source` ([`v2::HashDbV2::open`]) and uses it for `slot`.
    ///
    /// # Errors
    /// [`LoadError::V2`] for any validation failure, [`LoadError::WrongKind`] if the header
    /// names the other kind.
    pub fn from_v2(source: Box<dyn ReadAt + Send + Sync>, slot: DbKind) -> Result<Self, LoadError> {
        // A well-formed header of the other kind is refused before the (long) validation pass;
        // anything else is left to the full validation.
        let mut raw = [0u8; v2::HEADER_LEN as usize];
        if source.read_exact_at(&mut raw, 0).is_ok()
            && let Ok(header) = v2::Header::decode(&raw)
            && header.kind != slot
        {
            return Err(LoadError::WrongKind {
                expected: slot,
                found: header.kind,
            });
        }
        let db = HashDbV2::open(source).map_err(LoadError::V2)?;
        if db.kind() != slot {
            return Err(LoadError::WrongKind {
                expected: slot,
                found: db.kind(),
            });
        }
        Ok(Self {
            memory: MemoryDb::default(),
            file: Some(Arc::new(db)),
        })
    }

    /// In-process identity of the database contents (D-86): SHA-256 over every digest and
    /// name of the in-memory table and the encoded header of the v2 file (which holds the
    /// body's SHA-256, the kind and the version). Two databases with the same fingerprint
    /// answer every lookup alike. Part of [`crate::engine::Engine::definitions_fingerprint`].
    #[must_use]
    pub fn fingerprint(&self) -> Sha256Digest {
        let mut h = Sha256::new();
        h.update(b"av-scan hash database v1\0");
        h.update((self.memory.entries.len() as u64).to_le_bytes());
        for (digest, name) in &self.memory.entries {
            h.update(digest);
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
        }
        match &self.file {
            Some(file) => {
                h.update([1]);
                h.update(file.header().encode());
            }
            None => h.update([0]),
        }
        h.finalize().into()
    }

    /// Number of entries (in-memory entries plus the records of the v2 file; a digest present
    /// in both counts twice).
    #[must_use]
    pub fn len(&self) -> usize {
        let file = self.file.as_ref().map_or(0, |f| {
            usize::try_from(f.header().record_count).unwrap_or(usize::MAX)
        });
        self.memory.entries.len().saturating_add(file)
    }

    /// Whether the database is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The kind of the v2 file, if one is loaded (`None` for text and in-memory entries).
    #[must_use]
    pub fn kind(&self) -> Option<DbKind> {
        self.file.as_ref().map(|f| f.kind())
    }

    /// The v2 file, if one is loaded.
    #[must_use]
    pub fn v2(&self) -> Option<&FileDb> {
        self.file.as_deref()
    }

    /// Adds an in-memory entry (on top of a v2 file, if one is loaded).
    pub fn insert(&mut self, digest: Sha256Digest, name: impl Into<String>) {
        self.memory.insert(digest, name.into().into_boxed_str());
    }

    /// Looks `digest` up as a **malicious** database: a match is a decisive `Malicious` signal.
    /// A read error of the v2 file, or a v2 file of kind `clean`, is [`Lookup::Error`].
    #[must_use]
    pub fn lookup(&self, digest: &Sha256Digest) -> Lookup {
        if let Some(name) = self.memory.get(digest) {
            return Lookup::Hit(hit_signal(digest, name));
        }
        let Some(file) = &self.file else {
            return Lookup::Miss;
        };
        if file.kind() != DbKind::Malicious {
            return Lookup::Error(wrong_slot(file.kind(), DbKind::Malicious));
        }
        match file.find(digest) {
            Ok(None) => Lookup::Miss,
            Ok(Some(index)) => match file.label(index) {
                Ok(label) => Lookup::Hit(hit_signal(digest, label.unwrap_or(""))),
                Err(e) => Lookup::Error(format!("hash database read failed: {e}")),
            },
            Err(e) => Lookup::Error(format!("hash database read failed: {e}")),
        }
    }

    /// Looks `digest` up as a **clean-hash list** (never a signal, D-64).
    ///
    /// # Errors
    /// A read error of the v2 file, or a v2 file of kind `malicious`: the caller reports the
    /// object as incomplete and does not treat it as known.
    pub fn lookup_clean(&self, digest: &Sha256Digest) -> Result<bool, String> {
        if self.memory.get(digest).is_some() {
            return Ok(true);
        }
        let Some(file) = &self.file else {
            return Ok(false);
        };
        if file.kind() != DbKind::Clean {
            return Err(wrong_slot(file.kind(), DbKind::Clean));
        }
        file.find(digest)
            .map(|found| found.is_some())
            .map_err(|e| format!("clean-hash list read failed: {e}"))
    }

    /// Whether `digest` is in the database: [`HashDb::lookup_clean`] without the error. A read
    /// error counts as "not listed" here, so only use this for in-memory databases or where
    /// that is acceptable (tests); the engine uses `lookup_clean`.
    #[must_use]
    pub fn contains(&self, digest: &Sha256Digest) -> bool {
        self.lookup_clean(digest).unwrap_or(false)
    }

    /// Looks up a digest and returns a decisive `Malicious` signal on a match:
    /// [`HashDb::lookup`] without the error. A read error counts as "no match" here, so only use
    /// this for in-memory databases or where that is acceptable (tests); the engine uses
    /// `lookup`.
    #[must_use]
    pub fn check(&self, digest: &Sha256Digest) -> Option<Signal> {
        match self.lookup(digest) {
            Lookup::Hit(signal) => Some(signal),
            Lookup::Miss | Lookup::Error(_) => None,
        }
    }
}

fn wrong_slot(found: DbKind, used_as: DbKind) -> String {
    format!("hash database of kind `{found}` used as a {used_as} database")
}

fn hit_signal(digest: &Sha256Digest, name: &str) -> Signal {
    let what = if name.is_empty() {
        "known malicious file"
    } else {
        name
    };
    Signal::malicious(
        SignalSource::Hash,
        100,
        100,
        HASH_SHA256,
        format!(
            "SHA-256 {} matches the hash database ({what})",
            to_hex(digest)
        ),
    )
}

fn push_capped(
    entries: &mut Vec<(Sha256Digest, Box<str>)>,
    digest: Sha256Digest,
    name: &str,
    line_no: usize,
) -> Result<(), HashDbError> {
    if entries.len() >= MAX_TEXT_ENTRIES {
        return Err(HashDbError {
            line: line_no,
            message: format!(
                "more than {MAX_TEXT_ENTRIES} entries: convert the list with `av-cli hashdb build`"
            ),
        });
    }
    let name: String = name.chars().take(MAX_NAME_LEN).collect();
    entries.push((digest, name.into_boxed_str()));
    Ok(())
}

/// Parses one text line: `None` for blank and comment lines, else the digest and the trimmed
/// (untruncated) name.
pub(crate) fn parse_line(raw: &str) -> Result<Option<(Sha256Digest, &str)>, &'static str> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let (hex, name) = match line.split_once(char::is_whitespace) {
        Some((h, n)) => (h, n.trim()),
        None => (line, ""),
    };
    let digest = parse_sha256_hex(hex).ok_or("expected 64 hexadecimal characters (SHA-256)")?;
    Ok(Some((digest, name)))
}

/// Streams the text format line by line (at most [`MAX_TEXT_LINE`] bytes per line, UTF-8),
/// calling `f(line_no, digest, name)` for every entry. Stops at the first error.
pub(crate) fn for_each_text_entry<R: BufRead>(
    mut reader: R,
    mut f: impl FnMut(usize, Sha256Digest, &str) -> Result<(), HashDbError>,
) -> Result<(), HashDbError> {
    let mut buf = Vec::with_capacity(256);
    let limit = u64::try_from(MAX_TEXT_LINE)
        .unwrap_or(u64::MAX)
        .saturating_add(2);
    let mut line_no: usize = 0;
    loop {
        line_no = line_no.saturating_add(1);
        buf.clear();
        let n = (&mut reader)
            .take(limit)
            .read_until(b'\n', &mut buf)
            .map_err(|e| HashDbError {
                line: line_no,
                message: format!("read error: {e}"),
            })?;
        if n == 0 {
            return Ok(());
        }
        let mut line = buf.as_slice();
        if let Some(rest) = line.strip_suffix(b"\n") {
            line = rest.strip_suffix(b"\r").unwrap_or(rest);
        }
        if line.len() > MAX_TEXT_LINE {
            return Err(HashDbError {
                line: line_no,
                message: format!("line longer than {MAX_TEXT_LINE} bytes"),
            });
        }
        let text = std::str::from_utf8(line).map_err(|_| HashDbError {
            line: line_no,
            message: "line is not valid UTF-8".to_string(),
        })?;
        let parsed = parse_line(text).map_err(|message| HashDbError {
            line: line_no,
            message: message.to_string(),
        })?;
        if let Some((digest, name)) = parsed {
            f(line_no, digest, name)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_roundtrip_and_rejects_bad_input() {
        let d = sha256(b"x");
        assert_eq!(parse_sha256_hex(&to_hex(&d)), Some(d));
        assert_eq!(parse_sha256_hex(&to_hex(&d).to_uppercase()), Some(d));
        assert!(parse_sha256_hex("zz").is_none());
        assert!(parse_sha256_hex(&"g".repeat(64)).is_none());
        assert!(parse_sha256_hex(&"a".repeat(63)).is_none());
        assert!(parse_sha256_hex("é".repeat(32).as_str()).is_none());
    }

    #[test]
    fn parse_and_check() {
        let d = sha256(b"evil");
        let text = format!("# header\n\n{}  Test.Family\n", to_hex(&d));
        let db = HashDb::parse(&text).unwrap();
        assert_eq!(db.len(), 1);
        let s = db.check(&d).unwrap();
        assert_eq!(s.id, HASH_SHA256);
        assert_eq!(s.source, SignalSource::Hash);
        assert!(s.reason.contains("Test.Family"));
        assert!(db.check(&sha256(b"good")).is_none());
    }

    #[test]
    fn malformed_line_rejects_whole_file() {
        let d = to_hex(&sha256(b"evil"));
        let err = HashDb::parse(&format!("{d}\nnot-a-hash\n")).unwrap_err();
        assert_eq!(err.line, 2);
    }

    #[test]
    fn long_names_are_truncated() {
        let d = sha256(b"evil");
        let db = HashDb::parse(&format!("{} {}", to_hex(&d), "n".repeat(10_000))).unwrap();
        assert!(db.check(&d).unwrap().reason.len() < 1000);
    }

    // --- D-72: memory backend, streaming reader, caps ---

    #[test]
    fn repeated_digest_keeps_the_last_name_and_counts_once() {
        let d = to_hex(&sha256(b"evil"));
        let db = HashDb::parse(&format!("{d} First\n{d} Second\n")).unwrap();
        assert_eq!(db.len(), 1);
        assert!(
            db.check(&sha256(b"evil"))
                .unwrap()
                .reason
                .contains("Second")
        );
    }

    #[test]
    fn memory_backend_is_sorted_and_insert_overrides() {
        let mut db = HashDb::new();
        for i in 0u32..500 {
            db.insert(sha256(&i.to_le_bytes()), format!("n{i}"));
        }
        db.insert(sha256(&7u32.to_le_bytes()), "seven");
        assert_eq!(db.len(), 500);
        assert!(db.memory.entries.windows(2).all(|w| w[0].0 < w[1].0));
        for i in 0u32..500 {
            let want = if i == 7 {
                "seven".to_string()
            } else {
                format!("n{i}")
            };
            assert!(
                db.check(&sha256(&i.to_le_bytes()))
                    .unwrap()
                    .reason
                    .contains(&want)
            );
        }
        assert!(db.check(&sha256(b"nope")).is_none());
        assert!(db.lookup_clean(&sha256(&3u32.to_le_bytes())).unwrap());
        assert_eq!(db.lookup(&sha256(b"nope")), Lookup::Miss);
    }

    #[test]
    fn streaming_reader_matches_parse_and_enforces_line_limit() {
        let a = to_hex(&sha256(b"a"));
        let b = to_hex(&sha256(b"b"));
        let text = format!("# c\r\n{a} Name A\r\n\r\n{b}\n");
        let db = HashDb::read_text(text.as_bytes()).unwrap();
        assert_eq!(db.len(), 2);
        assert!(db.check(&sha256(b"a")).unwrap().reason.contains("Name A"));
        assert!(db.check(&sha256(b"b")).is_some());
        // A line of exactly MAX_TEXT_LINE bytes is accepted, one byte more is rejected.
        let ok = format!("{a} {}\n", "n".repeat(MAX_TEXT_LINE - 65));
        assert!(HashDb::read_text(ok.as_bytes()).is_ok());
        let long = format!("{b}\n{a} {}\n", "n".repeat(MAX_TEXT_LINE - 64));
        let err = HashDb::read_text(long.as_bytes()).unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("longer"), "{err}");
        let err = HashDb::read_text(&b"\xff\xfe\n"[..]).unwrap_err();
        assert!(err.message.contains("UTF-8"), "{err}");
        let err = HashDb::read_text(format!("{a}\nzz\n").as_bytes()).unwrap_err();
        assert_eq!(err.line, 2);
    }

    #[test]
    fn text_entry_cap_points_to_the_converter() {
        let mut text = String::with_capacity((MAX_TEXT_ENTRIES + 1) * 65);
        for i in 0..=MAX_TEXT_ENTRIES as u64 {
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&i.to_le_bytes());
            text.push_str(&to_hex(&d));
            text.push('\n');
        }
        let err = HashDb::parse(&text).unwrap_err();
        assert_eq!(err.line, MAX_TEXT_ENTRIES + 1);
        assert!(err.message.contains("hashdb build"), "{err}");
        let err = HashDb::read_text(text.as_bytes()).unwrap_err();
        assert_eq!(err.line, MAX_TEXT_ENTRIES + 1);
        // Exactly the cap is accepted.
        let cut = text.len() - 65;
        assert_eq!(HashDb::parse(&text[..cut]).unwrap().len(), MAX_TEXT_ENTRIES);
    }
}
