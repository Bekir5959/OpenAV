// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Offline builder for `AVHASHDB` v2 databases (`av-cli hashdb build`, D-72).
//!
//! Input is the text format, streamed line by line ([`Collector::read_text`]: lines ≤ 4 KiB,
//! the whole input rejected on the first bad line). Entries are sorted and de-duplicated; names
//! become labels (control characters replaced by `?`, cut to 64 bytes at a character
//! boundary, at most 65,535 distinct labels). The BinaryFuse16 filter is built with `xorf`
//! (the only place `xorf` is used, K-7); its construction is deterministic, so the same input
//! gives the same file except for `created_unix`.
//!
//! [`build_file`] writes to a temporary file in the target directory, syncs it, validates it
//! completely with [`HashDbV2::open`] and only then renames it over the target: an invalid
//! database is never published.
//!
//! Memory at 10 M entries: ≈ 360 MB of entries, 80 MB of filter keys and ≈ 270 MB of `xorf`
//! scratch space (an offline tool; measured numbers in D-72).

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use xorf::BinaryFuse16;

use super::v2::{
    FILTER_BINARY_FUSE16, FILTER_NONE, FLAG_LABELS, FilterParams, HEADER_LEN, HashDbV2, Header,
    Layout, MAX_LABEL_LEN, MAX_LABELS, MAX_RECORDS, SIGNATURE_BYTES, filter_key,
};
use super::{DbKind, HashDbError, Sha256Digest, for_each_text_entry};

/// Build parameters.
#[derive(Debug, Clone, Copy)]
pub struct BuildOptions {
    /// What the database is for.
    pub kind: DbKind,
    /// Monotonic database version.
    pub db_version: u64,
    /// Build time (Unix seconds).
    pub created_unix: u64,
}

/// What a build produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildStats {
    /// Unique records written.
    pub records: u64,
    /// Input entries merged into an earlier entry with the same digest.
    pub duplicates: u64,
    /// Distinct labels.
    pub labels: usize,
    /// Filter fingerprints (0 without a filter).
    pub fingerprints: u32,
    /// File size in bytes.
    pub bytes: u64,
}

/// Why a build failed. Nothing is published on failure.
#[derive(Debug)]
pub enum BuildError {
    /// A malformed input line (`source` names the input).
    Input {
        /// Input name.
        source: String,
        /// The parse error.
        error: HashDbError,
    },
    /// More than [`MAX_RECORDS`] entries or [`MAX_LABELS`] labels.
    TooLarge(String),
    /// `xorf` could not construct the filter (for example adversarial keys).
    Filter(String),
    /// Writing or renaming failed.
    Io(String),
    /// The written file failed validation (a builder bug; the file is not published).
    Validation(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input { source, error } => write!(f, "{source}: {error}"),
            Self::TooLarge(m) | Self::Filter(m) | Self::Io(m) | Self::Validation(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for BuildError {}

fn io_error(context: &str) -> impl Fn(io::Error) -> BuildError + '_ {
    move |e| BuildError::Io(format!("{context}: {e}"))
}

/// One collected entry: digest and label id (0 = none).
#[derive(Debug, Clone, Copy)]
struct Entry {
    digest: Sha256Digest,
    label: u32,
}

/// Collects entries for a build (streaming text input or direct pushes).
#[derive(Debug, Default)]
pub struct Collector {
    entries: Vec<Entry>,
    ids: HashMap<Box<str>, u32>,
    labels: Vec<Box<str>>,
}

/// The label text stored for an entry name: control characters become `?`, the result is cut
/// to [`MAX_LABEL_LEN`] bytes at a character boundary and trimmed.
#[must_use]
pub fn label_text(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_LABEL_LEN));
    for c in name.chars() {
        let c = if c.is_control() { '?' } else { c };
        if out.len().saturating_add(c.len_utf8()) > MAX_LABEL_LEN {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

impl Collector {
    /// An empty collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Entries collected so far (duplicates included).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing was collected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds one entry.
    ///
    /// # Errors
    /// More than [`MAX_RECORDS`] entries or [`MAX_LABELS`] distinct labels.
    pub fn push(&mut self, digest: Sha256Digest, name: &str) -> Result<(), BuildError> {
        if self.entries.len() as u64 >= MAX_RECORDS {
            return Err(BuildError::TooLarge(format!(
                "more than {MAX_RECORDS} entries"
            )));
        }
        let text = label_text(name);
        let label = if text.is_empty() {
            0
        } else if let Some(id) = self.ids.get(text.as_str()) {
            *id
        } else {
            if self.labels.len() >= MAX_LABELS as usize {
                return Err(BuildError::TooLarge(format!(
                    "more than {MAX_LABELS} distinct labels"
                )));
            }
            self.labels.push(text.clone().into_boxed_str());
            let id = u32::try_from(self.labels.len()).unwrap_or(u32::MAX);
            self.ids.insert(text.into_boxed_str(), id);
            id
        };
        self.entries.push(Entry { digest, label });
        Ok(())
    }

    /// Streams one text input (lines ≤ 4 KiB, same grammar as [`super::HashDb::parse`]).
    ///
    /// # Errors
    /// The first bad line (`source` names the input in the error), or a cap.
    pub fn read_text<R: BufRead>(&mut self, reader: R, source: &str) -> Result<(), BuildError> {
        let mut capped = None;
        let result = for_each_text_entry(reader, |line, digest, name| {
            self.push(digest, name).map_err(|e| {
                let message = e.to_string();
                capped = Some(e);
                HashDbError { line, message }
            })
        });
        match (result, capped) {
            (_, Some(e)) => Err(e),
            (Err(error), None) => Err(BuildError::Input {
                source: source.to_string(),
                error,
            }),
            (Ok(()), None) => Ok(()),
        }
    }
}

/// Synthetic digest `index` of the deterministic set `seed` (for the 10 M acceptance and
/// benchmarks; never real file hashes): `SHA-256("av-hashdb-synth" || seed || index)`.
#[must_use]
pub fn synthetic_digest(seed: u64, index: u64) -> Sha256Digest {
    let mut h = Sha256::new();
    h.update(b"av-hashdb-synth");
    h.update(seed.to_le_bytes());
    h.update(index.to_le_bytes());
    h.finalize().into()
}

/// Sorts, de-duplicates (a merged entry keeps the label that appeared first in the input
/// among its names, so the result does not depend on the sort) and returns the duplicates.
fn sort_dedup(entries: &mut Vec<Entry>) -> u64 {
    entries.sort_unstable_by_key(|e| e.digest);
    let before = entries.len();
    entries.dedup_by(|later, kept| {
        if later.digest != kept.digest {
            return false;
        }
        if later.label != 0 && (kept.label == 0 || later.label < kept.label) {
            kept.label = later.label;
        }
        true
    });
    before.saturating_sub(entries.len()) as u64
}

/// Drops labels that no entry uses any more (after merging duplicates) and renumbers the rest
/// in their first-appearance order, so that the file depends only on the merged set.
fn keep_used_labels(entries: &mut [Entry], labels: Vec<Box<str>>) -> Vec<Box<str>> {
    let mut new_id = vec![0u32; labels.len().saturating_add(1)];
    // Index 0 ("no label") stays 0.
    for e in entries.iter().filter(|e| e.label != 0) {
        if let Some(slot) = usize::try_from(e.label)
            .ok()
            .and_then(|i| new_id.get_mut(i))
        {
            *slot = 1;
        }
    }
    let mut kept = Vec::new();
    for (old, label) in labels.into_iter().enumerate() {
        if let Some(slot) = new_id.get_mut(old.saturating_add(1))
            && *slot != 0
        {
            kept.push(label);
            *slot = u32::try_from(kept.len()).unwrap_or(0);
        }
    }
    for e in entries.iter_mut() {
        e.label = usize::try_from(e.label)
            .ok()
            .and_then(|i| new_id.get(i))
            .copied()
            .unwrap_or(0);
    }
    kept
}

fn fanout(entries: &[Entry]) -> Vec<u32> {
    let mut counts = vec![0u32; super::v2::FANOUT_ENTRIES];
    for e in entries {
        let [a, b, ..] = e.digest;
        let bucket = usize::from(u16::from_be_bytes([a, b])).saturating_add(1);
        if let Some(c) = counts.get_mut(bucket) {
            *c = c.saturating_add(1);
        }
    }
    let mut sum: u32 = 0;
    for c in &mut counts {
        sum = sum.saturating_add(*c);
        *c = sum;
    }
    counts
}

/// Writes through to `out` and hashes what it writes.
struct HashingWriter<'a, W: Write> {
    out: &'a mut W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<'_, W> {
    fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.write_all(bytes)?;
        self.hasher.update(bytes);
        self.written = self.written.saturating_add(bytes.len() as u64);
        Ok(())
    }

    /// Zero padding up to the absolute file offset `to` (the body starts at `HEADER_LEN`).
    fn pad_to(&mut self, to: u64) -> io::Result<()> {
        let at = u64::from(HEADER_LEN).saturating_add(self.written);
        let n = usize::try_from(to.saturating_sub(at)).unwrap_or(0);
        self.put([0u8; 8].get(..n.min(8)).unwrap_or_default())
    }
}

/// Builds the database from `collector` into `out` (positioned at its start; the header is
/// written last). Returns what was written.
///
/// # Errors
/// [`BuildError::Filter`] if the filter cannot be constructed, [`BuildError::Io`].
pub fn write<W: Write + Seek>(
    collector: Collector,
    opts: BuildOptions,
    out: &mut W,
) -> Result<BuildStats, BuildError> {
    let Collector {
        mut entries,
        labels,
        ..
    } = collector;
    let duplicates = sort_dedup(&mut entries);
    let labels = keep_used_labels(&mut entries, labels);
    let count = entries.len() as u64;

    // Filter: over the de-duplicated 64-bit keys (equal keys are adjacent in digest order).
    let (filter, fingerprints) = if entries.is_empty() {
        (FilterParams::default(), Vec::new())
    } else {
        let mut keys: Vec<u64> = entries.iter().map(|e| filter_key(&e.digest)).collect();
        keys.dedup();
        let built = BinaryFuse16::try_from(&keys)
            .map_err(|e| BuildError::Filter(format!("cannot build the filter: {e}")))?;
        drop(keys);
        let d = &built.descriptor;
        let fc = u32::try_from(built.fingerprints.len())
            .map_err(|_| BuildError::TooLarge("filter too large".into()))?;
        let params = FilterParams {
            kind: FILTER_BINARY_FUSE16,
            seed: d.seed,
            segment_length: d.segment_length,
            segment_length_mask: d.segment_length_mask,
            segment_count_length: d.segment_count_length,
            fingerprint_count: fc,
        };
        (params, built.fingerprints.into_vec())
    };
    let filter = FilterParams {
        kind: if entries.is_empty() {
            FILTER_NONE
        } else {
            filter.kind
        },
        ..filter
    };

    let has_labels = entries.iter().any(|e| e.label != 0);
    let labels_len = if has_labels {
        let table: u64 = labels
            .iter()
            .map(|l| 1u64.saturating_add(l.len() as u64))
            .sum();
        count
            .saturating_mul(2)
            .saturating_add(4)
            .saturating_add(table)
    } else {
        0
    };
    let layout = Layout::compute(count, filter.fingerprint_count, labels_len)
        .ok_or_else(|| BuildError::TooLarge("database too large".into()))?;

    let ctx = "cannot write the database";
    out.write_all(&[0u8; HEADER_LEN as usize])
        .map_err(io_error(ctx))?;
    let mut w = HashingWriter {
        out,
        hasher: Sha256::new(),
        written: 0,
    };
    let fan = fanout(&entries);
    let mut buf = Vec::with_capacity(1 << 16);
    for chunk in fan.chunks(8192) {
        buf.clear();
        buf.extend(chunk.iter().flat_map(|v| v.to_le_bytes()));
        w.put(&buf).map_err(io_error(ctx))?;
    }
    w.pad_to(layout.filter.offset).map_err(io_error(ctx))?;
    for chunk in fingerprints.chunks(16384) {
        buf.clear();
        buf.extend(chunk.iter().flat_map(|v| v.to_le_bytes()));
        w.put(&buf).map_err(io_error(ctx))?;
    }
    drop(fingerprints);
    w.pad_to(layout.records.offset).map_err(io_error(ctx))?;
    for chunk in entries.chunks(2048) {
        buf.clear();
        buf.extend(chunk.iter().flat_map(|e| e.digest));
        w.put(&buf).map_err(io_error(ctx))?;
    }
    if has_labels {
        for chunk in entries.chunks(16384) {
            buf.clear();
            buf.extend(
                chunk
                    .iter()
                    .flat_map(|e| u16::try_from(e.label).unwrap_or(0).to_le_bytes()),
            );
            w.put(&buf).map_err(io_error(ctx))?;
        }
        let n = u32::try_from(labels.len()).unwrap_or(0);
        w.put(&n.to_le_bytes()).map_err(io_error(ctx))?;
        for l in &labels {
            let len = u8::try_from(l.len()).unwrap_or(0);
            w.put(&[len]).map_err(io_error(ctx))?;
            w.put(l.as_bytes()).map_err(io_error(ctx))?;
        }
    }
    w.pad_to(layout.signature.offset).map_err(io_error(ctx))?;
    let body_sha256: [u8; 32] = std::mem::take(&mut w.hasher).finalize().into();
    out.write_all(&[0u8; SIGNATURE_BYTES])
        .map_err(io_error(ctx))?;

    let header = Header {
        kind: opts.kind,
        flags: if has_labels { FLAG_LABELS } else { 0 },
        db_version: opts.db_version,
        created_unix: opts.created_unix,
        record_count: count,
        filter,
        layout,
        body_sha256,
    };
    out.seek(SeekFrom::Start(0)).map_err(io_error(ctx))?;
    out.write_all(&header.encode()).map_err(io_error(ctx))?;
    out.seek(SeekFrom::End(0)).map_err(io_error(ctx))?;
    Ok(BuildStats {
        records: count,
        duplicates,
        labels: if has_labels { labels.len() } else { 0 },
        fingerprints: filter.fingerprint_count,
        bytes: layout.file_len(),
    })
}

/// Builds the database into memory (tests, fuzz seeds).
///
/// # Errors
/// See [`write()`].
pub fn build_to_vec(collector: Collector, opts: BuildOptions) -> Result<Vec<u8>, BuildError> {
    let mut cursor = io::Cursor::new(Vec::new());
    write(collector, opts, &mut cursor)?;
    Ok(cursor.into_inner())
}

/// Builds the database at `out`: writes a temporary file in the same directory, syncs it,
/// validates it completely and renames it over `out` (replacing an existing file).
///
/// # Errors
/// See [`write()`]; [`BuildError::Validation`] if the written file does not validate.
pub fn build_file(
    collector: Collector,
    opts: BuildOptions,
    out: &Path,
) -> Result<BuildStats, BuildError> {
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(".avhashdb-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(io_error("cannot create a temporary file"))?;
    let stats = {
        let mut w = io::BufWriter::with_capacity(1 << 20, tmp.as_file_mut());
        let stats = write(collector, opts, &mut w)?;
        w.flush().map_err(io_error("cannot write the database"))?;
        stats
    };
    tmp.as_file()
        .sync_all()
        .map_err(io_error("cannot sync the database"))?;
    // Close the write handle first: the validating open denies writers (Windows).
    let path = tmp.into_temp_path();
    let file = av_fs::open_file_deny_write(&path)
        .map_err(|e| BuildError::Validation(format!("cannot reopen the written database: {e}")))?;
    let db = HashDbV2::open(file)
        .map_err(|e| BuildError::Validation(format!("the written database is invalid: {e}")))?;
    if db.kind() != opts.kind || db.header().record_count != stats.records {
        return Err(BuildError::Validation(
            "the written database does not match the input".into(),
        ));
    }
    drop(db);
    path.persist(out)
        .map_err(|e| BuildError::Io(format!("cannot rename into {}: {e}", out.display())))?;
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_error("cannot sync the target directory"))?;
    Ok(stats)
}
