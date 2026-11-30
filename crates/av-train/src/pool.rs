// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The sample pool: vectorized rows kept from one pass over a training archive (stage 1, D-126).
//!
//! A development-only intermediate file in the git-ignored `data/` directory, never shipped:
//! `POOL_MAGIC`, `dim: u32`, `reserved: u32`, then records of `label: u8`, `file_type: u8`,
//! `week: u16`, `key: u64`, `dim × f32` (all little-endian). Next to it, `<pool>.json` holds the
//! [`PoolSummary`] (population counts of every stratum over the *whole* archive, not just the
//! kept rows).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use av_ml::features::DIM;
use serde::{Deserialize, Serialize};

/// Pool file magic.
pub const POOL_MAGIC: [u8; 8] = *b"OAVPOOL1";
/// Bytes before the first record.
pub const POOL_HEADER_LEN: u64 = 16;
/// Bytes of a record's fixed part (label, file type, week, key).
pub const ROW_META_LEN: usize = 12;
/// Bytes of one record.
pub const ROW_LEN: usize = ROW_META_LEN + 4 * DIM;

/// File types the pipeline keeps (native PEs, Phase 7 scope).
pub const FILE_TYPES: [&str; 2] = ["Win32", "Win64"];

/// A stratum: file type index, week, label.
pub type Stratum = (u8, u16, u8);

/// The fixed part of a pooled row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowMeta {
    /// 0 benign, 1 malicious.
    pub label: u8,
    /// Index into [`FILE_TYPES`].
    pub file_type: u8,
    /// EMBER2024 week id.
    pub week: u16,
    /// Deterministic sampling key (see `sample::sampling_key`).
    pub key: u64,
}

impl RowMeta {
    /// The row's stratum.
    pub fn stratum(&self) -> Stratum {
        (self.file_type, self.week, self.label)
    }
}

/// Counters of one stage-1 pass, written next to the pool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSummary {
    /// Archive file name (no directory).
    pub input: String,
    /// Archive size in bytes.
    pub input_len: u64,
    /// Seed of the sampling keys.
    pub seed: u64,
    /// Kept fraction in parts per million.
    pub rate_ppm: u32,
    /// Lines read.
    pub lines: u64,
    /// Distinct labeled samples of a kept file type, per stratum `"<type>/<week>/<label>"`.
    pub population: BTreeMap<String, u64>,
    /// Rows written to the pool.
    pub kept: u64,
    /// Repeated samples (same `sha256` as an earlier line; dropped).
    #[serde(default)]
    pub duplicates: u64,
    /// Lines without a 0/1 label (dropped).
    pub unlabeled: u64,
    /// Lines of other file types (dropped).
    pub other_type: u64,
    /// Lines without a usable week id (dropped).
    pub no_week: u64,
    /// Lines longer than the line limit (dropped).
    pub too_long: u64,
    /// Lines that are not valid records (dropped).
    pub malformed: u64,
}

/// The textual key of a stratum in [`PoolSummary::population`].
pub fn stratum_key(s: Stratum) -> String {
    let ty = FILE_TYPES.get(usize::from(s.0)).copied().unwrap_or("?");
    format!("{ty}/{}/{}", s.1, s.2)
}

/// Parses a [`stratum_key`].
pub fn parse_stratum_key(k: &str) -> Option<Stratum> {
    let mut it = k.split('/');
    let ty = it.next()?;
    let week = it.next()?.parse().ok()?;
    let label = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    let t = FILE_TYPES.iter().position(|x| *x == ty)?;
    Some((u8::try_from(t).ok()?, week, label))
}

/// Appends one encoded record to `out`.
pub fn encode_row(out: &mut Vec<u8>, meta: RowMeta, features: &[f32]) {
    out.push(meta.label);
    out.push(meta.file_type);
    out.extend_from_slice(&meta.week.to_le_bytes());
    out.extend_from_slice(&meta.key.to_le_bytes());
    for i in 0..DIM {
        let v = features.get(i).copied().unwrap_or(0.0);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn decode_meta(b: &[u8; ROW_META_LEN]) -> RowMeta {
    let [label, file_type, w0, w1, k @ ..] = *b;
    RowMeta {
        label,
        file_type,
        week: u16::from_le_bytes([w0, w1]),
        key: u64::from_le_bytes(k),
    }
}

/// Writes a pool file.
#[derive(Debug)]
pub struct PoolWriter {
    out: BufWriter<File>,
}

impl PoolWriter {
    /// Creates `path` and writes the header.
    ///
    /// # Errors
    /// I/O errors.
    pub fn create(path: &Path) -> io::Result<Self> {
        let mut out = BufWriter::with_capacity(1 << 20, File::create(path)?);
        out.write_all(&POOL_MAGIC)?;
        out.write_all(&u32::try_from(DIM).unwrap_or(u32::MAX).to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        Ok(Self { out })
    }

    /// Appends already encoded records.
    ///
    /// # Errors
    /// I/O errors.
    pub fn write_encoded(&mut self, rows: &[u8]) -> io::Result<()> {
        self.out.write_all(rows)
    }

    /// Flushes and closes the file.
    ///
    /// # Errors
    /// I/O errors.
    pub fn finish(mut self) -> io::Result<()> {
        self.out.flush()?;
        self.out.get_ref().sync_all()
    }
}

/// Reads a pool file.
#[derive(Debug)]
pub struct PoolReader {
    file: File,
    rows: u64,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

impl PoolReader {
    /// Opens `path` and checks the header and the record size.
    ///
    /// # Errors
    /// I/O errors, a wrong magic or dimension, or a length that is not a whole number of records.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let mut header = [0u8; 16];
        file.read_exact(&mut header)?;
        if header.get(..8) != Some(&POOL_MAGIC[..]) {
            return Err(invalid("not a pool file"));
        }
        let dim = header
            .get(8..12)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .map(u32::from_le_bytes);
        if dim.and_then(|d| usize::try_from(d).ok()) != Some(DIM) {
            return Err(invalid("pool has a different feature dimension"));
        }
        let len = file.metadata()?.len();
        let body = len.saturating_sub(POOL_HEADER_LEN);
        let row = ROW_LEN as u64;
        if body.checked_rem(row) != Some(0) {
            return Err(invalid("pool length is not a whole number of records"));
        }
        Ok(Self {
            file,
            rows: body.checked_div(row).unwrap_or(0),
        })
    }

    /// Number of records.
    pub fn rows(&self) -> u64 {
        self.rows
    }

    /// The fixed parts of all records, in file order.
    ///
    /// # Errors
    /// I/O errors.
    pub fn metas(&mut self) -> io::Result<Vec<RowMeta>> {
        let mut out = Vec::with_capacity(usize::try_from(self.rows).unwrap_or(0));
        for i in 0..self.rows {
            self.seek_row(i)?;
            let mut b = [0u8; ROW_META_LEN];
            self.file.read_exact(&mut b)?;
            out.push(decode_meta(&b));
        }
        Ok(out)
    }

    fn seek_row(&mut self, i: u64) -> io::Result<()> {
        let off = i
            .checked_mul(ROW_LEN as u64)
            .and_then(|o| o.checked_add(POOL_HEADER_LEN))
            .ok_or_else(|| invalid("row offset overflows"))?;
        self.file.seek(SeekFrom::Start(off)).map(|_| ())
    }

    /// Reads record `i` into `features` (length [`DIM`]).
    ///
    /// # Errors
    /// I/O errors or `i` out of range.
    pub fn read_row(&mut self, i: u64, features: &mut [f32]) -> io::Result<RowMeta> {
        if i >= self.rows {
            return Err(invalid("row index out of range"));
        }
        self.seek_row(i)?;
        let mut buf = vec![0u8; ROW_LEN];
        self.file.read_exact(&mut buf)?;
        let (head, values) = buf.split_at(ROW_META_LEN);
        let b: [u8; ROW_META_LEN] = head.try_into().map_err(|_| invalid("short record"))?;
        for (dst, src) in features.iter_mut().zip(values.chunks_exact(4)) {
            let a: [u8; 4] = src.try_into().map_err(|_| invalid("short value"))?;
            *dst = f32::from_le_bytes(a);
        }
        Ok(decode_meta(&b))
    }
}

/// Reads a [`PoolSummary`] from `<pool>.json`.
///
/// # Errors
/// I/O or JSON errors.
pub fn read_summary(pool: &Path) -> io::Result<PoolSummary> {
    let text = std::fs::read(summary_path(pool))?;
    serde_json::from_slice(&text).map_err(|e| invalid(&e.to_string()))
}

/// The path of a pool's summary file.
pub fn summary_path(pool: &Path) -> std::path::PathBuf {
    let mut p = pool.as_os_str().to_owned();
    p.push(".json");
    p.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stratum_keys_round_trip() {
        for s in [(0u8, 0u16, 0u8), (1, 51, 1)] {
            assert_eq!(parse_stratum_key(&stratum_key(s)), Some(s));
        }
        assert_eq!(parse_stratum_key("ELF/1/1"), None);
        assert_eq!(parse_stratum_key("Win32/1/1/1"), None);
        assert_eq!(parse_stratum_key("Win32/x/1"), None);
    }

    #[test]
    fn pool_round_trip() {
        let dir = std::env::temp_dir().join(format!("av-train-pool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.bin");
        let mut w = PoolWriter::create(&path).unwrap();
        let mut rows = Vec::new();
        let a: Vec<f32> = (0..DIM).map(|i| i as f32 * 0.5).collect();
        let b = vec![-1.0f32; DIM];
        let ma = RowMeta {
            label: 1,
            file_type: 0,
            week: 7,
            key: 0x0102_0304_0506_0708,
        };
        let mb = RowMeta {
            label: 0,
            file_type: 1,
            week: 51,
            key: u64::MAX,
        };
        encode_row(&mut rows, ma, &a);
        encode_row(&mut rows, mb, &b);
        assert_eq!(rows.len(), 2 * ROW_LEN);
        w.write_encoded(&rows).unwrap();
        w.finish().unwrap();
        let mut r = PoolReader::open(&path).unwrap();
        assert_eq!(r.rows(), 2);
        assert_eq!(r.metas().unwrap(), vec![ma, mb]);
        let mut f = vec![0.0f32; DIM];
        assert_eq!(r.read_row(1, &mut f).unwrap(), mb);
        assert_eq!(f, b);
        assert_eq!(r.read_row(0, &mut f).unwrap(), ma);
        assert_eq!(f, a);
        assert!(r.read_row(2, &mut f).is_err());
        // A truncated pool is rejected.
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert!(PoolReader::open(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
