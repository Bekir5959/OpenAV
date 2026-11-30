// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! NTFS undelete of originals that ransomware deleted after writing encrypted copies (P-2,
//! D-150, D-151).
//!
//! The scan walks `$MFT` read-only, lists records whose in-use flag is cleared but which still
//! carry a name and an unnamed `$DATA` attribute, and checks every cluster of that data against
//! `$Bitmap`. What it can and cannot tell is stated in every result:
//!
//! * **Resident** data (small files, inside the record) is intact as long as the record has not
//!   been reused — and a reused record no longer shows the old name.
//! * **Clusters free** means no current file owns the clusters. It does **not** mean the bytes are
//!   the original ones: the clusters may have been used and freed again, and on SSDs a TRIM
//!   makes them read as zeros (an all-zero extraction is reported as such).
//! * **Partly reused** clusters belong to another file now: the content is at least partly lost;
//!   extraction is refused.
//! * Compressed, encrypted (EFS), and fragmented files whose runs live in extension records are
//!   reported as **unsupported**, never guessed.
//!
//! In-place encryption (the original overwritten) is never recoverable by undelete. Extraction
//! must never write to the volume being examined (the CLI refuses an output on the same volume).

use std::collections::HashMap;
use std::io::{self, Write};
use std::time::Duration;

use av_core::{Budget, LimitHit, ScanLimits};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::ntfs::{
    ATTR_ATTRIBUTE_LIST, ATTR_DATA, ATTR_FILE_NAME, ATTR_FLAG_COMPRESSED, ATTR_FLAG_ENCRYPTED,
    AttrValue, Attribute, BootSector, MAX_RUNS, NAMESPACE_DOS, NtfsError, RecordHeader, Run,
    apply_fixup, decode_runs, filetime_to_unix, parse_attribute_list, parse_attributes,
    parse_boot_sector, parse_file_name, parse_record_header,
};
use super::volume::ReadAt;

/// Record number of the root directory.
pub const ROOT_RECORD: u64 = 5;
/// Record number of `$Bitmap`.
pub const BITMAP_RECORD: u64 = 6;
/// Bitmap bytes cached per chunk.
const BITMAP_CHUNK: u64 = 64 * 1024;
/// Directory names cached during path resolution.
const MAX_NAME_CACHE: usize = 65_536;
/// Bytes extracted per read.
const EXTRACT_CHUNK: u64 = 1024 * 1024;

/// Limits of one scan or extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndeleteLimits {
    /// MFT records examined.
    pub max_records: u64,
    /// Deleted files listed (more are counted, not listed).
    pub max_listed: usize,
    /// Bytes read from the volume by one scan (records, bitmap, parent directories).
    pub max_read_bytes: u64,
    /// Wall-clock limit of one scan or extraction.
    pub max_duration: Duration,
    /// Parent directories followed when a path is rebuilt.
    pub max_path_depth: u32,
    /// Largest file extracted.
    pub max_extract: u64,
}

impl Default for UndeleteLimits {
    fn default() -> Self {
        Self {
            max_records: 64 * 1024 * 1024,
            max_listed: 100_000,
            max_read_bytes: 256 * 1024 * 1024 * 1024,
            max_duration: Duration::from_secs(30 * 60),
            max_path_depth: 64,
            max_extract: 4 * 1024 * 1024 * 1024,
        }
    }
}

impl UndeleteLimits {
    fn budget(&self) -> Budget {
        Budget::new(ScanLimits {
            max_file_size: u64::MAX,
            max_total_unpacked: self.max_read_bytes,
            max_entry_size: self.max_extract,
            max_depth: self.max_path_depth,
            max_entries: self.max_records,
            max_ratio: u64::MAX,
            ratio_floor: u64::MAX,
            max_duration: self.max_duration,
        })
    }
}

/// Why a scan or extraction failed.
#[derive(Debug)]
pub enum UndeleteError {
    /// Reading the volume failed.
    Io(io::Error),
    /// A structure the whole scan depends on (boot sector, `$MFT`, `$Bitmap`) is invalid.
    Ntfs(NtfsError),
    /// A limit was hit.
    Limit(LimitHit),
    /// The record is in use (not a deleted file) or no longer looks like the listed file.
    NotDeleted,
    /// The record cannot be extracted (reason given).
    NotRecoverable(String),
}

impl std::fmt::Display for UndeleteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "volume read failed: {e}"),
            Self::Ntfs(e) => write!(f, "{e}"),
            Self::Limit(h) => write!(f, "{h} reached"),
            Self::NotDeleted => f.write_str("the record is not a deleted file (in use or changed)"),
            Self::NotRecoverable(r) => write!(f, "not recoverable: {r}"),
        }
    }
}

impl std::error::Error for UndeleteError {}

impl From<io::Error> for UndeleteError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<NtfsError> for UndeleteError {
    fn from(e: NtfsError) -> Self {
        Self::Ntfs(e)
    }
}

impl From<LimitHit> for UndeleteError {
    fn from(h: LimitHit) -> Self {
        Self::Limit(h)
    }
}

/// What the scan can say about a deleted file's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RecoveryState {
    /// The data is inside the record (intact while the record is not reused).
    Resident,
    /// No current file owns the clusters; the content may still have been overwritten or
    /// trimmed (never a promise).
    ClustersFree,
    /// Some clusters belong to another file now; the content is at least partly lost.
    PartlyReused {
        /// Clusters now in use by something else.
        reused: u64,
        /// Clusters of the file.
        total: u64,
    },
    /// The scan cannot recover this kind of file.
    Unsupported {
        /// Why.
        reason: String,
    },
}

impl RecoveryState {
    /// Whether extraction is attempted.
    #[must_use]
    pub const fn extractable(&self) -> bool {
        matches!(self, Self::Resident | Self::ClustersFree)
    }
}

/// One deleted file found in `$MFT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeletedFile {
    /// MFT record number.
    pub record: u64,
    /// The record's sequence number (extraction checks it again).
    pub sequence: u16,
    /// File name.
    pub name: String,
    /// Path rebuilt from the parent directories (`?` for a part that cannot be resolved).
    pub path: String,
    /// Logical size in bytes.
    pub size: u64,
    /// Last modification time from `$FILE_NAME` (RFC 3339 UTC), if valid.
    pub modified: Option<String>,
    /// Content assessment.
    #[serde(flatten)]
    pub state: RecoveryState,
}

/// Which deleted files are listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Case-insensitive substring of the name.
    pub name_contains: Option<String>,
    /// Extensions (without dot, case-insensitive); empty = any.
    pub extensions: Vec<String>,
    /// Smallest size listed.
    pub min_size: u64,
}

impl Filter {
    fn matches(&self, name: &str, size: u64) -> bool {
        if size < self.min_size {
            return false;
        }
        let lower = name.to_lowercase();
        if let Some(n) = &self.name_contains
            && !lower.contains(&n.to_lowercase())
        {
            return false;
        }
        if self.extensions.is_empty() {
            return true;
        }
        let ext = lower.rsplit_once('.').map_or("", |(_, e)| e);
        self.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext))
    }
}

/// Result of a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanOutcome {
    /// Listed deleted files (at most `max_listed`).
    pub files: Vec<DeletedFile>,
    /// Deleted files that matched but were not listed because of `max_listed`.
    pub not_listed: u64,
    /// Records examined.
    pub records_examined: u64,
    /// Records never used (all zeros).
    pub records_empty: u64,
    /// Records skipped because their structure is damaged or torn.
    pub records_damaged: u64,
    /// Records never examined because a limit was hit first (`None` = complete).
    pub stopped_by: Option<LimitHit>,
}

/// What one MFT record holds right now ([`NtfsVolume::inspect`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordView {
    /// A deleted file with a name and data (what [`NtfsVolume::scan`] lists).
    Deleted(DeletedFile),
    /// The record is in use (by the original file or, after reuse, by another one).
    InUse {
        /// Current sequence number.
        sequence: u16,
        /// Current best name, if the record carries one.
        name: Option<String>,
    },
    /// Not in use but not a deleted file with data (directory, extension record, no name).
    Other {
        /// Current sequence number.
        sequence: u16,
    },
    /// Never used (all zeros).
    Empty,
}

/// Result of an extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Extracted {
    /// Bytes written.
    pub bytes: u64,
    /// SHA-256 of the bytes written (hex).
    pub sha256: String,
    /// Every byte was zero: typical of trimmed (SSD) or wiped clusters, almost never the
    /// original content.
    pub all_zero: bool,
    /// The assessment the extraction was based on.
    #[serde(flatten)]
    pub state: RecoveryState,
}

/// A run list with the starting VCN of every run, for binary search.
#[derive(Debug, Clone, Default)]
struct RunMap {
    starts: Vec<u64>,
    runs: Vec<Run>,
    clusters: u64,
}

impl RunMap {
    fn push(&mut self, run: Run) -> Result<(), UndeleteError> {
        self.starts.push(self.clusters);
        self.clusters = self
            .clusters
            .checked_add(run.clusters)
            .ok_or(NtfsError::Runs("run list overflows"))?;
        self.runs.push(run);
        Ok(())
    }

    /// The run holding `vcn`: (its LCN for `vcn`, clusters left in the run).
    fn locate(&self, vcn: u64) -> Option<(Option<u64>, u64)> {
        let i = self.starts.partition_point(|s| *s <= vcn).checked_sub(1)?;
        let start = *self.starts.get(i)?;
        let run = self.runs.get(i)?;
        let into = vcn.checked_sub(start)?;
        let left = run.clusters.checked_sub(into).filter(|l| *l > 0)?;
        Some((run.lcn.and_then(|l| l.checked_add(into)), left))
    }
}

/// Where `$Bitmap` lives.
#[derive(Debug, Clone)]
enum BitmapSource {
    Resident(Vec<u8>),
    Runs(RunMap, u64),
}

/// A read-only NTFS volume opened for the undelete scan.
#[derive(Debug)]
pub struct NtfsVolume<R> {
    dev: R,
    boot: BootSector,
    mft: RunMap,
    mft_size: u64,
    bitmap: BitmapSource,
    bitmap_cache: Option<(u64, Vec<u8>)>,
}

fn best_name(attrs: &[Attribute<'_>]) -> Option<super::ntfs::FileName> {
    let mut best: Option<super::ntfs::FileName> = None;
    for a in attrs.iter().filter(|a| a.type_code == ATTR_FILE_NAME) {
        if let AttrValue::Resident(v) = a.value
            && let Ok(n) = parse_file_name(v)
        {
            let better = best
                .as_ref()
                .is_none_or(|b| b.namespace == NAMESPACE_DOS && n.namespace != NAMESPACE_DOS);
            if better {
                best = Some(n);
            }
        }
    }
    best
}

fn unnamed_data<'a, 'r>(attrs: &'r [Attribute<'a>]) -> Option<&'r Attribute<'a>> {
    attrs.iter().find(|a| a.type_code == ATTR_DATA && !a.named)
}

impl<R: ReadAt> NtfsVolume<R> {
    /// Opens the volume: boot sector, `$MFT` run list (following `$ATTRIBUTE_LIST` extension
    /// records), `$Bitmap` location.
    ///
    /// # Errors
    /// If the volume is not NTFS or its metadata records are damaged.
    pub fn open(mut dev: R) -> Result<Self, UndeleteError> {
        let mut sector = [0_u8; 512];
        dev.read_exact_at(0, &mut sector)?;
        let boot = parse_boot_sector(&sector)?;
        let mut vol = Self {
            dev,
            boot,
            mft: RunMap::default(),
            mft_size: 0,
            bitmap: BitmapSource::Resident(Vec::new()),
            bitmap_cache: None,
        };
        // Record 0 sits at the start of $MFT; read it directly.
        let offset = boot
            .mft_lcn
            .checked_mul(boot.cluster_size)
            .ok_or(NtfsError::BootSector("$MFT offset overflows"))?;
        let mut rec = vec![0_u8; usize::try_from(boot.record_size).map_err(io::Error::other)?];
        vol.dev.read_exact_at(offset, &mut rec)?;
        apply_fixup(&mut rec)?;
        let hdr = parse_record_header(&rec)?;
        let attrs = parse_attributes(&rec, &hdr)?;
        let data = unnamed_data(&attrs).ok_or(NtfsError::Record("$MFT has no $DATA"))?;
        let AttrValue::NonResident {
            runs, data_size, ..
        } = data.value
        else {
            return Err(NtfsError::Record("$MFT data is resident").into());
        };
        for r in decode_runs(runs, MAX_RUNS)? {
            vol.mft.push(r)?;
        }
        vol.mft_size = data_size;
        // A fragmented $MFT keeps more runs in extension records named by $ATTRIBUTE_LIST.
        let list = attrs
            .iter()
            .find(|a| a.type_code == ATTR_ATTRIBUTE_LIST)
            .map(|a| a.value.clone());
        if let Some(list) = list {
            let AttrValue::Resident(v) = list else {
                return Err(NtfsError::Record("non-resident $MFT attribute list").into());
            };
            let mut segments: Vec<_> = parse_attribute_list(v)?
                .into_iter()
                .filter(|e| e.type_code == ATTR_DATA && !e.named && e.record != 0)
                .collect();
            segments.sort_by_key(|e| e.start_vcn);
            for seg in segments {
                if seg.start_vcn != vol.mft.clusters {
                    return Err(NtfsError::Record("$MFT segments are not contiguous").into());
                }
                let rec = vol.read_record(seg.record)?;
                let hdr = parse_record_header(&rec)?;
                let attrs = parse_attributes(&rec, &hdr)?;
                let Some(Attribute {
                    value: AttrValue::NonResident { runs, .. },
                    ..
                }) = unnamed_data(&attrs)
                else {
                    return Err(NtfsError::Record("$MFT extension without $DATA").into());
                };
                for r in decode_runs(runs, MAX_RUNS)? {
                    vol.mft.push(r)?;
                }
            }
        }
        let rec = vol.read_record(BITMAP_RECORD)?;
        let hdr = parse_record_header(&rec)?;
        let attrs = parse_attributes(&rec, &hdr)?;
        let data = unnamed_data(&attrs).ok_or(NtfsError::Record("$Bitmap has no $DATA"))?;
        vol.bitmap = match data.value {
            AttrValue::Resident(v) => BitmapSource::Resident(v.to_vec()),
            AttrValue::NonResident {
                runs, data_size, ..
            } => {
                let mut map = RunMap::default();
                for r in decode_runs(runs, MAX_RUNS)? {
                    map.push(r)?;
                }
                BitmapSource::Runs(map, data_size)
            }
        };
        Ok(vol)
    }

    /// Volume geometry.
    #[must_use]
    pub fn boot(&self) -> &BootSector {
        &self.boot
    }

    /// Records in `$MFT`.
    #[must_use]
    pub fn record_count(&self) -> u64 {
        self.mft_size
            .checked_div(u64::from(self.boot.record_size))
            .unwrap_or(0)
    }

    fn read_runs(
        &mut self,
        map: &RunMap,
        size: u64,
        voff: u64,
        buf: &mut [u8],
    ) -> Result<(), UndeleteError> {
        let cs = self.boot.cluster_size;
        let len = u64::try_from(buf.len()).map_err(io::Error::other)?;
        if voff.checked_add(len).is_none_or(|e| e > size) {
            return Err(NtfsError::Runs("read beyond the attribute size").into());
        }
        let mut done = 0_usize;
        while done < buf.len() {
            let pos = voff
                .checked_add(u64::try_from(done).map_err(io::Error::other)?)
                .ok_or(NtfsError::Runs("offset overflows"))?;
            let vcn = pos.checked_div(cs).ok_or(NtfsError::Runs("cluster size"))?;
            let within = pos.checked_rem(cs).ok_or(NtfsError::Runs("cluster size"))?;
            let (lcn, left) = map
                .locate(vcn)
                .ok_or(NtfsError::Runs("offset not covered by the run list"))?;
            let avail = left.saturating_mul(cs).saturating_sub(within);
            let want = usize::try_from(avail)
                .unwrap_or(usize::MAX)
                .min(buf.len().saturating_sub(done));
            let dst = buf
                .get_mut(done..done.saturating_add(want))
                .ok_or(NtfsError::Runs("buffer"))?;
            match lcn {
                None => dst.fill(0),
                Some(l) => {
                    if l >= self.boot.total_clusters() {
                        return Err(NtfsError::Runs("run outside the volume").into());
                    }
                    let at = l
                        .checked_mul(cs)
                        .and_then(|b| b.checked_add(within))
                        .ok_or(NtfsError::Runs("offset overflows"))?;
                    self.dev.read_exact_at(at, dst)?;
                }
            }
            done = done.saturating_add(want);
        }
        Ok(())
    }

    /// Reads MFT record `n` and applies its fixup.
    ///
    /// # Errors
    /// If the record lies outside `$MFT`, cannot be read or is damaged.
    pub fn read_record(&mut self, n: u64) -> Result<Vec<u8>, UndeleteError> {
        let mut rec = self.read_record_raw(n)?;
        apply_fixup(&mut rec)?;
        Ok(rec)
    }

    /// Reads MFT record `n` without the fixup.
    fn read_record_raw(&mut self, n: u64) -> Result<Vec<u8>, UndeleteError> {
        let rs = u64::from(self.boot.record_size);
        let off = n
            .checked_mul(rs)
            .ok_or(NtfsError::Record("record number overflows"))?;
        let mut rec = vec![0_u8; usize::try_from(rs).map_err(io::Error::other)?];
        let map = std::mem::take(&mut self.mft);
        let r = self.read_runs(&map, self.mft_size, off, &mut rec);
        self.mft = map;
        r?;
        Ok(rec)
    }

    /// Whether cluster `lcn` is allocated according to `$Bitmap`.
    fn cluster_in_use(&mut self, lcn: u64) -> Result<bool, UndeleteError> {
        let byte = lcn / 8;
        let bit = u32::try_from(lcn % 8).map_err(io::Error::other)?;
        let value = match &self.bitmap {
            BitmapSource::Resident(v) => *usize::try_from(byte)
                .ok()
                .and_then(|i| v.get(i))
                .ok_or(NtfsError::Runs("cluster beyond $Bitmap"))?,
            BitmapSource::Runs(map, size) => {
                let chunk = byte / BITMAP_CHUNK;
                if self.bitmap_cache.as_ref().is_none_or(|(c, _)| *c != chunk) {
                    let start = chunk.saturating_mul(BITMAP_CHUNK);
                    let len = BITMAP_CHUNK.min(size.saturating_sub(start));
                    if len == 0 {
                        return Err(NtfsError::Runs("cluster beyond $Bitmap").into());
                    }
                    let mut buf = vec![0_u8; usize::try_from(len).map_err(io::Error::other)?];
                    let (map, size) = (map.clone(), *size);
                    self.read_runs(&map, size, start, &mut buf)?;
                    self.bitmap_cache = Some((chunk, buf));
                }
                let (_, buf) = self
                    .bitmap_cache
                    .as_ref()
                    .ok_or(NtfsError::Runs("bitmap cache"))?;
                let i = usize::try_from(byte % BITMAP_CHUNK).map_err(io::Error::other)?;
                *buf.get(i)
                    .ok_or(NtfsError::Runs("cluster beyond $Bitmap"))?
            }
        };
        Ok(value & (1 << bit) != 0)
    }

    /// Assesses the data of a deleted base record.
    fn assess_data(
        &mut self,
        data: &Attribute<'_>,
        budget: &Budget,
    ) -> Result<(u64, RecoveryState), UndeleteError> {
        if data.flags & ATTR_FLAG_COMPRESSED != 0 {
            return Ok((
                0,
                unsupported("compressed (NTFS compression is not decoded)"),
            ));
        }
        if data.flags & ATTR_FLAG_ENCRYPTED != 0 {
            return Ok((0, unsupported("encrypted with EFS")));
        }
        match data.value {
            AttrValue::Resident(v) => Ok((
                u64::try_from(v.len()).map_err(io::Error::other)?,
                RecoveryState::Resident,
            )),
            AttrValue::NonResident {
                start_vcn,
                runs,
                data_size,
                ..
            } => {
                if start_vcn != 0 {
                    return Ok((
                        data_size,
                        unsupported("data continues in extension records"),
                    ));
                }
                let runs = match decode_runs(runs, MAX_RUNS) {
                    Ok(r) => r,
                    Err(e) => return Ok((data_size, unsupported(&e.to_string()))),
                };
                let needed = data_size.div_ceil(self.boot.cluster_size);
                let mut covered = 0_u64;
                let mut reused = 0_u64;
                let mut total = 0_u64;
                for run in runs {
                    // A run can cover millions of clusters: the deadline is checked per run.
                    budget.check_deadline()?;
                    if covered >= needed {
                        break;
                    }
                    let take = run.clusters.min(needed.saturating_sub(covered));
                    covered = covered.saturating_add(take);
                    let Some(lcn) = run.lcn else { continue };
                    let end = lcn.saturating_add(take);
                    if end > self.boot.total_clusters() {
                        return Ok((data_size, unsupported("data run outside the volume")));
                    }
                    for c in lcn..end {
                        total = total.saturating_add(1);
                        if self.cluster_in_use(c)? {
                            reused = reused.saturating_add(1);
                        }
                    }
                }
                if covered < needed {
                    return Ok((data_size, unsupported("run list shorter than the file")));
                }
                let state = if reused > 0 {
                    RecoveryState::PartlyReused { reused, total }
                } else {
                    RecoveryState::ClustersFree
                };
                Ok((data_size, state))
            }
        }
    }

    /// Rebuilds the directory path of `parent` (bounded depth, cached names).
    fn resolve_path(
        &mut self,
        mut parent: u64,
        mut parent_seq: u16,
        cache: &mut HashMap<u64, Option<(u16, String, u64, u16)>>,
        budget: &mut Budget,
    ) -> Result<String, UndeleteError> {
        let mut parts: Vec<String> = Vec::new();
        let mut depth = 0_u32;
        while parent != ROOT_RECORD {
            depth = depth.saturating_add(1);
            if budget.check_depth(depth).is_err() {
                parts.push("?".to_owned());
                break;
            }
            let entry = if let Some(e) = cache.get(&parent) {
                e.clone()
            } else {
                budget.charge_bytes(u64::from(self.boot.record_size))?;
                let e = self.read_record(parent).ok().and_then(|rec| {
                    let hdr = parse_record_header(&rec).ok()?;
                    let attrs = parse_attributes(&rec, &hdr).ok()?;
                    let n = best_name(&attrs)?;
                    Some((hdr.sequence, n.name, n.parent_record, n.parent_sequence))
                });
                if cache.len() < MAX_NAME_CACHE {
                    cache.insert(parent, e.clone());
                }
                e
            };
            match entry {
                Some((seq, name, next, next_seq)) if seq == parent_seq => {
                    parts.push(name);
                    parent = next;
                    parent_seq = next_seq;
                }
                _ => {
                    parts.push("?".to_owned());
                    break;
                }
            }
        }
        parts.reverse();
        let mut path = String::new();
        for p in parts {
            path.push('\\');
            path.push_str(&p);
        }
        Ok(path)
    }

    /// Describes record `n` if it is a deleted file with a name and unnamed data.
    fn describe(
        &mut self,
        n: u64,
        rec: &[u8],
        hdr: &RecordHeader,
        cache: &mut HashMap<u64, Option<(u16, String, u64, u16)>>,
        budget: &mut Budget,
        filter: Option<&Filter>,
    ) -> Result<Option<DeletedFile>, UndeleteError> {
        if hdr.in_use() || !hdr.is_base() || hdr.is_directory() {
            return Ok(None);
        }
        let attrs = parse_attributes(rec, hdr)?;
        let Some(name) = best_name(&attrs) else {
            return Ok(None);
        };
        let (size, state) = match unnamed_data(&attrs) {
            Some(d) => self.assess_data(d, budget)?,
            None if attrs.iter().any(|a| a.type_code == ATTR_ATTRIBUTE_LIST) => (
                0,
                unsupported("data lives in extension records (attribute list)"),
            ),
            None => return Ok(None),
        };
        if let Some(f) = filter
            && !f.matches(&name.name, size)
        {
            return Ok(None);
        }
        let dir = self.resolve_path(name.parent_record, name.parent_sequence, cache, budget)?;
        Ok(Some(DeletedFile {
            record: n,
            sequence: hdr.sequence,
            path: format!("{dir}\\{}", name.name),
            name: name.name,
            size,
            modified: filetime_to_unix(name.modified).map(av_quarantine::format::rfc3339_utc),
            state,
        }))
    }

    /// Reports what record `record` holds now, without scanning the volume: used to follow
    /// one known file (its record number taken from its handle before deletion) instead of
    /// searching all of `$MFT`, so a busy volume has no minutes-long window to reuse it.
    ///
    /// # Errors
    /// Out-of-range records, damaged (torn) records, I/O errors.
    pub fn inspect(
        &mut self,
        record: u64,
        limits: &UndeleteLimits,
    ) -> Result<RecordView, UndeleteError> {
        let mut rec = self.read_record_raw(record)?;
        if rec.get(0..4) == Some([0_u8; 4].as_slice()) {
            return Ok(RecordView::Empty);
        }
        apply_fixup(&mut rec)?;
        let hdr = parse_record_header(&rec)?;
        if hdr.in_use() {
            // A damaged in-use record is an error, not "in use without a name"; `None` is kept
            // for records that parse but carry no `$FILE_NAME` (extension records).
            let attrs = parse_attributes(&rec, &hdr)?;
            let name = best_name(&attrs).map(|n| n.name);
            return Ok(RecordView::InUse {
                sequence: hdr.sequence,
                name,
            });
        }
        let mut budget = limits.budget();
        let mut cache = HashMap::new();
        Ok(
            match self.describe(record, &rec, &hdr, &mut cache, &mut budget, None)? {
                Some(f) => RecordView::Deleted(f),
                None => RecordView::Other {
                    sequence: hdr.sequence,
                },
            },
        )
    }

    /// Lists deleted files matching `filter`. Damaged records are counted and skipped; a limit
    /// stops the scan and is reported in [`ScanOutcome::stopped_by`].
    ///
    /// # Errors
    /// Only I/O errors on the volume end the scan with an error.
    pub fn scan(
        &mut self,
        filter: &Filter,
        limits: &UndeleteLimits,
    ) -> Result<ScanOutcome, UndeleteError> {
        let mut budget = limits.budget();
        let mut out = ScanOutcome::default();
        let mut cache = HashMap::new();
        let rs = u64::from(self.boot.record_size);
        // Records 0..16 are NTFS metadata files.
        for n in 16..self.record_count() {
            if let Err(h) = budget.charge_entry().and_then(|()| budget.charge_bytes(rs)) {
                out.stopped_by = Some(h);
                break;
            }
            out.records_examined = out.records_examined.saturating_add(1);
            let mut rec = self.read_record_raw(n)?;
            // Never-used records are all zeros: not damage.
            if rec.get(0..4) == Some([0_u8; 4].as_slice()) {
                out.records_empty = out.records_empty.saturating_add(1);
                continue;
            }
            if apply_fixup(&mut rec).is_err() {
                out.records_damaged = out.records_damaged.saturating_add(1);
                continue;
            }
            let Ok(hdr) = parse_record_header(&rec) else {
                out.records_damaged = out.records_damaged.saturating_add(1);
                continue;
            };
            let found = match self.describe(n, &rec, &hdr, &mut cache, &mut budget, Some(filter)) {
                Ok(f) => f,
                Err(UndeleteError::Ntfs(_)) => {
                    out.records_damaged = out.records_damaged.saturating_add(1);
                    continue;
                }
                Err(UndeleteError::Limit(h)) => {
                    out.stopped_by = Some(h);
                    break;
                }
                Err(e) => return Err(e),
            };
            if let Some(f) = found {
                if out.files.len() < limits.max_listed {
                    out.files.push(f);
                } else {
                    out.not_listed = out.not_listed.saturating_add(1);
                }
            }
        }
        Ok(out)
    }

    /// Extracts the content of deleted record `record` (which must still have `sequence`) into
    /// `out`. Only [`RecoveryState::Resident`] and [`RecoveryState::ClustersFree`] files are
    /// extracted.
    ///
    /// # Errors
    /// [`UndeleteError::NotDeleted`] if the record is in use or its sequence changed,
    /// [`UndeleteError::NotRecoverable`] for any other state, limits, I/O errors.
    pub fn extract(
        &mut self,
        record: u64,
        sequence: u16,
        out: &mut dyn Write,
        limits: &UndeleteLimits,
    ) -> Result<Extracted, UndeleteError> {
        let mut budget = limits.budget();
        let rec = self.read_record(record)?;
        let hdr = parse_record_header(&rec)?;
        if hdr.sequence != sequence {
            return Err(UndeleteError::NotDeleted);
        }
        let mut cache = HashMap::new();
        let file = self
            .describe(record, &rec, &hdr, &mut cache, &mut budget, None)?
            .ok_or(UndeleteError::NotDeleted)?;
        if !file.state.extractable() {
            return Err(UndeleteError::NotRecoverable(match &file.state {
                RecoveryState::PartlyReused { reused, total } => format!(
                    "{reused} of {total} clusters now belong to another file (content overwritten)"
                ),
                RecoveryState::Unsupported { reason } => reason.clone(),
                RecoveryState::Resident | RecoveryState::ClustersFree => String::new(),
            }));
        }
        if file.size > limits.max_extract {
            return Err(UndeleteError::Limit(LimitHit::EntrySize));
        }
        let attrs = parse_attributes(&rec, &hdr)?;
        let data = unnamed_data(&attrs).ok_or(UndeleteError::NotDeleted)?;
        let mut hasher = Sha256::new();
        let mut all_zero = true;
        let mut emit = |chunk: &[u8]| -> Result<(), UndeleteError> {
            all_zero &= chunk.iter().all(|b| *b == 0);
            hasher.update(chunk);
            out.write_all(chunk)?;
            Ok(())
        };
        match data.value {
            AttrValue::Resident(v) => emit(v)?,
            AttrValue::NonResident {
                runs,
                data_size,
                initialized_size,
                ..
            } => {
                let mut map = RunMap::default();
                for r in decode_runs(runs, MAX_RUNS)? {
                    map.push(r)?;
                }
                let mapped = map.clusters.saturating_mul(self.boot.cluster_size);
                let mut pos = 0_u64;
                while pos < data_size {
                    budget.check_deadline()?;
                    let n = EXTRACT_CHUNK.min(data_size.saturating_sub(pos));
                    let mut buf = vec![0_u8; usize::try_from(n).map_err(io::Error::other)?];
                    // Bytes past the initialized size read as zeros.
                    let readable = initialized_size.min(data_size).saturating_sub(pos).min(n);
                    if readable > 0 {
                        let r = usize::try_from(readable).map_err(io::Error::other)?;
                        let part = buf.get_mut(..r).ok_or(NtfsError::Runs("buffer"))?;
                        self.read_runs(&map, mapped, pos, part)?;
                    }
                    emit(&buf)?;
                    pos = pos.saturating_add(n);
                }
            }
        }
        Ok(Extracted {
            bytes: file.size,
            sha256: hex(&hasher.finalize()),
            all_zero: all_zero && file.size > 0,
            state: file.state,
        })
    }
}

fn unsupported(reason: &str) -> RecoveryState {
    RecoveryState::Unsupported {
        reason: reason.to_owned(),
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}
