// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A bounded, read-only FAT12/16/32 reader for the EFI System Partition (D-156).
//!
//! The ESP is read through the disk handle; it is never mounted (mounting is a system change).
//! The reader walks the directory tree (long file names assembled and checksum-verified),
//! hashes every file with SHA-256 and stops at the limits of an `av_core::Budget` (entries,
//! bytes, depth, time). Cluster chains are bounded by the cluster count and by the file size,
//! and a cluster may occur only once per chain, so a loop in the FAT ends as an error on that
//! file, never as a hang or as repeated bytes presented as content. The FAT type follows
//! the cluster count, as the specification requires (Microsoft "FAT32 File System
//! Specification", 2000). Fuzz target `boot_fat`.

use std::collections::HashSet;
use std::io;
use std::time::Duration;

use av_core::{Budget, LimitHit, ScanLimits};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::bytes::{hex, u16_at, u32_at};
use crate::disk::Disk;

/// Largest FAT table loaded.
pub const MAX_FAT_BYTES: u64 = 16 * 1024 * 1024;
/// Largest directory read (bytes).
pub const MAX_DIR_BYTES: u64 = 4 * 1024 * 1024;

/// Receives the path and content of every completely read file.
pub type FileVisitor<'a> = dyn FnMut(&str, &[u8]) + 'a;

/// FAT variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FatType {
    /// Fewer than 4,085 clusters.
    Fat12,
    /// Fewer than 65,525 clusters.
    Fat16,
    /// Everything else.
    Fat32,
}

/// Limits of one walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatLimits {
    /// Directory entries examined.
    pub max_entries: u64,
    /// Bytes read (directories and files).
    pub max_bytes: u64,
    /// Directory depth.
    pub max_depth: u32,
    /// Largest file hashed (larger ones are listed without a hash).
    pub max_file: u64,
    /// Files listed.
    pub max_files: usize,
    /// Time limit.
    pub max_duration: Duration,
}

impl Default for FatLimits {
    fn default() -> Self {
        Self {
            max_entries: 65_536,
            max_bytes: 1024 * 1024 * 1024,
            max_depth: 16,
            max_file: 64 * 1024 * 1024,
            max_files: 10_000,
            max_duration: Duration::from_secs(120),
        }
    }
}

/// Why a FAT volume was rejected.
#[derive(Debug)]
pub enum FatError {
    /// The boot sector / BPB is not a FAT file system or has impossible geometry.
    Bpb(&'static str),
    /// Reading the disk failed.
    Io(io::Error),
}

impl std::fmt::Display for FatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bpb(m) => write!(f, "FAT boot sector: {m}"),
            Self::Io(e) => write!(f, "FAT read failed: {e}"),
        }
    }
}

impl std::error::Error for FatError {}

impl From<io::Error> for FatError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// One file found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FatFile {
    /// Path from the root (`/EFI/Boot/bootx64.efi`).
    pub path: String,
    /// Size from the directory entry.
    pub size: u64,
    /// SHA-256 of the content (`None` if not read: too large, or `error`).
    pub sha256: Option<String>,
    /// Why the content could not be read.
    pub error: Option<String>,
}

/// Result of a walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FatListing {
    /// FAT variant.
    pub fat_type: FatType,
    /// Bytes per cluster.
    pub cluster_size: u64,
    /// Files (at most `max_files`), sorted by path.
    pub files: Vec<FatFile>,
    /// Directories walked.
    pub directories: u64,
    /// Files and directories not listed or not walked because of a limit.
    pub stopped_by: Option<LimitHit>,
    /// Damaged directory entries or chains (counted, skipped).
    pub damaged: u64,
}

#[derive(Debug)]
struct Geometry {
    fat_type: FatType,
    cluster_size: u64,
    fat_offset: u64,
    fat_bytes: u64,
    root_offset: u64,
    root_bytes: u64,
    root_cluster: u32,
    data_offset: u64,
    clusters: u32,
}

fn parse_bpb(bs: &[u8], volume_len: u64) -> Result<Geometry, FatError> {
    let bad = FatError::Bpb;
    if bs.get(510..512) != Some([0x55, 0xAA].as_slice()) {
        return Err(bad("missing 0x55AA"));
    }
    let bps = u64::from(u16_at(bs, 11).ok_or(bad("truncated"))?);
    let spc = u64::from(*bs.get(13).ok_or(bad("truncated"))?);
    if !(512..=4096).contains(&bps) || !bps.is_power_of_two() {
        return Err(bad("bytes per sector"));
    }
    if spc == 0 || !spc.is_power_of_two() || spc > 128 {
        return Err(bad("sectors per cluster"));
    }
    let reserved = u64::from(u16_at(bs, 14).ok_or(bad("truncated"))?);
    let fats = u64::from(*bs.get(16).ok_or(bad("truncated"))?);
    let root_entries = u64::from(u16_at(bs, 17).ok_or(bad("truncated"))?);
    let total16 = u64::from(u16_at(bs, 19).ok_or(bad("truncated"))?);
    let fatsz16 = u64::from(u16_at(bs, 22).ok_or(bad("truncated"))?);
    let total32 = u64::from(u32_at(bs, 32).ok_or(bad("truncated"))?);
    let fatsz32 = u64::from(u32_at(bs, 36).ok_or(bad("truncated"))?);
    if reserved == 0 || fats == 0 || fats > 4 {
        return Err(bad("reserved sectors or FAT count"));
    }
    let total = if total16 != 0 { total16 } else { total32 };
    let fatsz = if fatsz16 != 0 { fatsz16 } else { fatsz32 };
    let root_dir_sectors = root_entries.saturating_mul(32).div_ceil(bps);
    let first_data = fats
        .checked_mul(fatsz)
        .and_then(|f| f.checked_add(reserved))
        .and_then(|f| f.checked_add(root_dir_sectors))
        .ok_or(bad("layout overflows"))?;
    if fatsz == 0 || total <= first_data || total.saturating_mul(bps) > volume_len {
        return Err(bad("sizes do not fit the partition"));
    }
    let clusters = total
        .saturating_sub(first_data)
        .checked_div(spc)
        .ok_or(bad("sectors per cluster"))?;
    let fat_type = if clusters < 4085 {
        FatType::Fat12
    } else if clusters < 65_525 {
        FatType::Fat16
    } else {
        FatType::Fat32
    };
    let needed_fat = match fat_type {
        FatType::Fat12 => clusters.saturating_add(2).saturating_mul(3).div_ceil(2),
        FatType::Fat16 => clusters.saturating_add(2).saturating_mul(2),
        FatType::Fat32 => clusters.saturating_add(2).saturating_mul(4),
    };
    let fat_bytes = fatsz.saturating_mul(bps);
    if fat_bytes < needed_fat {
        return Err(bad("FAT too small for the cluster count"));
    }
    let root_cluster = if fat_type == FatType::Fat32 {
        if root_entries != 0 {
            return Err(bad("FAT32 with a fixed root directory"));
        }
        u32_at(bs, 44).ok_or(bad("truncated"))?
    } else {
        0
    };
    Ok(Geometry {
        fat_type,
        cluster_size: spc.saturating_mul(bps),
        fat_offset: reserved.saturating_mul(bps),
        fat_bytes: fat_bytes.min(needed_fat),
        root_offset: reserved
            .saturating_add(fats.saturating_mul(fatsz))
            .saturating_mul(bps),
        root_bytes: root_dir_sectors.saturating_mul(bps),
        root_cluster,
        data_offset: first_data.saturating_mul(bps),
        clusters: u32::try_from(clusters).map_err(|_| bad("cluster count"))?,
    })
}

/// A FAT file system at `base` (bytes) of `len` bytes on a disk.
#[derive(Debug)]
pub struct FatVolume<'d, D: Disk + ?Sized> {
    disk: &'d mut D,
    base: u64,
    geo: Geometry,
    fat: Vec<u8>,
}

impl<'d, D: Disk + ?Sized> FatVolume<'d, D> {
    /// Opens the file system: parses the BPB and loads the first FAT (≤ [`MAX_FAT_BYTES`]).
    ///
    /// # Errors
    /// [`FatError`] for a non-FAT boot sector, impossible geometry or read errors.
    pub fn open(disk: &'d mut D, base: u64, len: u64) -> Result<Self, FatError> {
        let mut bs = [0_u8; 512];
        disk.read_at(base, &mut bs)?;
        let geo = parse_bpb(&bs, len)?;
        if geo.fat_bytes > MAX_FAT_BYTES {
            return Err(FatError::Bpb("FAT larger than the reader's limit"));
        }
        let mut fat = vec![0_u8; usize::try_from(geo.fat_bytes).map_err(io::Error::other)?];
        disk.read_at(base.saturating_add(geo.fat_offset), &mut fat)?;
        Ok(Self {
            disk,
            base,
            geo,
            fat,
        })
    }

    /// FAT variant.
    #[must_use]
    pub fn fat_type(&self) -> FatType {
        self.geo.fat_type
    }

    /// The next cluster, `None` at end of chain; `Err` for a free, bad or out-of-range entry.
    fn next(&self, c: u32) -> Result<Option<u32>, ()> {
        let n = usize::try_from(c).map_err(|_| ())?;
        let v = match self.geo.fat_type {
            FatType::Fat12 => {
                let at = n.checked_add(n / 2).ok_or(())?;
                let raw = u16_at(&self.fat, at).ok_or(())?;
                let v = if c.is_multiple_of(2) {
                    raw & 0x0FFF
                } else {
                    raw >> 4
                };
                let v = u32::from(v);
                if v >= 0x0FF8 {
                    return Ok(None);
                }
                v
            }
            FatType::Fat16 => {
                let v = u32::from(u16_at(&self.fat, n.checked_mul(2).ok_or(())?).ok_or(())?);
                if v >= 0xFFF8 {
                    return Ok(None);
                }
                v
            }
            FatType::Fat32 => {
                let v = u32_at(&self.fat, n.checked_mul(4).ok_or(())?).ok_or(())? & 0x0FFF_FFFF;
                if v >= 0x0FFF_FFF8 {
                    return Ok(None);
                }
                v
            }
        };
        if v < 2 || v > self.geo.clusters.saturating_add(1) {
            return Err(());
        }
        Ok(Some(v))
    }

    fn cluster_offset(&self, c: u32) -> Option<u64> {
        if c < 2 || c > self.geo.clusters.saturating_add(1) {
            return None;
        }
        let rel = u64::from(c.checked_sub(2)?).checked_mul(self.geo.cluster_size)?;
        self.base
            .checked_add(self.geo.data_offset)?
            .checked_add(rel)
    }

    /// Reads up to `limit` bytes of the chain starting at `first`; `Err` names the damage.
    fn read_chain(
        &mut self,
        first: u32,
        limit: u64,
        budget: &mut Budget,
        sink: &mut dyn FnMut(&[u8]),
    ) -> Result<u64, String> {
        let cs = self.geo.cluster_size;
        let mut c = first;
        let mut done = 0_u64;
        let mut seen = HashSet::new();
        let mut buf = vec![0_u8; usize::try_from(cs).map_err(|e| e.to_string())?];
        while done < limit {
            // A cluster may appear once per chain; a revisit is a loop (or a cross-link), and
            // its bytes must not be presented as file content.
            if !seen.insert(c) {
                return Err("cluster chain loops".to_owned());
            }
            let off = self.cluster_offset(c).ok_or("cluster out of range")?;
            budget.charge_bytes(cs).map_err(|h| h.to_string())?;
            self.disk
                .read_at(off, &mut buf)
                .map_err(|e| e.to_string())?;
            let take =
                usize::try_from(cs.min(limit.saturating_sub(done))).map_err(|e| e.to_string())?;
            sink(buf.get(..take).ok_or("buffer")?);
            done = done.saturating_add(cs.min(limit.saturating_sub(done)));
            if done >= limit {
                break;
            }
            match self.next(c) {
                Ok(Some(n)) => c = n,
                Ok(None) => return Err("cluster chain shorter than the size".to_owned()),
                Err(()) => return Err("broken cluster chain".to_owned()),
            }
        }
        Ok(done)
    }

    /// Reads a whole directory (chain until its end, at most [`MAX_DIR_BYTES`]).
    fn read_dir(&mut self, first: u32, budget: &mut Budget) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let cs = self.geo.cluster_size;
        let mut c = first;
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(c) || u64::try_from(out.len()).unwrap_or(u64::MAX) >= MAX_DIR_BYTES {
                return Err("directory chain loops or is too large".to_owned());
            }
            let off = self.cluster_offset(c).ok_or("cluster out of range")?;
            budget.charge_bytes(cs).map_err(|h| h.to_string())?;
            let mut buf = vec![0_u8; usize::try_from(cs).map_err(|e| e.to_string())?];
            self.disk
                .read_at(off, &mut buf)
                .map_err(|e| e.to_string())?;
            out.extend_from_slice(&buf);
            match self.next(c) {
                Ok(Some(n)) => c = n,
                Ok(None) => return Ok(out),
                Err(()) => return Err("broken directory chain".to_owned()),
            }
        }
    }

    /// Walks the whole tree and hashes every file.
    ///
    /// # Errors
    /// Only if the root directory cannot be read at all.
    pub fn walk(&mut self, limits: &FatLimits) -> Result<FatListing, FatError> {
        self.walk_with(limits, None)
    }

    /// Like [`FatVolume::walk`], and hands every completely read file (path, content) to
    /// `visit` — for scanning ESP files with the static engine. Content is buffered per file,
    /// at most `max_file` bytes.
    ///
    /// # Errors
    /// Only if the root directory cannot be read at all.
    pub fn walk_with(
        &mut self,
        limits: &FatLimits,
        mut visit: Option<&mut FileVisitor<'_>>,
    ) -> Result<FatListing, FatError> {
        let mut budget = Budget::new(ScanLimits {
            max_file_size: u64::MAX,
            max_total_unpacked: limits.max_bytes,
            max_entry_size: limits.max_file,
            max_depth: limits.max_depth,
            max_entries: limits.max_entries,
            max_ratio: u64::MAX,
            ratio_floor: u64::MAX,
            max_duration: limits.max_duration,
        });
        let mut listing = FatListing {
            fat_type: self.geo.fat_type,
            cluster_size: self.geo.cluster_size,
            files: Vec::new(),
            directories: 0,
            stopped_by: None,
            damaged: 0,
        };
        let root = if self.geo.fat_type == FatType::Fat32 {
            self.read_dir(self.geo.root_cluster, &mut budget)
                .map_err(|_| FatError::Bpb("root directory unreadable"))?
        } else {
            let mut r = vec![0_u8; usize::try_from(self.geo.root_bytes).map_err(io::Error::other)?];
            self.disk
                .read_at(self.base.saturating_add(self.geo.root_offset), &mut r)?;
            r
        };
        // Subdirectories are pushed by their first cluster and read only when they are popped, so
        // the walk holds one directory's bytes at a time (D-258), not every sibling at once.
        let mut stack: Vec<(String, DirSource, u32)> =
            vec![(String::new(), DirSource::Bytes(root), 0)];
        while let Some((dir, source, depth)) = stack.pop() {
            let raw = match source {
                DirSource::Bytes(raw) => raw,
                DirSource::Cluster(cluster) => match self.read_dir(cluster, &mut budget) {
                    Ok(raw) => raw,
                    Err(_) if budget.check_deadline().is_err() => {
                        listing.stopped_by = Some(LimitHit::Deadline);
                        continue;
                    }
                    Err(_) => {
                        listing.damaged = listing.damaged.saturating_add(1);
                        continue;
                    }
                },
            };
            listing.directories = listing.directories.saturating_add(1);
            let entries = match parse_dir(&raw, &mut budget) {
                Ok((e, damaged)) => {
                    listing.damaged = listing.damaged.saturating_add(damaged);
                    e
                }
                Err(h) => {
                    listing.stopped_by = Some(h);
                    break;
                }
            };
            for e in entries {
                let path = format!("{dir}/{}", e.name);
                if e.directory {
                    if budget.check_depth(depth.saturating_add(1)).is_err() {
                        listing.stopped_by = Some(LimitHit::Depth);
                        continue;
                    }
                    stack.push((path, DirSource::Cluster(e.cluster), depth.saturating_add(1)));
                    continue;
                }
                if listing.files.len() >= limits.max_files {
                    listing.stopped_by = Some(LimitHit::Entries);
                    continue;
                }
                let mut file = FatFile {
                    path,
                    size: e.size,
                    sha256: None,
                    error: None,
                };
                if e.size > limits.max_file {
                    file.error = Some("larger than the hashing limit".to_owned());
                } else if e.size == 0 {
                    file.sha256 = Some(hex(&Sha256::digest([])));
                } else {
                    let mut h = Sha256::new();
                    let mut content = Vec::new();
                    let keep = visit.is_some();
                    let r = self.read_chain(e.cluster, e.size, &mut budget, &mut |b| {
                        h.update(b);
                        if keep {
                            content.extend_from_slice(b);
                        }
                    });
                    match r {
                        Ok(_) => {
                            file.sha256 = Some(hex(&h.finalize()));
                            if let Some(v) = visit.as_mut() {
                                v(&file.path, &content);
                            }
                        }
                        Err(m) => {
                            listing.damaged = listing.damaged.saturating_add(1);
                            file.error = Some(m);
                        }
                    }
                }
                listing.files.push(file);
            }
        }
        listing.files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(listing)
    }
}

#[derive(Debug)]
struct DirEntry {
    name: String,
    directory: bool,
    cluster: u32,
    size: u64,
}

/// The 8.3 name of a directory entry; `case` is the entry's byte 12 (Windows NT stores
/// all-lower-case base names and extensions as flags 0x08 / 0x10 instead of a long name).
fn short_name(raw: &[u8], case: u8) -> String {
    let conv = |b: &[u8], lower: bool| -> String {
        let mut v = b.to_vec();
        if let Some(f) = v.first_mut()
            && *f == 0x05
        {
            *f = 0xE5;
        }
        let s: String = String::from_utf8_lossy(&v)
            .chars()
            .map(|c| if c.is_ascii_graphic() { c } else { '_' })
            .collect::<String>()
            .trim_end_matches(['_', ' '])
            .to_owned();
        if lower { s.to_ascii_lowercase() } else { s }
    };
    let b = conv(raw.get(..8).unwrap_or_default(), case & 0x08 != 0);
    let e = conv(raw.get(8..11).unwrap_or_default(), case & 0x10 != 0);
    if e.is_empty() { b } else { format!("{b}.{e}") }
}

fn lfn_checksum(short: &[u8]) -> u8 {
    short.iter().fold(0_u8, |sum, b| {
        (if sum & 1 != 0 { 0x80_u8 } else { 0 })
            .wrapping_add(sum >> 1)
            .wrapping_add(*b)
    })
}

/// Parses one directory's raw bytes into entries (dot entries, labels and deleted entries
/// skipped); returns the number of damaged long-name sequences too.
fn parse_dir(raw: &[u8], budget: &mut Budget) -> Result<(Vec<DirEntry>, u64), LimitHit> {
    let mut out = Vec::new();
    let mut damaged = 0_u64;
    let mut lfn: Vec<(u8, [u16; 13])> = Vec::new();
    let mut lfn_sum: Option<u8> = None;
    for e in raw.chunks_exact(32) {
        budget.charge_entry()?;
        let first = *e.first().unwrap_or(&0);
        if first == 0 {
            break;
        }
        if first == 0xE5 {
            lfn.clear();
            continue;
        }
        let attr = *e.get(11).unwrap_or(&0);
        if attr & 0x3F == 0x0F {
            let seq = first & 0x1F;
            let sum = *e.get(13).unwrap_or(&0);
            if first & 0x40 != 0 {
                lfn.clear();
                lfn_sum = Some(sum);
            } else if lfn_sum != Some(sum) {
                lfn.clear();
                lfn_sum = None;
                damaged = damaged.saturating_add(1);
                continue;
            }
            let mut units = [0_u16; 13];
            let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            for (slot, pos) in units.iter_mut().zip(positions) {
                *slot = u16_at(e, pos).unwrap_or(0xFFFF);
            }
            if seq == 0 || seq > 20 {
                lfn.clear();
                lfn_sum = None;
                damaged = damaged.saturating_add(1);
                continue;
            }
            lfn.push((seq, units));
            continue;
        }
        if attr & 0x08 != 0 {
            lfn.clear();
            continue;
        }
        let short = e.get(..11).unwrap_or_default();
        let sname = short_name(short, *e.get(12).unwrap_or(&0));
        if sname == "." || sname == ".." {
            lfn.clear();
            continue;
        }
        let mut name = sname;
        if !lfn.is_empty() {
            let ok_sum = lfn_sum == Some(lfn_checksum(short));
            lfn.sort_by_key(|(s, _)| *s);
            let contiguous = lfn
                .iter()
                .enumerate()
                .all(|(i, (s, _))| usize::from(*s) == i.saturating_add(1));
            if ok_sum && contiguous {
                let units: Vec<u16> = lfn
                    .iter()
                    .flat_map(|(_, u)| u.iter().copied())
                    .take_while(|u| *u != 0 && *u != 0xFFFF)
                    .collect();
                let long: String = char::decode_utf16(units)
                    .map(|r| match r {
                        Ok(c) if !c.is_control() && c != '/' && c != '\\' => c,
                        _ => '_',
                    })
                    .collect();
                if !long.is_empty() {
                    name = long;
                }
            } else {
                damaged = damaged.saturating_add(1);
            }
            lfn.clear();
            lfn_sum = None;
        }
        let hi = u32::from(u16_at(e, 20).unwrap_or(0));
        let lo = u32::from(u16_at(e, 26).unwrap_or(0));
        out.push(DirEntry {
            name,
            directory: attr & 0x10 != 0,
            cluster: (hi << 16) | lo,
            size: u64::from(u32_at(e, 28).unwrap_or(0)),
        });
    }
    Ok((out, damaged))
}

/// Where a directory's entries come from during the tree walk.
enum DirSource {
    /// Already read (the root directory).
    Bytes(Vec<u8>),
    /// Read when the directory is visited.
    Cluster(u32),
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_the_specification_example() {
        // "BOOTX64 EFI" short name.
        let s = b"BOOTX64 EFI";
        let mut sum = 0_u8;
        for b in s {
            // The specification's `unsigned char` arithmetic wraps.
            sum = (if sum & 1 != 0 { 0x80_u8 } else { 0 })
                .wrapping_add(sum >> 1)
                .wrapping_add(*b);
        }
        assert_eq!(lfn_checksum(s), sum);
        assert_eq!(short_name(b"BOOTX64 EFI", 0), "BOOTX64.EFI");
        assert_eq!(short_name(b"BOOTX64 EFI", 0x18), "bootx64.efi");
        assert_eq!(short_name(b"BOOTX64 EFI", 0x10), "BOOTX64.efi");
        assert_eq!(short_name(b"EFI        ", 0), "EFI");
    }
}
