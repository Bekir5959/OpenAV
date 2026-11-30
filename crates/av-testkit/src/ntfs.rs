// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Synthetic NTFS volume images for the undelete tests (Phase 8 WP E).
//!
//! The image is the smallest structure the recovery reader needs: an NTFS boot sector, `$MFT`
//! (record 0, optionally fragmented through an `$ATTRIBUTE_LIST` extension record), the root
//! directory (record 5), `$Bitmap` (record 6) and user records from 16 on. Records carry a
//! correct update-sequence fixup. Nothing is ever mounted; the bytes are only parsed.
//!
//! Geometry: 512-byte sectors, 4 KiB clusters, 1 KiB records, 64 records, 512 clusters (2 MiB).

/// Bytes per cluster.
pub const CLUSTER: usize = 4096;
/// Bytes per FILE record.
pub const RECORD: usize = 1024;
/// Records in `$MFT`.
pub const RECORDS: usize = 64;
/// Clusters in the volume.
pub const CLUSTERS: usize = 512;
/// First cluster of `$MFT`.
pub const MFT_LCN: usize = 4;
/// Cluster of `$Bitmap`.
pub const BITMAP_LCN: usize = 30;
/// Cluster where the second `$MFT` fragment goes when the MFT is split.
pub const MFT_SECOND_LCN: usize = 40;
/// First data cluster handed out to files.
pub const FIRST_DATA_LCN: usize = 64;
/// The update sequence number written into every record.
const USN: u16 = 0x0042;

/// A file record to place in the image.
#[derive(Debug, Clone)]
pub struct FileSpec {
    /// File name.
    pub name: String,
    /// Parent directory record.
    pub parent: u64,
    /// Content.
    pub content: Vec<u8>,
    /// The record's in-use flag is cleared (the file was deleted).
    pub deleted: bool,
    /// Keep the data inside the record (only small content).
    pub resident: bool,
    /// Mark the `$DATA` attribute compressed.
    pub compressed: bool,
    /// After deletion, another file took over the first cluster: the bitmap marks it in use and
    /// its bytes are overwritten.
    pub reused: bool,
    /// The clusters read as zeros (a TRIM after deletion).
    pub trimmed: bool,
    /// A directory instead of a file (content ignored).
    pub directory: bool,
}

impl FileSpec {
    /// A non-resident file.
    #[must_use]
    pub fn file(name: &str, parent: u64, content: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            parent,
            content: content.to_vec(),
            deleted: false,
            resident: false,
            compressed: false,
            reused: false,
            trimmed: false,
            directory: false,
        }
    }

    /// A directory.
    #[must_use]
    pub fn dir(name: &str, parent: u64) -> Self {
        Self {
            directory: true,
            ..Self::file(name, parent, &[])
        }
    }

    /// The same file, deleted.
    #[must_use]
    pub fn deleted(mut self) -> Self {
        self.deleted = true;
        self
    }

    /// The same file, resident.
    #[must_use]
    pub fn resident(mut self) -> Self {
        self.resident = true;
        self
    }
}

/// Builds the image.
#[derive(Debug, Default)]
pub struct ImageBuilder {
    files: Vec<FileSpec>,
    split_mft: bool,
}

/// Where each added file landed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// Record number.
    pub record: u64,
    /// Sequence number written.
    pub sequence: u16,
    /// First data cluster (non-resident files).
    pub lcn: Option<usize>,
}

fn align8(n: usize) -> usize {
    n.div_ceil(8) * 8
}

/// Encodes one run (`lcn` relative to `prev`).
fn run_bytes(len: u64, delta: i64) -> Vec<u8> {
    let mut l = len.to_le_bytes().to_vec();
    while l.len() > 1 && *l.last().unwrap() == 0 {
        l.pop();
    }
    if l.last().unwrap() & 0x80 != 0 {
        l.push(0);
    }
    let mut o = delta.to_le_bytes().to_vec();
    while o.len() > 1 {
        let last = o[o.len() - 1];
        let prev = o[o.len() - 2];
        if (last == 0 && prev & 0x80 == 0) || (last == 0xFF && prev & 0x80 != 0) {
            o.pop();
        } else {
            break;
        }
    }
    let mut out = vec![(o.len() as u8) << 4 | l.len() as u8];
    out.extend(l);
    out.extend(o);
    out
}

/// Encodes a run list of `(lcn, clusters)`.
#[must_use]
pub fn runs(list: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = 0_i64;
    for &(lcn, len) in list {
        out.extend(run_bytes(len, lcn as i64 - prev));
        prev = lcn as i64;
    }
    out.push(0);
    out
}

fn resident_attr(type_code: u32, value: &[u8], flags: u16) -> Vec<u8> {
    let len = align8(0x18 + value.len());
    let mut a = vec![0_u8; len];
    a[0..4].copy_from_slice(&type_code.to_le_bytes());
    a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    a[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
    a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
    a[0x14..0x16].copy_from_slice(&0x18_u16.to_le_bytes());
    a[0x18..0x18 + value.len()].copy_from_slice(value);
    a
}

fn nonresident_attr(
    type_code: u32,
    run_list: &[u8],
    start_vcn: u64,
    last_vcn: u64,
    size: u64,
    flags: u16,
) -> Vec<u8> {
    let len = align8(0x40 + run_list.len());
    let mut a = vec![0_u8; len];
    a[0..4].copy_from_slice(&type_code.to_le_bytes());
    a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    a[8] = 1;
    a[0x0C..0x0E].copy_from_slice(&flags.to_le_bytes());
    a[0x10..0x18].copy_from_slice(&start_vcn.to_le_bytes());
    a[0x18..0x20].copy_from_slice(&last_vcn.to_le_bytes());
    a[0x20..0x22].copy_from_slice(&0x40_u16.to_le_bytes());
    let alloc = (last_vcn + 1 - start_vcn) * CLUSTER as u64;
    a[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
    a[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    a[0x38..0x40].copy_from_slice(&size.to_le_bytes());
    a[0x40..0x40 + run_list.len()].copy_from_slice(run_list);
    a
}

/// A `$FILE_NAME` value (Win32 namespace).
fn file_name_value(name: &str, parent: u64, parent_seq: u16, size: u64) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut v = vec![0_u8; 0x42 + units.len() * 2];
    v[0..8].copy_from_slice(&(parent | u64::from(parent_seq) << 48).to_le_bytes());
    // 2026-01-01T00:00:00Z as FILETIME.
    let ft: u64 = (1_767_225_600 + 11_644_473_600) * 10_000_000;
    for t in 0..4 {
        v[0x08 + t * 8..0x10 + t * 8].copy_from_slice(&ft.to_le_bytes());
    }
    v[0x30..0x38].copy_from_slice(&size.to_le_bytes());
    v[0x40] = units.len() as u8;
    v[0x41] = 1;
    for (i, u) in units.iter().enumerate() {
        v[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    v
}

/// A FILE record with the given attributes and a correct fixup.
fn record(number: u32, sequence: u16, flags: u16, base: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut r = vec![0_u8; RECORD];
    r[0..4].copy_from_slice(b"FILE");
    r[4..6].copy_from_slice(&0x30_u16.to_le_bytes());
    let count = (RECORD / 512 + 1) as u16;
    r[6..8].copy_from_slice(&count.to_le_bytes());
    r[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
    r[0x12..0x14].copy_from_slice(&1_u16.to_le_bytes());
    r[0x14..0x16].copy_from_slice(&0x38_u16.to_le_bytes());
    r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    r[0x20..0x28].copy_from_slice(&base.to_le_bytes());
    r[0x2C..0x30].copy_from_slice(&number.to_le_bytes());
    let mut at = 0x38;
    for a in attrs {
        r[at..at + a.len()].copy_from_slice(a);
        at += a.len();
    }
    r[at..at + 4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    at += 8;
    assert!(at <= RECORD - 2, "record overflow");
    r[0x18..0x1C].copy_from_slice(&(at as u32).to_le_bytes());
    r[0x1C..0x20].copy_from_slice(&(RECORD as u32).to_le_bytes());
    // Update sequence: USN at 0x30, originals of the sector tails after it.
    r[0x30..0x32].copy_from_slice(&USN.to_le_bytes());
    for i in 1..=RECORD / 512 {
        let tail = i * 512 - 2;
        let orig = [r[tail], r[tail + 1]];
        r[0x30 + i * 2..0x32 + i * 2].copy_from_slice(&orig);
        r[tail..tail + 2].copy_from_slice(&USN.to_le_bytes());
    }
    r
}

impl ImageBuilder {
    /// An empty volume.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Splits `$MFT` into two fragments described through an `$ATTRIBUTE_LIST` and an extension
    /// record (record 15).
    #[must_use]
    pub fn split_mft(mut self) -> Self {
        self.split_mft = true;
        self
    }

    /// Adds a record; returns its future record number (16, 17, ...).
    pub fn add(&mut self, spec: FileSpec) -> u64 {
        self.files.push(spec);
        15 + self.files.len() as u64
    }

    /// Writes the image; returns it with the placement of every added record.
    #[must_use]
    pub fn build(&self) -> (Vec<u8>, Vec<Placed>) {
        let mut img = vec![0_u8; CLUSTERS * CLUSTER];
        let mut bitmap = vec![0_u8; CLUSTERS / 8];
        let set = |bm: &mut Vec<u8>, c: usize| bm[c / 8] |= 1 << (c % 8);
        // Boot sector.
        let bs = &mut img[0..512];
        bs[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        bs[3..11].copy_from_slice(b"NTFS    ");
        bs[0x0B..0x0D].copy_from_slice(&512_u16.to_le_bytes());
        bs[0x0D] = (CLUSTER / 512) as u8;
        bs[0x15] = 0xF8;
        bs[0x28..0x30].copy_from_slice(&((CLUSTERS * CLUSTER / 512) as u64).to_le_bytes());
        bs[0x30..0x38].copy_from_slice(&(MFT_LCN as u64).to_le_bytes());
        bs[0x38..0x40].copy_from_slice(&2_u64.to_le_bytes());
        bs[0x40] = (-10_i8).cast_unsigned(); // 2^10 = 1024-byte records
        bs[0x44] = 1;
        bs[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788_u64.to_le_bytes()); // volume serial
        bs[510] = 0x55;
        bs[511] = 0xAA;
        for c in 0..FIRST_DATA_LCN {
            set(&mut bitmap, c);
        }
        let mft_clusters = RECORDS * RECORD / CLUSTER; // 16
        let half = mft_clusters / 2;
        let mut records: Vec<Option<Vec<u8>>> = vec![None; RECORDS];
        let mft_size = (RECORDS * RECORD) as u64;
        // Record 0: $MFT.
        let mut attrs0 = vec![resident_attr(0x10, &[0; 48], 0)];
        if self.split_mft {
            // List: $DATA VCN 0 in record 0, $DATA VCN `half` in record 15.
            let mut list = Vec::new();
            for (vcn, rec) in [(0_u64, 0_u64), (half as u64, 15)] {
                let mut e = vec![0_u8; 0x20];
                e[0..4].copy_from_slice(&0x80_u32.to_le_bytes());
                e[4..6].copy_from_slice(&0x20_u16.to_le_bytes());
                e[7] = 0x1A;
                e[8..16].copy_from_slice(&vcn.to_le_bytes());
                e[16..24].copy_from_slice(&(rec | 1 << 48).to_le_bytes());
                list.extend(e);
            }
            attrs0.push(resident_attr(0x20, &list, 0));
        }
        attrs0.push(resident_attr(
            0x30,
            &file_name_value("$MFT", 5, 5, mft_size),
            0,
        ));
        if self.split_mft {
            attrs0.push(nonresident_attr(
                0x80,
                &runs(&[(MFT_LCN as u64, half as u64)]),
                0,
                half as u64 - 1,
                mft_size,
                0,
            ));
            let ext = nonresident_attr(
                0x80,
                &runs(&[(MFT_SECOND_LCN as u64, (mft_clusters - half) as u64)]),
                half as u64,
                mft_clusters as u64 - 1,
                0,
                0,
            );
            records[15] = Some(record(15, 1, 1, 1 << 48, &[ext]));
            for c in MFT_SECOND_LCN..MFT_SECOND_LCN + mft_clusters - half {
                set(&mut bitmap, c);
            }
        } else {
            attrs0.push(nonresident_attr(
                0x80,
                &runs(&[(MFT_LCN as u64, mft_clusters as u64)]),
                0,
                mft_clusters as u64 - 1,
                mft_size,
                0,
            ));
        }
        records[0] = Some(record(0, 1, 1, 0, &attrs0));
        // Record 5: root directory; record 6: $Bitmap.
        records[5] = Some(record(
            5,
            5,
            3,
            0,
            &[resident_attr(0x30, &file_name_value(".", 5, 5, 0), 0)],
        ));
        records[6] = Some(record(
            6,
            6,
            1,
            0,
            &[
                resident_attr(
                    0x30,
                    &file_name_value("$Bitmap", 5, 5, (CLUSTERS / 8) as u64),
                    0,
                ),
                nonresident_attr(
                    0x80,
                    &runs(&[(BITMAP_LCN as u64, 1)]),
                    0,
                    0,
                    (CLUSTERS / 8) as u64,
                    0,
                ),
            ],
        ));
        let mut placed = Vec::new();
        let mut next_lcn = FIRST_DATA_LCN;
        for (i, f) in self.files.iter().enumerate() {
            let number = 16 + i;
            let sequence = 3_u16;
            let mut attrs = vec![resident_attr(0x10, &[0; 48], 0)];
            let parent_seq = if f.parent == 5 { 5 } else { 3 };
            attrs.push(resident_attr(
                0x30,
                &file_name_value(&f.name, f.parent, parent_seq, f.content.len() as u64),
                0,
            ));
            let flags_attr = if f.compressed { 1 } else { 0 };
            let mut lcn = None;
            if !f.directory {
                if f.resident {
                    attrs.push(resident_attr(0x80, &f.content, flags_attr));
                } else {
                    let clusters = f.content.len().div_ceil(CLUSTER).max(1);
                    let start = next_lcn;
                    next_lcn += clusters;
                    lcn = Some(start);
                    let bytes = if f.trimmed {
                        vec![0_u8; f.content.len()]
                    } else {
                        f.content.clone()
                    };
                    img[start * CLUSTER..start * CLUSTER + bytes.len()].copy_from_slice(&bytes);
                    if !f.deleted {
                        for c in start..start + clusters {
                            set(&mut bitmap, c);
                        }
                    }
                    if f.reused {
                        set(&mut bitmap, start);
                        img[start * CLUSTER..(start + 1) * CLUSTER].fill(0x5A);
                    }
                    attrs.push(nonresident_attr(
                        0x80,
                        &runs(&[(start as u64, clusters as u64)]),
                        0,
                        clusters as u64 - 1,
                        f.content.len() as u64,
                        flags_attr,
                    ));
                }
            }
            let mut flags = if f.deleted { 0 } else { 1 };
            if f.directory {
                flags |= 2;
            }
            records[number] = Some(record(number as u32, sequence, flags, 0, &attrs));
            placed.push(Placed {
                record: number as u64,
                sequence,
                lcn,
            });
        }
        // $Bitmap content.
        img[BITMAP_LCN * CLUSTER..BITMAP_LCN * CLUSTER + bitmap.len()].copy_from_slice(&bitmap);
        // Records into the MFT clusters (both fragments).
        for (n, r) in records.iter().enumerate() {
            let Some(r) = r else { continue };
            let off = n * RECORD;
            let vcn = off / CLUSTER;
            let lcn = if self.split_mft && vcn >= half {
                MFT_SECOND_LCN + vcn - half
            } else {
                MFT_LCN + vcn
            };
            let at = lcn * CLUSTER + off % CLUSTER;
            img[at..at + RECORD].copy_from_slice(r);
        }
        (img, placed)
    }
}
