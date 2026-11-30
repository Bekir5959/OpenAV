// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Synthetic disk images for the boot-record tests (Phase 8 WP F): protective MBR + GPT
//! (primary and backup with correct CRC-32s), legacy MBR disks, FAT12/16/32 file systems with
//! long file names for the EFI System Partition, and NTFS-like boot sectors. Images are only
//! parsed (or written by the image-only restore); nothing is ever mounted or written to a real
//! disk.

use crate::crc32;

/// The EFI System Partition type GUID (text form).
pub const ESP_TYPE: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
/// Microsoft basic data partition type GUID.
pub const BASIC_DATA_TYPE: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";

/// GUID text → on-disk bytes (mixed endian).
#[must_use]
pub fn guid(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let mut b = [0_u8; 16];
    for i in 0..16 {
        b[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    b[0..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    b
}

/// FAT variant to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fat {
    /// FAT12 (small).
    Fat12,
    /// FAT16.
    Fat16,
    /// FAT32.
    Fat32,
}

/// Builds a FAT file system of `sectors` 512-byte sectors (1 sector per cluster) holding
/// `files` (`/`-separated paths; directories created as needed). Every name gets a long-name
/// entry and a generated short name.
#[must_use]
pub fn fat_image(kind: Fat, sectors: u32, files: &[(&str, &[u8])]) -> Vec<u8> {
    let bps = 512_usize;
    let reserved: u32 = if kind == Fat::Fat32 { 32 } else { 1 };
    let root_entries: u32 = if kind == Fat::Fat32 { 0 } else { 512 };
    let root_sectors = root_entries * 32 / 512;
    // FAT size: enough entries for every sector.
    let entry_bits: u32 = match kind {
        Fat::Fat12 => 12,
        Fat::Fat16 => 16,
        Fat::Fat32 => 32,
    };
    let fat_sectors = ((sectors + 2) * entry_bits).div_ceil(8).div_ceil(512);
    let first_data = reserved + 2 * fat_sectors + root_sectors;
    let clusters = sectors - first_data;
    let mut img = vec![0_u8; sectors as usize * bps];
    // Boot sector.
    let b = &mut img[0..512];
    b[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    b[3..11].copy_from_slice(b"MSWIN4.1");
    b[11..13].copy_from_slice(&512_u16.to_le_bytes());
    b[13] = 1;
    b[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    b[16] = 2;
    b[17..19].copy_from_slice(&(root_entries as u16).to_le_bytes());
    if sectors < 65_536 && kind != Fat::Fat32 {
        b[19..21].copy_from_slice(&(sectors as u16).to_le_bytes());
    } else {
        b[32..36].copy_from_slice(&sectors.to_le_bytes());
    }
    b[21] = 0xF8;
    if kind == Fat::Fat32 {
        b[36..40].copy_from_slice(&fat_sectors.to_le_bytes());
        b[44..48].copy_from_slice(&2_u32.to_le_bytes()); // root cluster
        b[48..50].copy_from_slice(&1_u16.to_le_bytes()); // FSInfo sector
        b[50..52].copy_from_slice(&6_u16.to_le_bytes()); // backup boot sector
        b[0x52..0x5A].copy_from_slice(b"FAT32   ");
    } else {
        b[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
        b[0x36..0x3E].copy_from_slice(if kind == Fat::Fat12 {
            b"FAT12   "
        } else {
            b"FAT16   "
        });
    }
    b[510] = 0x55;
    b[511] = 0xAA;
    if kind == Fat::Fat32 {
        // FSInfo with a free count, and the backup boot sector.
        let fsinfo = &mut img[512..1024];
        fsinfo[0..4].copy_from_slice(&0x4161_5252_u32.to_le_bytes());
        fsinfo[484..488].copy_from_slice(&0x6141_7272_u32.to_le_bytes());
        fsinfo[488..492].copy_from_slice(&clusters.to_le_bytes());
        fsinfo[510] = 0x55;
        fsinfo[511] = 0xAA;
        let boot: Vec<u8> = img[0..1024].to_vec();
        img[6 * 512..8 * 512].copy_from_slice(&boot);
    }
    let mut fat = vec![0_u32; (clusters + 2) as usize];
    fat[0] = 0x0FFF_FFF8;
    fat[1] = 0x0FFF_FFFF;
    let eoc = 0x0FFF_FFFF_u32;
    let mut next_free = 2_u32;
    let mut alloc = |fat: &mut Vec<u32>, n: u32| -> u32 {
        let first = next_free;
        for i in 0..n {
            let c = first + i;
            fat[c as usize] = if i + 1 == n { eoc } else { c + 1 };
        }
        next_free += n;
        first
    };
    let data_off = first_data as usize * bps;
    // Directory tree: path → (cluster, entries).
    #[derive(Default)]
    struct Dir {
        entries: Vec<[u8; 32]>,
        subdirs: Vec<(String, usize)>,
    }
    let mut dirs: Vec<Dir> = vec![Dir::default()];
    let mut dir_cluster: Vec<u32> = vec![0];
    let mut short_counter = 0_u32;
    let mut add_entry =
        |dirs: &mut Vec<Dir>, d: usize, name: &str, attr: u8, cluster: u32, size: u32| {
            short_counter += 1;
            let mut short = [b' '; 11];
            let s = format!("N{short_counter:07}");
            short[..8].copy_from_slice(s.as_bytes());
            let sum = short.iter().fold(0_u8, |sum, b| {
                (if sum & 1 != 0 { 0x80_u8 } else { 0 })
                    .wrapping_add(sum >> 1)
                    .wrapping_add(*b)
            });
            let units: Vec<u16> = name.encode_utf16().collect();
            let n = units.len().div_ceil(13);
            let mut lfn_entries = Vec::new();
            for i in 0..n {
                let mut e = [0_u8; 32];
                let seq = (i + 1) as u8 | if i + 1 == n { 0x40 } else { 0 };
                e[0] = seq;
                e[11] = 0x0F;
                e[13] = sum;
                let pos = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                for (k, p) in pos.iter().enumerate() {
                    let idx = i * 13 + k;
                    let u = if idx < units.len() {
                        units[idx]
                    } else if idx == units.len() {
                        0
                    } else {
                        0xFFFF
                    };
                    e[*p..*p + 2].copy_from_slice(&u.to_le_bytes());
                }
                lfn_entries.push(e);
            }
            lfn_entries.reverse();
            dirs[d].entries.extend(lfn_entries);
            let mut e = [0_u8; 32];
            e[0..11].copy_from_slice(&short);
            e[11] = attr;
            e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
            e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
            e[28..32].copy_from_slice(&size.to_le_bytes());
            dirs[d].entries.push(e);
        };
    // Directory clusters are allocated at the end (sizes known then); placeholders first.
    let mut pending_dirs: Vec<(usize, usize, String)> = Vec::new(); // (parent, child, name)
    for (path, content) in files {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let mut d = 0_usize;
        for part in &parts[..parts.len() - 1] {
            if let Some((_, idx)) = dirs[d].subdirs.iter().find(|(n, _)| n == part) {
                d = *idx;
            } else {
                dirs.push(Dir::default());
                dir_cluster.push(0);
                let idx = dirs.len() - 1;
                dirs[d].subdirs.push(((*part).to_owned(), idx));
                pending_dirs.push((d, idx, (*part).to_owned()));
                d = idx;
            }
        }
        let n = (content.len() as u32).div_ceil(512).max(1);
        let c = if content.is_empty() {
            0
        } else {
            alloc(&mut fat, n)
        };
        if !content.is_empty() {
            let off = data_off + (c as usize - 2) * bps;
            img[off..off + content.len()].copy_from_slice(content);
        }
        add_entry(
            &mut dirs,
            d,
            parts[parts.len() - 1],
            0x20,
            c,
            content.len() as u32,
        );
    }
    // Allocate directory clusters: 4 clusters each (enough for the test trees).
    if kind == Fat::Fat32 {
        dir_cluster[0] = alloc(&mut fat, 4);
    }
    for (_, child, _) in &pending_dirs {
        dir_cluster[*child] = alloc(&mut fat, 4);
    }
    for (parent, child, name) in &pending_dirs {
        add_entry(&mut dirs, *parent, name, 0x10, dir_cluster[*child], 0);
    }
    // Write directories.
    for (i, d) in dirs.iter().enumerate() {
        let mut raw: Vec<u8> = Vec::new();
        if i != 0 {
            let mut dot = [0_u8; 32];
            dot[0..11].copy_from_slice(b".          ");
            dot[11] = 0x10;
            raw.extend(dot);
            let mut dotdot = [0_u8; 32];
            dotdot[0..11].copy_from_slice(b"..         ");
            dotdot[11] = 0x10;
            raw.extend(dotdot);
        }
        for e in &d.entries {
            raw.extend(e);
        }
        let off = if i == 0 && kind != Fat::Fat32 {
            (reserved + 2 * fat_sectors) as usize * bps
        } else {
            data_off + (dir_cluster[i] as usize - 2) * bps
        };
        assert!(
            raw.len() <= 4 * 512 || (i == 0 && kind != Fat::Fat32),
            "directory too large"
        );
        img[off..off + raw.len()].copy_from_slice(&raw);
    }
    // Write both FATs.
    let mut fat_bytes = vec![0_u8; fat_sectors as usize * 512];
    for (i, v) in fat.iter().enumerate() {
        match kind {
            Fat::Fat12 => {
                let v = (*v & 0xFFF) as u16;
                let at = i + i / 2;
                if i % 2 == 0 {
                    fat_bytes[at] = v as u8;
                    fat_bytes[at + 1] = (fat_bytes[at + 1] & 0xF0) | ((v >> 8) as u8 & 0x0F);
                } else {
                    fat_bytes[at] = (fat_bytes[at] & 0x0F) | ((v << 4) as u8);
                    fat_bytes[at + 1] = (v >> 4) as u8;
                }
            }
            Fat::Fat16 => {
                fat_bytes[i * 2..i * 2 + 2].copy_from_slice(&((*v & 0xFFFF) as u16).to_le_bytes())
            }
            Fat::Fat32 => {
                fat_bytes[i * 4..i * 4 + 4].copy_from_slice(&(*v & 0x0FFF_FFFF).to_le_bytes())
            }
        }
    }
    for k in 0..2 {
        let off = (reserved + k * fat_sectors) as usize * bps;
        img[off..off + fat_bytes.len()].copy_from_slice(&fat_bytes);
    }
    let _ = clusters;
    img
}

/// An NTFS-like volume boot area (OEM id, BPB fields, boot code bytes, signature).
#[must_use]
pub fn ntfs_boot_sector(seed: u8) -> Vec<u8> {
    let mut b = vec![0_u8; 8192];
    b[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    b[3..11].copy_from_slice(b"NTFS    ");
    b[11..13].copy_from_slice(&512_u16.to_le_bytes());
    b[13] = 8;
    for (i, x) in b[0x54..0x1FE].iter_mut().enumerate() {
        *x = (i as u8).wrapping_mul(7).wrapping_add(seed);
    }
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

/// A partition to place on a disk.
#[derive(Debug, Clone)]
pub struct PartSpec {
    /// GPT type GUID text (GPT disks) or ignored.
    pub type_guid: &'static str,
    /// MBR type byte (MBR disks) or ignored.
    pub mbr_type: u8,
    /// Name (GPT).
    pub name: &'static str,
    /// First LBA.
    pub first_lba: u64,
    /// Sectors.
    pub sectors: u64,
    /// Content written at the partition start.
    pub content: Vec<u8>,
}

/// A GPT disk: protective MBR, primary header (LBA 1), 128-entry array (LBA 2..), backup array
/// and header at the end, all CRCs correct. `sector` is 512 or 4096.
#[must_use]
pub fn gpt_disk(sector: usize, total_sectors: u64, parts: &[PartSpec]) -> Vec<u8> {
    let mut img = vec![0_u8; sector * total_sectors as usize];
    let entries_bytes = 128 * 128;
    let entry_sectors = (entries_bytes / sector) as u64;
    let last = total_sectors - 1;
    // Protective MBR with some boot code.
    {
        let m = &mut img[0..512];
        for (i, x) in m[..440].iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(13).wrapping_add(1);
        }
        m[440..444].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        m[446 + 4] = 0xEE;
        m[446 + 8..446 + 12].copy_from_slice(&1_u32.to_le_bytes());
        let n = u32::try_from(total_sectors - 1).unwrap_or(u32::MAX);
        m[446 + 12..446 + 16].copy_from_slice(&n.to_le_bytes());
        m[510] = 0x55;
        m[511] = 0xAA;
    }
    let mut array = vec![0_u8; entries_bytes];
    for (i, p) in parts.iter().enumerate() {
        let e = &mut array[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&guid(p.type_guid));
        let mut unique = guid("01234567-89ab-cdef-0123-456789abcdef");
        unique[15] = i as u8;
        e[16..32].copy_from_slice(&unique);
        e[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
        e[40..48].copy_from_slice(&(p.first_lba + p.sectors - 1).to_le_bytes());
        for (k, u) in p.name.encode_utf16().enumerate().take(36) {
            e[56 + k * 2..58 + k * 2].copy_from_slice(&u.to_le_bytes());
        }
        let off = p.first_lba as usize * sector;
        img[off..off + p.content.len()].copy_from_slice(&p.content);
    }
    let entries_crc = crc32(&array);
    let first_usable = 2 + entry_sectors;
    let last_usable = last - 1 - entry_sectors;
    let header = |my: u64, alt: u64, entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0_u8; sector];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
        h[12..16].copy_from_slice(&92_u32.to_le_bytes());
        h[24..32].copy_from_slice(&my.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&guid("aabbccdd-eeff-0011-2233-445566778899"));
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128_u32.to_le_bytes());
        h[84..88].copy_from_slice(&128_u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        h
    };
    let backup_entries = last - entry_sectors;
    img[sector..2 * sector].copy_from_slice(&header(1, last, 2));
    img[2 * sector..2 * sector + entries_bytes].copy_from_slice(&array);
    let be = backup_entries as usize * sector;
    img[be..be + entries_bytes].copy_from_slice(&array);
    img[last as usize * sector..].copy_from_slice(&header(last, 1, backup_entries));
    img
}

/// A legacy MBR disk with up to four primary partitions.
#[must_use]
pub fn mbr_disk(total_sectors: u64, parts: &[PartSpec]) -> Vec<u8> {
    let mut img = vec![0_u8; 512 * total_sectors as usize];
    for (i, x) in img[..440].iter_mut().enumerate() {
        *x = (i as u8).wrapping_mul(3).wrapping_add(5);
    }
    img[440..444].copy_from_slice(&0xCAFE_F00D_u32.to_le_bytes());
    for (i, p) in parts.iter().enumerate().take(4) {
        let at = 446 + i * 16;
        img[at] = if i == 0 { 0x80 } else { 0 };
        img[at + 4] = p.mbr_type;
        img[at + 8..at + 12].copy_from_slice(&(p.first_lba as u32).to_le_bytes());
        img[at + 12..at + 16].copy_from_slice(&(p.sectors as u32).to_le_bytes());
        let off = p.first_lba as usize * 512;
        img[off..off + p.content.len()].copy_from_slice(&p.content);
    }
    img[510] = 0x55;
    img[511] = 0xAA;
    img
}

/// The standard test disk: GPT (512-byte sectors, 16 MiB) with a FAT16 ESP holding two boot
/// files and an NTFS-like basic data partition.
#[must_use]
pub fn standard_gpt_disk() -> Vec<u8> {
    let esp = fat_image(
        Fat::Fat16,
        8192,
        &[
            (
                "EFI/Microsoft/Boot/bootmgfw.efi",
                b"MZ synthetic boot manager v1",
            ),
            ("EFI/Boot/bootx64.efi", b"MZ synthetic fallback loader"),
            ("EFI/Microsoft/Boot/BCD", b"synthetic BCD store"),
        ],
    );
    gpt_disk(
        512,
        32_768,
        &[
            PartSpec {
                type_guid: ESP_TYPE,
                mbr_type: 0,
                name: "EFI system partition",
                first_lba: 2048,
                sectors: 8192,
                content: esp,
            },
            PartSpec {
                type_guid: BASIC_DATA_TYPE,
                mbr_type: 0,
                name: "Basic data partition",
                first_lba: 10_240,
                sectors: 20_480,
                content: ntfs_boot_sector(3),
            },
        ],
    )
}
