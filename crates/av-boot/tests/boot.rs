// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Boot-record protection over synthetic disk images (Phase 8 WP F, D-154..D-157): protective
//! MBR + GPT, legacy MBR, bad CRCs, tampered boot code, ESP inventory, baseline round trip,
//! image-only restore and the geometry refusal. Nothing touches a real disk.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use av_boot::baseline::{self, Baseline, BaselineError};
use av_boot::check::{self, Severity};
use av_boot::disk::{ImageDisk, MemDisk};
use av_boot::esp::EspResult;
use av_boot::fat::{FatLimits, FatType, FatVolume};
use av_boot::layout::{RegionKind, read_layout};
use av_boot::mbr::MbrForm;
use av_boot::restore::{RestoreError, restore};
use av_boot::vbr::VbrKind;
use av_testkit::disk::{self as tk, Fat, PartSpec};
use zeroize::Zeroizing;

fn mem(data: Vec<u8>, sector: u32) -> MemDisk {
    MemDisk {
        data,
        sector_size: sector,
    }
}

fn sha(b: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn codes(f: &[check::Finding]) -> Vec<&'static str> {
    f.iter().map(|x| x.code).collect()
}

#[test]
fn protective_mbr_and_gpt_with_esp_inventory() {
    let mut d = mem(tk::standard_gpt_disk(), 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert_eq!(l.mbr.form, MbrForm::Protective);
    let p = l.gpt_primary.as_ref().unwrap();
    let b = l.gpt_backup.as_ref().unwrap();
    assert!(p.error.is_none() && b.error.is_none(), "{p:?} {b:?}");
    assert_eq!(b.lba, 32_767);
    assert_eq!(l.partitions.len(), 2);
    assert!(l.partitions[0].esp && !l.partitions[1].esp);
    assert_eq!(l.partitions[1].name, "Basic data partition");
    let kinds: Vec<_> = l.vbrs.iter().map(|(_, v)| v.kind).collect();
    assert_eq!(kinds, [VbrKind::Fat, VbrKind::Ntfs]);
    let esp = l.esp.as_ref().unwrap();
    let EspResult::Listing(listing) = &esp.result else {
        panic!("{esp:?}")
    };
    assert_eq!(listing.fat_type, FatType::Fat16);
    let paths: Vec<_> = listing.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/EFI/Boot/bootx64.efi",
            "/EFI/Microsoft/Boot/BCD",
            "/EFI/Microsoft/Boot/bootmgfw.efi"
        ]
    );
    assert_eq!(
        listing.files[2].sha256.as_deref(),
        Some(sha(b"MZ synthetic boot manager v1").as_str())
    );
    assert_eq!(listing.damaged, 0);
    assert!(
        check::structural(&l).is_empty(),
        "{:?}",
        check::structural(&l)
    );
}

#[test]
fn four_k_sector_gpt_disk() {
    let img = tk::gpt_disk(
        4096,
        4096,
        &[PartSpec {
            type_guid: tk::BASIC_DATA_TYPE,
            mbr_type: 0,
            name: "data",
            first_lba: 256,
            sectors: 1024,
            content: tk::ntfs_boot_sector(1),
        }],
    );
    let mut d = mem(img, 4096);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert!(l.gpt_primary.as_ref().unwrap().error.is_none());
    assert!(l.gpt_backup.as_ref().unwrap().error.is_none());
    assert_eq!(l.partitions.len(), 1);
    assert_eq!(l.region(RegionKind::Vbr, 0).unwrap().bytes.len(), 8192);
    assert!(check::structural(&l).is_empty());
}

#[test]
fn legacy_mbr_disk() {
    let fat32 = tk::fat_image(Fat::Fat32, 70_000, &[("boot/loader.bin", &[0x42; 3000])]);
    let img = tk::mbr_disk(
        80_000,
        &[
            PartSpec {
                type_guid: "",
                mbr_type: 0x0C,
                name: "",
                first_lba: 2048,
                sectors: 70_000,
                content: fat32,
            },
            PartSpec {
                type_guid: "",
                mbr_type: 0x07,
                name: "",
                first_lba: 72_048,
                sectors: 7000,
                content: tk::ntfs_boot_sector(9),
            },
        ],
    );
    let mut d = mem(img, 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert_eq!(l.mbr.form, MbrForm::Legacy);
    assert!(l.gpt_primary.is_none());
    assert_eq!(l.partitions.len(), 2);
    assert_eq!(l.partitions[0].kind, "mbr:0x0c");
    assert_eq!(l.vbrs[0].1.kind, VbrKind::Fat32);
    assert_eq!(l.vbrs[1].1.kind, VbrKind::Ntfs);
    assert!(l.esp.is_none(), "no ESP type on this disk");
    assert!(check::structural(&l).is_empty());
}

#[test]
fn bad_crcs_are_critical_and_the_backup_is_used() {
    let good = tk::standard_gpt_disk();
    // Primary header byte (disk GUID) changed without fixing the CRC.
    let mut img = good.clone();
    img[512 + 60] ^= 0xFF;
    let mut d = mem(img, 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert!(codes(&check::structural(&l)).contains(&"GPT-PRIMARY-INVALID"));
    assert_eq!(
        l.partitions.len(),
        2,
        "partitions come from the backup copy"
    );
    // Entry array changed: entries CRC.
    let mut img = good.clone();
    img[1024 + 60] ^= 0x01;
    let mut d = mem(img, 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    let f = check::structural(&l);
    assert!(codes(&f).contains(&"GPT-PRIMARY-INVALID"), "{f:?}");
    assert_eq!(check::worst(&f), Some(Severity::Critical));
    // Backup header destroyed.
    let mut img = good;
    let last = img.len() - 512;
    img[last..].fill(0);
    let mut d = mem(img, 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert!(codes(&check::structural(&l)).contains(&"GPT-BACKUP-INVALID"));
}

#[test]
fn baseline_diff_detects_tampering() {
    let good = tk::standard_gpt_disk();
    let mut d = mem(good.clone(), 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    let base = Baseline::from_layout(&l, 1);
    assert_eq!(base.esp_files.len(), 3);
    assert!(check::diff(&base, &l).is_empty());

    let tamper = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut img = good.clone();
        f(&mut img);
        let mut d = mem(img, 512);
        let l = read_layout(&mut d, &FatLimits::default()).unwrap();
        check::diff(&base, &l)
    };
    let f = tamper(&|i| i[100] ^= 0x90);
    assert_eq!(codes(&f), ["MBR-BOOT-CODE-CHANGED"]);
    assert_eq!(f[0].severity, Severity::Critical);
    let f = tamper(&|i| i[446 + 12] ^= 1);
    assert_eq!(codes(&f), ["MBR-TABLE-CHANGED"]);
    let f = tamper(&|i| i[10_240 * 512 + 0x60] ^= 1);
    assert_eq!(codes(&f), ["VBR-CHANGED"]);
    // An ESP boot file replaced in place (same size, other bytes).
    let f = tamper(&|i| {
        let needle = b"MZ synthetic boot manager v1";
        let pos = i.windows(needle.len()).position(|w| w == needle).unwrap();
        i[pos + 27] = b'2';
    });
    assert_eq!(codes(&f), ["ESP-FILE-CHANGED"]);
    assert_eq!(f[0].severity, Severity::Warning);
}

#[test]
fn fat32_fsinfo_changes_are_not_findings() {
    let esp = tk::fat_image(
        Fat::Fat32,
        70_000,
        &[("EFI/Boot/bootx64.efi", b"MZ loader")],
    );
    let img = tk::gpt_disk(
        512,
        80_000,
        &[PartSpec {
            type_guid: tk::ESP_TYPE,
            mbr_type: 0,
            name: "ESP",
            first_lba: 2048,
            sectors: 70_000,
            content: esp,
        }],
    );
    let mut d = mem(img.clone(), 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    let EspResult::Listing(listing) = &l.esp.as_ref().unwrap().result else {
        panic!()
    };
    assert_eq!(listing.fat_type, FatType::Fat32);
    assert_eq!(listing.files.len(), 1);
    let base = Baseline::from_layout(&l, 1);
    let mut img2 = img;
    // Free-cluster count in FSInfo (sector 1) and its backup (sector 7).
    img2[(2048 + 1) * 512 + 488] ^= 0x10;
    img2[(2048 + 7) * 512 + 488] ^= 0x10;
    let mut d = mem(img2.clone(), 512);
    let l2 = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert!(
        check::diff(&base, &l2).is_empty(),
        "{:?}",
        check::diff(&base, &l2)
    );
    // The boot code itself is still compared.
    img2[2048 * 512 + 0x100] ^= 1;
    let mut d = mem(img2, 512);
    let l3 = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert_eq!(codes(&check::diff(&base, &l3)), ["VBR-CHANGED"]);
}

#[test]
fn restore_round_trip_on_an_image_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.img");
    let good = tk::standard_gpt_disk();
    std::fs::write(&path, &good).unwrap();
    let key = baseline::create_key(&dir.path().join("boot.key")).unwrap();
    let base_path = dir.path().join("boot.baseline");
    {
        let mut disk = ImageDisk::open(&path, 512).unwrap();
        let l = read_layout(&mut disk, &FatLimits::default()).unwrap();
        let enc = Baseline::from_layout(&l, 1).encode(&key).unwrap();
        baseline::write_new(&base_path, &enc).unwrap();
        assert!(
            baseline::write_new(&base_path, &enc).is_err(),
            "never overwrites"
        );
    }
    // A bootkit-style overwrite: MBR code, primary GPT header and entries, the data VBR.
    let mut bad = good.clone();
    bad[0..440].fill(0xCC);
    bad[512..1024].fill(0);
    bad[1024..2048].fill(0x11);
    bad[10_240 * 512..10_240 * 512 + 512].fill(0xF4);
    std::fs::write(&path, &bad).unwrap();
    let key = baseline::load_key(&dir.path().join("boot.key")).unwrap();
    let base = Baseline::load(&baseline::read_file(&base_path).unwrap(), &key).unwrap();
    let mut disk = ImageDisk::open_writable(&path, 512).unwrap();
    let all = [
        RegionKind::Mbr,
        RegionKind::GptPrimaryHeader,
        RegionKind::GptPrimaryEntries,
        RegionKind::GptBackupHeader,
        RegionKind::GptBackupEntries,
        RegionKind::Vbr,
    ];
    let out = restore(&mut disk, &base, &all).unwrap();
    let written: Vec<_> = out
        .iter()
        .filter(|o| o.written)
        .map(|o| (o.kind, o.index))
        .collect();
    assert_eq!(
        written,
        [
            (RegionKind::Mbr, 0),
            (RegionKind::GptPrimaryHeader, 0),
            (RegionKind::GptPrimaryEntries, 0),
            (RegionKind::Vbr, 1)
        ]
    );
    drop(disk);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        good,
        "byte-identical after restore"
    );
    let mut disk = ImageDisk::open_writable(&path, 512).unwrap();
    assert!(
        restore(&mut disk, &base, &all)
            .unwrap()
            .iter()
            .all(|o| !o.written)
    );
    // A tampered baseline file is refused before anything is parsed.
    let mut enc = baseline::read_file(&base_path).unwrap();
    enc[30] ^= 1;
    assert!(matches!(
        Baseline::load(&enc, &key),
        Err(BaselineError::BadTag)
    ));
}

#[test]
fn restore_refuses_on_geometry_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let good = tk::standard_gpt_disk();
    let mut d = mem(good.clone(), 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    let base = Baseline::from_layout(&l, 1);
    let key = Zeroizing::new([5_u8; 32]);
    let base = Baseline::load(&base.encode(&key).unwrap(), &key).unwrap();
    // A larger disk.
    let mut bigger = good.clone();
    bigger[0..440].fill(0xCC);
    bigger.extend(vec![0_u8; 512 * 8]);
    let path = dir.path().join("other.img");
    std::fs::write(&path, &bigger).unwrap();
    let mut disk = ImageDisk::open_writable(&path, 512).unwrap();
    assert!(matches!(
        restore(&mut disk, &base, &[RegionKind::Mbr]),
        Err(RestoreError::GeometryMismatch(_))
    ));
    drop(disk);
    assert_eq!(std::fs::read(&path).unwrap(), bigger, "nothing written");
    // Same size, other sector size.
    std::fs::write(&path, &good).unwrap();
    let mut disk = ImageDisk::open_writable(&path, 4096).unwrap();
    assert!(matches!(
        restore(&mut disk, &base, &[RegionKind::Mbr]),
        Err(RestoreError::GeometryMismatch(_))
    ));
    // And the diff says so too.
    let mut d = mem(bigger, 512);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    assert_eq!(codes(&check::diff(&base, &l)), ["GEOMETRY-CHANGED"]);
}

#[test]
fn fat12_and_hostile_fat_structures() {
    let content = vec![0x77_u8; 1500];
    let img = tk::fat_image(
        Fat::Fat12,
        2000,
        &[("a/long file name with spaces.efi", &content)],
    );
    let mut d = mem(img.clone(), 512);
    let len = img.len() as u64;
    let mut v = FatVolume::open(&mut d, 0, len).unwrap();
    assert_eq!(v.fat_type(), FatType::Fat12);
    let l = v.walk(&FatLimits::default()).unwrap();
    assert_eq!(l.files[0].path, "/a/long file name with spaces.efi");
    assert_eq!(l.files[0].sha256.as_deref(), Some(sha(&content).as_str()));

    // A FAT16 chain looping back on itself ends as an error on that file, not a hang.
    let content = vec![0x33_u8; 2000];
    let mut img = tk::fat_image(Fat::Fat16, 8192, &[("loop.bin", &content)]);
    // File starts at cluster 2 (4 clusters); make cluster 3 point back to 2.
    let fat_off = 512;
    img[fat_off + 3 * 2..fat_off + 3 * 2 + 2].copy_from_slice(&2_u16.to_le_bytes());
    let len = img.len() as u64;
    let mut d = mem(img.clone(), 512);
    let l = FatVolume::open(&mut d, 0, len)
        .unwrap()
        .walk(&FatLimits::default())
        .unwrap();
    assert_eq!(l.files[0].sha256, None);
    assert!(l.files[0].error.is_some());
    // The size needs 4 clusters; 2,3,2,3 must not be accepted as content.
    assert!(l.damaged >= 1);

    // A broken long-name checksum falls back to the short name and is counted.
    let mut img = tk::fat_image(Fat::Fat16, 8192, &[("bootmgr.efi", b"x")]);
    // Root directory = (reserved + FATs × FAT size) sectors, from the BPB.
    let reserved = usize::from(u16::from_le_bytes([img[14], img[15]]));
    let fat_size = usize::from(u16::from_le_bytes([img[22], img[23]]));
    let root = (reserved + usize::from(img[16]) * fat_size) * 512;
    img[root + 13] ^= 0xFF;
    let mut d = mem(img.clone(), 512);
    let l = FatVolume::open(&mut d, 0, img.len() as u64)
        .unwrap()
        .walk(&FatLimits::default())
        .unwrap();
    assert_eq!(l.files[0].path, "/N0000001");
    assert_eq!(l.damaged, 1);

    // Limits stop the walk and say so.
    let img = tk::fat_image(
        Fat::Fat16,
        8192,
        &[("a.bin", b"1"), ("b.bin", b"2"), ("c.bin", b"3")],
    );
    let mut d = mem(img.clone(), 512);
    let lim = FatLimits {
        max_files: 2,
        ..FatLimits::default()
    };
    let l = FatVolume::open(&mut d, 0, img.len() as u64)
        .unwrap()
        .walk(&lim)
        .unwrap();
    assert_eq!(l.files.len(), 2);
    assert!(l.stopped_by.is_some());

    // Not FAT at all.
    let mut d = mem(vec![0_u8; 4096], 512);
    assert!(FatVolume::open(&mut d, 0, 4096).is_err());
}
