// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the bounded FAT reader of `av-boot` (Phase 8 WP F, D-156) must never panic,
//! hang or allocate without bound on an arbitrary file system image.
//!
//! Invariants: at most `max_files` files are listed; every hashed file was read completely
//! (its visited content has its declared size).
#![no_main]

use std::time::Duration;

use av_boot::disk::MemDisk;
use av_boot::fat::{FatLimits, FatVolume};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = FatLimits {
        max_entries: 1024,
        max_bytes: 4 * 1024 * 1024,
        max_depth: 6,
        max_file: 256 * 1024,
        max_files: 64,
        max_duration: Duration::from_secs(2),
    };
    let len = data.len() as u64;
    let mut d = MemDisk {
        data: data.to_vec(),
        sector_size: 512,
    };
    if let Ok(mut v) = FatVolume::open(&mut d, 0, len) {
        let mut seen = Vec::new();
        let mut visit = |p: &str, c: &[u8]| seen.push((p.to_owned(), c.len() as u64));
        if let Ok(l) = v.walk_with(&limits, Some(&mut visit)) {
            assert!(l.files.len() <= limits.max_files);
            for (p, n) in &seen {
                let f = l.files.iter().find(|f| &f.path == p).expect("visited file listed");
                assert_eq!(f.size, *n);
            }
        }
    }
});
