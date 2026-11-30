// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the boot-record parsers of `av-boot` (Phase 8 WP F, D-154) must never panic,
//! loop or allocate without bound on arbitrary bytes.
//!
//! The input is used as a single sector (MBR, GPT header, VBR, EFI signature lists) and as a
//! whole disk with 512- and 4096-byte sectors for the full layout read (GPT copies, partitions,
//! boot areas, ESP walk with small limits) and the structural check. Invariants: an accepted
//! GPT header has a sane entry geometry; partitions saved as regions never exceed the cap.
#![no_main]

use std::time::Duration;

use av_boot::check;
use av_boot::disk::MemDisk;
use av_boot::fat::FatLimits;
use av_boot::gpt::{self, MAX_ARRAY_BYTES};
use av_boot::layout::{MAX_PARTITIONS, read_layout};
use av_boot::{mbr, secureboot, vbr};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = mbr::parse(data);
    let _ = vbr::summarize(data);
    let _ = secureboot::parse_signature_lists(data);
    let _ = secureboot::bool_var(data);
    if let Ok(h) = gpt::parse_header(data) {
        assert!(h.array_bytes() <= MAX_ARRAY_BYTES);
        let _ = gpt::parse_entries(&h, data);
    }
    let limits = FatLimits {
        max_entries: 512,
        max_bytes: 1024 * 1024,
        max_depth: 4,
        max_file: 64 * 1024,
        max_files: 32,
        max_duration: Duration::from_secs(2),
    };
    for ss in [512_u32, 4096] {
        let mut d = MemDisk {
            data: data.to_vec(),
            sector_size: ss,
        };
        if let Ok(l) = read_layout(&mut d, &limits) {
            let vbrs = l.regions.iter().filter(|r| r.kind == av_boot::layout::RegionKind::Vbr).count();
            assert!(vbrs <= MAX_PARTITIONS);
            let _ = check::structural(&l);
            let b = av_boot::baseline::Baseline::from_layout(&l, 0);
            assert!(check::diff(&b, &l).iter().all(|f| f.code != "GEOMETRY-CHANGED"));
        }
    }
});
