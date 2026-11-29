// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_scan::hashdb::v2::HashDbV2::open` over arbitrary bytes (via `ReadAt for
//! &[u8]`) must never panic, and a database it accepts must answer every lookup exactly like a
//! linear scan of its records (D-72).
//!
//! Byte 0 selects the input form:
//! * `0`: the rest as a database image, unchanged;
//! * `1`: the same with `body_sha256` recomputed, so that the structural checks behind the
//!   checksum are reached;
//! * `2`, `3`: a valid database built from the input (byte 1 = number of digests, then 32 bytes
//!   each, one label byte each), then mutated by `(u32 offset, xor byte)` pairs from the rest;
//!   with `3` the checksum is recomputed after the mutations.
//!
//! A valid image is at least 262 KB (the fan-out table), so forms 2 and 3 reach the deep checks
//! even with libFuzzer's default input size.
#![no_main]

use av_scan::hashdb::build::{BuildOptions, Collector, build_to_vec};
use av_scan::hashdb::v2::{HEADER_LEN, HashDbV2};
use av_scan::hashdb::{DbKind, sha256};
use libfuzzer_sys::fuzz_target;

const SIG_OFF_FIELD: usize = 144;

/// Recomputes `body_sha256` when the signature offset is inside the image.
fn reseal(image: &mut [u8]) {
    let Some(raw) = image.get(SIG_OFF_FIELD..SIG_OFF_FIELD + 8) else {
        return;
    };
    let sig = u64::from_le_bytes(raw.try_into().unwrap_or_default());
    let Ok(sig) = usize::try_from(sig) else {
        return;
    };
    let Some(body) = image.get(HEADER_LEN as usize..sig) else {
        return;
    };
    let digest = sha256(body);
    if let Some(dst) = image.get_mut(160..192) {
        dst.copy_from_slice(&digest);
    }
}

/// Opens `image`; on success checks every stored record and every probe against a linear scan.
fn check(image: &[u8], probes: &[[u8; 32]]) {
    let Ok(db) = HashDbV2::open(image) else {
        return;
    };
    let count = db.header().record_count;
    let records: Vec<[u8; 32]> = (0..count)
        .map(|i| db.record(i).expect("validated record is readable"))
        .collect();
    assert!(
        records.windows(2).all(|w| w[0] < w[1]),
        "accepted records are not strictly ascending"
    );
    for (i, r) in records.iter().enumerate() {
        assert_eq!(
            db.find(r).expect("lookup of a validated database"),
            Some(i as u64),
            "stored record {i} not found"
        );
        db.label(i as u64).expect("label of a validated record");
    }
    for p in probes {
        let expected = records.iter().position(|r| r == p).map(|i| i as u64);
        assert_eq!(
            db.find(p).expect("lookup"),
            expected,
            "probe disagrees with a linear scan"
        );
    }
}

fn probes_from(data: &[u8]) -> Vec<[u8; 32]> {
    data.chunks_exact(32)
        .take(64)
        .map(|c| c.try_into().unwrap_or_default())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 4 {
        0 => check(rest, &probes_from(rest)),
        1 => {
            let mut image = rest.to_vec();
            reseal(&mut image);
            check(&image, &probes_from(rest));
        }
        _ => {
            let Some((&n, mut tail)) = rest.split_first() else {
                return;
            };
            let mut collector = Collector::new();
            let mut digests = Vec::new();
            for _ in 0..n {
                let Some((d, t)) = tail.split_first_chunk::<32>() else {
                    break;
                };
                let (label, t) = t.split_first().map_or((0, t), |(l, t)| (*l, t));
                let name = if label % 3 == 0 {
                    String::new()
                } else {
                    format!("F{}", label % 7)
                };
                collector.push(*d, &name).expect("small collection");
                digests.push(*d);
                tail = t;
            }
            let kind = if n % 2 == 0 {
                DbKind::Malicious
            } else {
                DbKind::Clean
            };
            let opts = BuildOptions {
                kind,
                db_version: u64::from(n),
                created_unix: 0,
            };
            let mut image = build_to_vec(collector, opts).expect("build of a small set");
            let layout = {
                // Unmutated, the build must validate and contain every input digest.
                let db = HashDbV2::open(image.as_slice()).expect("a fresh build validates");
                assert_eq!(db.kind(), kind);
                for d in &digests {
                    assert!(
                        db.find(d).expect("lookup").is_some(),
                        "built digest missing"
                    );
                }
                db.header().layout
            };
            for m in tail.chunks_exact(5).take(16) {
                // The top two bits of the offset pick a region: the header, the filter and
                // everything after it, the records and everything after them, or anywhere.
                let raw = u32::from_le_bytes([m[0], m[1], m[2], m[3] & 0x3f]) as usize;
                let len = image.len();
                let start = match m[3] >> 6 {
                    0 => 0,
                    1 => layout.filter.offset as usize,
                    2 => layout.records.offset as usize,
                    _ => 0,
                };
                let end = if m[3] >> 6 == 0 {
                    HEADER_LEN as usize
                } else {
                    len
                };
                let span = end.saturating_sub(start).max(1);
                if let Some(b) = image.get_mut(start + raw % span) {
                    *b ^= m[4];
                }
            }
            if mode % 4 == 3 {
                reseal(&mut image);
            }
            let mut probes = digests;
            probes.extend(probes_from(tail));
            check(&image, &probes);
        }
    }
});
