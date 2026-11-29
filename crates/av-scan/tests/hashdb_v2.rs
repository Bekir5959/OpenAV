// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 1.5 work package D (H-6): the `AVHASHDB` v2 hash database (D-72, design
//! `docs/PHASE1_5_DESIGN_CDE.md` §2.2–§2.7).
//!
//! Covers the builder/loader round trip at 1 M synthetic digests, the equivalence of our filter
//! query with `xorf`, one rejection test per validation rule, the memory/text backend, the
//! kind/slot check and the engine's never-silent handling of read errors. The 10 M acceptance
//! (median ≤ 2 µs, RSS < 64 MB) is a blocking CI step running `av-cli hashdb bench` on a
//! release build (decision §6.4), not a test here. Digests are synthetic; nothing is executed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use av_core::{Reputation, ScanStatus, Verdict};
use av_scan::engine::{Engine, EngineConfig, ObjectReport, Origin};
use av_scan::hashdb::build::{
    BuildError, BuildOptions, Collector, build_file, build_to_vec, label_text, synthetic_digest,
};
use av_scan::hashdb::v2::{
    FILTER_NONE, FilterParams, HEADER_LEN, HashDbV2, Header, Layout, MAX_LABELS, ReadAt, V2Error,
    filter_key, fuse16_contains, mix64,
};
use av_scan::hashdb::{DbKind, HASH_SHA256, HashDb, LoadError, Lookup, sha256, to_hex};
use av_scan::yara::RuleSet;
use sha2::{Digest, Sha256};
use xorf::{BinaryFuse16, Filter};

const SIG_OFF_FIELD: usize = 144;

/// A change applied to a database image.
type Mutation = Box<dyn Fn(&mut Vec<u8>)>;

/// A header mutation, its name and the expected rejection.
type HeaderCase = (&'static str, Mutation, fn(&V2Error) -> bool);

fn opts(kind: DbKind) -> BuildOptions {
    BuildOptions {
        kind,
        db_version: 7,
        created_unix: 1_764_000_000,
    }
}

/// A database of `n` synthetic digests (seed 1); every third one carries a label.
fn small_db(n: u64, kind: DbKind) -> Vec<u8> {
    let mut c = Collector::new();
    for i in 0..n {
        let name = if i % 3 == 0 {
            format!("Family.{}", i % 5)
        } else {
            String::new()
        };
        c.push(synthetic_digest(1, i), &name).unwrap();
    }
    build_to_vec(c, opts(kind)).unwrap()
}

fn open(bytes: Vec<u8>) -> Result<HashDbV2<Vec<u8>>, V2Error> {
    HashDbV2::open(bytes)
}

fn header_of(bytes: &[u8]) -> Header {
    Header::decode(bytes[..HEADER_LEN as usize].try_into().unwrap()).unwrap()
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn put_u32(bytes: &mut [u8], at: usize, v: u32) {
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, v: u64) {
    bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Recomputes `body_sha256` so that a structural change is judged by the structural checks,
/// not by the checksum (the hash is unsigned until Phase 9: structure is the real defence).
fn reseal(bytes: &mut [u8]) {
    let sig = u64::from_le_bytes(bytes[SIG_OFF_FIELD..SIG_OFF_FIELD + 8].try_into().unwrap());
    let digest: [u8; 32] = Sha256::digest(&bytes[HEADER_LEN as usize..sig as usize]).into();
    bytes[160..192].copy_from_slice(&digest);
}

fn sorted_records(bytes: &[u8]) -> (Header, Vec<[u8; 32]>) {
    let h = header_of(bytes);
    let r = h.layout.records;
    let recs = bytes[r.offset as usize..(r.offset + r.len) as usize]
        .chunks_exact(32)
        .map(|c| c.try_into().unwrap())
        .collect();
    (h, recs)
}

// --- Round trip and equivalence ---

#[test]
fn round_trip_one_million_entries_zero_false_matches() {
    const N: u64 = 1_000_000;
    let mut c = Collector::new();
    for i in 0..N {
        c.push(synthetic_digest(42, i), "").unwrap();
    }
    let bytes = build_to_vec(c, opts(DbKind::Malicious)).unwrap();
    let db = open(bytes).unwrap();
    assert_eq!(db.header().record_count, N);
    assert_eq!(db.kind(), DbKind::Malicious);
    for i in 0..N {
        let d = synthetic_digest(42, i);
        let idx = db
            .find(&d)
            .unwrap()
            .unwrap_or_else(|| panic!("member {i} missed"));
        assert_eq!(db.record(idx).unwrap(), d);
    }
    let mut filter_fp = 0u64;
    for i in 0..N {
        let d = synthetic_digest(43, i);
        if db.filter_passes(&d) {
            filter_fp += 1;
        }
        assert_eq!(db.find(&d).unwrap(), None, "false match for non-member {i}");
    }
    println!(
        "1 M round trip: filter false positives {filter_fp} / {N} ({:.5} %), \
         {} fingerprints, zero false matches",
        filter_fp as f64 * 100.0 / N as f64,
        db.header().filter.fingerprint_count
    );
    // BinaryFuse16: ≈ 2^-16 false-positive rate; 1 M probes give ≈ 15.
    assert!(filter_fp < 100, "filter false-positive count {filter_fp}");
}

#[test]
fn our_filter_query_equals_xorf_for_one_million_members_and_non_members() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        mix64(state)
    };
    let mut keys: Vec<u64> = (0..1_000_000).map(|_| next()).collect();
    keys.sort_unstable();
    keys.dedup();
    let xf = BinaryFuse16::try_from(&keys).unwrap();
    let params = FilterParams {
        kind: 1,
        seed: xf.descriptor.seed,
        segment_length: xf.descriptor.segment_length,
        segment_length_mask: xf.descriptor.segment_length_mask,
        segment_count_length: xf.descriptor.segment_count_length,
        fingerprint_count: xf.fingerprints.len() as u32,
    };
    for k in &keys {
        assert!(fuse16_contains(&params, &xf.fingerprints, *k));
        assert!(xf.contains(k));
    }
    let mut agree_positive = 0u32;
    for _ in 0..1_000_000 {
        let k = next();
        let ours = fuse16_contains(&params, &xf.fingerprints, k);
        assert_eq!(ours, xf.contains(&k), "disagreement on non-member {k:#x}");
        agree_positive += u32::from(ours);
    }
    println!("xorf equivalence: {agree_positive} shared false positives in 1 M non-members");
}

#[test]
fn sanity_cap_on_filter_size_holds_for_what_xorf_builds() {
    // The reader refuses fingerprint_count > 8 * count + 6 * segment_length; xorf must never
    // build more than that (small sets have the largest relative overhead).
    let sizes = (1..=700u64).chain([
        1000, 1023, 1024, 1025, 4096, 65_535, 65_536, 65_537, 300_000,
    ]);
    for n in sizes {
        let keys: Vec<u64> = (0..n).map(|i| mix64(i ^ 0xabcdef)).collect();
        let f = BinaryFuse16::try_from(&keys).unwrap();
        let cap = 8 * n + 6 * u64::from(f.descriptor.segment_length);
        assert!(
            (f.fingerprints.len() as u64) <= cap,
            "n={n}: {} fingerprints > cap {cap}",
            f.fingerprints.len()
        );
    }
}

#[test]
fn builds_are_deterministic_and_merge_duplicates() {
    let d = |i: u64| synthetic_digest(9, i);
    let mut a = Collector::new();
    let mut b = Collector::new();
    for i in 0..5000 {
        a.push(d(i), if i == 10 { "First" } else { "" }).unwrap();
    }
    // Same set, other order, with duplicates and a second name for entry 10.
    for i in (0..5000).rev() {
        b.push(d(i), "").unwrap();
    }
    b.push(d(10), "First").unwrap();
    b.push(d(10), "Second").unwrap();
    b.push(d(11), "").unwrap();
    let mut stats = None;
    let bytes_a = build_to_vec(a, opts(DbKind::Clean)).unwrap();
    let mut cursor = io::Cursor::new(Vec::new());
    if let Ok(s) = av_scan::hashdb::build::write(b, opts(DbKind::Clean), &mut cursor) {
        stats = Some(s);
    }
    let stats = stats.unwrap();
    assert_eq!(stats.records, 5000);
    assert_eq!(stats.duplicates, 3);
    // Entry 10 keeps the label that appeared first in its input ("First" was interned first).
    let bytes_b = cursor.into_inner();
    assert_eq!(
        bytes_a, bytes_b,
        "same set and labels must give identical files"
    );
    let db = open(bytes_a).unwrap();
    let idx = db.find(&d(10)).unwrap().unwrap();
    assert_eq!(db.label(idx).unwrap(), Some("First"));
    assert_eq!(db.label(db.find(&d(11)).unwrap().unwrap()).unwrap(), None);
}

#[test]
fn labels_are_sanitized_and_capped() {
    assert_eq!(label_text("  Trojan\u{7}X\n "), "Trojan?X?");
    let long = "é".repeat(40); // 80 bytes
    let cut = label_text(&long);
    assert!(cut.len() <= 64 && cut.chars().all(|c| c == 'é'));
    assert_eq!(cut.len(), 64);
    let mut c = Collector::new();
    for i in 0..u64::from(MAX_LABELS) {
        c.push(synthetic_digest(5, i), &format!("L{i}")).unwrap();
    }
    assert!(matches!(
        c.push(synthetic_digest(5, 1 << 40), "one too many"),
        Err(BuildError::TooLarge(_))
    ));
    // A repeated label is not a new one.
    c.push(synthetic_digest(5, 1 << 41), "L0").unwrap();
}

#[test]
fn empty_and_tiny_databases() {
    let empty = build_to_vec(Collector::new(), opts(DbKind::Malicious)).unwrap();
    let db = open(empty).unwrap();
    assert_eq!(db.header().record_count, 0);
    assert_eq!(db.header().filter.kind, FILTER_NONE);
    assert_eq!(db.find(&sha256(b"x")).unwrap(), None);
    for n in [1u64, 2, 3] {
        let db = open(small_db(n, DbKind::Malicious)).unwrap();
        for i in 0..n {
            assert!(db.find(&synthetic_digest(1, i)).unwrap().is_some());
        }
    }
}

/// A database without a front filter (allowed up to 65,536 records), written by hand.
fn unfiltered(records: &[[u8; 32]]) -> Vec<u8> {
    let mut recs = records.to_vec();
    recs.sort_unstable();
    let count = recs.len() as u64;
    let layout = Layout::compute(count, 0, 0).unwrap();
    let mut fanout = vec![0u32; 65_537];
    for r in &recs {
        fanout[usize::from(u16::from_be_bytes([r[0], r[1]])) + 1] += 1;
    }
    for i in 1..fanout.len() {
        fanout[i] += fanout[i - 1];
    }
    let mut bytes = vec![0u8; layout.file_len() as usize];
    for (i, v) in fanout.iter().enumerate() {
        put_u32(&mut bytes, layout.fanout.offset as usize + 4 * i, *v);
    }
    for (i, r) in recs.iter().enumerate() {
        let at = layout.records.offset as usize + 32 * i;
        bytes[at..at + 32].copy_from_slice(r);
    }
    let header = Header {
        kind: DbKind::Malicious,
        flags: 0,
        db_version: 1,
        created_unix: 0,
        record_count: count,
        filter: FilterParams::default(),
        layout,
        body_sha256: [0; 32],
    };
    bytes[..HEADER_LEN as usize].copy_from_slice(&header.encode());
    reseal(&mut bytes);
    bytes
}

#[test]
fn unfiltered_database_is_accepted_up_to_its_cap() {
    let recs: Vec<[u8; 32]> = (0..2000).map(|i| synthetic_digest(3, i)).collect();
    let db = open(unfiltered(&recs)).unwrap();
    for r in &recs {
        assert!(db.find(r).unwrap().is_some());
    }
    assert_eq!(db.find(&synthetic_digest(4, 0)).unwrap(), None);
    // 65,537 records without a filter: rejected by the descriptor check.
    let mut bytes = unfiltered(&recs);
    put_u64(&mut bytes, 40, 65_537);
    assert!(matches!(open(bytes), Err(V2Error::Descriptor(_))));
}

#[test]
fn big_buckets_use_the_binary_search_path() {
    // 40,000 records sharing one two-byte prefix: one bucket far above the bulk-read size.
    let mut c = Collector::new();
    let mut members = Vec::new();
    for i in 0..40_000u64 {
        let mut d = synthetic_digest(8, i);
        d[0] = 0xab;
        d[1] = 0xcd;
        members.push(d);
        c.push(d, "").unwrap();
    }
    let db = open(build_to_vec(c, opts(DbKind::Malicious)).unwrap()).unwrap();
    for d in &members {
        let idx = db.find(d).unwrap().unwrap();
        assert_eq!(&db.record(idx).unwrap(), d);
    }
    for i in 0..40_000u64 {
        let mut d = synthetic_digest(18, i);
        d[0] = 0xab;
        d[1] = 0xcd;
        assert_eq!(db.find(&d).unwrap(), None);
    }
}

// --- Rejection tests: one per validation rule (§2.7) ---

fn rejects(bytes: Vec<u8>) -> V2Error {
    match open(bytes) {
        Ok(_) => panic!("a broken database was accepted"),
        Err(e) => e,
    }
}

#[test]
fn flipped_body_byte_fails_the_checksum() {
    let good = small_db(3000, DbKind::Malicious);
    let h = header_of(&good);
    for at in [
        h.layout.fanout.offset + 7,
        h.layout.filter.offset + 3,
        h.layout.records.offset + 100,
        h.layout.labels.offset + h.layout.labels.len - 1,
    ] {
        let mut bad = good.clone();
        bad[at as usize] ^= 0x01;
        let e = rejects(bad);
        // A flipped byte may first break a structural rule; it must never pass.
        assert!(
            matches!(
                e,
                V2Error::Checksum
                    | V2Error::FanOut(_)
                    | V2Error::Records(_)
                    | V2Error::Filter(_)
                    | V2Error::Labels(_)
            ),
            "{e}"
        );
    }
    // The last byte of a record changes neither order, bucket nor filter key: only the
    // checksum can catch it.
    let mut bad = good.clone();
    bad[h.layout.records.offset as usize + 31] ^= 0x01;
    let e = rejects(bad);
    assert_eq!(e, V2Error::Checksum, "{e}");
    // The checksum alone: corrupt the stored digest (the header is not part of the body).
    let mut bad = good;
    bad[170] ^= 0xff;
    assert_eq!(rejects(bad), V2Error::Checksum);
}

#[test]
fn unsorted_and_duplicate_records_are_rejected() {
    let good = small_db(3000, DbKind::Malicious);
    let (h, recs) = sorted_records(&good);
    let at = |i: usize| h.layout.records.offset as usize + 32 * i;
    // Find two neighbours in the same bucket so that only the order rule can fire.
    let i = (0..recs.len() - 1)
        .find(|&i| recs[i][..2] == recs[i + 1][..2])
        .expect("a bucket with two records");
    let mut bad = good.clone();
    bad[at(i)..at(i) + 32].copy_from_slice(&recs[i + 1]);
    bad[at(i + 1)..at(i + 1) + 32].copy_from_slice(&recs[i]);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Records(m) if m.contains("predecessor")));
    let mut bad = good;
    bad[at(i + 1)..at(i + 1) + 32].copy_from_slice(&recs[i]);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Records(m) if m.contains("predecessor")));
}

#[test]
fn wrong_fan_out_is_rejected() {
    let good = small_db(3000, DbKind::Malicious);
    let h = header_of(&good);
    let fo = h.layout.fanout.offset as usize;
    let entry = |i: usize| fo + 4 * i;
    // Last entry is not the record count.
    let mut bad = good.clone();
    put_u32(&mut bad, entry(65_536), 2999);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::FanOut(_)));
    // First entry not zero.
    let mut bad = good.clone();
    put_u32(&mut bad, entry(0), 1);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::FanOut(_)));
    // Decreasing.
    let mut bad = good.clone();
    let v = u32_at(&bad, entry(30_000));
    put_u32(&mut bad, entry(30_000), v + 50);
    reseal(&mut bad);
    assert!(matches!(
        rejects(bad),
        V2Error::FanOut(_) | V2Error::Records(_)
    ));
    let mut bad = good.clone();
    put_u32(&mut bad, entry(30_001), 3000 + 1);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::FanOut(m) if m.contains("decrease")));
    // Monotone but shifted by one: a record lies outside its bucket.
    let (_, recs) = sorted_records(&good);
    let p = usize::from(u16::from_be_bytes([recs[1500][0], recs[1500][1]]));
    let lo = u32_at(&good, entry(p));
    let hi = u32_at(&good, entry(p + 1));
    assert!(lo < hi);
    let mut bad = good;
    put_u32(&mut bad, entry(p), lo + 1);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Records(m) if m.contains("bucket")));
}

#[test]
fn every_descriptor_invariant_is_enforced() {
    let good = small_db(3000, DbKind::Malicious);
    let sl = u32_at(&good, 64);
    let scl = u32_at(&good, 72);
    let fc = u32_at(&good, 76);
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "not a power of two",
            Box::new(move |b| put_u32(b, 64, sl + 1)),
        ),
        (
            "too long",
            Box::new(|b| {
                put_u32(b, 64, 1 << 19);
                put_u32(b, 68, (1 << 19) - 1);
            }),
        ),
        ("mask", Box::new(move |b| put_u32(b, 68, sl))),
        ("multiple", Box::new(move |b| put_u32(b, 72, scl + 1))),
        ("zero segments", Box::new(|b| put_u32(b, 72, 0))),
        (
            "fingerprint count",
            Box::new(move |b| put_u32(b, 76, fc + 2)),
        ),
        ("unknown kind", Box::new(|b| put_u32(b, 52, 7))),
        ("none with fields", Box::new(|b| put_u32(b, 52, 0))),
        (
            "oversized filter",
            Box::new(|b| {
                // Consistent descriptor, but far more fingerprints than 3000 keys need.
                put_u32(b, 64, 1 << 16);
                put_u32(b, 68, (1 << 16) - 1);
                put_u32(b, 72, 1 << 20);
                put_u32(b, 76, (1 << 20) + (1 << 17));
            }),
        ),
    ];
    for (what, mutate) in cases {
        let mut bad = good.clone();
        mutate(&mut bad);
        let e = rejects(bad);
        assert!(matches!(e, V2Error::Descriptor(_)), "{what}: {e}");
    }
}

#[test]
fn filter_false_negative_is_rejected() {
    let good = small_db(3000, DbKind::Malicious);
    let (h, recs) = sorted_records(&good);
    let f = h.filter;
    // Flip the fingerprint at record 0's first probe index.
    let hash = mix64(filter_key(&recs[0]).wrapping_add(f.seed));
    let h0 = ((u128::from(hash) * u128::from(f.segment_count_length)) >> 64) as u64;
    let at = (h.layout.filter.offset + 2 * h0) as usize;
    let mut bad = good;
    bad[at] ^= 0x5a;
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Filter(_)));
}

#[test]
fn trailing_and_truncated_files_are_rejected() {
    let good = small_db(300, DbKind::Malicious);
    let mut bad = good.clone();
    bad.push(0);
    assert!(matches!(rejects(bad), V2Error::Layout(m) if m.contains("bytes")));
    let mut bad = good.clone();
    bad.pop();
    assert!(matches!(rejects(bad), V2Error::Layout(_)));
    assert!(matches!(rejects(good[..100].to_vec()), V2Error::Header(_)));
    assert!(matches!(rejects(Vec::new()), V2Error::Header(_)));
}

#[test]
fn header_fields_are_checked() {
    let good = small_db(300, DbKind::Malicious);
    let mutations: Vec<HeaderCase> = vec![
        ("magic", Box::new(|b| b[0] = b'X'), |e| {
            matches!(e, V2Error::Header(_))
        }),
        ("version", Box::new(|b| put_u32(b, 8, 3)), |e| {
            matches!(e, V2Error::Header(_))
        }),
        ("header_len", Box::new(|b| put_u32(b, 12, 160)), |e| {
            matches!(e, V2Error::Header(_))
        }),
        ("kind", Box::new(|b| put_u32(b, 16, 3)), |e| {
            matches!(e, V2Error::Header(_))
        }),
        ("unknown flag", Box::new(|b| put_u32(b, 20, 1 | 4)), |e| {
            matches!(e, V2Error::Header(_))
        }),
        ("signature flag", Box::new(|b| put_u32(b, 20, 1 | 2)), |e| {
            matches!(e, V2Error::Signature(_))
        }),
        ("label flag", Box::new(|b| put_u32(b, 20, 0)), |e| {
            matches!(e, V2Error::Layout(_))
        }),
        ("record_size", Box::new(|b| put_u32(b, 48, 20)), |e| {
            matches!(e, V2Error::Header(_))
        }),
        (
            "record cap",
            Box::new(|b| put_u64(b, 40, 100_000_001)),
            |e| matches!(e, V2Error::Header(_)),
        ),
        ("record count", Box::new(|b| put_u64(b, 40, 301)), |e| {
            matches!(e, V2Error::Layout(_) | V2Error::Descriptor(_))
        }),
        (
            "section offset",
            Box::new(|b| {
                let off = u64::from_le_bytes(b[96..104].try_into().unwrap());
                put_u64(b, 96, off + 8);
            }),
            |e| matches!(e, V2Error::Layout(_)),
        ),
    ];
    for (what, mutate, ok) in mutations {
        let mut bad = good.clone();
        mutate(&mut bad);
        let e = rejects(bad);
        assert!(ok(&e), "{what}: {e}");
    }
}

#[test]
fn padding_and_signature_slot_must_be_zero() {
    let good = small_db(300, DbKind::Malicious);
    let h = header_of(&good);
    // The gap between the fan-out table (ends at 192 + 262,148) and the filter.
    let gap = (h.layout.fanout.offset + h.layout.fanout.len) as usize;
    assert!(gap < h.layout.filter.offset as usize);
    let mut bad = good.clone();
    bad[gap] = 1;
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Layout(m) if m.contains("padding")));
    let mut bad = good;
    let last = bad.len() - 1;
    bad[last] = 1;
    assert!(matches!(rejects(bad), V2Error::Signature(_)));
}

#[test]
fn label_section_is_validated() {
    let good = small_db(300, DbKind::Malicious);
    let h = header_of(&good);
    let ids = h.layout.labels.offset as usize;
    let table = ids + 2 * 300;
    let count = u32_at(&good, table) as u16;
    // An id beyond the table.
    let mut bad = good.clone();
    bad[ids..ids + 2].copy_from_slice(&(count + 1).to_le_bytes());
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Labels(m) if m.contains("label id")));
    // A control character in a label (first label starts after the count and its length).
    let mut bad = good.clone();
    bad[table + 5] = 0x07;
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Labels(m) if m.contains("control")));
    // Invalid UTF-8.
    let mut bad = good.clone();
    bad[table + 5] = 0xff;
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Labels(m) if m.contains("UTF-8")));
    // A zero length.
    let mut bad = good.clone();
    bad[table + 4] = 0;
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Labels(_)));
    // More labels claimed than present.
    let mut bad = good;
    put_u32(&mut bad, table, u32::from(count) + 1);
    reseal(&mut bad);
    assert!(matches!(rejects(bad), V2Error::Labels(m) if m.contains("truncated")));
}

// --- HashDb: backends, auto-detection, kind/slot ---

#[test]
fn wrong_kind_is_refused_in_either_slot() {
    let mal = small_db(100, DbKind::Malicious);
    let clean = small_db(100, DbKind::Clean);
    assert!(matches!(
        HashDb::from_v2(Box::new(mal.clone()), DbKind::Clean),
        Err(LoadError::WrongKind {
            expected: DbKind::Clean,
            found: DbKind::Malicious
        })
    ));
    assert!(matches!(
        HashDb::from_v2(Box::new(clean.clone()), DbKind::Malicious),
        Err(LoadError::WrongKind {
            expected: DbKind::Malicious,
            found: DbKind::Clean
        })
    ));
    let m = HashDb::from_v2(Box::new(mal), DbKind::Malicious).unwrap();
    let c = HashDb::from_v2(Box::new(clean), DbKind::Clean).unwrap();
    let member = synthetic_digest(1, 0);
    assert!(
        matches!(m.lookup(&member), Lookup::Hit(s) if s.id == HASH_SHA256 && s.reason.contains("Family.0"))
    );
    assert!(c.lookup_clean(&member).unwrap());
    // Used for the other purpose anyway (embedder error): every lookup fails loudly.
    assert!(matches!(c.lookup(&member), Lookup::Error(_)));
    assert!(m.lookup_clean(&member).is_err());
    assert_eq!(m.len(), 100);
    assert_eq!(m.kind(), Some(DbKind::Malicious));
}

#[test]
fn files_are_auto_detected_by_magic() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let text = dir.join("db.txt");
    let a = sha256(b"text-listed");
    std::fs::write(&text, format!("# list\n{} Text.Family\n", to_hex(&a))).unwrap();
    let db = HashDb::open(&text, DbKind::Malicious).unwrap();
    assert!(db.kind().is_none());
    assert!(matches!(db.lookup(&a), Lookup::Hit(s) if s.reason.contains("Text.Family")));
    // The text format fits the clean slot too.
    assert!(
        HashDb::open(&text, DbKind::Clean)
            .unwrap()
            .lookup_clean(&a)
            .unwrap()
    );

    let bin = dir.join("db.avhashdb");
    let mut c = Collector::new();
    c.read_text(format!("{} Bin.Family\n", to_hex(&a)).as_bytes(), "input")
        .unwrap();
    let stats = build_file(c, opts(DbKind::Malicious), &bin).unwrap();
    assert_eq!(stats.records, 1);
    assert_eq!(std::fs::metadata(&bin).unwrap().len(), stats.bytes);
    let db = HashDb::open(&bin, DbKind::Malicious).unwrap();
    assert_eq!(db.kind(), Some(DbKind::Malicious));
    assert!(matches!(db.lookup(&a), Lookup::Hit(s) if s.reason.contains("Bin.Family")));
    assert!(matches!(
        HashDb::open(&bin, DbKind::Clean),
        Err(LoadError::WrongKind { .. })
    ));
    // No temporary files are left behind.
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty());

    // A file that starts with the magic but is not a valid v2 database is not read as text.
    let fake = dir.join("fake.avhashdb");
    std::fs::write(&fake, b"AVHASHDB and then text").unwrap();
    assert!(matches!(
        HashDb::open(&fake, DbKind::Malicious),
        Err(LoadError::V2(_))
    ));
    // A malformed text file.
    std::fs::write(&text, "nope\n").unwrap();
    assert!(matches!(
        HashDb::open(&text, DbKind::Malicious),
        Err(LoadError::Text(_))
    ));
}

#[cfg(unix)]
#[test]
fn links_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let real = dir.join("db.txt");
    std::fs::write(&real, "").unwrap();
    let link = dir.join("link.txt");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(
        HashDb::open(&link, DbKind::Malicious),
        Err(LoadError::Io(_))
    ));
}

/// L-4 (D-93): an empty file and the start of a v2 file cut short are rejected instead of
/// loading as an empty text database; a short text file that does not start like v2 still
/// loads as text, and a comment-only text file loads (the CLI refuses it as empty).
#[test]
fn empty_and_truncated_database_files_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let empty = dir.join("empty.txt");
    std::fs::write(&empty, b"").unwrap();
    for slot in [DbKind::Malicious, DbKind::Clean] {
        match HashDb::open(&empty, slot) {
            Err(LoadError::Truncated(why)) => assert!(why.contains("is empty"), "{why}"),
            other => panic!("{other:?}"),
        }
    }
    for len in 1..8 {
        let cut = dir.join(format!("cut{len}.avhashdb"));
        std::fs::write(&cut, &b"AVHASHDB"[..len]).unwrap();
        match HashDb::open(&cut, DbKind::Malicious) {
            Err(LoadError::Truncated(why)) => {
                assert!(why.contains("truncated hash database v2"), "{why}");
            }
            other => panic!("{len}: {other:?}"),
        }
    }
    // Short, but not the start of the magic: text (an empty line is a valid empty list).
    let short = dir.join("short.txt");
    std::fs::write(&short, b"\n").unwrap();
    assert_eq!(HashDb::open(&short, DbKind::Malicious).unwrap().len(), 0);
    let comments = dir.join("comments.txt");
    std::fs::write(&comments, b"# nothing listed yet\n").unwrap();
    assert!(HashDb::open(&comments, DbKind::Clean).unwrap().is_empty());
}

#[test]
fn bad_input_line_rejects_the_whole_build() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("x.avhashdb");
    let mut c = Collector::new();
    let input = format!("{}\nnot-a-hash\n", to_hex(&sha256(b"a")));
    match c.read_text(input.as_bytes(), "list.txt") {
        Err(BuildError::Input { source, error }) => {
            assert_eq!(source, "list.txt");
            assert_eq!(error.line, 2);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(!out.exists());
}

// --- Engine: hits, labels, never-silent read errors ---

/// A source that can be switched to fail after validation (models a disk error or a file
/// truncated underneath on Linux).
struct Flaky {
    inner: Vec<u8>,
    fail: Arc<AtomicBool>,
}

impl ReadAt for Flaky {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected read failure"));
        }
        self.inner.read_exact_at(buf, offset)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.inner.len() as u64)
    }
}

fn engine(hashdb: HashDb, clean: HashDb) -> Engine {
    Engine::new(EngineConfig::default(), RuleSet::builtin().unwrap(), hashdb)
        .unwrap()
        .with_clean_hashdb(clean)
}

fn scan(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn db_of(content: &[&[u8]], kind: DbKind, label: &str) -> Vec<u8> {
    let mut c = Collector::new();
    for (i, data) in content.iter().enumerate() {
        c.push(sha256(data), label).unwrap();
        // Padding entries so that the filter is a real one.
        for j in 0..200u64 {
            c.push(synthetic_digest(i as u64 + 100, j), "").unwrap();
        }
    }
    build_to_vec(c, opts(kind)).unwrap()
}

#[test]
fn engine_hits_through_a_v2_database() {
    let bad = b"harmless bytes listed as malicious".as_slice();
    let good = b"harmless bytes listed as clean".as_slice();
    let hashdb = HashDb::from_v2(
        Box::new(db_of(&[bad], DbKind::Malicious, "Test.V2")),
        DbKind::Malicious,
    )
    .unwrap();
    let clean =
        HashDb::from_v2(Box::new(db_of(&[good], DbKind::Clean, "")), DbKind::Clean).unwrap();
    let e = engine(hashdb, clean);
    let r = scan(&e, "a.bin", bad);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert!(
        r.signals
            .iter()
            .any(|s| s.id == HASH_SHA256 && s.reason.contains("Test.V2"))
    );
    assert_eq!(r.status, ScanStatus::Complete);
    let r = scan(&e, "b.bin", good);
    assert_eq!(r.verdict, Verdict::Clean);
    assert_eq!(r.reputation, Reputation::Known);
    assert_eq!(r.status, ScanStatus::Complete);
    let r = scan(&e, "c.bin", b"neither");
    assert_eq!(
        (r.verdict, r.reputation),
        (Verdict::Clean, Reputation::Unknown)
    );
}

#[test]
fn read_errors_make_the_object_partial_never_a_silent_miss() {
    let bad = b"listed content for the read-error test".as_slice();
    let fail = Arc::new(AtomicBool::new(false));
    let source = Flaky {
        inner: db_of(&[bad], DbKind::Malicious, "Test.Flaky"),
        fail: Arc::clone(&fail),
    };
    let hashdb = HashDb::from_v2(Box::new(source), DbKind::Malicious).unwrap();
    let clean_fail = Arc::new(AtomicBool::new(false));
    let clean_src = Flaky {
        inner: db_of(&[bad], DbKind::Clean, ""),
        fail: Arc::clone(&clean_fail),
    };
    let clean = HashDb::from_v2(Box::new(clean_src), DbKind::Clean).unwrap();
    let e = engine(hashdb, clean);
    fail.store(true, Ordering::SeqCst);
    let r = scan(&e, "x.bin", bad);
    // The hit could not be confirmed: not Malicious, but Partial with the reason.
    assert!(!r.signals.iter().any(|s| s.id == HASH_SHA256));
    match &r.status {
        ScanStatus::Partial { reasons } => assert!(
            reasons
                .iter()
                .any(|m| m.contains("hash database read failed")),
            "{reasons:?}"
        ),
        other => panic!("expected Partial, got {other:?}"),
    }
    // The clean list fails too: never Known on an unconfirmed lookup.
    clean_fail.store(true, Ordering::SeqCst);
    let r = scan(&e, "x.bin", bad);
    assert_eq!(r.reputation, Reputation::Unknown);
    match &r.status {
        ScanStatus::Partial { reasons } => {
            assert!(
                reasons
                    .iter()
                    .any(|m| m.contains("clean-hash list read failed")),
                "{reasons:?}"
            );
        }
        other => panic!("expected Partial, got {other:?}"),
    }
    // Identical archive members: every copy reports its own failure (no reuse of a failed
    // first object's result).
    let zip = av_testkit::zip(&[("one.bin", bad), ("two.bin", bad)]);
    let r = scan(&e, "a.zip", &zip);
    assert_eq!(r.children.len(), 2);
    for child in &r.children {
        assert!(
            !child.status.is_complete(),
            "{}: {:?}",
            child.name,
            child.status
        );
        assert!(child.duplicate_of.is_none());
    }
    // Recovery: the same objects are found again.
    fail.store(false, Ordering::SeqCst);
    clean_fail.store(false, Ordering::SeqCst);
    let r = scan(&e, "x.bin", bad);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(r.status, ScanStatus::Complete);
}

#[test]
fn a_malicious_database_in_the_clean_slot_is_never_silent() {
    let content = b"content of the wrong-slot test".as_slice();
    let mal = HashDb::from_v2(
        Box::new(db_of(&[content], DbKind::Malicious, "")),
        DbKind::Malicious,
    )
    .unwrap();
    let e = engine(HashDb::new(), mal);
    let r = scan(&e, "x.bin", content);
    assert_eq!(r.reputation, Reputation::Unknown);
    assert!(!r.status.is_complete());
}
