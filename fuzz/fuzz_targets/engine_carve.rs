// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the engine paths of overlay carving and padding removal (Phase 1.5 WP A,
//! D-55..D-58) — `Engine::scan_bytes` on a minimal PE whose overlay, section slack or
//! certificate table is the fuzz input, with small limits so that caps, the trim and nested
//! carving are reached.
//!
//! Byte 0 selects the shape: 0 = overlay, 1 = section slack (`SizeOfRawData` raised over the
//! input), 2 = certificate table (security directory over the input), 3 = overlay followed by
//! padding (trim path), anything else = the raw input as the whole file.
//!
//! Invariants: never panics; at most `max_objects` carved objects and `max_bytes` carved bytes
//! per file; every carved child lies inside its parent; no parent has two identical carved
//! children; the object count is bounded; `hashed_bytes` never exceeds the object size; a scan
//! stopped by a carving cap is reported as incomplete. Phase 1.5 WP B (D-59, D-60): evidence
//! stays within the per-signal and per-object caps and inside its object; a duplicate has no
//! children, names an earlier object with the same SHA-256, and is incomplete whenever that
//! object (or anything below it) is.
#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use av_core::{MAX_EVIDENCE_PER_OBJECT, MAX_EVIDENCE_PER_SIGNAL, ScanLimits};
use av_scan::carve::{CarveKind, CarveLimits};
use av_scan::engine::{Engine, EngineConfig, ObjectReport, Origin};
use av_scan::hashdb::HashDb;
use av_scan::yara::RuleSet;
use libfuzzer_sys::fuzz_target;

const MAX_OBJECTS: u32 = 8;
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ENTRIES: u64 = 64;
const OVERLAY_AT: usize = 0x400;

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let config = EngineConfig {
            limits: ScanLimits {
                max_file_size: 256 * 1024,
                max_total_unpacked: 4 * 1024 * 1024,
                max_entry_size: 1024 * 1024,
                max_depth: 4,
                max_entries: MAX_ENTRIES,
                max_duration: Duration::from_secs(10),
                ..ScanLimits::default()
            },
            yara_timeout: Duration::from_secs(2),
            carve: CarveLimits {
                max_objects: MAX_OBJECTS,
                max_bytes: MAX_BYTES,
                search_window: 64 * 1024,
                min_padding: 4096,
                max_padding_scan: 1024 * 1024,
            },
            ..EngineConfig::default()
        };
        Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
    })
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Minimal PE32+ (one `.text` section of 0x200 bytes at 0x200) followed by `tail`.
fn pe(tail: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; OVERLAY_AT];
    out[..2].copy_from_slice(b"MZ");
    put32(&mut out, 0x3c, 0x40);
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut out, 0x44, 0x8664);
    put16(&mut out, 0x46, 1);
    put16(&mut out, 0x54, 240);
    put16(&mut out, 0x56, 0x0022);
    let opt = 0x58;
    put16(&mut out, opt, 0x20b);
    put32(&mut out, opt + 16, 0x1000);
    out[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    put32(&mut out, opt + 32, 0x1000);
    put32(&mut out, opt + 36, 0x200);
    put32(&mut out, opt + 56, 0x2000);
    put32(&mut out, opt + 60, 0x200);
    put16(&mut out, opt + 68, 3);
    put32(&mut out, opt + 108, 16);
    let s = opt + 240;
    out[s..s + 5].copy_from_slice(b".text");
    put32(&mut out, s + 8, 0x200);
    put32(&mut out, s + 12, 0x1000);
    put32(&mut out, s + 16, 0x200);
    put32(&mut out, s + 20, 0x200);
    put32(&mut out, s + 36, 0x6000_0020);
    for b in &mut out[0x200..OVERLAY_AT] {
        *b = 0xC3;
    }
    out.extend_from_slice(tail);
    out
}

fn check(node: &ObjectReport, carved: &mut (u32, u64), objects: &mut usize) {
    *objects += 1;
    if let Some(hashed) = node.hashed_bytes {
        assert!(hashed <= node.size);
    }
    let mut evidence = 0usize;
    for s in &node.signals {
        assert!(s.evidence.len() <= MAX_EVIDENCE_PER_SIGNAL);
        evidence += s.evidence.len();
        for e in &s.evidence {
            assert!(
                e.offset.saturating_add(e.length) <= node.size,
                "evidence outside its object"
            );
        }
    }
    assert!(evidence <= MAX_EVIDENCE_PER_OBJECT);
    if node.duplicate_of.is_some() {
        assert!(node.children.is_empty(), "a duplicate lists no children");
    }
    let mut seen = Vec::new();
    for child in &node.children {
        if let Some(c) = child.carved {
            assert!(
                c.offset.saturating_add(c.length) <= node.size,
                "carved child outside its parent"
            );
            assert_eq!(c.length, child.size);
            assert!(
                !seen.contains(&(c.kind, c.offset, c.length)),
                "duplicate carved child"
            );
            seen.push((c.kind, c.offset, c.length));
            if c.kind != CarveKind::Trimmed {
                carved.0 += 1;
                carved.1 += c.length;
            }
        }
        check(child, carved, objects);
    }
}

fn mentions(report: &ObjectReport, text: &str) -> bool {
    let mut found = false;
    report.walk(&mut |_, n| {
        found |= n.status.reasons().iter().any(|r| r.contains(text));
    });
    found
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let input = match mode {
        0 => pe(rest),
        1 => {
            let mut d = pe(rest);
            let raw = u32::try_from(d.len() - 0x200).unwrap_or(u32::MAX);
            put32(&mut d, 0x58 + 240 + 16, raw);
            d
        }
        2 => {
            let mut d = pe(rest);
            let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            put32(&mut d, 0x58 + 112 + 32, OVERLAY_AT as u32);
            put32(&mut d, 0x58 + 112 + 36, len);
            d
        }
        3 => {
            let mut d = pe(rest);
            let pad = usize::from(rest.first().copied().unwrap_or(0)) * 64 + 4097;
            d.resize(d.len() + pad, rest.last().copied().unwrap_or(0));
            d
        }
        _ => rest.to_vec(),
    };
    let e = engine();
    let mut scanner = e.scanner();
    let report = e.scan_bytes(&mut scanner, "x.exe", &input, Origin::default());

    let mut carved = (0u32, 0u64);
    let mut objects = 0usize;
    check(&report, &mut carved, &mut objects);
    assert!(carved.0 <= MAX_OBJECTS, "{} carved objects", carved.0);
    assert!(carved.1 <= MAX_BYTES, "{} carved bytes", carved.1);
    // Top level + carved objects + archive entries, each possibly with a `<trimmed>` child.
    let bound = 2 * (1 + MAX_OBJECTS as usize + MAX_ENTRIES as usize);
    assert!(objects <= bound, "{objects} objects");
    if mentions(&report, "overlay carving stopped") {
        assert!(report.incomplete());
    }
    check_duplicates(&report);
});

/// Every duplicate names an object visited before it with the same content (names can repeat
/// inside an archive, so the SHA-256 picks the object), and is incomplete whenever anything
/// below that object is. (The first object's own status may also carry its archive entry's
/// read status, which belongs to that entry, not to the content.)
fn check_duplicates(report: &ObjectReport) {
    let mut seen: Vec<(Vec<String>, String, bool)> = Vec::new();
    report.walk(&mut |path, node| {
        if let Some(first) = &node.duplicate_of {
            let (_, _, incomplete) = seen
                .iter()
                .find(|(p, sha, _)| p == first && *sha == node.sha256)
                .expect("duplicate_of names an earlier object with the same content");
            if *incomplete {
                assert!(
                    node.incomplete(),
                    "duplicate of an incomplete subtree looks complete"
                );
            }
        }
        let path: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
        let below = node.children.iter().any(ObjectReport::incomplete);
        seen.push((path, node.sha256.clone(), below));
    });
}
