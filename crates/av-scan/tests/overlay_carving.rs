//! Phase 1.5 work package A: overlay carving (H-9b, D-55), installer/SFX payloads (D-56) and
//! trailing-padding removal (H-9a, D-57). Uses only `av_testkit` (EICAR assembled at run time,
//! synthetic PE images, in-memory archives); nothing is executed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::fs::File;
use std::io::Write;
use std::time::Instant;

use av_core::{Policy, ScanLimits, ScanStatus, Verdict, decide};
use av_scan::carve::{CarveKind, CarveLimits, Carved, PaddingTrim};
use av_scan::engine::{Engine, EngineConfig, ObjectReport, Origin, TRIMMED_NAME};
use av_scan::hashdb::{HashDb, sha256, to_hex};
use av_scan::pe::{BLOAT_ID, INSTALLER_ID, OVERLAY_HIGH_ENTROPY_ID};
use av_scan::yara::RuleSet;
use av_testkit as tk;

const MIB: usize = 1024 * 1024;
const EICAR_ID: &str = "EICAR_TEST_FILE";

fn engine_with(config: EngineConfig) -> Engine {
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn engine() -> Engine {
    engine_with(EngineConfig::default())
}

fn scan_with(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn scan(name: &str, data: &[u8]) -> ObjectReport {
    scan_with(&engine(), name, data)
}

fn scan_file(e: &Engine, path: &std::path::Path) -> ObjectReport {
    let mut sc = e.scanner();
    let file = File::open(path).unwrap();
    e.scan_file(&mut sc, "x.exe", &file, Some(path), None)
        .unwrap()
}

/// Container path (names) of every object whose own reasons include `id`.
fn paths_with(report: &ObjectReport, id: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    report.walk(&mut |path, node| {
        if node.reasons.iter().any(|r| r == id) {
            out.push(path.iter().map(|s| (*s).to_string()).collect());
        }
    });
    out
}

fn assert_eicar_at(report: &ObjectReport, path: &[&str]) {
    assert_eq!(report.verdict, Verdict::Malicious, "{report:#?}");
    let found = paths_with(report, EICAR_ID);
    assert!(
        found
            .iter()
            .any(|p| p.iter().map(String::as_str).eq(path.iter().copied())),
        "EICAR not found at {path:?}; found at {found:?}"
    );
}

fn has_signal(report: &ObjectReport, id: &str) -> bool {
    report.signals.iter().any(|s| s.id == id)
}

/// Every carved descendant (kind, offset, length) in walk order, with its parent's name.
fn carved(report: &ObjectReport) -> Vec<(String, Carved)> {
    let mut out = Vec::new();
    report.walk(&mut |path, node| {
        if let Some(c) = node.carved {
            let parent = path.get(path.len().wrapping_sub(2)).unwrap_or(&"");
            out.push(((*parent).to_string(), c));
        }
    });
    out
}

fn child<'a>(report: &'a ObjectReport, name: &str) -> &'a ObjectReport {
    report
        .children
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no child {name}: {report:#?}"))
}

fn reasons(report: &ObjectReport) -> String {
    report.status.reasons().join(" | ")
}

/// Deterministic high-entropy bytes (xorshift64*).
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

fn hex(offset: usize) -> String {
    format!("<overlay:0x{offset:X}>")
}

// ---------------------------------------------------------------------------------------------
// Overlay carving (H-9b)
// ---------------------------------------------------------------------------------------------

#[test]
fn eicar_appended_to_a_pe_is_detected_at_the_overlay_child() {
    let r = scan("x.exe", &tk::pe(&tk::eicar()));
    assert_eicar_at(&r, &["x.exe", "<overlay:0x400>"]);
    assert_eq!(
        child(&r, "<overlay:0x400>").carved,
        Some(Carved {
            kind: CarveKind::Overlay,
            offset: 0x400,
            length: 68
        })
    );
    // The PE itself only holds the string inside a larger file.
    assert!(!r.reasons.iter().any(|id| id == EICAR_ID));
    assert!(!r.incomplete(), "{r:#?}");
}

#[test]
fn a_pe_without_overlay_has_no_carved_children() {
    let r = scan("x.exe", &tk::pe(b""));
    assert_eq!(r.verdict, Verdict::Clean);
    assert!(r.children.is_empty(), "{:#?}", r.children);
    assert!(r.status.is_complete(), "{}", reasons(&r));
    assert!(r.signals.iter().all(|s| s.score == 0), "{:#?}", r.signals);
}

#[test]
fn embedded_zip_inside_the_overlay_is_carved_and_walked() {
    let mut overlay = b"[installer]\nversion=1\n".to_vec();
    let zip_at = tk::PE_OVERLAY_OFFSET + overlay.len();
    overlay.extend(tk::zip(&[("eicar.com", &tk::eicar())]));
    let r = scan("setup.exe", &tk::pe(&overlay));
    assert_eicar_at(&r, &["setup.exe", &hex(zip_at), "eicar.com"]);
    let kinds: Vec<(CarveKind, u64)> = r
        .children
        .iter()
        .filter_map(|c| c.carved.map(|k| (k.kind, k.offset)))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (CarveKind::Overlay, tk::PE_OVERLAY_OFFSET as u64),
            (CarveKind::Zip, zip_at as u64)
        ]
    );
    assert!(!r.incomplete(), "{r:#?}");
}

#[test]
fn embedded_pe_is_carved_to_its_image_and_does_not_hide_later_objects() {
    let mut overlay = b"pad".to_vec();
    let pe_at = tk::PE_OVERLAY_OFFSET + overlay.len();
    overlay.extend(tk::pe(b""));
    let zip_at = tk::PE_OVERLAY_OFFSET + overlay.len();
    overlay.extend(tk::zip(&[("eicar.com", &tk::eicar())]));
    let r = scan("bundle.exe", &tk::pe(&overlay));
    let pe_child = child(&r, &hex(pe_at));
    assert_eq!(
        pe_child.carved,
        Some(Carved {
            kind: CarveKind::Pe,
            offset: pe_at as u64,
            length: tk::PE_OVERLAY_OFFSET as u64
        })
    );
    assert!(
        pe_child.children.is_empty(),
        "the carved image has no overlay"
    );
    assert_eicar_at(&r, &["bundle.exe", &hex(zip_at), "eicar.com"]);
}

#[test]
fn certificate_table_is_not_carved_as_overlay() {
    // Signed-looking file with nothing else appended: no carved child at all.
    let (data, _) = tk::pe_signed(b"", Some(4096), b"");
    let r = scan("signed.exe", &data);
    assert_eq!(r.file_type, av_scan::filetype::FileType::Pe);
    assert!(r.status.is_complete(), "parsed: {}", reasons(&r));
    assert!(!has_signal(&r, "PE-OVERLAY"));
    assert!(carved(&r).is_empty(), "{:#?}", carved(&r));

    // Payload before the certificate table and data appended after it: both sides are carved,
    // the certificate bytes are part of neither.
    let (data, cert) = tk::pe_signed(&tk::eicar(), Some(1024), &tk::eicar());
    let r = scan("signed.exe", &data);
    let regions: Vec<Carved> = carved(&r).into_iter().map(|(_, c)| c).collect();
    assert_eq!(
        regions,
        vec![
            Carved {
                kind: CarveKind::Overlay,
                offset: tk::PE_OVERLAY_OFFSET as u64,
                length: 68
            },
            Carved {
                kind: CarveKind::Overlay,
                offset: cert.end as u64,
                length: 68
            },
        ]
    );
    for c in &regions {
        let range = c.offset as usize..(c.offset + c.length) as usize;
        assert!(range.end <= cert.start || range.start >= cert.end);
    }
    assert_eicar_at(&r, &["signed.exe", &hex(tk::PE_OVERLAY_OFFSET)]);
    assert_eicar_at(&r, &["signed.exe", &hex(cert.end)]);
}

// ---------------------------------------------------------------------------------------------
// Installer / SFX payloads (D-56)
// ---------------------------------------------------------------------------------------------

fn sfx_archive() -> Vec<u8> {
    tk::sevenz(
        &[
            ("eicar.com", &tk::eicar()),
            ("payload.bin", &noise(128 * 1024, 3)),
        ],
        None,
    )
}

#[test]
fn seven_zip_sfx_skips_the_overlay_heuristic_but_scans_the_payload() {
    let mut overlay =
        b";!@Install@!UTF-8!\nTitle=\"Setup\"\nRunProgram=\"setup.exe\"\n;!@InstallEnd@!\n"
            .to_vec();
    let archive_at = tk::PE_OVERLAY_OFFSET + overlay.len();
    overlay.extend(sfx_archive());
    let r = scan("setup.exe", &tk::pe(&overlay));
    assert!(!has_signal(&r, OVERLAY_HIGH_ENTROPY_ID), "{:#?}", r.signals);
    assert!(has_signal(&r, INSTALLER_ID));
    assert_eicar_at(&r, &["setup.exe", &hex(archive_at), "eicar.com"]);

    // Control: the same archive behind bytes that are not the SFX configuration block is not a
    // recognised installer, so the overlay heuristic stays.
    let mut overlay = b"not an SFX config".to_vec();
    overlay.extend(sfx_archive());
    let r = scan("setup.exe", &tk::pe(&overlay));
    assert!(has_signal(&r, OVERLAY_HIGH_ENTROPY_ID), "{:#?}", r.signals);
    assert!(!has_signal(&r, INSTALLER_ID));
    assert_eq!(r.verdict, Verdict::Malicious, "payload still carved");
}

#[test]
fn plain_high_entropy_overlay_keeps_the_heuristic() {
    let r = scan("x.exe", &tk::pe(&noise(128 * 1024, 9)));
    assert!(has_signal(&r, OVERLAY_HIGH_ENTROPY_ID));
    assert!(!has_signal(&r, INSTALLER_ID));
    assert_eq!(
        r.verdict,
        Verdict::Clean,
        "a heuristic alone stays below Suspicious"
    );
}

#[test]
fn winrar_sfx_payload_is_still_walked() {
    let r = scan(
        "sfx.exe",
        &tk::pe(&tk::rar5_stored("eicar.com", &tk::eicar())),
    );
    assert!(has_signal(&r, INSTALLER_ID));
    assert_eicar_at(&r, &["sfx.exe", "<overlay:0x400>", "eicar.com"]);
}

#[test]
fn nsis_and_inno_payloads_skip_the_heuristic_and_are_still_carved() {
    let mut nsis = vec![0u8; 4];
    nsis.extend_from_slice(b"\xef\xbe\xad\xdeNullsoftInst");
    nsis.extend(noise(128 * 1024, 5));
    let zip_at = tk::PE_OVERLAY_OFFSET + nsis.len();
    nsis.extend(tk::zip(&[("eicar.com", &tk::eicar())]));
    let r = scan("nsis.exe", &tk::pe(&nsis));
    assert!(!has_signal(&r, OVERLAY_HIGH_ENTROPY_ID), "{:#?}", r.signals);
    assert!(has_signal(&r, INSTALLER_ID));
    assert_eicar_at(&r, &["nsis.exe", &hex(zip_at), "eicar.com"]);

    let mut inno = b"Inno Setup Setup Data (6.2.2)".to_vec();
    inno.extend(noise(128 * 1024, 6));
    let r = scan("inno.exe", &tk::pe(&inno));
    assert!(!has_signal(&r, OVERLAY_HIGH_ENTROPY_ID), "{:#?}", r.signals);
    assert!(has_signal(&r, INSTALLER_ID));
    assert_eq!(
        child(&r, "<overlay:0x400>").carved.map(|c| c.kind),
        Some(CarveKind::Overlay),
        "the installer payload is still scanned as a child"
    );
}

// ---------------------------------------------------------------------------------------------
// Carving caps and depth
// ---------------------------------------------------------------------------------------------

fn many_zips(count: usize) -> Vec<u8> {
    let mut overlay = b"x".to_vec();
    for i in 0..count {
        overlay.extend(tk::zip(&[(&format!("f{i}.txt"), b"clean")]));
    }
    overlay
}

#[test]
fn carved_object_cap_makes_the_scan_partial() {
    let config = EngineConfig {
        carve: CarveLimits {
            max_objects: 3,
            ..CarveLimits::default()
        },
        ..EngineConfig::default()
    };
    let r = scan_with(&engine_with(config), "x.exe", &tk::pe(&many_zips(5)));
    assert_eq!(r.children.len(), 3, "overlay + two zips");
    assert!(matches!(r.status, ScanStatus::Partial { .. }));
    assert!(
        reasons(&r).contains("limit of 3 carved objects per file reached"),
        "{}",
        reasons(&r)
    );

    // Under the default cap all five zips and the overlay are carved.
    let r = scan("x.exe", &tk::pe(&many_zips(5)));
    assert_eq!(r.children.len(), 6);
    assert!(!r.incomplete(), "{r:#?}");
}

#[test]
fn carved_byte_cap_and_search_window_are_reported() {
    let config = EngineConfig {
        carve: CarveLimits {
            max_bytes: 10,
            ..CarveLimits::default()
        },
        ..EngineConfig::default()
    };
    let r = scan_with(&engine_with(config), "x.exe", &tk::pe(&tk::eicar()));
    assert!(r.children.is_empty());
    assert!(
        reasons(&r).contains("limit of 10 carved bytes per file reached"),
        "{}",
        reasons(&r)
    );

    let config = EngineConfig {
        carve: CarveLimits {
            search_window: 16,
            ..CarveLimits::default()
        },
        ..EngineConfig::default()
    };
    let mut overlay = vec![b'.'; 100];
    overlay.extend(tk::zip(&[("eicar.com", &tk::eicar())]));
    let r = scan_with(&engine_with(config), "x.exe", &tk::pe(&overlay));
    assert_eq!(r.children.len(), 1, "only the overlay itself");
    assert!(
        reasons(&r).contains("searched only in the first 16 of"),
        "{}",
        reasons(&r)
    );
}

#[test]
fn nested_overlays_count_against_the_depth_budget() {
    let inner = tk::pe(&tk::eicar());
    let outer = tk::pe(&inner);
    let config = EngineConfig {
        limits: ScanLimits {
            max_depth: 1,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    };
    let r = scan_with(&engine_with(config), "x.exe", &outer);
    let level1 = child(&r, "<overlay:0x400>");
    assert!(level1.children.is_empty());
    assert!(
        reasons(level1).contains("overlay not carved: nesting depth limit"),
        "{}",
        reasons(level1)
    );
    assert!(has_signal(level1, "LIMIT-DEPTH"));

    // With the default depth the payload two overlays deep is found.
    assert_eicar_at(
        &scan("x.exe", &outer),
        &["x.exe", "<overlay:0x400>", "<overlay:0x400>"],
    );
}

// ---------------------------------------------------------------------------------------------
// Trailing padding (H-9a)
// ---------------------------------------------------------------------------------------------

/// PE with EICAR in its overlay, followed by `padding` bytes of `byte`.
fn padded_pe(padding: usize, byte: u8) -> Vec<u8> {
    let mut data = tk::pe(&tk::eicar());
    data.resize(data.len() + padding, byte);
    data
}

fn content_size() -> u64 {
    (tk::PE_OVERLAY_OFFSET + 68) as u64
}

#[test]
fn padding_above_the_threshold_is_trimmed_in_memory() {
    let padding = 8 * MIB + 1;
    let data = padded_pe(padding, 0);
    let r = scan("x.exe", &data);
    assert!(has_signal(&r, BLOAT_ID));
    assert_eq!(
        r.trim,
        Some(PaddingTrim {
            byte: 0,
            length: padding as u64,
            content_size: content_size()
        })
    );
    assert_eq!(r.size, data.len() as u64);
    assert_eq!(r.sha256, to_hex(&sha256(&data)), "hash of the whole object");
    assert_eicar_at(&r, &["x.exe", TRIMMED_NAME, "<overlay:0x400>"]);
    assert_eq!(
        child(&r, TRIMMED_NAME).carved,
        Some(Carved {
            kind: CarveKind::Trimmed,
            offset: 0,
            length: content_size()
        })
    );
    assert_eq!(
        decide(&r.signals, &Policy::default()).verdict,
        Verdict::Clean,
        "PE-BLOAT alone stays below Suspicious"
    );
    assert!(!r.incomplete(), "{r:#?}");
}

#[test]
fn padding_up_to_the_threshold_is_not_trimmed() {
    let r = scan("x.exe", &padded_pe(8 * MIB, 0));
    assert!(!has_signal(&r, BLOAT_ID));
    assert_eq!(r.trim, None);
    assert!(r.children.iter().all(|c| c.name != TRIMMED_NAME));
}

#[test]
fn mixed_padding_is_not_trimmed() {
    let mut data = tk::pe(&tk::eicar());
    data.extend((0..12 * MIB).map(|i| (i % 2) as u8));
    let r = scan("x.exe", &data);
    assert!(!has_signal(&r, BLOAT_ID));
    assert_eq!(r.trim, None);

    // Two runs of different values, each below the threshold.
    let mut data = padded_pe(6 * MIB, 0);
    data.resize(data.len() + 6 * MIB, 0xFF);
    let r = scan("x.exe", &data);
    assert!(!has_signal(&r, BLOAT_ID));
    assert_eq!(r.trim, None);
}

#[test]
fn padding_of_a_non_pe_is_not_trimmed() {
    let mut data = tk::eicar();
    data.resize(9 * MIB, 0);
    let r = scan("x.bin", &data);
    assert!(!has_signal(&r, BLOAT_ID));
    assert_eq!(r.trim, None);
}

/// Writes `head` and extends the file with zeros to `len` bytes without writing them (sparse
/// where the file system supports it; NTFS extends without writing data either).
fn write_padded(path: &std::path::Path, head: &[u8], len: u64) {
    let mut f = File::create(path).unwrap();
    f.write_all(head).unwrap();
    f.set_len(len).unwrap();
    f.sync_all().unwrap();
}

/// Acceptance (PHASE1_5_PLAN §4, WP A): a ~300 MiB zero-padded PE — larger than the default
/// `max_file_size` of 256 MiB — is trimmed and its EICAR overlay detected within the default
/// budget. The fixture is streamed to disk (a few KiB written, the rest extended with
/// `set_len`); the engine finds the padding by reading backwards from the end and never holds
/// more than the content in memory.
#[test]
fn acceptance_300_mib_zero_padded_pe_on_disk_is_trimmed_and_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.exe");
    let len: u64 = 300 * MIB as u64;
    write_padded(&path, &tk::pe(&tk::eicar()), len);
    let e = engine();
    assert!(
        len > e.config().limits.max_file_size,
        "the fixture must exceed the in-memory cap"
    );
    let started = Instant::now();
    let r = scan_file(&e, &path);
    let elapsed = started.elapsed();
    assert_eicar_at(&r, &["x.exe", TRIMMED_NAME, "<overlay:0x400>"]);
    assert!(has_signal(&r, BLOAT_ID));
    assert_eq!(r.size, len);
    assert_eq!(
        r.trim,
        Some(PaddingTrim {
            byte: 0,
            length: len - content_size(),
            content_size: content_size()
        })
    );
    // Complete, i.e. no deadline or other limit was hit inside the default budget.
    assert!(!r.incomplete(), "{r:#?}");
    assert!(elapsed < e.config().limits.max_duration, "took {elapsed:?}");
}

#[test]
fn file_padding_is_found_by_reading_backwards_with_a_small_cap() {
    let dir = tempfile::tempdir().unwrap();
    let config = EngineConfig {
        limits: ScanLimits {
            max_file_size: MIB as u64,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    };
    let e = engine_with(config);

    // Padded: trimmed and detected although the file is ten times the cap.
    let padded = dir.path().join("padded.exe");
    write_padded(&padded, &tk::pe(&tk::eicar()), 10 * MIB as u64);
    let r = scan_file(&e, &padded);
    assert_eicar_at(&r, &["x.exe", TRIMMED_NAME, "<overlay:0x400>"]);
    assert!(!r.incomplete(), "{r:#?}");
    let mut whole = tk::pe(&tk::eicar());
    whole.resize(10 * MIB, 0);
    assert_eq!(
        r.sha256,
        to_hex(&sha256(&whole)),
        "streaming hash of the file"
    );

    // Not padded (noise to the end): the old prefix scan, Partial.
    let noisy = dir.path().join("noisy.exe");
    let mut data = tk::pe(&tk::eicar());
    data.extend(noise(2 * MIB, 4));
    std::fs::write(&noisy, &data).unwrap();
    let r = scan_file(&e, &noisy);
    assert_eq!(r.trim, None);
    assert!(
        reasons(&r).contains("larger than max_file_size"),
        "{}",
        reasons(&r)
    );

    // Content without the padding still larger than the cap: trimmed, the child is Partial.
    let big = dir.path().join("big.exe");
    let mut head = tk::pe(&tk::eicar());
    head.extend(noise(2 * MIB, 8));
    write_padded(&big, &head, 12 * MIB as u64);
    let r = scan_file(&e, &big);
    assert!(has_signal(&r, BLOAT_ID));
    let trimmed = child(&r, TRIMMED_NAME);
    assert_eq!(trimmed.size, MIB as u64);
    assert!(
        reasons(trimmed).contains("larger than max_file_size"),
        "{}",
        reasons(trimmed)
    );
}

#[test]
fn file_padding_longer_than_the_scan_limit_is_reported_not_trimmed() {
    let dir = tempfile::tempdir().unwrap();
    let config = EngineConfig {
        limits: ScanLimits {
            max_file_size: MIB as u64,
            ..ScanLimits::default()
        },
        carve: CarveLimits {
            max_padding_scan: 2 * MIB as u64,
            ..CarveLimits::default()
        },
        ..EngineConfig::default()
    };
    let path = dir.path().join("x.exe");
    write_padded(&path, &tk::pe(&tk::eicar()), 20 * MIB as u64);
    let r = scan_file(&engine_with(config), &path);
    assert_eq!(r.trim, None);
    assert!(
        reasons(&r).contains("was not removed: longer than the 2097152-byte padding scan limit"),
        "{}",
        reasons(&r)
    );
    assert!(reasons(&r).contains("larger than max_file_size"));
}
