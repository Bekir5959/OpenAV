// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 6.5 work package C: the engine's emulation stage (docs/PHASE6_5_PLAN.md, D-110).
//!
//! Fixtures are synthetic: the testkit's write → execute PE (it XOR-decodes the EICAR string,
//! assembled at run time, into its own image and jumps there), PEs built from it, and the
//! in-process fake worker of `support/fake_emu.rs`, which answers with facts the test chooses.
//! The real worker program is used where PE emulation exists (Windows). Nothing is executed on
//! the host.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

#[path = "support/fake_emu.rs"]
mod fake_emu;

use std::io;
use std::sync::Arc;

use av_core::{Direction, ScanLimits, ScanStatus, SignalSource, Verdict};
use av_emu_proto::{Budget as EmuBudget, Event, Request};
use av_scan::archive::WorkerConnection;
use av_scan::emu::{
    EMU_UNPACKED_CLEAN_ID, EMU_WX_EXEC_ID, EmuWorker, EmuWorkerLauncher, UNPACKED_CLEAN_PACKER_CAP,
    VIRUS_SELF_DECRYPT_ID,
};
use av_scan::engine::{
    AllowSource, EMULATION_PLATFORM_REASON, EmulationConfig, Engine, EngineConfig, ObjectReport,
    Origin, Stage,
};
use av_scan::hashdb::{HashDb, sha256};
use av_scan::pe;
use av_scan::yara::RuleSet;
use av_testkit as tk;
use av_testkit::authenticode::{self as testpe, Bits, SECTION_OFFSET};
use av_testkit::emu::{HostTail, INFECTED_DECODER_RVA, INFECTED_PAYLOAD_RVA, Infection};
use fake_emu::{Facts, fake_worker, fake_worker_to, launched};

/// Where the fake worker says the payload ran.
const DUMP_AT: u64 = 0x1_4000_1080;

fn engine(worker: EmuWorker, max_per_scan: u32) -> Engine {
    engine_with(worker, max_per_scan, EngineConfig::default())
}

fn engine_with(worker: EmuWorker, max_per_scan: u32, base: EngineConfig) -> Engine {
    let config = EngineConfig {
        emu_worker: worker,
        emulation: Some(EmulationConfig {
            max_per_scan,
            ..EmulationConfig::default()
        }),
        ..base
    };
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn scan(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn ids(r: &ObjectReport) -> Vec<&str> {
    r.signals.iter().map(|s| s.id.as_str()).collect()
}

fn has_emu_signal(r: &ObjectReport) -> bool {
    r.signals
        .iter()
        .any(|s| s.source == SignalSource::Emulation || s.id.starts_with("EMU-"))
}

/// The testkit write → execute PE (a writable and executable section: a packing indication),
/// made distinct by `tag` in the zero bytes after its stub.
fn packed_pe(tag: u8) -> Vec<u8> {
    let mut pe = tk::emu::write_execute_pe(Bits::Pe64);
    pe[SECTION_OFFSET + tk::emu::STUB_LEN + 1] = tag;
    pe
}

/// [`packed_pe`] whose section is named `UPX0`: packer section, W+X section and few imports,
/// together above the PE source's cap of 35.
fn upx_named_pe() -> Vec<u8> {
    upx_named(packed_pe(0))
}

/// `pe` with its first section renamed to `UPX0`.
fn upx_named(mut pe: Vec<u8>) -> Vec<u8> {
    let lfanew = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(pe[lfanew + 20..lfanew + 22].try_into().unwrap()) as usize;
    let section = lfanew + 24 + opt_size;
    pe[section..section + 8].copy_from_slice(b"UPX0\0\0\0\0");
    pe
}

fn eicar_dump(_sample: &[u8]) -> Facts {
    Facts::unpacked(DUMP_AT, &tk::eicar())
}

fn clean_dump(_sample: &[u8]) -> Facts {
    Facts::unpacked(DUMP_AT, b"the unpacked program: nothing to see here")
}

fn reasons(r: &ObjectReport) -> String {
    r.status.reasons().join(" | ")
}

/// Plan §3 / WP C acceptance, on every host through the fake worker: the dump becomes the child
/// `<emu-dump:0x…>`, is scanned by the full pipeline and convicts the PE; `EMU-WX-EXEC` (Info, 0
/// points, D-112) is on the PE, which is not convicted by it.
#[test]
fn dump_with_eicar_is_a_detected_child() {
    let (worker, count) = fake_worker(eicar_dump);
    let e = engine(worker, 4);
    let r = scan(&e, "x.exe", &packed_pe(0));
    assert_eq!(launched(&count), 1);
    assert_eq!(r.verdict, Verdict::Malicious, "{:#?}", r);
    assert!(r.status.is_complete(), "{:?}", r.status);
    assert_eq!(r.stats.as_ref().unwrap().emulations, 1);
    let wx = r.signals.iter().find(|s| s.id == EMU_WX_EXEC_ID).unwrap();
    assert_eq!(
        (wx.source, wx.direction, wx.score),
        (SignalSource::Emulation, Direction::Info, 0)
    );
    assert!(!ids(&r).contains(&EMU_UNPACKED_CLEAN_ID));
    // The PE's own decision is not Malicious: the verdict comes from the dump.
    assert!(r.score < 100, "{}", r.score);
    let dump = r.children.last().unwrap();
    assert_eq!(dump.name, format!("<emu-dump:0x{DUMP_AT:X}>"));
    assert_eq!(dump.verdict, Verdict::Malicious);
    assert_eq!(dump.reasons, ["EICAR_TEST_FILE"]);
    assert_eq!(dump.file_offset, None);
    let mut found = Vec::new();
    r.walk(&mut |path, n| {
        if n.signals.iter().any(|s| s.id == "EICAR_TEST_FILE") {
            found.push(path.join(" / "));
        }
    });
    assert_eq!(found, [format!("x.exe / <emu-dump:0x{DUMP_AT:X}>")]);
}

/// Gating: a PE without a packing indication is not emulated, nothing is recorded.
#[test]
fn pe_without_packing_indication_is_not_emulated() {
    let (worker, count) = fake_worker(eicar_dump);
    let e = engine(worker, 4);
    let plain = testpe::minimal_pe_low_entropy(Bits::Pe64);
    let r = scan(&e, "plain.exe", &plain);
    assert_eq!(launched(&count), 0);
    assert!(!has_emu_signal(&r), "{:?}", r.signals);
    assert!(r.children.is_empty());
    assert!(r.status.is_complete(), "{:?}", r.status);
    assert_eq!(r.stats.as_ref().unwrap().emulations, 0);
    // Not a PE at all: never emulated either.
    assert!(scan(&e, "notes.txt", b"plain text").status.is_complete());
    assert_eq!(launched(&count), 0);
}

/// Gating: an allow-listed PE records `emulation` among its skipped stages (H-1, D-84); a
/// packed-looking PE never passes the gate (it carries a harmful PE signal), but its `Known`
/// reputation keeps it from being emulated.
#[test]
fn allow_listed_objects_are_not_emulated() {
    let (worker, count) = fake_worker(eicar_dump);
    let plain = testpe::minimal_pe_low_entropy(Bits::Pe64);
    let packed = packed_pe(0);
    let mut clean = HashDb::new();
    clean.insert(sha256(&plain), "clean 0");
    clean.insert(sha256(&packed), "clean 1");
    let e = engine(worker, 4).with_clean_hashdb(clean);
    let r = scan(&e, "plain.exe", &plain);
    let stages: Vec<(Stage, AllowSource)> = r
        .skipped_stages
        .iter()
        .map(|s| (s.stage, s.allow))
        .collect();
    assert_eq!(
        stages,
        [
            (Stage::Fuzzy, AllowSource::CleanHash),
            (Stage::Icon, AllowSource::CleanHash),
            (Stage::Ml, AllowSource::CleanHash),
            (Stage::Emulation, AllowSource::CleanHash),
            (Stage::Capabilities, AllowSource::CleanHash)
        ]
    );
    let r = scan(&e, "packed.exe", &packed);
    assert!(r.skipped_stages.is_empty(), "{:?}", r.skipped_stages);
    assert!(ids(&r).contains(&pe::WX_SECTION_ID), "{:?}", r.signals);
    assert!(!has_emu_signal(&r));
    assert!(r.status.is_complete(), "{:?}", r.status);
    assert_eq!(launched(&count), 0);
}

/// At most `max_per_scan` emulations per top-level file; every further candidate is `Partial`
/// with the reason.
#[test]
fn per_scan_cap_is_respected() {
    let (worker, count) = fake_worker(eicar_dump);
    let e = engine(worker, 4);
    let members: Vec<(String, Vec<u8>)> = (0..6)
        .map(|i| (format!("m{i}.exe"), packed_pe(i)))
        .collect();
    let refs: Vec<(&str, &[u8])> = members
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let r = scan(&e, "six.zip", &tk::zip(&refs));
    assert_eq!(launched(&count), 4);
    assert_eq!(r.stats.as_ref().unwrap().emulations, 4);
    let capped: Vec<&ObjectReport> = r
        .children
        .iter()
        .filter(|c| {
            c.status
                .reasons()
                .iter()
                .any(|why| why == "emulation not run: limit of 4 emulations per scan reached")
        })
        .collect();
    assert_eq!(capped.len(), 2, "{:#?}", r.children);
    assert!(
        capped
            .iter()
            .all(|c| !has_emu_signal(c) && c.children.is_empty())
    );
    let emulated = r.children.iter().filter(|c| has_emu_signal(c)).count();
    assert_eq!(emulated, 4);
    assert_eq!(r.verdict, Verdict::Malicious);
    // A cap of 0 is not a cap: it turns the stage off (nothing emulated, nothing reported).
    let (worker, count) = fake_worker(eicar_dump);
    let off = engine(worker, 0);
    let r = scan(&off, "x.exe", &packed_pe(0));
    assert_eq!(launched(&count), 0);
    assert!(r.status.is_complete() && !has_emu_signal(&r));
}

/// The stage is configured by the embedder: `EngineConfig::default()` has none.
#[test]
fn default_engine_config_does_not_emulate() {
    assert_eq!(EngineConfig::default().emulation, None);
    let e = Engine::new(
        EngineConfig::default(),
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap();
    let r = scan(&e, "x.exe", &packed_pe(0));
    assert!(r.status.is_complete(), "{:?}", r.status);
    assert!(!has_emu_signal(&r));
    assert_eq!(EmulationConfig::default().max_per_scan, 4);
}

#[derive(Debug)]
struct Refusing;

impl EmuWorkerLauncher for Refusing {
    fn launch(&self) -> io::Result<WorkerConnection> {
        Err(io::Error::other("no worker here"))
    }
}

/// An object that should be emulated but cannot be is `Partial` with the reason, never
/// silently complete: no worker, a worker that cannot be started, a missing program (or, off
/// Windows, a host without PE emulation).
#[test]
fn missing_worker_is_partial() {
    let packed = packed_pe(0);
    let r = scan(
        &engine(EmuWorker::Unavailable("not installed".into()), 4),
        "x.exe",
        &packed,
    );
    assert_eq!(
        r.status,
        ScanStatus::partial("emulation unavailable: not installed")
    );
    let r = scan(
        &engine(EmuWorker::Launcher(Arc::new(Refusing)), 4),
        "x.exe",
        &packed,
    );
    assert!(
        reasons(&r).contains("emulation unavailable: cannot start the worker: no worker here"),
        "{}",
        reasons(&r)
    );
    let missing = std::env::temp_dir().join("openav-no-such-dir/av-emu-worker-missing");
    let r = scan(&engine(EmuWorker::Program(missing), 4), "x.exe", &packed);
    if cfg!(windows) {
        assert!(
            reasons(&r).contains("emulation unavailable: cannot start"),
            "{}",
            reasons(&r)
        );
    } else {
        assert_eq!(r.status, ScanStatus::partial(EMULATION_PLATFORM_REASON));
    }
    // Emulation unavailable is never evidence.
    assert!(!has_emu_signal(&r));
    assert_ne!(r.verdict, Verdict::Malicious);
}

/// The top-level deadline bounds emulation: with less time left than the client's grace period
/// the stage does not start a worker and says so.
#[test]
fn too_little_time_before_the_deadline_is_partial() {
    let (worker, count) = fake_worker(eicar_dump);
    let base = EngineConfig {
        limits: ScanLimits {
            max_duration: std::time::Duration::from_secs(1),
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    };
    let e = engine_with(worker, 4, base);
    let r = scan(&e, "x.exe", &packed_pe(0));
    assert_eq!(launched(&count), 0);
    assert!(
        reasons(&r).contains("emulation not run:") && reasons(&r).contains("deadline"),
        "{}",
        reasons(&r)
    );
}

fn echo_sample(sample: &[u8]) -> Facts {
    Facts::unpacked(DUMP_AT, sample)
}

/// Dumps are never emulated again (no recursion): a dump that is itself a packed-looking PE is
/// scanned by the full pipeline but not handed to the worker.
#[test]
fn dumps_are_never_emulated_again() {
    let (worker, count) = fake_worker(echo_sample);
    let e = engine(worker, 4);
    let packed = packed_pe(7);
    let r = scan(&e, "x.exe", &packed);
    assert_eq!(launched(&count), 1);
    let dump = r.children.last().unwrap();
    assert!(dump.name.starts_with("<emu-dump:0x"));
    assert_eq!(dump.sha256, r.sha256);
    assert!(ids(dump).contains(&pe::WX_SECTION_ID), "{:?}", dump.signals);
    assert!(!has_emu_signal(dump), "{:?}", dump.signals);
    assert!(dump.status.is_complete(), "{:?}", dump.status);
    assert!(dump.children.is_empty());
    // A zip inside a dump: its packed member is not emulated either.
    let (worker, count) =
        fake_worker(|_| Facts::unpacked(DUMP_AT, &tk::zip(&[("in.exe", &packed_pe(9))])));
    let r = scan(&engine(worker, 4), "x.exe", &packed);
    assert_eq!(launched(&count), 1);
    let member = &r.children.last().unwrap().children[0];
    assert_eq!(member.name, "in.exe");
    assert!(!has_emu_signal(member) && member.status.is_complete());
}

fn packer_points(r: &ObjectReport) -> i32 {
    r.signals
        .iter()
        .filter(|s| {
            s.source == SignalSource::Pe
                && [
                    pe::PACKER_SECTION_ID,
                    pe::HIGH_ENTROPY_CODE_ID,
                    pe::FEW_IMPORTS_ID,
                    pe::WX_SECTION_ID,
                    pe::ENTRY_OUTSIDE_ID,
                ]
                .contains(&s.id.as_str())
        })
        .map(|s| s.score)
        .sum()
}

fn cut_dumps(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    facts.events.push(Event::BudgetExhausted(EmuBudget::Dumps));
    facts.status = Some(av_scan::emu::EmuStatus::BudgetExhausted);
    facts
}

/// H-14: when every dump scans clean, `EMU-UNPACKED-CLEAN` caps the packer indicators, so a
/// packer alone is not Suspicious; without it (a dump cut by the dump budget) the packer
/// heuristics keep their static points (Clean at 35, `Partial` with the budget reason: an
/// incomplete emulation is not evidence, D-112), and a detected dump stays Malicious with the
/// packer indicators untouched.
#[test]
fn unpacked_clean_caps_only_the_packer_indicators() {
    let upx = upx_named_pe();
    let static_only = scan(
        &Engine::new(
            EngineConfig::default(),
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap(),
        "u.exe",
        &upx,
    );
    assert!(ids(&static_only).contains(&pe::PACKER_SECTION_ID));
    assert!(
        packer_points(&static_only) > 35,
        "{:?}",
        static_only.signals
    );
    assert_eq!(
        (static_only.verdict, static_only.score),
        (Verdict::Clean, 35)
    );

    let (worker, _) = fake_worker(clean_dump);
    let r = scan(&engine(worker, 4), "u.exe", &upx);
    let info = r
        .signals
        .iter()
        .find(|s| s.id == EMU_UNPACKED_CLEAN_ID)
        .unwrap_or_else(|| panic!("{:?}", r.signals));
    assert_eq!(
        (info.source, info.direction, info.score),
        (SignalSource::Emulation, Direction::Info, 0)
    );
    assert!(ids(&r).contains(&EMU_WX_EXEC_ID));
    assert_eq!(
        packer_points(&r),
        i32::from(UNPACKED_CLEAN_PACKER_CAP),
        "{:?}",
        r.signals
    );
    // Every packer indicator is still reported (none removed), with its direction.
    for id in [pe::PACKER_SECTION_ID, pe::WX_SECTION_ID, pe::FEW_IMPORTS_ID] {
        let s = r.signals.iter().find(|s| s.id == id).unwrap();
        assert_eq!(s.direction, Direction::Suspicious);
    }
    assert_eq!(r.verdict, Verdict::Clean);
    assert_eq!(r.score, i32::from(UNPACKED_CLEAN_PACKER_CAP));
    assert!(r.status.is_complete(), "{:?}", r.status);

    let (worker, _) = fake_worker(cut_dumps);
    let r = scan(&engine(worker, 4), "u.exe", &upx);
    assert!(!ids(&r).contains(&EMU_UNPACKED_CLEAN_ID));
    assert_eq!(packer_points(&r), packer_points(&static_only));
    assert_eq!(
        (r.verdict, r.score),
        (static_only.verdict, static_only.score)
    );
    assert_eq!((r.verdict, r.score), (Verdict::Clean, 35));
    assert!(!r.status.is_complete(), "{:?}", r.status);
    assert!(
        reasons(&r).contains("emulation budget exhausted"),
        "{}",
        reasons(&r)
    );

    let (worker, _) = fake_worker(eicar_dump);
    let r = scan(&engine(worker, 4), "u.exe", &upx);
    assert!(!ids(&r).contains(&EMU_UNPACKED_CLEAN_ID));
    assert_eq!(packer_points(&r), packer_points(&static_only));
    assert_eq!(r.verdict, Verdict::Malicious);
}

/// Identical packed members are emulated once (the result is a content result in the cache,
/// D-59); the copy reports the same signals and child verdict.
#[test]
fn identical_packed_members_are_emulated_once() {
    let (worker, count) = fake_worker(eicar_dump);
    let e = engine(worker, 4);
    let packed = packed_pe(3);
    let r = scan(
        &e,
        "two.zip",
        &tk::zip(&[("a.exe", &packed), ("b.exe", &packed)]),
    );
    assert_eq!(launched(&count), 1);
    let stats = r.stats.as_ref().unwrap();
    assert_eq!((stats.emulations, stats.duplicates), (1, 1));
    let (a, b) = (&r.children[0], &r.children[1]);
    assert_eq!(a.signals, b.signals);
    assert_eq!(
        (a.verdict, b.verdict),
        (Verdict::Malicious, Verdict::Malicious)
    );
    assert_eq!(b.duplicate_of_index, Some(1));
}

// ---------------------------------------------------------------------------------------------
// Phase 6.5 WP E: file infectors (D-117, D-118)
// ---------------------------------------------------------------------------------------------

/// Where the fake worker says an infected host's decrypted body ran (x64 image base).
const BODY_AT: u64 = 0x1_4000_0000 + INFECTED_PAYLOAD_RVA as u64;

/// A fake infector run: emulated from the decoder, the body decrypts to EICAR and runs;
/// emulated from anywhere else (the entry point included), nothing happens.
fn decrypts_from_the_decoder(request: &Request, _sample: &[u8]) -> Facts {
    if request.start_rva == Some(INFECTED_DECODER_RVA) {
        Facts::unpacked(BODY_AT, &tk::eicar())
    } else {
        Facts::default()
    }
}

fn clean_body_from_the_decoder(request: &Request, _sample: &[u8]) -> Facts {
    if request.start_rva == Some(INFECTED_DECODER_RVA) {
        Facts::unpacked(BODY_AT, b"a decrypted body without any signature")
    } else {
        Facts::default()
    }
}

/// Write → execute and an EICAR dump from the entry point only (`start_rva` absent).
fn decrypts_from_the_entry_point_only(request: &Request, _sample: &[u8]) -> Facts {
    if request.start_rva.is_none() {
        Facts::unpacked(DUMP_AT, &tk::eicar())
    } else {
        Facts::default()
    }
}

fn hosts() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for bits in [Bits::Pe64, Bits::Pe32] {
        for infection in [Infection::EntryPoint, Infection::Epo] {
            out.push((
                format!("{bits:?} {infection:?}"),
                tk::emu::infected_host(bits, infection),
            ));
        }
    }
    out
}

fn found_eicar(r: &ObjectReport) -> Vec<String> {
    let mut found = Vec::new();
    r.walk(&mut |path, n| {
        if n.signals.iter().any(|s| s.id == "EICAR_TEST_FILE") {
            found.push(path.join(" / "));
        }
    });
    found
}

/// WP E acceptance through the fake worker (every host): each infected host (entry point in
/// the last section; EPO through the redirected host call; PE32 and PE32+) is emulated once,
/// from the decoder, with the tight infector limits; `VIRUS-SELF-DECRYPT` (Suspicious, 40,
/// source `Emulation`) is on the PE and the decrypted EICAR body is the detected child.
#[test]
fn infected_hosts_self_decrypt_and_are_detected() {
    for (what, host) in hosts() {
        let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
        let e = engine(worker, 4);
        let r = scan(&e, "host.exe", &host);
        assert_eq!(launched(&count), 1, "{what}");
        assert_eq!(r.stats.as_ref().unwrap().emulations, 1, "{what}");
        assert_eq!(r.verdict, Verdict::Malicious, "{what}: {r:#?}");
        assert!(r.status.is_complete(), "{what}: {:?}", r.status);
        let virus = r
            .signals
            .iter()
            .find(|s| s.id == VIRUS_SELF_DECRYPT_ID)
            .unwrap_or_else(|| panic!("{what}: {:?}", r.signals));
        assert_eq!(
            (
                virus.source,
                virus.direction,
                virus.score,
                virus.confidence.get()
            ),
            (SignalSource::Emulation, Direction::Suspicious, 40, 80),
            "{what}"
        );
        assert_eq!(virus.attack, ["T1554", "T1027.013", "T1140"], "{what}");
        let hook = if what.ends_with("EntryPoint") {
            "entry point 0x3040 in the last section \".tail\"".to_owned()
        } else {
            let from = if what.starts_with("Pe64") {
                0x1004
            } else {
                0x1000
            };
            format!(
                "call rel32 at 0x{from:X} in \".text\" into the last section \".tail\" at 0x3040"
            )
        };
        assert!(virus.reason.contains(&hook), "{what}: {}", virus.reason);
        assert!(
            virus.reason.contains(&format!("first at 0x{BODY_AT:X}")),
            "{}",
            virus.reason
        );
        // The candidate run is not the packer path: no `EMU-WX-EXEC`.
        assert!(
            !ids(&r).contains(&EMU_WX_EXEC_ID),
            "{what}: {:?}",
            r.signals
        );
        assert_eq!(
            found_eicar(&r),
            [format!("host.exe / <emu-dump:0x{BODY_AT:X}>")],
            "{what}"
        );
        // The PE's own decision is Suspicious (the self-decryption plus the W+X section); the
        // conviction comes from the child.
        assert!((40..100).contains(&r.score), "{what}: {}", r.score);
    }
}

/// A decrypted body without a signature leaves the infected file Suspicious through
/// `VIRUS-SELF-DECRYPT` alone; `EMU-UNPACKED-CLEAN` caps only the packer indicators (here the
/// W+X section, 20 → 10), never the self-decryption.
#[test]
fn self_decryption_with_a_clean_body_is_suspicious() {
    for infection in [Infection::EntryPoint, Infection::Epo] {
        let (worker, count) = fake_worker_to(clean_body_from_the_decoder);
        let e = engine(worker, 4);
        let r = scan(
            &e,
            "host.exe",
            &tk::emu::infected_host(Bits::Pe64, infection),
        );
        assert_eq!(launched(&count), 1);
        assert_eq!(r.verdict, Verdict::Suspicious, "{infection:?}: {r:#?}");
        assert!(ids(&r).contains(&EMU_UNPACKED_CLEAN_ID), "{:?}", r.signals);
        let virus = r
            .signals
            .iter()
            .find(|s| s.id == VIRUS_SELF_DECRYPT_ID)
            .unwrap();
        assert_eq!(virus.score, 40);
        assert!(!virus.reason.contains("counted"), "{}", virus.reason);
        assert_eq!(packer_points(&r), i32::from(UNPACKED_CLEAN_PACKER_CAP));
        assert_eq!(r.score, 40 + i32::from(UNPACKED_CLEAN_PACKER_CAP));
        assert_eq!(r.children.len(), 1);
        assert_eq!(r.children[0].verdict, Verdict::Clean);
    }
}

fn nothing_happens(_request: &Request, _sample: &[u8]) -> Facts {
    Facts::default()
}

/// A candidate whose emulation does not write and execute is no evidence: the infected-looking
/// host keeps its static verdict (Clean, the W+X section's 20 points) and no child. The host
/// carries a packing indication (the W+X section), so a host whose candidate is not its entry
/// point (EPO) is also emulated from the entry point (D-246): two runs, and what only the
/// entry-point run unpacks is found there, as `EMU-WX-EXEC`, never as `VIRUS-SELF-DECRYPT`.
#[test]
fn candidates_that_do_not_self_decrypt_are_not_evidence() {
    for (what, host) in hosts() {
        let runs = if what.ends_with("Epo") { 2 } else { 1 };
        let (worker, count) = fake_worker_to(nothing_happens);
        let r = scan(&engine(worker, 4), "host.exe", &host);
        assert_eq!(launched(&count), runs, "{what}");
        assert_eq!(r.stats.as_ref().unwrap().emulations, runs as u64, "{what}");
        assert!(!has_emu_signal(&r), "{what}: {:?}", r.signals);
        assert!(r.children.is_empty(), "{what}");
        assert_eq!((r.verdict, r.score), (Verdict::Clean, 20), "{what}");
        assert!(r.status.is_complete(), "{what}: {:?}", r.status);

        let (worker, count) = fake_worker_to(decrypts_from_the_entry_point_only);
        let r = scan(&engine(worker, 4), "host.exe", &host);
        assert_eq!(launched(&count), runs, "{what}");
        assert!(!ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
        if what.ends_with("Epo") {
            // The owed entry-point run: the packer path, with its own signal and child.
            assert!(ids(&r).contains(&EMU_WX_EXEC_ID), "{what}: {:?}", r.signals);
            assert_eq!(
                found_eicar(&r),
                [format!("host.exe / <emu-dump:0x{DUMP_AT:X}>")],
                "{what}"
            );
            assert_eq!(r.verdict, Verdict::Malicious, "{what}");
        } else {
            // The entry point is the candidate: it was emulated as one (from its address).
            assert!(!has_emu_signal(&r), "{what}: {:?}", r.signals);
            assert!(r.children.is_empty(), "{what}");
            assert_eq!((r.verdict, r.score), (Verdict::Clean, 20), "{what}");
        }
        assert!(r.status.is_complete(), "{what}: {:?}", r.status);
    }
}

/// An EPO host whose code holds `decoys` more `call rel32` into the last section (written
/// over its `int3` padding), none of them the entry point.
fn host_with_decoy_calls(decoys: u32) -> Vec<u8> {
    let mut host = tk::emu::infected_host(Bits::Pe64, Infection::Epo);
    for i in 0..decoys {
        let at = 0x500 + 5 * i as usize;
        assert!(
            host[at..at + 5].iter().all(|&b| b == 0xcc),
            "padding at {at:#x}"
        );
        let from = 0x1100 + 5 * i;
        let rel = (0x3100 + 0x10 * i).wrapping_sub(from + 5);
        host[at] = 0xe8;
        host[at + 1..at + 5].copy_from_slice(&rel.to_le_bytes());
    }
    host
}

/// Audit E-1 (D-246): decoy branches into the last section cannot keep the entry point of a
/// file with a packing indication from being emulated. With four candidates and a cap of four,
/// three candidate runs are made, the fourth candidate is `Partial` with the reason, and the
/// last emulation is the entry-point run, whose unpacked EICAR convicts the file. With a single
/// emulation left the first candidate takes it and the object says that its entry point was
/// not emulated.
#[test]
fn decoy_candidates_do_not_replace_the_entry_point_run() {
    let host = host_with_decoy_calls(3);
    let (worker, count) = fake_worker_to(decrypts_from_the_entry_point_only);
    let r = scan(&engine(worker, 4), "host.exe", &host);
    assert_eq!(launched(&count), 4);
    assert!(ids(&r).contains(&EMU_WX_EXEC_ID), "{:?}", r.signals);
    assert!(!ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
    assert_eq!(
        found_eicar(&r),
        [format!("host.exe / <emu-dump:0x{DUMP_AT:X}>")]
    );
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(
        r.status,
        ScanStatus::partial(
            "infector candidate 0x3120: emulation not run: limit of 4 emulations per scan \
             reached (one emulation is kept for the entry point)"
        )
    );

    // More candidates than the finder keeps: still the entry-point run, and every reason.
    let (worker, count) = fake_worker_to(decrypts_from_the_entry_point_only);
    let r = scan(&engine(worker, 4), "host.exe", &host_with_decoy_calls(6));
    assert_eq!(launched(&count), 4);
    assert_eq!(r.verdict, Verdict::Malicious);
    assert!(
        reasons(&r).contains("further candidate(s) beyond the limit"),
        "{}",
        reasons(&r)
    );

    // One emulation in all: the candidate found first runs, the rest is named.
    let (worker, count) = fake_worker_to(decrypts_from_the_entry_point_only);
    let r = scan(&engine(worker, 1), "host.exe", &host);
    assert_eq!(launched(&count), 1);
    assert!(!has_emu_signal(&r), "{:?}", r.signals);
    assert_eq!(r.verdict, Verdict::Clean);
    let why = reasons(&r);
    assert!(
        why.contains(
            "entry point not emulated: the infector candidate runs used the limit of 1 \
             emulations per scan"
        ),
        "{why}"
    );
    assert!(
        why.contains("infector candidate 0x3100: emulation not run: limit of 1"),
        "{why}"
    );

    // A candidate that self-decrypts ends the search: no entry-point run is owed any more.
    let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
    let r = scan(&engine(worker, 4), "host.exe", &host);
    assert_eq!(launched(&count), 1);
    assert!(ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
    assert!(r.status.is_complete(), "{:?}", r.status);
}

fn clean_dump_then_unsupported(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    facts.status = Some(av_scan::emu::EmuStatus::Unsupported);
    facts
}

fn clean_dump_then_out_of_instructions(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    facts
        .events
        .push(Event::BudgetExhausted(EmuBudget::Instructions));
    facts.status = Some(av_scan::emu::EmuStatus::BudgetExhausted);
    facts
}

fn clean_dump_then_fault(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    facts.status = Some(av_scan::emu::EmuStatus::Faulted);
    facts
}

/// Audit E-2 (D-246): an emulation that did not end by itself lowers nothing. A sample that
/// writes and runs a harmless stub and then stops the emulator (an unsupported API, the
/// instruction budget, a fault) before its real payload keeps every packer point; the clean
/// dump is still reported (`EMU-UNPACKED-CLEAN`, Info) and says that it changed nothing.
#[test]
fn incomplete_emulation_does_not_cap_the_packer_indicators() {
    let upx = upx_named_pe();
    let static_only = scan(
        &Engine::new(
            EngineConfig::default(),
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap(),
        "u.exe",
        &upx,
    );
    assert!(packer_points(&static_only) > 35);
    let responders: [(fake_emu::Respond, &str); 3] = [
        (clean_dump_then_unsupported, "unsupported"),
        (clean_dump_then_out_of_instructions, "budget"),
        (clean_dump_then_fault, "fault"),
    ];
    for (respond, what) in responders {
        let (worker, count) = fake_worker(respond);
        let r = scan(&engine(worker, 4), "u.exe", &upx);
        assert_eq!(launched(&count), 1, "{what}");
        assert!(!r.status.is_complete(), "{what}: {:?}", r.status);
        assert_eq!(
            packer_points(&r),
            packer_points(&static_only),
            "{what}: {:?}",
            r.signals
        );
        assert_eq!((r.verdict, r.score), (Verdict::Clean, 35), "{what}");
        assert!(
            r.signals.iter().all(|s| !s.reason.contains("counted")),
            "{what}: {:?}",
            r.signals
        );
        let info = r
            .signals
            .iter()
            .find(|s| s.id == EMU_UNPACKED_CLEAN_ID)
            .unwrap_or_else(|| panic!("{what}: {:?}", r.signals));
        assert_eq!((info.direction, info.score), (Direction::Info, 0), "{what}");
        assert!(
            info.reason.contains("the emulation did not complete"),
            "{what}: {}",
            info.reason
        );
        assert_eq!(r.children.len(), 1, "{what}");
        assert_eq!(r.children[0].verdict, Verdict::Clean, "{what}");
    }
}

/// Where the fake worker says the unpacked program starts (the image's first section).
const UNPACKED_AT: u64 = 0x1_4000_1000;
/// Where the fake packer stub patches and runs one byte of itself (as the UPX stub does).
const STUB_PATCH_AT: u64 = 0x1_4003_c604;

/// A harmless "unpacked program" of `len` bytes.
fn unpacked_program(len: usize) -> Vec<u8> {
    b"the unpacked program: nothing to see here\n"
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

/// The facts of a run like the real UPX one (Windows CI run 66): the stub patches one byte of
/// itself and runs it, unpacks a program of `len` bytes over the image and jumps into it; the
/// unpacked program then calls `RtlFlsGetValue2`, which the emulator does not implement, from
/// `caller` (the address of the calling instruction), and the emulator stops there.
fn unpacks_then_calls_an_unimplemented_api(len: usize, caller: u64) -> Facts {
    Facts {
        events: vec![
            Event::WriteExecute {
                address: STUB_PATCH_AT,
                size: 1,
            },
            Event::SelfModification {
                address: STUB_PATCH_AT,
                size: 1,
            },
            Event::WriteExecute {
                address: UNPACKED_AT + 0x400,
                size: len as u64,
            },
            Event::Unsupported {
                what: av_emu_proto::Unsupported::Api,
                address: caller,
                name: "RtlFlsGetValue2".to_owned(),
            },
        ],
        dumps: vec![
            (STUB_PATCH_AT, vec![0xfc]),
            (UNPACKED_AT, unpacked_program(len)),
        ],
        trace: Vec::new(),
        status: Some(av_scan::emu::EmuStatus::Unsupported),
    }
}

/// The UPX-like run: the unpacked program is larger than the packed file and makes the call.
fn handover(sample: &[u8]) -> Facts {
    unpacks_then_calls_an_unimplemented_api(sample.len() + 0x1000, UNPACKED_AT + 0x800)
}

/// The E-2 decoy: a tiny harmless stub is written and run, and it calls the unimplemented API
/// itself — before anything of the size of the file was unpacked.
fn tiny_stub_calls_an_unimplemented_api(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    facts.events.push(Event::Unsupported {
        what: av_emu_proto::Unsupported::Api,
        address: DUMP_AT + 8,
        name: "RtlFlsGetValue2".to_owned(),
    });
    facts.status = Some(av_scan::emu::EmuStatus::Unsupported);
    facts
}

/// Audit H-1: the E-2 decoy padded up to the size of the file. A harmless stub half as large
/// as the file is written, `padding` fills the region to the size the UPX-like run has, the
/// stub runs and calls the unimplemented API from inside the region.
fn padded_stub(sample: &[u8], padding: fn(usize) -> Vec<u8>) -> Facts {
    let len = sample.len() + 0x1000;
    let stub = sample.len() / 2;
    let mut facts = unpacks_then_calls_an_unimplemented_api(len, UNPACKED_AT + 0x80);
    let mut region = unpacked_program(stub);
    region.extend(padding(len - stub));
    assert_eq!(region.len(), len);
    facts.dumps[1].1 = region;
    facts
}

/// The stub padded with zeros.
fn stub_padded_with_zeros(sample: &[u8]) -> Facts {
    padded_stub(sample, |len| vec![0; len])
}

/// The stub padded with data that is still packed (noise, as an encrypted payload looks).
fn stub_padded_with_packed_data(sample: &[u8]) -> Facts {
    padded_stub(sample, |len| {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        std::iter::repeat_with(|| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .take(len)
        .collect()
    })
}

/// A full-size clean region is written and run, but the unimplemented API is called from the
/// packer's own code in the file (outside every dump): the unpacked program did not take over.
/// This is also what a forged return address looks like since D-254 (audit M-1): the packer's
/// `push <address in the dump>; jmp [API]` is reported at the `jmp`, in the packer's code.
fn the_packer_itself_calls_an_unimplemented_api(sample: &[u8]) -> Facts {
    unpacks_then_calls_an_unimplemented_api(sample.len() + 0x1000, STUB_PATCH_AT + 0x40)
}

/// A full-size clean region, then the instruction budget inside it.
fn handover_then_out_of_instructions(sample: &[u8]) -> Facts {
    let mut facts = handover(sample);
    facts.events.pop();
    facts
        .events
        .push(Event::BudgetExhausted(EmuBudget::Instructions));
    facts.status = Some(av_scan::emu::EmuStatus::BudgetExhausted);
    facts
}

/// A full-size clean region, then a fault inside it.
fn handover_then_fault(sample: &[u8]) -> Facts {
    let mut facts = handover(sample);
    facts.events.pop();
    facts.events.push(Event::Exception {
        address: UNPACKED_AT + 0x800,
        code: 0xC000_0005,
    });
    facts.status = Some(av_scan::emu::EmuStatus::Faulted);
    facts
}

/// The unimplemented API is called from the unpacked region, but that region is twice as long
/// as its dump: part of what was unpacked and run was never scanned.
fn handover_with_a_cut_dump(sample: &[u8]) -> Facts {
    let len = sample.len() + 0x1000;
    let mut facts = unpacks_then_calls_an_unimplemented_api(len, UNPACKED_AT + 0x800);
    for event in &mut facts.events {
        if let Event::WriteExecute { address, size } = event
            && *address != STUB_PATCH_AT
        {
            *size = 2 * len as u64;
        }
    }
    facts
}

/// D-253 (amends D-246 (b), Windows CI run 66): an emulation that stopped only because the
/// program it unpacked called an API the emulator does not implement has shown the unpacking.
/// The run of a UPX-packed program looks like this — the stub unpacks a clean program larger
/// than the packed file, jumps into it, and the program's start-up code calls
/// `RtlFlsGetValue2` — and its packer indicators are capped although the object stays
/// `Partial` with the reason.
#[test]
fn a_run_that_hands_over_to_the_unpacked_program_caps_the_packer_indicators() {
    let upx = upx_named_pe();
    let static_only = scan(
        &Engine::new(
            EngineConfig::default(),
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap(),
        "u.exe",
        &upx,
    );
    assert_eq!(
        (static_only.verdict, static_only.score),
        (Verdict::Clean, 35)
    );

    let (worker, count) = fake_worker(handover);
    let r = scan(&engine(worker, 4), "u.exe", &upx);
    assert_eq!(launched(&count), 1);
    assert_eq!(
        r.status,
        ScanStatus::partial("emulation hit an unsupported API: RtlFlsGetValue2")
    );
    assert_eq!(
        packer_points(&r),
        i32::from(UNPACKED_CLEAN_PACKER_CAP),
        "{:?}",
        r.signals
    );
    assert_eq!(
        (r.verdict, r.score),
        (Verdict::Clean, i32::from(UNPACKED_CLEAN_PACKER_CAP))
    );
    let info = r
        .signals
        .iter()
        .find(|s| s.id == EMU_UNPACKED_CLEAN_ID)
        .unwrap_or_else(|| panic!("{:?}", r.signals));
    assert_eq!((info.direction, info.score), (Direction::Info, 0));
    assert!(
        info.reason
            .contains("called by the unpacked program itself")
            && info.reason.contains("count at most 10 points together"),
        "{}",
        info.reason
    );
    assert!(ids(&r).contains(&EMU_WX_EXEC_ID));
    assert_eq!(r.children.len(), 2);
    assert_eq!(r.children[1].name, format!("<emu-dump:0x{UNPACKED_AT:X}>"));
    assert_eq!(r.children[1].size, (upx.len() + 0x1000) as u64);
    for child in &r.children {
        assert_eq!(child.verdict, Verdict::Clean, "{}", child.name);
        assert!(child.status.is_complete(), "{}", child.name);
    }
}

/// D-253 and D-254, the other side: a run that stops at an unimplemented API lowers nothing
/// unless the unpacked program itself made the call. The decoy of E-2 — a tiny harmless stub
/// that calls the API before the real payload is unpacked —, the same stub padded up to the
/// size of the file with zeros or with data that is still packed (audit H-1: the region is as
/// large as the UPX-like one, but it holds no program of that size), a call from the packer's
/// own code, a budget or a fault after a full-size region, and a call from a part of the
/// region that was never dumped all keep every packer point.
#[test]
fn a_stop_that_is_not_a_handover_does_not_cap_the_packer_indicators() {
    let upx = upx_named_pe();
    let static_only = scan(
        &Engine::new(
            EngineConfig::default(),
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap(),
        "u.exe",
        &upx,
    );
    assert!(packer_points(&static_only) > 35);
    let responders: [(fake_emu::Respond, &str, usize); 7] = [
        (tiny_stub_calls_an_unimplemented_api, "tiny stub", 1),
        (stub_padded_with_zeros, "stub padded with zeros", 2),
        (
            stub_padded_with_packed_data,
            "stub padded with packed data",
            2,
        ),
        (
            the_packer_itself_calls_an_unimplemented_api,
            "call from the packer",
            2,
        ),
        (handover_then_out_of_instructions, "budget", 2),
        (handover_then_fault, "fault", 2),
        (handover_with_a_cut_dump, "cut dump", 2),
    ];
    for (respond, what, dumps) in responders {
        let (worker, count) = fake_worker(respond);
        let r = scan(&engine(worker, 4), "u.exe", &upx);
        assert_eq!(launched(&count), 1, "{what}");
        assert!(!r.status.is_complete(), "{what}: {:?}", r.status);
        assert_eq!(
            packer_points(&r),
            packer_points(&static_only),
            "{what}: {:?}",
            r.signals
        );
        assert_eq!((r.verdict, r.score), (Verdict::Clean, 35), "{what}");
        assert!(
            r.signals.iter().all(|s| !s.reason.contains("counted")),
            "{what}: {:?}",
            r.signals
        );
        let info = r
            .signals
            .iter()
            .find(|s| s.id == EMU_UNPACKED_CLEAN_ID)
            .unwrap_or_else(|| panic!("{what}: {:?}", r.signals));
        assert!(
            info.reason.contains("the emulation did not complete"),
            "{what}: {}",
            info.reason
        );
        assert_eq!(r.children.len(), dumps, "{what}");
        for child in &r.children {
            assert_eq!(child.verdict, Verdict::Clean, "{what}: {}", child.name);
        }
    }
}

/// A clean dump whose region is one byte longer than the dump; the sample then exits.
fn exits_after_a_region_with_a_short_dump(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    for event in &mut facts.events {
        if let Event::WriteExecute { size, .. } = event {
            *size += 1;
        }
    }
    facts
}

/// A region was written and run, the sample exits, and nothing of the region was dumped.
fn exits_after_a_region_without_a_dump(_sample: &[u8]) -> Facts {
    let mut facts = clean_dump(&[]);
    facts.events.push(Event::WriteExecute {
        address: UNPACKED_AT,
        size: 0x2000,
    });
    facts
}

/// Audit H-2 (D-254): a run that ended by itself caps the packer indicators only when every
/// region it wrote and ran was dumped whole. A sample that makes the tail of its payload
/// unreadable for the dump (execute-only or unmapped pages) and exits kept a clean prefix as
/// its only dump and earned the cap; now the object is `Partial` with the reason and keeps
/// every packer point.
#[test]
fn a_dump_shorter_than_the_region_that_ran_does_not_cap_the_packer_indicators() {
    let upx = upx_named_pe();
    let responders: [(fake_emu::Respond, &str, String); 2] = [
        (
            exits_after_a_region_with_a_short_dump,
            "short dump",
            format!("emulation dump shorter than the region that ran at 0x{DUMP_AT:X}"),
        ),
        (
            exits_after_a_region_without_a_dump,
            "missing dump",
            format!("emulation dump shorter than the region that ran at 0x{UNPACKED_AT:X}"),
        ),
    ];
    for (respond, what, reason) in responders {
        let (worker, count) = fake_worker(respond);
        let r = scan(&engine(worker, 4), "u.exe", &upx);
        assert_eq!(launched(&count), 1, "{what}");
        assert_eq!(r.status, ScanStatus::partial(reason), "{what}");
        assert_eq!((r.verdict, r.score), (Verdict::Clean, 35), "{what}");
        assert!(
            r.signals.iter().all(|s| !s.reason.contains("counted")),
            "{what}: {:?}",
            r.signals
        );
        let info = r
            .signals
            .iter()
            .find(|s| s.id == EMU_UNPACKED_CLEAN_ID)
            .unwrap_or_else(|| panic!("{what}: {:?}", r.signals));
        assert!(
            info.reason.contains("the emulation did not complete"),
            "{what}: {}",
            info.reason
        );
        assert_eq!(r.children.len(), 1, "{what}");
        assert_eq!(r.children[0].verdict, Verdict::Clean, "{what}");
    }
}

/// Second reading R-1 (D-251): an export table over the parsing bound (70,000 name pointers
/// sharing one 1,000-byte name) is left out of the parse and nothing else: the file keeps its
/// packer indicators, its entry point is emulated and the unpacked EICAR convicts it. Before,
/// the whole PE analysis failed (`PE-MALFORMED`, no packing indication, no emulation).
#[test]
fn oversized_export_table_does_not_turn_off_packer_signals_or_emulation() {
    let pe = upx_named(tk::emu::host_with_shared_export_name(70_000, 1000));
    let plain = upx_named(tk::emu::host_with_shared_export_name(1, 1000));
    let static_only = Engine::new(
        EngineConfig::default(),
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap();
    let expected = scan(&static_only, "p.exe", &plain);
    assert!(expected.status.is_complete(), "{:?}", expected.status);
    assert!(ids(&expected).contains(&pe::PACKER_SECTION_ID));

    let (worker, count) = fake_worker_to(decrypts_from_the_entry_point_only);
    let r = scan(&engine(worker, 4), "p.exe", &pe);
    assert_eq!(launched(&count), 1);
    assert!(!ids(&r).contains(&pe::MALFORMED_ID), "{:?}", r.signals);
    assert_eq!(packer_points(&r), packer_points(&expected));
    for id in ids(&expected) {
        assert!(ids(&r).contains(&id), "{id}: {:?}", r.signals);
    }
    assert!(ids(&r).contains(&EMU_WX_EXEC_ID), "{:?}", r.signals);
    assert_eq!(
        found_eicar(&r),
        [format!("p.exe / <emu-dump:0x{DUMP_AT:X}>")]
    );
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(
        r.status,
        ScanStatus::partial(
            "PE analysis: export table not parsed: the export table names more than 16777216 \
             bytes of names"
        )
    );
}

/// A clean dump from the entry point only (`start_rva` absent).
fn clean_dump_from_the_entry_point_only(request: &Request, _sample: &[u8]) -> Facts {
    if request.start_rva.is_none() {
        clean_dump(&[])
    } else {
        Facts::default()
    }
}

/// Second reading R-4 (D-246 (b)): a candidate search that was cut (more candidates than the
/// finder keeps) means that not every run that was due ran, so clean dumps lower nothing —
/// exactly as when a run was cut. The same host with a complete search is the control.
#[test]
fn a_cut_candidate_search_does_not_cap_the_packer_indicators() {
    let static_engine = Engine::new(
        EngineConfig::default(),
        RuleSet::builtin().unwrap(),
        HashDb::new(),
    )
    .unwrap();
    let complete = host_with_decoy_calls(2);
    let static_only = scan(&static_engine, "host.exe", &complete);
    assert!(packer_points(&static_only) > i32::from(UNPACKED_CLEAN_PACKER_CAP));
    let (worker, count) = fake_worker_to(clean_dump_from_the_entry_point_only);
    let r = scan(&engine(worker, 8), "host.exe", &complete);
    assert_eq!(launched(&count), 4);
    assert!(r.status.is_complete(), "{:?}", r.status);
    assert_eq!(packer_points(&r), i32::from(UNPACKED_CLEAN_PACKER_CAP));

    let cut = host_with_decoy_calls(6);
    let static_only = scan(&static_engine, "host.exe", &cut);
    assert!(packer_points(&static_only) > i32::from(UNPACKED_CLEAN_PACKER_CAP));
    let (worker, count) = fake_worker_to(clean_dump_from_the_entry_point_only);
    let r = scan(&engine(worker, 8), "host.exe", &cut);
    assert_eq!(launched(&count), 5);
    assert!(
        reasons(&r).contains("further candidate(s) beyond the limit"),
        "{}",
        reasons(&r)
    );
    assert_eq!(
        packer_points(&r),
        packer_points(&static_only),
        "{:?}",
        r.signals
    );
    assert!(r.signals.iter().all(|s| !s.reason.contains("counted")));
    let info = r
        .signals
        .iter()
        .find(|s| s.id == EMU_UNPACKED_CLEAN_ID)
        .unwrap_or_else(|| panic!("{:?}", r.signals));
    assert_eq!((info.direction, info.score), (Direction::Info, 0));
    assert!(
        info.reason.contains("the emulation did not complete"),
        "{}",
        info.reason
    );
}

/// A clean dump whose address is the request's instruction budget.
fn dump_at_the_instruction_budget(request: &Request, _sample: &[u8]) -> Facts {
    let mut facts = Facts::unpacked(request.limits.max_instructions, b"harmless bytes");
    facts.events.clear();
    facts
}

/// Second reading R-5: a candidate that is the entry point stands in for the entry-point run a
/// packing indication owes, so it gets that run's limits ([`EmulationConfig::limits`]) and not
/// the tight infector limits; a branch candidate keeps the infector limits, and the owed
/// entry-point run after it the full ones.
#[test]
fn an_entry_point_candidate_of_a_packed_file_gets_the_entry_point_limits() {
    let config = EmulationConfig::default();
    let full = config.limits.max_instructions;
    let tight = config.infector_limits.max_instructions;
    assert!(tight < full);
    let dump_names =
        |r: &ObjectReport| -> Vec<String> { r.children.iter().map(|c| c.name.clone()).collect() };

    let host = tk::emu::infected_host(Bits::Pe64, Infection::EntryPoint);
    let (worker, count) = fake_worker_to(dump_at_the_instruction_budget);
    let r = scan(&engine(worker, 4), "host.exe", &host);
    assert!(ids(&r).contains(&pe::WX_SECTION_ID), "{:?}", r.signals);
    assert_eq!(launched(&count), 1);
    assert_eq!(dump_names(&r), [format!("<emu-dump:0x{full:X}>")]);

    let host = tk::emu::infected_host(Bits::Pe64, Infection::Epo);
    let (worker, count) = fake_worker_to(dump_at_the_instruction_budget);
    let r = scan(&engine(worker, 4), "host.exe", &host);
    assert_eq!(launched(&count), 2);
    assert_eq!(
        dump_names(&r),
        [
            format!("<emu-dump:0x{tight:X}>"),
            format!("<emu-dump:0x{full:X}>")
        ]
    );
}

/// Audit M-1 (D-247): a dump is charged to the per-file budget like an archive member (one
/// entry and its bytes). A dump that does not fit is not scanned; the object is `Partial` with
/// the limit, nothing is lowered and nothing is raised (D-112).
#[test]
fn dumps_are_charged_to_the_scan_budget() {
    let upx = upx_named_pe();
    let (worker, _) = fake_worker(clean_dump);
    let base = EngineConfig {
        limits: ScanLimits {
            max_total_unpacked: 8,
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
    };
    let r = scan(&engine_with(worker, 4, base), "u.exe", &upx);
    assert!(r.children.is_empty(), "{:#?}", r.children);
    assert!(!ids(&r).contains(&EMU_UNPACKED_CLEAN_ID));
    assert!(r.signals.iter().all(|s| !s.reason.contains("counted")));
    assert_eq!((r.verdict, r.score), (Verdict::Clean, 35));
    let why = reasons(&r);
    assert!(
        why.contains(&format!(
            "emulation dumps from <emu-dump:0x{DUMP_AT:X}> on not scanned"
        )),
        "{why}"
    );
    // With room for it the same dump is scanned and counted.
    let (worker, _) = fake_worker(clean_dump);
    let r = scan(&engine(worker, 4), "u.exe", &upx);
    assert_eq!(r.children.len(), 1);
    assert!(r.status.is_complete());
    assert!(ids(&r).contains(&EMU_UNPACKED_CLEAN_ID));
}

/// Candidates run in the order found until one self-decrypts: the entry point first, then the
/// EPO target; the first self-decrypting run ends the search.
#[test]
fn candidates_run_in_order_until_one_self_decrypts() {
    // Entry point in the last section (0x3040) and the host call redirected to 0x3080.
    let mut host = tk::emu::infected_host(Bits::Pe64, Infection::EntryPoint);
    let call = 0x400 + 4;
    assert_eq!(host[call], 0xe8);
    let rel = 0x3080_i32 - (0x1004 + 5);
    host[call + 1..call + 5].copy_from_slice(&rel.to_le_bytes());
    fn from_0x3080(request: &Request, _sample: &[u8]) -> Facts {
        if request.start_rva == Some(0x3080) {
            Facts::unpacked(BODY_AT, &tk::eicar())
        } else {
            Facts::default()
        }
    }
    let (worker, count) = fake_worker_to(from_0x3080);
    let r = scan(&engine(worker, 4), "host.exe", &host);
    assert_eq!(launched(&count), 2);
    assert_eq!(r.stats.as_ref().unwrap().emulations, 2);
    let virus: Vec<_> = r
        .signals
        .iter()
        .filter(|s| s.id == VIRUS_SELF_DECRYPT_ID)
        .collect();
    assert_eq!(virus.len(), 1);
    assert!(
        virus[0].reason.contains("call rel32 at 0x1004"),
        "{}",
        virus[0].reason
    );
    assert_eq!(r.verdict, Verdict::Malicious);
    // The entry point self-decrypts: the EPO candidate is not emulated any more.
    let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
    let r = scan(&engine(worker, 4), "host.exe", &host);
    assert_eq!(launched(&count), 1);
    assert!(ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
    // With a cap of 1 the second candidate is `Partial` with the reason.
    let (worker, count) = fake_worker_to(from_0x3080);
    let r = scan(&engine(worker, 1), "host.exe", &host);
    assert_eq!(launched(&count), 1);
    assert_eq!(
        r.status,
        ScanStatus::partial(
            "infector candidate 0x3080: emulation not run: limit of 1 emulations per scan reached"
        )
    );
    assert!(!ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
}

/// Infector candidates count against the per-file cap like every emulation.
#[test]
fn infector_runs_count_against_the_per_scan_cap() {
    let members: Vec<(String, Vec<u8>)> = (0..5_u8)
        .map(|i| {
            let mut host = tk::emu::infected_host(Bits::Pe64, Infection::Epo);
            // Distinct members: a byte of the host's int3 padding.
            host[0x400 + 0x100] = 0xc3 ^ i;
            (format!("m{i}.exe"), host)
        })
        .collect();
    let refs: Vec<(&str, &[u8])> = members
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
    let r = scan(&engine(worker, 4), "five.zip", &tk::zip(&refs));
    assert_eq!(launched(&count), 4);
    let capped: Vec<&ObjectReport> = r
        .children
        .iter()
        .filter(|c| {
            c.status.reasons().iter().any(|why| {
                why == "infector candidate 0x3040: emulation not run: limit of 4 emulations per \
                        scan reached"
            })
        })
        .collect();
    assert_eq!(capped.len(), 1, "{:#?}", r.children);
    assert!(!ids(capped[0]).contains(&VIRUS_SELF_DECRYPT_ID));
    let detected = r
        .children
        .iter()
        .filter(|c| ids(c).contains(&VIRUS_SELF_DECRYPT_ID))
        .count();
    assert_eq!(detected, 4);
}

/// Negative (WP E refresh): a packed file takes the WP C entry-point path (no start address)
/// and never gets `VIRUS-SELF-DECRYPT`, even when it writes and executes.
#[test]
fn packed_files_are_not_infector_candidates() {
    let (worker, count) = fake_worker_to(decrypts_from_the_entry_point_only);
    let r = scan(&engine(worker, 4), "x.exe", &packed_pe(0));
    assert_eq!(launched(&count), 1);
    assert!(ids(&r).contains(&EMU_WX_EXEC_ID), "{:?}", r.signals);
    assert!(!ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
    assert_eq!(r.verdict, Verdict::Malicious);
    // A UPX-named last section makes even the infected host's shape a packer's: the packer path.
    let mut host = tk::emu::infected_host(Bits::Pe64, Infection::Epo);
    let last_header = 0x80 + 4 + 20 + 240 + 2 * 40;
    host[last_header..last_header + 8].copy_from_slice(b"UPX1\0\0\0\0");
    let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
    let r = scan(&engine(worker, 4), "x.exe", &host);
    assert_eq!(launched(&count), 1);
    assert!(!has_emu_signal(&r), "{:?}", r.signals);
    assert!(r.children.is_empty());
}

/// Negative (WP E refresh): plain hosts whose last section is `.rsrc` or `.reloc` and that
/// nothing branches into are neither candidates nor packed: nothing is emulated.
#[test]
fn plain_hosts_with_a_data_tail_are_not_emulated() {
    for bits in [Bits::Pe64, Bits::Pe32] {
        for tail in [HostTail::Resources, HostTail::Relocations] {
            let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
            let r = scan(
                &engine(worker, 4),
                "plain.exe",
                &tk::emu::host_pe(bits, tail),
            );
            assert_eq!(launched(&count), 0, "{bits:?} {tail:?}");
            assert!(!has_emu_signal(&r), "{bits:?} {tail:?}: {:?}", r.signals);
            assert_eq!(
                (r.verdict, r.score),
                (Verdict::Clean, 0),
                "{bits:?} {tail:?}"
            );
            assert!(r.status.is_complete(), "{:?}", r.status);
        }
    }
}

/// Negative (WP E refresh): a `Known` infected-looking file (clean-hash list) is not emulated.
#[test]
fn known_files_are_not_infector_candidates() {
    let host = tk::emu::infected_host(Bits::Pe64, Infection::Epo);
    let mut clean = HashDb::new();
    clean.insert(sha256(&host), "known");
    let (worker, count) = fake_worker_to(decrypts_from_the_decoder);
    let r = scan(
        &engine(worker, 4).with_clean_hashdb(clean),
        "host.exe",
        &host,
    );
    assert_eq!(launched(&count), 0);
    assert!(!has_emu_signal(&r));
    assert!(!ids(&r).contains(&VIRUS_SELF_DECRYPT_ID));
    assert!(r.status.is_complete(), "{:?}", r.status);
}

// ---------------------------------------------------------------------------------------------
// The real worker program
// ---------------------------------------------------------------------------------------------

/// Limits for the real worker in tests: debug builds of the emulator are much slower than the
/// release defaults assume, so the wall clock and memory are generous here (as in WP B's
/// `tests/binary.rs`); the default limits run in the release System32 calibration.
#[cfg(windows)]
fn real_engine() -> Engine {
    real_engine_with(EngineConfig::default())
}

/// [`real_engine`] over `base` (e.g. with the ML models on).
#[cfg(windows)]
fn real_engine_with(base: EngineConfig) -> Engine {
    let mut emulation = EmulationConfig::default();
    emulation.limits.max_wall_ms = 60_000;
    emulation.limits.max_memory = 1 << 30;
    emulation.infector_limits.max_wall_ms = 60_000;
    emulation.infector_limits.max_memory = 1 << 30;
    let config = EngineConfig {
        emu_worker: EmuWorker::Program(tk::emu::emu_worker_program()),
        emulation: Some(emulation),
        limits: ScanLimits {
            max_duration: std::time::Duration::from_secs(300),
            ..ScanLimits::default()
        },
        ..base
    };
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

/// WP C acceptance (Windows, the real worker with the host's DLLs): the testkit PE with the
/// write → execute EICAR stub is Malicious with the detection at `x.exe / <emu-dump:0x…>`.
#[cfg(windows)]
#[test]
fn real_worker_detects_eicar_in_the_dump() {
    let e = real_engine();
    for bits in [Bits::Pe64, Bits::Pe32] {
        let r = scan(&e, "x.exe", &tk::emu::write_execute_pe(bits));
        assert_eq!(r.verdict, Verdict::Malicious, "{bits:?}: {r:#?}");
        assert!(
            ids(&r).contains(&EMU_WX_EXEC_ID),
            "{bits:?}: {:?}",
            r.signals
        );
        let mut found = Vec::new();
        r.walk(&mut |path, n| {
            if n.signals.iter().any(|s| s.id == "EICAR_TEST_FILE") {
                found.push(path.join(" / "));
            }
        });
        assert_eq!(found.len(), 1, "{bits:?}: {found:?}");
        assert!(
            found[0].starts_with("x.exe / <emu-dump:0x") && found[0].ends_with('>'),
            "{bits:?}: {found:?}"
        );
    }
}

/// WP E acceptance (Windows, the real worker with the host's DLLs): every infected host (entry
/// point in the last section, EPO; PE32+ and PE32) is emulated from its decoder, decrypts the
/// EICAR string into its own section and runs it: `VIRUS-SELF-DECRYPT` and the detection at
/// `host.exe / <emu-dump:0x…>` make it Malicious.
#[cfg(windows)]
#[test]
fn real_worker_detects_infected_hosts() {
    let e = real_engine();
    for (what, host) in hosts() {
        let r = scan(&e, "host.exe", &host);
        assert_eq!(r.verdict, Verdict::Malicious, "{what}: {r:#?}");
        assert!(
            ids(&r).contains(&VIRUS_SELF_DECRYPT_ID),
            "{what}: {:?}",
            r.signals
        );
        let found = found_eicar(&r);
        assert_eq!(found.len(), 1, "{what}: {found:?}");
        assert!(
            found[0].starts_with("host.exe / <emu-dump:0x") && found[0].ends_with('>'),
            "{what}: {found:?}"
        );
    }
}

/// Off Windows the real worker program cannot emulate PE images: the packed PE and the infected
/// hosts are `Partial` with the platform reason (no worker is started), documented in
/// docs/TESTING.md.
#[cfg(not(windows))]
#[test]
fn real_worker_program_off_windows_is_partial_with_the_platform_reason() {
    let e = engine(EmuWorker::Program(tk::emu::emu_worker_program()), 4);
    let r = scan(&e, "x.exe", &tk::emu::write_execute_pe(Bits::Pe64));
    assert_eq!(r.status, ScanStatus::partial(EMULATION_PLATFORM_REASON));
    assert!(!has_emu_signal(&r));
    assert_eq!(r.stats.as_ref().unwrap().emulations, 0);
    assert_eq!(r.verdict, Verdict::Clean);
    for (what, host) in hosts() {
        let r = scan(&e, "host.exe", &host);
        assert_eq!(
            r.status,
            ScanStatus::partial(EMULATION_PLATFORM_REASON),
            "{what}"
        );
        assert!(!has_emu_signal(&r), "{what}");
        assert_eq!(r.stats.as_ref().unwrap().emulations, 0, "{what}");
    }
}

/// WP C acceptance, UPX case: an own test program (`examples/upx_target.rs`, built from repo
/// source) is packed with the official `upx` at test time (never committed; `AV_UPX` names the
/// tool, otherwise `upx` from `PATH`), emulated by the real worker, and its unpacked image
/// scans clean: `EMU-UNPACKED-CLEAN`, and no Suspicious from the packer heuristics alone.
/// The scan is repeated with the bundled ML models on, as `av-cli` runs it, and must be Clean
/// there too: since D-246 a packed program whose emulation does not end by itself keeps its
/// packer points (35), and an `ML-MALWARE-MEDIUM` vote (15) on top would make it Suspicious
/// (T-301). The real run does not end by itself (Windows CI run 66: the unpacked program's
/// start-up code calls `RtlFlsGetValue2`, which the emulator does not implement); it counts as
/// unpacked because it handed over to the unpacked program (D-253). The test prints whether
/// the emulation ended by itself, whether the packer indicators were capped and the ML result.
/// Blocking Windows CI step (pinned, checksum-verified upx); PE emulation is Windows-only.
#[test]
#[ignore = "needs the upx tool"]
fn upx_packed_test_program_unpacks_clean() {
    let upx = std::env::var_os("AV_UPX").unwrap_or_else(|| "upx".into());
    let exe = std::env::current_exe().unwrap();
    let example = format!("examples/upx_target{}", std::env::consts::EXE_SUFFIX);
    let program = av_testkit::find_built(&exe, &example).unwrap_or_else(|tried| {
        panic!(
            "{example} is missing (looked for {tried:?}): build it with \
             `cargo build -p av-scan --example upx_target` (same profile)"
        )
    });
    let dir = tempfile::tempdir().unwrap();
    let packed = dir.path().join("packed.exe");
    let status = std::process::Command::new(&upx)
        .arg("-9")
        .arg("-q")
        .arg("-o")
        .arg(&packed)
        .arg(&program)
        .status()
        .expect("upx could not be started");
    assert!(status.success(), "upx failed: {status}");
    let data = std::fs::read(&packed).unwrap();
    assert_ne!(data, std::fs::read(&program).unwrap());

    #[cfg(windows)]
    let e = real_engine();
    #[cfg(not(windows))]
    let e = engine(EmuWorker::Program(tk::emu::emu_worker_program()), 4);
    let r = scan(&e, "packed.exe", &data);
    println!("{}", serde_json::to_string_pretty(&r).unwrap());
    assert!(ids(&r).contains(&pe::PACKER_SECTION_ID), "{:?}", r.signals);
    #[cfg(not(windows))]
    panic!(
        "PE emulation is Windows-only ({}); this test runs on the Windows CI runner",
        EMULATION_PLATFORM_REASON
    );
    #[cfg(windows)]
    {
        let with_ml = real_engine_with(EngineConfig {
            ml: Some(av_scan::ml::MlModels::bundled().unwrap()),
            ..EngineConfig::default()
        });
        let m = scan(&with_ml, "packed.exe", &data);
        println!("{}", serde_json::to_string_pretty(&m).unwrap());
        for (what, r) in [("without ML", &r), ("with ML", &m)] {
            let unpacked_clean = r.signals.iter().find(|s| s.id == EMU_UNPACKED_CLEAN_ID);
            println!(
                "UPX acceptance {what}: emulation ended by itself (exited): {}; packer \
                 indicators capped: {}; status: {:?}; ML: {:?}; score {} ({:?})",
                r.status.is_complete(),
                unpacked_clean.is_some_and(|s| !s.reason.contains("did not complete")),
                r.status,
                r.ml,
                r.score,
                r.verdict
            );
            assert!(ids(r).contains(&EMU_WX_EXEC_ID), "{what}: {:?}", r.signals);
            assert!(
                ids(r).contains(&EMU_UNPACKED_CLEAN_ID),
                "{what}: {:?}",
                r.signals
            );
            assert!(
                r.children
                    .iter()
                    .any(|c| c.name.starts_with("<emu-dump:0x")),
                "{what}"
            );
            assert_eq!(r.verdict, Verdict::Clean, "{what}: {:?}", r.reasons);
        }
        assert!(m.ml.is_some(), "the ML stage ran: {:?}", m.status);
    }
}

/// Phase 7 WP D (D-130): an emulation dump that is a PE is scored by the static ML stage like
/// any other whole PE object (the packed parent too).
#[test]
fn pe_dump_is_scored_by_the_ml_stage() {
    fn pe_dump(_sample: &[u8]) -> Facts {
        Facts::unpacked(DUMP_AT, &tk::pe(b"unpacked"))
    }
    let (worker, count) = fake_worker(pe_dump);
    let base = EngineConfig {
        ml: Some(av_scan::ml::MlModels::bundled().unwrap()),
        ..EngineConfig::default()
    };
    let e = engine_with(worker, 4, base);
    let r = scan(&e, "x.exe", &packed_pe(0));
    assert_eq!(launched(&count), 1);
    assert!(r.ml.is_some(), "{:?}", r.status);
    let name = format!("<emu-dump:0x{DUMP_AT:X}>");
    let dump = r.children.iter().find(|c| c.name == name);
    let dump = dump.expect("the dump child");
    assert_eq!(dump.file_type, av_scan::filetype::FileType::Pe);
    let ml = dump.ml.expect("the PE dump has an ML result");
    assert!(ml.main_margin.is_finite() && ml.monotone_margin.is_finite());
    assert!(dump.status.is_complete(), "{:?}", dump.status);
}
