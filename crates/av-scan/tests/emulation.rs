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
use av_emu_proto::{Budget as EmuBudget, Event};
use av_scan::archive::WorkerConnection;
use av_scan::emu::{
    EMU_UNPACKED_CLEAN_ID, EMU_WX_EXEC_ID, EmuWorker, EmuWorkerLauncher, UNPACKED_CLEAN_PACKER_CAP,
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
use fake_emu::{Facts, fake_worker, launched};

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
    let mut pe = packed_pe(0);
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
// The real worker program
// ---------------------------------------------------------------------------------------------

/// Limits for the real worker in tests: debug builds of the emulator are much slower than the
/// release defaults assume, so the wall clock and memory are generous here (as in WP B's
/// `tests/binary.rs`); the default limits run in the release System32 calibration.
#[cfg(windows)]
fn real_engine() -> Engine {
    let mut emulation = EmulationConfig::default();
    emulation.limits.max_wall_ms = 60_000;
    emulation.limits.max_memory = 1 << 30;
    let config = EngineConfig {
        emu_worker: EmuWorker::Program(tk::emu::emu_worker_program()),
        emulation: Some(emulation),
        limits: ScanLimits {
            max_duration: std::time::Duration::from_secs(300),
            ..ScanLimits::default()
        },
        ..EngineConfig::default()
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

/// Off Windows the real worker program cannot emulate PE images: the packed PE is `Partial`
/// with the platform reason (no worker is started), documented in docs/TESTING.md.
#[cfg(not(windows))]
#[test]
fn real_worker_program_off_windows_is_partial_with_the_platform_reason() {
    let e = engine(EmuWorker::Program(tk::emu::emu_worker_program()), 4);
    let r = scan(&e, "x.exe", &tk::emu::write_execute_pe(Bits::Pe64));
    assert_eq!(r.status, ScanStatus::partial(EMULATION_PLATFORM_REASON));
    assert!(!has_emu_signal(&r));
    assert_eq!(r.stats.as_ref().unwrap().emulations, 0);
    assert_eq!(r.verdict, Verdict::Clean);
}

/// WP C acceptance, UPX case: an own test program (`examples/upx_target.rs`, built from repo
/// source) is packed with the official `upx` at test time (never committed; `AV_UPX` names the
/// tool, otherwise `upx` from `PATH`), emulated by the real worker, and its unpacked image
/// scans clean: `EMU-UNPACKED-CLEAN`, and no Suspicious from the packer heuristics alone.
/// Blocking Windows CI step (pinned, checksum-verified upx); PE emulation is Windows-only.
#[test]
#[ignore = "needs the upx tool"]
fn upx_packed_test_program_unpacks_clean() {
    let upx = std::env::var_os("AV_UPX").unwrap_or_else(|| "upx".into());
    let exe = std::env::current_exe().unwrap();
    let profile = exe.parent().and_then(std::path::Path::parent).unwrap();
    let program = profile
        .join("examples")
        .join(format!("upx_target{}", std::env::consts::EXE_SUFFIX));
    assert!(
        program.is_file(),
        "{} is missing: build it with `cargo build -p av-scan --example upx_target` (same \
         profile)",
        program.display()
    );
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
        assert!(ids(&r).contains(&EMU_WX_EXEC_ID), "{:?}", r.signals);
        assert!(ids(&r).contains(&EMU_UNPACKED_CLEAN_ID), "{:?}", r.signals);
        assert!(
            r.children
                .iter()
                .any(|c| c.name.starts_with("<emu-dump:0x"))
        );
        assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.reasons);
    }
}
