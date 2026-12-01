// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 6.5 work package D: the engine's capability stage (docs/PHASE6_5_PLAN.md, D-114).
//!
//! Fixtures are synthetic: testkit PEs, small own capa rules written here, the vendored
//! capa-rules, and the in-process fake emulator worker of `support/fake_emu.rs` answering with
//! the API trace a test chooses. Nothing is executed on the host.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "support/fake_emu.rs"]
mod fake_emu;

use av_core::{Direction, ScanStatus, SignalSource, Verdict};
use av_scan::capa::{CapaLimits, CapaRules, PeFacts, Scope, pe_facts};
use av_scan::emu::EmuWorker;
use av_scan::engine::{
    AllowSource, EmulationConfig, Engine, EngineConfig, ObjectReport, Origin, SkippedStage, Stage,
};
use av_scan::hashdb::{HashDb, sha256, to_hex};
use av_scan::yara::RuleSet;
use av_testkit as tk;
use av_testkit::authenticode::{Bits, SECTION_OFFSET};
use fake_emu::{Facts, fake_worker, launched};

/// An own test rule over the emulation trace: memory is allocated, made executable and run in
/// a new thread within one span of calls.
const EXECUTE_WRITTEN: &str = "rule:
  meta:
    name: execute written memory in a new thread
    namespace: test/load-code
    authors:
      - openav tests
    scopes:
      static: unsupported
      dynamic: span of calls
    att&ck:
      - Defense Evasion::Reflective Code Loading [T1620]
  features:
    - and:
      - api: kernel32.VirtualAlloc
      - api: VirtualProtect
      - or:
        - api: CreateThread
        - api: CreateRemoteThread
";

/// An own static rule: the image has a `.text` section and the marker string.
const MARKER: &str = "rule:
  meta:
    name: contain the openav test marker
    namespace: test/static
    authors:
      - openav tests
    scopes:
      static: file
      dynamic: file
  features:
    - and:
      - section: .text
      - string: /openav-test-marker-[0-9]+/i
";

fn rules() -> CapaRules {
    CapaRules::from_sources(vec![
        ("execute.yml".into(), EXECUTE_WRITTEN.into()),
        ("marker.yml".into(), MARKER.into()),
    ])
}

fn engine_with(config: EngineConfig) -> Engine {
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn engine(worker: Option<EmuWorker>, capabilities: CapaRules) -> Engine {
    let mut config = EngineConfig {
        capabilities,
        ..EngineConfig::default()
    };
    if let Some(worker) = worker {
        config.emu_worker = worker;
        config.emulation = Some(EmulationConfig::default());
    }
    engine_with(config)
}

fn scan(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn capa_ids(r: &ObjectReport) -> Vec<&str> {
    r.signals
        .iter()
        .filter(|s| s.id.starts_with("CAPA-"))
        .map(|s| s.id.as_str())
        .collect()
}

/// The testkit write → execute PE (W+X section: a packing indication), distinct per `tag`.
fn stub_pe(tag: u8) -> Vec<u8> {
    let mut pe = tk::emu::write_execute_pe(Bits::Pe64);
    pe[SECTION_OFFSET + tk::emu::STUB_LEN + 1] = tag;
    pe
}

/// What the fake worker reports for the stub: the write → execute region with its EICAR-free
/// dump and the API calls of a loader (callers inside the stub).
fn stub_trace(_sample: &[u8]) -> Facts {
    let mut facts = Facts::unpacked(0x1_4000_1080, b"the unpacked program: nothing to see here");
    facts.trace = vec![
        (0x1_4000_1010, "kernel32!VirtualAlloc".to_owned()),
        (0x1_4000_1020, "kernel32!GetTickCount".to_owned()),
        (0x1_4000_1030, "kernel32!VirtualProtect".to_owned()),
        (0x1_4000_1040, "kernel32!CreateThread".to_owned()),
    ];
    facts
}

/// The same facts without the thread creation.
fn stub_trace_no_thread(sample: &[u8]) -> Facts {
    let mut facts = stub_trace(sample);
    facts.trace.pop();
    facts
}

/// WP D acceptance: the trace of the testkit write → execute stub (through the fake worker)
/// matches the own span-of-calls test rule; the match is an `Info` capability signal with its
/// ATT&CK ID, and the verdict does not change.
#[test]
fn stub_trace_matches_the_own_test_rule() {
    let (worker, count) = fake_worker(stub_trace);
    let e = engine(Some(worker), rules());
    let r = scan(&e, "x.exe", &stub_pe(0));
    assert_eq!(launched(&count), 1);
    assert_eq!(
        capa_ids(&r),
        vec!["CAPA-EXECUTE-WRITTEN-MEMORY-IN-A-NEW-THREAD"]
    );
    let s = r
        .signals
        .iter()
        .find(|s| s.id.starts_with("CAPA-"))
        .unwrap();
    assert_eq!(
        (s.source, s.direction, s.score),
        (SignalSource::Capability, Direction::Info, 0)
    );
    assert_eq!(s.attack, vec!["T1620"]);
    assert!(s.reason.contains("span of calls scope"), "{}", s.reason);
    assert!(s.reason.contains("test/load-code"), "{}", s.reason);
    // Info only: the same verdict and score as without capability rules.
    let (worker, _) = fake_worker(stub_trace);
    let plain = scan(
        &engine(Some(worker), CapaRules::new()),
        "x.exe",
        &stub_pe(0),
    );
    assert_eq!((r.verdict, r.score), (plain.verdict, plain.score));
    assert_eq!(r.status, plain.status);
}

/// Negative cases: a trace without the thread creation, and no emulation at all (the dynamic
/// rule needs a trace).
#[test]
fn dynamic_rules_need_the_trace() {
    let (worker, _) = fake_worker(stub_trace_no_thread);
    let r = scan(&engine(Some(worker), rules()), "x.exe", &stub_pe(0));
    assert!(capa_ids(&r).is_empty(), "{:?}", r.signals);
    let r = scan(&engine(None, rules()), "x.exe", &stub_pe(0));
    assert!(capa_ids(&r).is_empty(), "{:?}", r.signals);
    assert!(r.status.is_complete(), "{:?}", r.status);
}

/// Static file-scope rules on a whole PE, positive and negative, and the marker found in the
/// overlay of an image (strings come from the whole file, as in capa).
#[test]
fn static_rules_on_whole_pe_objects() {
    let e = engine(None, rules());
    let r = scan(&e, "m.exe", &tk::pe(b"\0\0OpenAV-Test-Marker-42\0\0"));
    assert_eq!(capa_ids(&r), vec!["CAPA-CONTAIN-THE-OPENAV-TEST-MARKER"]);
    assert!(r.signals.iter().any(|s| s.reason.contains("file scope")));
    assert_eq!(r.verdict, Verdict::Clean);
    let r = scan(&e, "n.exe", &tk::pe(b"\0\0openav-test-marker-\0\0"));
    assert!(capa_ids(&r).is_empty());
    // Not a PE: the stage does not apply.
    let r = scan(&e, "m.txt", b"openav-test-marker-42 and .text");
    assert!(capa_ids(&r).is_empty());
    assert!(r.status.is_complete());
}

/// The vendored rules through the engine: a UPX-named section gives `CAPA-PACKED-WITH-UPX`.
#[test]
fn bundled_rules_through_the_engine() {
    let mut pe = stub_pe(0);
    let lfanew = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(pe[lfanew + 20..lfanew + 22].try_into().unwrap()) as usize;
    let section = lfanew + 24 + opt_size;
    pe[section..section + 8].copy_from_slice(b"UPX0\0\0\0\0");
    let r = scan(&engine(None, CapaRules::bundled()), "upx.exe", &pe);
    assert!(
        capa_ids(&r).contains(&"CAPA-PACKED-WITH-UPX"),
        "{:?}",
        capa_ids(&r)
    );
    assert!(
        r.signals
            .iter()
            .filter(|s| s.id.starts_with("CAPA-"))
            .all(|s| s.direction == Direction::Info && s.score == 0)
    );
}

/// A .NET image is not matched (capa analyses it with its .NET extractor), and stays complete.
#[test]
fn dotnet_images_are_not_matched() {
    let mut pe = tk::pe(b"\0openav-test-marker-1\0");
    let lfanew = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    // PE32+: data directories start 112 bytes into the optional header; CLR is entry 14.
    let clr = lfanew + 24 + 112 + 14 * 8;
    pe[clr..clr + 4].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[clr + 4..clr + 8].copy_from_slice(&0x48_u32.to_le_bytes());
    assert_eq!(pe_facts(&pe), PeFacts::DotNet);
    let r = scan(&engine(None, rules()), "net.exe", &pe);
    assert!(capa_ids(&r).is_empty());
}

/// H-1 (D-84): an allow-listed PE skips the capability stage like fuzzy, icon and emulation,
/// and records it in `skipped_stages`.
#[test]
fn early_exit_skips_the_capability_stage() {
    let pe = tk::pe(b"\0openav-test-marker-7\0");
    let clean = HashDb::parse(&format!("{}  test\n", to_hex(&sha256(&pe)))).unwrap();
    let e = engine(None, rules()).with_clean_hashdb(clean);
    let r = scan(&e, "known.exe", &pe);
    assert!(capa_ids(&r).is_empty(), "{:?}", r.signals);
    assert!(r.skipped_stages.contains(&SkippedStage {
        stage: Stage::Capabilities,
        allow: AllowSource::CleanHash
    }));
    // The same bytes without the list are matched.
    let r = scan(&engine(None, rules()), "known.exe", &pe);
    assert_eq!(capa_ids(&r), vec!["CAPA-CONTAIN-THE-OPENAV-TEST-MARKER"]);
}

/// A limit makes the object `Partial` with the reason, never silently complete.
#[test]
fn limits_make_the_object_partial() {
    let config = EngineConfig {
        capabilities: rules(),
        capability_limits: CapaLimits {
            max_strings: 1,
            ..CapaLimits::default()
        },
        ..EngineConfig::default()
    };
    let r = scan(
        &engine_with(config),
        "m.exe",
        &tk::pe(b"\0aaaa\0bbbb\0cccc\0"),
    );
    let ScanStatus::Partial { reasons } = &r.status else {
        panic!("{:?}", r.status)
    };
    assert!(
        reasons.iter().any(|w| w.contains("first 1 strings")),
        "{reasons:?}"
    );
}

/// The rule set is part of the definitions identity (D-86): another rule set gives another
/// fingerprint, the same one the same.
#[test]
fn rule_set_is_part_of_the_definitions_fingerprint() {
    let a = engine(None, rules()).definitions_fingerprint();
    let b = engine(None, rules()).definitions_fingerprint();
    let c = engine(None, CapaRules::new()).definitions_fingerprint();
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(
        rules().matched_scopes("execute written memory in a new thread"),
        Some(vec![Scope::SpanOfCalls])
    );
}

/// Audit E-3 (D-248): an image whose import table describes far more entries than the file
/// could hold honestly (many descriptors sharing one table) is not handed to the PE parser for
/// its imports. The object is `Partial` with the reason from both stages that needed the table
/// (the PE analysis and the capability rules), no capability is reported for it, and the scan
/// ends at once instead of building millions of import names.
#[test]
fn import_table_over_the_parsing_bound_is_partial() {
    let mut pe = tk::emu::host_with_shared_import_table(1000, 3000, 8);
    assert!(pe.len() < 64 * 1024);
    // The marker rule would match this image if its facts were built.
    pe[0x480..0x480 + 23].copy_from_slice(b"openav-test-marker-0042");
    let started = std::time::Instant::now();
    let r = scan(&engine(None, rules()), "many.exe", &pe);
    assert!(capa_ids(&r).is_empty(), "{:?}", r.signals);
    let reasons = r.status.reasons().join(" | ");
    assert!(
        reasons.contains(
            "capability rules not matched: the import table has more than 131072 entries"
        ),
        "{reasons}"
    );
    assert!(
        reasons.contains("import table could not be parsed"),
        "{reasons}"
    );
    assert_eq!(r.verdict, Verdict::Clean);
    // Generous: the unbounded parse of this file built 6,000,000 import names.
    assert!(started.elapsed() < std::time::Duration::from_secs(20));

    // The same image with an ordinary table is matched.
    let mut pe = tk::emu::host_with_shared_import_table(2, 30, 8);
    pe[0x480..0x480 + 23].copy_from_slice(b"openav-test-marker-0042");
    let r = scan(&engine(None, rules()), "few.exe", &pe);
    assert_eq!(capa_ids(&r), ["CAPA-CONTAIN-THE-OPENAV-TEST-MARKER"]);
    assert!(r.status.is_complete(), "{:?}", r.status);
}
