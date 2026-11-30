// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The real `av-emu-worker` program driven by the real scanner client (`av_scan::emu`):
//! the WP B acceptance (a testkit write → execute stub yields a write → execute event and a
//! dump that is exactly the EICAR string), real budgets through the process, and the program's
//! argument and protocol handling (D-103, D-107).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use av_core::ScanStatus;
use av_emu_proto::{FromWorker, Message, ToWorker, VERSION, read_message};
use av_scan::emu::Arch;
use av_scan::emu::{
    EMU_GRACE, EmuBudget, EmuEvent, EmuLimits, EmuOutcome, EmuRequest, EmuStatus, EmuWorker,
    SampleKind, emulate,
};
use av_testkit::emu::{StubArch, endless_loop, returns, write_execute_stub};

fn program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_av-emu-worker"))
}

fn worker() -> EmuWorker {
    EmuWorker::Program(program())
}

fn limits() -> EmuLimits {
    EmuLimits {
        max_instructions: 1_000_000,
        max_wall_ms: 20_000,
        max_memory: 64 << 20,
        max_dumps: 8,
        max_dump_bytes: 1 << 20,
        max_trace: 64,
    }
}

fn run(sample: &[u8], kind: SampleKind, arch: Arch, limits: EmuLimits) -> EmuOutcome {
    run_from(sample, kind, arch, limits, None)
}

fn run_from(
    sample: &[u8],
    kind: SampleKind,
    arch: Arch,
    limits: EmuLimits,
    start_rva: Option<u32>,
) -> EmuOutcome {
    emulate(
        &worker(),
        sample,
        &EmuRequest {
            kind,
            arch,
            limits,
            start_rva,
        },
    )
}

fn reasons(out: &EmuOutcome) -> Vec<String> {
    match &out.status {
        ScanStatus::Partial { reasons } | ScanStatus::Unscanned { reasons } => reasons.clone(),
        ScanStatus::Complete => Vec::new(),
    }
}

fn assert_acceptance(arch: StubArch, hint: Arch) {
    let out = run(&write_execute_stub(arch), SampleKind::Code, hint, limits());
    assert!(
        out.worker_version
            .as_deref()
            .is_some_and(|v| v.starts_with("av-emu-worker ") && v.contains("libmwemu 1.0.2")),
        "{out:?}"
    );
    let wx: Vec<(u64, u64)> = out.write_execute().collect();
    assert_eq!(wx.len(), 1, "{arch:?}: {out:?}");
    assert_eq!(wx[0].1, 68);
    assert_eq!(out.dumps.len(), 1, "{arch:?}: {out:?}");
    assert_eq!(out.dumps[0].address, wx[0].0);
    assert_eq!(out.dumps[0].data, av_testkit::eicar(), "{arch:?}");
    // The decoded EICAR string is not valid code: executing it faults, which is reported.
    assert_eq!(out.final_status, Some(EmuStatus::Faulted), "{out:?}");
    assert!(
        reasons(&out).contains(&"emulation stopped at an unhandled exception".to_owned()),
        "{out:?}"
    );
}

#[test]
fn acceptance_x64_stub_through_the_worker() {
    assert_acceptance(StubArch::X64, Arch::X64);
}

#[test]
fn acceptance_x86_stub_through_the_worker() {
    assert_acceptance(StubArch::X86, Arch::X86);
}

/// Phase 6.5 WP E (D-117): the start address travels through the client and the program. The
/// infected testkit host's last section, run as raw code from the decoder's offset, decrypts
/// EICAR and runs it; from its first byte (zeros: `add [rax], al` on an unmapped address) it
/// faults without writing anything.
#[test]
fn start_offset_through_the_worker() {
    use av_testkit::authenticode::Bits;
    use av_testkit::emu::{HOST_LAST_RVA, INFECTED_DECODER_RVA, Infection, infected_host};
    let host = infected_host(Bits::Pe64, Infection::Epo);
    let tail = &host[0x800..0xa00];
    let offset = INFECTED_DECODER_RVA - HOST_LAST_RVA;
    let out = run_from(tail, SampleKind::Code, Arch::X64, limits(), Some(offset));
    assert_eq!(out.write_execute().count(), 1, "{out:?}");
    assert_eq!(out.dumps.len(), 1, "{out:?}");
    assert_eq!(out.dumps[0].data, av_testkit::eicar());
    let from_start = run_from(tail, SampleKind::Code, Arch::X64, limits(), None);
    assert_eq!(from_start.write_execute().count(), 0, "{from_start:?}");
    assert!(from_start.dumps.is_empty());
    assert_eq!(
        from_start.final_status,
        Some(EmuStatus::Faulted),
        "{from_start:?}"
    );
}

#[test]
fn code_that_returns_is_complete() {
    let out = run(&returns(), SampleKind::Code, Arch::X64, limits());
    assert_eq!(out.status, ScanStatus::Complete, "{out:?}");
    assert_eq!(out.final_status, Some(EmuStatus::Exited));
    assert_eq!(out.instructions, Some(1));
}

#[test]
fn instruction_budget_through_the_worker() {
    let mut l = limits();
    l.max_instructions = 10_000;
    let out = run(&endless_loop(), SampleKind::Code, Arch::X64, l);
    assert_eq!(
        out.final_status,
        Some(EmuStatus::BudgetExhausted),
        "{out:?}"
    );
    assert_eq!(out.instructions, Some(10_000));
    assert_eq!(
        out.events,
        vec![EmuEvent::BudgetExhausted(EmuBudget::Instructions)]
    );
    assert_eq!(
        reasons(&out),
        vec!["emulation budget exhausted: instruction limit".to_owned()]
    );
}

#[test]
fn wall_clock_budget_through_the_worker() {
    let mut l = limits();
    l.max_instructions = av_emu_proto::MAX_INSTRUCTIONS;
    l.max_wall_ms = 500;
    let started = Instant::now();
    let out = run(&endless_loop(), SampleKind::Code, Arch::X86, l);
    let took = started.elapsed();
    // The worker stops itself and reports; the client's watchdog (limit + grace) never fires.
    assert_eq!(
        out.final_status,
        Some(EmuStatus::BudgetExhausted),
        "{out:?}"
    );
    assert_eq!(
        reasons(&out),
        vec!["emulation budget exhausted: time limit".to_owned()]
    );
    assert!(
        took < Duration::from_millis(500) + EMU_GRACE,
        "{took:?}: {out:?}"
    );
}

#[test]
fn memory_budget_through_the_worker() {
    let mut l = limits();
    l.max_memory = 64 << 10;
    let out = run(&returns(), SampleKind::Code, Arch::X64, l);
    assert_eq!(
        out.final_status,
        Some(EmuStatus::BudgetExhausted),
        "{out:?}"
    );
    assert_eq!(
        reasons(&out),
        vec!["emulation budget exhausted: memory limit".to_owned()]
    );
}

#[test]
fn dump_budget_through_the_worker() {
    let mut l = limits();
    l.max_dump_bytes = 16;
    let out = run(
        &write_execute_stub(StubArch::X64),
        SampleKind::Code,
        Arch::X64,
        l,
    );
    assert_eq!(out.dumps.len(), 1, "{out:?}");
    assert_eq!(out.dumps[0].data, av_testkit::eicar()[..16]);
    assert!(
        reasons(&out).contains(&"emulation budget exhausted: dump size limit".to_owned()),
        "{out:?}"
    );
    l.max_dump_bytes = 1 << 20;
    l.max_dumps = 0;
    let out = run(
        &write_execute_stub(StubArch::X64),
        SampleKind::Code,
        Arch::X64,
        l,
    );
    assert!(out.dumps.is_empty());
    assert!(
        reasons(&out).contains(&"emulation budget exhausted: dump count limit".to_owned()),
        "{out:?}"
    );
}

#[test]
fn unsupported_formats_through_the_worker() {
    let out = run(b"not a PE image", SampleKind::Image, Arch::Auto, limits());
    assert_eq!(out.final_status, Some(EmuStatus::Unsupported), "{out:?}");
    assert_eq!(
        reasons(&out),
        vec!["emulation hit an unsupported format: not a PE image".to_owned()]
    );
}

/// Off Windows a PE image is reported as unsupported (no host system DLLs, nothing fetched).
#[cfg(not(windows))]
#[test]
fn pe_images_are_unsupported_off_windows_through_the_worker() {
    let pe = av_testkit::emu::write_execute_pe(av_testkit::authenticode::Bits::Pe64);
    let out = run(&pe, SampleKind::Image, Arch::Auto, limits());
    assert_eq!(out.final_status, Some(EmuStatus::Unsupported), "{out:?}");
    assert!(out.dumps.is_empty());
    assert!(
        reasons(&out)
            .iter()
            .any(|r| r.starts_with("emulation hit an unsupported format: PE images")),
        "{out:?}"
    );
}

/// Windows: a PE image runs with the host's own `System32` (x64) / `SysWOW64` (x86) DLLs and
/// its write → execute stub is caught with the EICAR dump.
#[cfg(windows)]
#[test]
fn pe_images_run_with_the_host_dlls_through_the_worker() {
    use av_testkit::authenticode::Bits;
    for bits in [Bits::Pe64, Bits::Pe32] {
        let pe = av_testkit::emu::write_execute_pe(bits);
        let mut l = limits();
        l.max_memory = 1 << 30;
        l.max_wall_ms = 60_000;
        let out = run(&pe, SampleKind::Image, Arch::Auto, l);
        assert!(out.write_execute().next().is_some(), "{bits:?}: {out:?}");
        assert!(
            out.dumps.iter().any(|d| d.data == av_testkit::eicar()),
            "{bits:?}: {out:?}"
        );
    }
}

#[test]
fn the_program_refuses_arguments() {
    let status = Command::new(program())
        .arg("--anything")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(64));
}

#[test]
fn the_program_ends_a_broken_session_without_output_beyond_the_handshake() {
    let mut child = Command::new(program())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(&ToWorker::Hello { version: VERSION }.encode().unwrap())
        .unwrap();
    // A data frame where the request belongs.
    stdin
        .write_all(&ToWorker::Data(vec![1, 2, 3]).encode().unwrap())
        .unwrap();
    drop(stdin);
    let mut stdout = child.stdout.take().unwrap();
    let ack: FromWorker = read_message(&mut stdout).unwrap();
    assert!(matches!(
        ack,
        FromWorker::HelloAck {
            version: VERSION,
            ..
        }
    ));
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty(), "{rest:?}");
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(child.wait().unwrap().code(), Some(2));
}
