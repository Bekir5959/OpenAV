// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! In-process tests of the worker: bookkeeping, diagnostics parsing, configuration pins and
//! emulations of the testkit stubs through [`crate::emulate`].

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use av_emu_proto::{
    Arch, Budget, Event, Limits, MAX_EVENTS, MAX_NAME, SampleKind, Status, Unsupported,
};
use av_testkit::emu::{STUB_LEN, STUB_TARGET, StubArch, endless_loop, returns, write_execute_stub};

use crate::logcap::{Captured, parse};
use crate::tracker::{Collector, MAX_INTERVALS, Written};
use crate::{configure, emulate, emulate_from, image_start};

fn limits() -> Limits {
    Limits {
        max_instructions: 1_000_000,
        max_wall_ms: 30_000,
        max_memory: 64 << 20,
        max_dumps: 8,
        max_dump_bytes: 1 << 20,
        max_trace: 64,
    }
}

// --- bookkeeping -----------------------------------------------------------------------------

#[test]
fn written_ranges_merge_and_bound() {
    let mut w = Written::default();
    w.insert(0x1000, 4);
    w.insert(0x1004, 4);
    w.insert(0x0ffc, 4);
    assert_eq!(w.containing(0x1006), Some((0x0ffc, 0x1008)));
    assert_eq!(w.len(), 1);
    assert_eq!(w.containing(0x1008), None);
    w.insert(0x2000, 1);
    assert_eq!(w.len(), 2);
    w.insert(0x1008, 0x0ff8); // bridges both
    assert_eq!(w.len(), 1);
    assert_eq!(w.containing(0x2000), Some((0x0ffc, 0x2001)));
    w.insert(u64::MAX - 1, 8); // saturates, never overflows
    assert!(w.containing(u64::MAX - 1).is_some());

    let mut many = Written::default();
    for i in 0..(MAX_INTERVALS as u64 + 100) {
        many.insert(i * 16, 1);
    }
    assert!(many.len() <= MAX_INTERVALS, "{}", many.len());
    // Nothing written is ever lost: every write is still inside some range.
    for i in 0..(MAX_INTERVALS as u64 + 100) {
        assert!(many.containing(i * 16).is_some(), "{i}");
    }
}

#[test]
fn write_execute_is_reported_once_per_range_and_self_modification_once_per_page() {
    let mut c = Collector::new(4, 4, 1 << 20, 1 << 20);
    assert_eq!(c.on_execute(0x1000), None); // original code
    c.on_write(0x5000, 16);
    assert_eq!(c.on_execute(0x5004), Some((0x5000, 0x5010)));
    assert_eq!(c.on_execute(0x5008), None);
    c.on_write(0x1010, 4); // into the executed page
    c.on_write(0x1020, 4); // same page again: not repeated
    let (events, _, _) = c.finish();
    assert_eq!(
        events,
        vec![
            Event::WriteExecute {
                address: 0x5004,
                size: 16
            },
            Event::SelfModification {
                address: 0x1010,
                size: 4
            },
        ]
    );
}

#[test]
fn collector_caps_events_trace_and_dumps() {
    let mut c = Collector::new(2, 1, 10, 8);
    for i in 0..(u64::from(MAX_EVENTS) + 10) {
        c.fact(Event::Exception {
            address: i,
            code: 1,
        });
    }
    c.api_call(1, "a!b");
    c.api_call(2, "a!c");
    c.api_call(3, "a!d");
    c.api_call(4, &"x".repeat(MAX_NAME + 10));
    assert_eq!(c.dump_allowance(20), 8); // per-dump cap
    c.dump(0x10, vec![1; 8]);
    assert_eq!(c.dump_allowance(1), 0); // dump count
    c.dump(0x20, vec![1; 1]);
    let (events, trace, dumps) = c.finish();
    assert!(events.len() <= MAX_EVENTS as usize);
    assert_eq!(events.last(), Some(&Event::BudgetExhausted(Budget::Events)));
    for b in [Budget::Trace, Budget::Dumps, Budget::DumpBytes] {
        assert!(events.contains(&Event::BudgetExhausted(b)), "{b:?}");
    }
    assert_eq!(trace.len(), 2);
    assert_eq!(dumps.len(), 1);
    assert_eq!(dumps[0].data.len(), 8);
}

// --- diagnostics -----------------------------------------------------------------------------

#[test]
fn libmwemu_diagnostics_become_facts() {
    let cases = [
        (
            "stopping at unimplemented API 0x7ff1234 GetFooBar at 0x401020: skipping is disabled or the stack cleanup is unknown",
            Captured::Fact(Event::Unsupported {
                what: Unsupported::Api,
                address: 0x401020,
                name: "GetFooBar".to_owned(),
            }),
        ),
        (
            "winmm: unimplemented API waveOutOpen",
            Captured::Fact(Event::Unsupported {
                what: Unsupported::Api,
                address: 0,
                name: "winmm!waveOutOpen".to_owned(),
            }),
        ),
        (
            "unhandled import foo.dll!Bar",
            Captured::Fact(Event::Unsupported {
                what: Unsupported::Api,
                address: 0,
                name: "foo.dll!Bar".to_owned(),
            }),
        ),
        (
            "jump into library code at 0x7ffa0010 that no winapi stub can serve — stopping",
            Captured::Fact(Event::Unsupported {
                what: Unsupported::Api,
                address: 0x7ffa_0010,
                name: String::new(),
            }),
        ),
        (
            "winver: dbghelp.dll missing from the bundled maps; pass --winver to fetch it",
            Captured::Fact(Event::Unsupported {
                what: Unsupported::MissingFile,
                address: 0,
                name: "dbghelp.dll".to_owned(),
            }),
        ),
        (
            "1234 Unimplemented instruction: Vpdpbusd — raising #UD",
            Captured::Instruction("Vpdpbusd".to_owned()),
        ),
    ];
    for (text, want) in cases {
        assert_eq!(parse(text), Some(want), "{text}");
    }
    assert_eq!(parse("loading memory maps"), None);
    // Names are clipped to the protocol cap.
    let long = format!("unhandled import {}", "a".repeat(1000));
    let Some(Captured::Fact(Event::Unsupported { name, .. })) = parse(&long) else {
        panic!("not parsed");
    };
    assert!(name.len() <= MAX_NAME);
}

// --- configuration pins (D-98 (a), D-105, D-107) -------------------------------------------

/// Audit M-1 (D-254): the unimplemented API that stops a run is reported at the instruction
/// that transferred to it. libmwemu's diagnostic carries the return address it popped from the
/// emulated stack, which the sample chooses (`push <address in its dump>; jmp [API]` from the
/// packer's own code), so that address must not reach the client.
#[test]
fn an_api_stop_is_reported_at_the_transferring_instruction() {
    const FORGED_RETURN: u64 = 0x1_4000_1800; // "inside the dump"
    const CALL_SITE: u64 = 0x1_4003_c640; // the packer's own code
    assert!(crate::logcap::install());
    let stop = |pc: Option<u64>| {
        crate::logcap::reset();
        if let Some(pc) = pc {
            crate::logcap::executing(pc);
        }
        log::error!(
            target: "libmwemu::api::windows::common::fallback",
            "stopping at unimplemented API 0x7ffe1234 RtlFlsGetValue2 at 0x{FORGED_RETURN:x}: \
             skipping is disabled or the stack cleanup is unknown"
        );
        crate::logcap::take()
    };
    let api_at = |address| {
        vec![Captured::Fact(Event::Unsupported {
            what: Unsupported::Api,
            address,
            name: "RtlFlsGetValue2".to_owned(),
        })]
    };
    assert_eq!(stop(Some(CALL_SITE)), api_at(CALL_SITE));
    // Before any instruction ran there is no call site: no address, never the forged one.
    assert_eq!(stop(None), api_at(0));
    // `reset` forgets the address of the previous emulation.
    crate::logcap::executing(CALL_SITE);
    assert_eq!(stop(None), api_at(0));

    // The other diagnostics keep the address they carry (a target in library code, or none).
    crate::logcap::reset();
    crate::logcap::executing(CALL_SITE);
    log::error!(
        target: "libmwemu",
        "jump into library code at 0x7ffe0010 that no winapi stub can serve — stopping"
    );
    log::warn!(target: "libmwemu", "unhandled import foo.dll!Bar");
    assert_eq!(
        crate::logcap::take(),
        vec![
            Captured::Fact(Event::Unsupported {
                what: Unsupported::Api,
                address: 0x7ffe_0010,
                name: String::new(),
            }),
            Captured::Fact(Event::Unsupported {
                what: Unsupported::Api,
                address: 0,
                name: "foo.dll!Bar".to_owned(),
            }),
        ]
    );
    crate::logcap::reset();
}

#[test]
fn configuration_never_sets_a_windows_version_and_stays_passive() {
    let mut emu = libmwemu::emu64();
    configure(&mut emu.cfg, &limits());
    let cfg = &emu.cfg;
    assert_eq!(
        cfg.winver, None,
        "a Windows version enables the download path"
    );
    assert!(!cfg.endpoint, "no network endpoint emulation");
    assert!(!cfg.emulate_winapi, "no real-DLL (SSDT) execution");
    assert!(!cfg.console_enabled && !cfg.console && !cfg.console2);
    assert!(!cfg.dump_on_exit && cfg.dump_filename.is_none());
    assert!(cfg.trace_filename.is_none() && cfg.verbose == 0);
    assert_eq!(cfg.max_instructions, Some(1_000_000));
    assert_eq!(cfg.timeout_secs, Some(30.0));
    assert_eq!(cfg.max_faults, Some(crate::MAX_FAULTS));
    assert_eq!(cfg.loop_limit, crate::LOOP_WINDOW);
    assert!(cfg.max_alloc_size <= crate::MAX_ALLOC);
    assert!(cfg.maps_folder.is_empty());
    // The guest file system is never initialised: emulated file APIs cannot reach host files.
    assert!(
        libmwemu::emu::object_handle::file_handle::FILE_SYSTEM
            .get()
            .is_none()
    );
}

#[test]
fn an_emulation_leaves_no_windows_version_behind() {
    let out = emulate(
        &write_execute_stub(StubArch::X64),
        SampleKind::Code,
        Arch::X64,
        &limits(),
    );
    assert!(out.done.instructions > 0);
    assert!(
        libmwemu::emu::object_handle::file_handle::FILE_SYSTEM
            .get()
            .is_none()
    );
}

// --- emulations ------------------------------------------------------------------------------

fn assert_stub(arch: StubArch, hint: Arch) {
    let stub = write_execute_stub(arch);
    let out = emulate(&stub, SampleKind::Code, hint, &limits());
    let wx: Vec<_> = out
        .events
        .iter()
        .filter_map(|e| match e {
            Event::WriteExecute { address, size } => Some((*address, *size)),
            _ => None,
        })
        .collect();
    assert_eq!(wx.len(), 1, "{arch:?}: {:?}", out.events);
    assert_eq!(wx[0].1, 68, "{arch:?}");
    assert_eq!(out.dumps.len(), 1, "{arch:?}: {out:?}");
    assert_eq!(out.dumps[0].data, av_testkit::eicar(), "{arch:?}");
    assert_eq!(out.dumps[0].address, wx[0].0, "{arch:?}");
    assert!(out.done.instructions > 68 * 7, "{arch:?}: {:?}", out.done);
    let _ = (STUB_LEN, STUB_TARGET);
}

#[test]
fn x64_stub_is_written_then_executed_and_dumped() {
    assert_stub(StubArch::X64, Arch::X64);
}

fn wx_count(out: &crate::Outcome) -> usize {
    out.events
        .iter()
        .filter(|e| matches!(e, Event::WriteExecute { .. }))
        .count()
}

/// Phase 6.5 WP E (D-117): raw code starts at the requested offset. A stub behind 16 bytes of
/// `ud2` faults from the first byte and decodes EICAR from its own start; an offset outside
/// the code is refused without running anything.
#[test]
fn raw_code_starts_at_the_requested_offset() {
    for (arch, hint) in [(StubArch::X64, Arch::X64), (StubArch::X86, Arch::X86)] {
        let mut code = [0x0f, 0x0b].repeat(8);
        code.extend_from_slice(&write_execute_stub(arch));
        let from_start = emulate(&code, SampleKind::Code, hint, &limits());
        assert_eq!(from_start.done.status, Status::Faulted, "{arch:?}");
        assert_eq!(wx_count(&from_start), 0);
        assert!(from_start.dumps.is_empty());
        let from_stub = emulate_from(&code, SampleKind::Code, hint, &limits(), Some(16));
        assert_eq!(wx_count(&from_stub), 1, "{arch:?}: {from_stub:?}");
        assert_eq!(from_stub.dumps.len(), 1);
        assert_eq!(from_stub.dumps[0].data, av_testkit::eicar(), "{arch:?}");
        let refused = emulate_from(
            &code,
            SampleKind::Code,
            hint,
            &limits(),
            Some(u32::try_from(code.len()).unwrap()),
        );
        assert_eq!(refused.done.status, Status::Unsupported);
        assert_eq!(refused.done.instructions, 0);
        assert!(matches!(
            refused.events.as_slice(),
            [Event::Unsupported {
                what: Unsupported::Format,
                name,
                ..
            }] if name == "start offset 0x110 is outside the code"
        ));
    }
}

/// Phase 6.5 WP E: the infected testkit host's added code (its last section, run as raw code
/// from the decoder's offset) decrypts EICAR into its own section and runs it, on every host.
#[test]
fn infected_host_tail_decrypts_from_the_decoder() {
    use av_testkit::authenticode::Bits;
    use av_testkit::emu::{HOST_LAST_RVA, INFECTED_DECODER_RVA, Infection, infected_host};
    for (bits, arch) in [(Bits::Pe64, Arch::X64), (Bits::Pe32, Arch::X86)] {
        for infection in [Infection::EntryPoint, Infection::Epo] {
            let host = infected_host(bits, infection);
            // The last section: file offset 0x800, 0x200 bytes.
            let tail = &host[0x800..0xa00];
            let offset = INFECTED_DECODER_RVA - HOST_LAST_RVA;
            let out = emulate_from(tail, SampleKind::Code, arch, &limits(), Some(offset));
            assert_eq!(wx_count(&out), 1, "{bits:?} {infection:?}: {out:?}");
            assert_eq!(
                out.dumps[0].data,
                av_testkit::eicar(),
                "{bits:?} {infection:?}"
            );
        }
    }
}

/// Phase 6.5 WP E: a start RVA must lie inside a section and the image.
#[test]
fn image_start_addresses_are_validated() {
    use av_testkit::authenticode::Bits;
    use av_testkit::emu::{INFECTED_DECODER_RVA, Infection, infected_host};
    let host = infected_host(Bits::Pe64, Infection::Epo);
    assert_eq!(image_start(&host, INFECTED_DECODER_RVA), Ok(()));
    assert_eq!(image_start(&host, 0x1000), Ok(()));
    assert_eq!(image_start(&host, 0x31ff), Ok(()));
    assert_eq!(
        image_start(&host, 0x3200),
        Err("start RVA 0x3200 is outside every section".to_owned())
    );
    assert_eq!(
        image_start(&host, 0x10),
        Err("start RVA 0x10 is outside every section".to_owned())
    );
    assert_eq!(
        image_start(&host, 0x4000),
        Err("start RVA 0x4000 is beyond the image (size 0x4000)".to_owned())
    );
    assert!(image_start(b"MZ not a PE", 0x1000).is_err());
    // Refused before anything is loaded (on every host): `Unsupported` with the reason.
    let out = emulate_from(
        &host,
        SampleKind::Image,
        Arch::Auto,
        &limits(),
        Some(0x3200),
    );
    assert_eq!(out.done.status, Status::Unsupported);
    assert!(matches!(
        out.events.as_slice(),
        [Event::Unsupported {
            what: Unsupported::Format,
            name,
            ..
        }] if name == "start RVA 0x3200 is outside every section"
    ));
}

#[test]
fn x86_stub_is_written_then_executed_and_dumped() {
    assert_stub(StubArch::X86, Arch::X86);
    // Raw code without a hint is 32-bit.
    assert_stub(StubArch::X86, Arch::Auto);
}

#[test]
fn code_that_returns_has_exited() {
    for arch in [Arch::X86, Arch::X64] {
        let out = emulate(&returns(), SampleKind::Code, arch, &limits());
        assert_eq!(out.done.status, Status::Exited, "{arch:?}: {out:?}");
        assert_eq!(out.done.instructions, 1);
        assert!(out.events.is_empty(), "{out:?}");
    }
}

#[test]
fn instruction_budget_stops_an_endless_loop() {
    let mut l = limits();
    l.max_instructions = 10_000;
    let out = emulate(&endless_loop(), SampleKind::Code, Arch::X64, &l);
    assert_eq!(out.done.status, Status::BudgetExhausted, "{out:?}");
    assert_eq!(out.done.instructions, 10_000);
    assert_eq!(
        out.events,
        vec![Event::BudgetExhausted(Budget::Instructions)]
    );
}

#[test]
fn wall_clock_budget_stops_an_endless_loop() {
    let mut l = limits();
    l.max_instructions = av_emu_proto::MAX_INSTRUCTIONS;
    l.max_wall_ms = 300;
    let started = std::time::Instant::now();
    let out = emulate(&endless_loop(), SampleKind::Code, Arch::X86, &l);
    let took = started.elapsed();
    assert_eq!(out.done.status, Status::BudgetExhausted, "{out:?}");
    assert_eq!(out.events, vec![Event::BudgetExhausted(Budget::Time)]);
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    assert!(out.done.instructions < av_emu_proto::MAX_INSTRUCTIONS);
}

#[test]
fn memory_budget_is_enforced() {
    let mut l = limits();
    l.max_memory = 64 << 10; // smaller than the emulated stack
    let out = emulate(&returns(), SampleKind::Code, Arch::X64, &l);
    assert_eq!(out.done.status, Status::BudgetExhausted, "{out:?}");
    assert_eq!(out.events, vec![Event::BudgetExhausted(Budget::Memory)]);
    assert_eq!(out.done.instructions, 0);
}

#[test]
fn dump_budgets_are_enforced() {
    let stub = write_execute_stub(StubArch::X64);
    let mut l = limits();
    l.max_dump_bytes = 16;
    let out = emulate(&stub, SampleKind::Code, Arch::X64, &l);
    assert_eq!(out.dumps.len(), 1);
    assert_eq!(out.dumps[0].data, av_testkit::eicar()[..16]);
    assert!(
        out.events
            .contains(&Event::BudgetExhausted(Budget::DumpBytes))
    );

    l.max_dump_bytes = 1 << 20;
    l.max_dumps = 0;
    let out = emulate(&stub, SampleKind::Code, Arch::X64, &l);
    assert!(out.dumps.is_empty());
    assert!(out.events.contains(&Event::BudgetExhausted(Budget::Dumps)));
    assert!(
        out.events
            .iter()
            .any(|e| matches!(e, Event::WriteExecute { .. }))
    );
}

/// D-253: a written range that runs over adjacent maps (an image's sections are separate
/// maps, and an in-place unpacker writes across them) is dumped whole, not only up to the end
/// of its first map; only unmapped memory ends a dump early.
#[test]
fn a_dump_follows_its_range_across_adjacent_maps() {
    use libmwemu::maps::mem64::Permission;
    use std::cell::RefCell;

    const A: u64 = 0x0010_0000;
    let mut emu = libmwemu::emu64();
    for (name, base) in [("a", A), ("b", A + 0x1000), ("d", A + 0x3000)] {
        emu.maps
            .create_map(name, base, 0x1000, Permission::READ_WRITE_EXECUTE)
            .unwrap();
    }
    let pattern: Vec<u8> = (0..0x2000_u32).map(|i| (i % 251) as u8).collect();
    assert!(emu.maps.write_bytes(A, &pattern));
    assert!(emu.maps.write_bytes(A + 0x3000, &pattern[..0x1000]));

    // One range over the maps "a" and "b", first executed in "b".
    let collector = RefCell::new(Collector::new(4, 4, 1 << 20, 1 << 20));
    crate::emulator::dump(&emu, &collector, A + 0x1800, A + 0x800, A + 0x1c00);
    // A range that runs into unmapped memory ends there.
    crate::emulator::dump(&emu, &collector, A + 0x1e00, A + 0x1c00, A + 0x3400);
    let (events, _, dumps) = collector.into_inner().finish();
    assert_eq!(events, vec![]);
    assert_eq!(dumps.len(), 2);
    assert_eq!(dumps[0].address, A + 0x800);
    assert_eq!(dumps[0].data, &pattern[0x800..0x1c00]);
    assert_eq!(dumps[1].address, A + 0x1c00);
    assert_eq!(dumps[1].data, &pattern[0x1c00..0x2000]);

    // The dump budget still bounds what is read: a window around the executed address.
    let collector = RefCell::new(Collector::new(4, 4, 0x400, 1 << 20));
    crate::emulator::dump(&emu, &collector, A + 0x1800, A + 0x800, A + 0x1c00);
    let (events, _, dumps) = collector.into_inner().finish();
    assert_eq!(events, vec![Event::BudgetExhausted(Budget::DumpBytes)]);
    assert_eq!(dumps.len(), 1);
    assert_eq!(dumps[0].address, A + 0x1600);
    assert_eq!(dumps[0].data, &pattern[0x1600..0x1a00]);
}

/// Audit H-2 (D-254): a dump is an analysis read of the bytes that ran, not a guest read. A
/// sample that takes the read permission away from part of its payload (`VirtualProtect` to
/// `PAGE_EXECUTE` is execute-only in libmwemu, `PAGE_NOACCESS` is nothing) still gets the
/// whole range dumped; before, the dump ended silently at the first such page (or was empty
/// and dropped), and the clean prefix was all the scanner saw.
#[test]
fn a_dump_does_not_depend_on_the_guest_read_permission() {
    use libmwemu::maps::mem64::Permission;
    use std::cell::RefCell;

    const A: u64 = 0x0020_0000;
    let mut emu = libmwemu::emu64();
    for (name, base) in [("a", A), ("b", A + 0x3000)] {
        emu.maps
            .create_map(name, base, 0x3000, Permission::READ_WRITE_EXECUTE)
            .unwrap();
    }
    let pattern: Vec<u8> = (0..0x6000_u32).map(|i| (i % 253) as u8).collect();
    assert!(emu.maps.write_bytes(A, &pattern));
    // The second page of "a" becomes execute-only, the third no-access; the whole map "b"
    // becomes execute-only (a permission of the map, not of a subrange).
    let a = emu.maps.get_mem_mut("a");
    assert!(a.set_permission_range(A + 0x1000, 0x1000, Permission::EXECUTE));
    assert!(a.set_permission_range(A + 0x2000, 0x1000, Permission::NONE));
    emu.maps
        .get_mem_mut("b")
        .set_permission(Permission::EXECUTE);
    // The guest cannot read there (this is what cut the dump before).
    assert_eq!(emu.maps.read_byte(A + 0x800), Some(pattern[0x800]));
    for unreadable in [A + 0x1000, A + 0x2000, A + 0x3000] {
        assert_eq!(emu.maps.read_byte(unreadable), None, "{unreadable:#x}");
    }

    // The range starts in the readable page and is first executed in the execute-only one.
    let collector = RefCell::new(Collector::new(4, 4, 1 << 20, 1 << 20));
    crate::emulator::dump(&emu, &collector, A + 0x1800, A + 0x800, A + 0x5800);
    // A range that lies in unreadable memory altogether.
    crate::emulator::dump(&emu, &collector, A + 0x5900, A + 0x5800, A + 0x6000);
    let (events, _, dumps) = collector.into_inner().finish();
    assert_eq!(events, vec![]);
    assert_eq!(dumps.len(), 2);
    assert_eq!(dumps[0].address, A + 0x800);
    assert_eq!(dumps[0].data, &pattern[0x800..0x5800]);
    assert_eq!(dumps[1].address, A + 0x5800);
    assert_eq!(dumps[1].data, &pattern[0x5800..0x6000]);
}

#[test]
fn images_and_other_formats() {
    // Not a PE.
    let out = emulate(b"hello", SampleKind::Image, Arch::Auto, &limits());
    assert_eq!(out.done.status, Status::Unsupported);
    assert!(matches!(
        out.events.as_slice(),
        [Event::Unsupported {
            what: Unsupported::Format,
            ..
        }]
    ));
    // An architecture that does not match the hint.
    let pe = av_testkit::emu::write_execute_pe(av_testkit::authenticode::Bits::Pe64);
    let out = emulate(&pe, SampleKind::Image, Arch::X86, &limits());
    assert_eq!(out.done.status, Status::Unsupported);
    assert!(matches!(
        out.events.as_slice(),
        [Event::Unsupported {
            what: Unsupported::Arch,
            ..
        }]
    ));
    // An ARM64 image.
    let mut arm = pe.clone();
    let lfanew = u32::from_le_bytes(arm[0x3c..0x40].try_into().unwrap()) as usize;
    arm[lfanew + 4..lfanew + 6].copy_from_slice(&0xaa64_u16.to_le_bytes());
    let out = emulate(&arm, SampleKind::Image, Arch::Auto, &limits());
    assert!(matches!(
        out.events.as_slice(),
        [Event::Unsupported {
            what: Unsupported::Arch,
            ..
        }]
    ));
    assert_eq!(crate::pe_machine(&pe), Some(0x8664));
    assert_eq!(crate::pe_machine(b"MZ"), None);
}

/// Off Windows there are no host system DLLs: a PE image is reported, never emulated with
/// anything fetched.
#[cfg(not(windows))]
#[test]
fn pe_images_are_unsupported_off_windows() {
    let pe = av_testkit::emu::write_execute_pe(av_testkit::authenticode::Bits::Pe64);
    let out = emulate(&pe, SampleKind::Image, Arch::Auto, &limits());
    assert_eq!(out.done.status, Status::Unsupported);
    assert!(matches!(
        out.events.as_slice(),
        [Event::Unsupported {
            what: Unsupported::Format,
            ..
        }]
    ));
    assert!(out.dumps.is_empty());
}

/// Windows: the image runs with the host's own DLLs and its write → execute is caught.
#[cfg(windows)]
#[test]
fn pe_images_run_with_the_host_dlls() {
    use av_testkit::authenticode::Bits;
    for bits in [Bits::Pe64, Bits::Pe32] {
        let pe = av_testkit::emu::write_execute_pe(bits);
        let mut l = limits();
        l.max_memory = crate::WORKER_MAX_MEMORY;
        let out = emulate(&pe, SampleKind::Image, Arch::Auto, &l);
        assert!(
            out.events
                .iter()
                .any(|e| matches!(e, Event::WriteExecute { .. })),
            "{bits:?}: {out:?}"
        );
        assert!(
            out.dumps.iter().any(|d| d.data == av_testkit::eicar()),
            "{bits:?}: {out:?}"
        );
    }
}

/// Windows, Phase 6.5 WP E: the infected testkit hosts, loaded with the host's DLLs and started
/// at the decoder (the entry point or the EPO call target), decrypt EICAR and run it; the EPO
/// host started at its entry point reaches the decoder through its redirected call.
#[cfg(windows)]
#[test]
fn infected_hosts_run_from_the_decoder() {
    use av_testkit::authenticode::Bits;
    use av_testkit::emu::{INFECTED_DECODER_RVA, Infection, infected_host};
    for bits in [Bits::Pe64, Bits::Pe32] {
        for infection in [Infection::EntryPoint, Infection::Epo] {
            let host = infected_host(bits, infection);
            let mut l = limits();
            l.max_memory = crate::WORKER_MAX_MEMORY;
            for start in [Some(INFECTED_DECODER_RVA), None] {
                let out = emulate_from(&host, SampleKind::Image, Arch::Auto, &l, start);
                assert_eq!(
                    wx_count(&out),
                    1,
                    "{bits:?} {infection:?} {start:?}: {out:?}"
                );
                assert!(
                    out.dumps.iter().any(|d| d.data == av_testkit::eicar()),
                    "{bits:?} {infection:?} {start:?}: {out:?}"
                );
            }
        }
    }
}

#[test]
fn faults_loops_and_unsupported_instructions_are_never_exited() {
    let samples: [(&[u8], Status); 7] = [
        (&[0x0f, 0x0b], Status::Faulted),                         // ud2
        (&[0xcc], Status::Faulted),                               // int3
        (&[0xf4], Status::Faulted),                               // hlt (privileged)
        (&[0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0], Status::Faulted), // mov rax, [0]
        (&[0xff, 0xff, 0xff, 0xff], Status::Unsupported),         // invalid opcode
        (&[0xeb, 0xfe], Status::BudgetExhausted),                 // jmp $
        (&[0xe9, 0, 0, 0, 0x40], Status::Faulted),                // jmp into nothing
    ];
    let mut l = limits();
    l.max_instructions = 5_000;
    l.max_wall_ms = 5_000;
    for (sample, want) in samples {
        for arch in [Arch::X86, Arch::X64] {
            let out = emulate(sample, SampleKind::Code, arch, &l);
            assert_eq!(out.done.status, want, "{sample:02x?} {arch:?}: {out:?}");
            assert!(out.done.instructions <= l.max_instructions, "{sample:?}");
            match want {
                Status::Faulted => assert!(
                    out.events
                        .iter()
                        .any(|e| matches!(e, Event::Exception { .. })),
                    "{sample:02x?} {arch:?}: {out:?}"
                ),
                Status::Unsupported => assert!(
                    out.events.iter().any(|e| matches!(
                        e,
                        Event::Unsupported {
                            what: Unsupported::Instruction,
                            ..
                        }
                    )),
                    "{out:?}"
                ),
                _ => assert_eq!(
                    out.events,
                    vec![Event::BudgetExhausted(Budget::Instructions)]
                ),
            }
        }
    }
}
