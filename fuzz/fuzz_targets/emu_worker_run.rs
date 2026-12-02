// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the emulator worker library (libmwemu) on arbitrary bytes with tiny budgets
//! (Phase 6.5 WP B, D-107).
//!
//! Also runs the import-name extraction of the private DLL closure (D-113) on the sample.
//! PE images are loaded only on Windows (D-107 (d)); this target runs on Linux, so the image
//! path beyond the header checks (`image_start`, `import_names`) is not fuzzed (T-152).
//!
//! Byte 0 selects the sample kind (raw code or "image"), the architecture hint, the
//! instruction budget and whether a start address follows (bit 7: the next two bytes, little
//! endian, are the start RVA or code offset of Phase 6.5 WP E, D-117; an offset is reduced
//! into the code); the rest is the sample. Checks: no panic escapes `emulate` (libmwemu's
//! own panics are contained and reported as `Failed`), the run ends within its budgets
//! (instructions, trace entries, dumps and dump bytes, the protocol's event cap; the wall clock
//! limit plus [`WALL_MARGIN_MS`]), every fact encodes as a valid protocol frame, the
//! event cap marker comes last, and the whole outcome survives the worker's own frame writer
//! and the protocol decoder unchanged.
//!
//! libFuzzer's panic hook aborts on *any* panic, including the ones `emulate` catches on
//! purpose; the init block installs a silent hook instead. A panic that escapes `emulate` (or
//! an assertion below) still aborts: `libfuzzer-sys` treats an unwinding test input as a crash.
#![no_main]

use av_emu_proto::{
    Arch, Budget, Event, FromWorker, Limits, MAX_EVENTS, Message, SampleKind, split_frame,
};
use libfuzzer_sys::fuzz_target;

/// Margin on top of `max_wall_ms` before a run counts as overrunning its wall clock.
const WALL_MARGIN_MS: u64 = 8_000;

fuzz_target!(
    init: {
        std::panic::set_hook(Box::new(|_| {}));
    },
    |data: &[u8]| {
        let Some((&selector, rest)) = data.split_first() else {
            return;
        };
        let (start, sample) = if selector & 0x80 != 0 {
            let Some((head, sample)) = rest.split_first_chunk::<2>() else {
                return;
            };
            (Some(u32::from(u16::from_le_bytes(*head))), sample)
        } else {
            (None, rest)
        };
        if sample.is_empty() {
            return;
        }
        let kind = if selector & 0x04 != 0 {
            SampleKind::Image
        } else {
            SampleKind::Code
        };
        let arch = match selector & 0x03 {
            0 => Arch::Auto,
            1 => Arch::X86,
            _ => Arch::X64,
        };
        let start = match (kind, start) {
            (SampleKind::Code, Some(offset)) => {
                Some(offset % u32::try_from(sample.len()).unwrap_or(u32::MAX))
            }
            (_, start) => start,
        };
        let limits = Limits {
            max_instructions: 256 + u64::from(selector >> 3 & 0x0f) * 256,
            max_wall_ms: 2_000,
            max_memory: 32 << 20,
            max_dumps: 2,
            max_dump_bytes: 4096,
            max_trace: 8,
        };
        // The import-name extraction of the private DLL closure (D-113) on the same bytes:
        // bounded, and every name is a plain file name that normalizes to itself.
        let names = av_emu_worker::dlls::import_names(sample);
        assert!(names.len() <= av_emu_worker::dlls::MAX_IMPORTS_PER_IMAGE);
        for name in &names {
            assert_eq!(av_emu_worker::dlls::normalize(name).as_deref(), Some(name.as_str()));
            assert!(!name.contains(['/', '\\', ':']) && !name.contains(".."));
        }

        let started = std::time::Instant::now();
        let out = av_emu_worker::emulate_from(sample, kind, arch, &limits, start);
        // The worker's own wall clock: the run ends within its limit plus a margin for loading
        // and for the sanitizer (D-250).
        let elapsed = started.elapsed();
        assert!(
            elapsed <= std::time::Duration::from_millis(limits.max_wall_ms + WALL_MARGIN_MS),
            "the emulation took {elapsed:?}"
        );

        assert!(out.done.instructions <= limits.max_instructions, "{:?}", out.done);
        // A start RVA outside the image's sections is refused before anything runs.
        if let (SampleKind::Image, Some(rva)) = (kind, start)
            && av_emu_worker::pe_machine(sample).is_some()
            && av_emu_worker::image_start(sample, rva).is_err()
        {
            assert_eq!(out.done.instructions, 0, "{:?}", out.done);
            assert!(out.dumps.is_empty());
        }
        assert!(out.events.len() <= MAX_EVENTS as usize);
        assert!(out.trace.len() <= limits.max_trace as usize);
        assert!(out.dumps.len() <= limits.max_dumps as usize);
        let dump_bytes: usize = out.dumps.iter().map(|d| d.data.len()).sum();
        assert!(dump_bytes as u64 <= limits.max_dump_bytes);
        assert!(out.dumps.iter().all(|d| !d.data.is_empty()));
        if let Some(at) = out
            .events
            .iter()
            .position(|e| *e == Event::BudgetExhausted(Budget::Events))
        {
            assert_eq!(at + 1, out.events.len(), "the event cap marker comes last");
        }

        // Through the worker's frame writer and back through the decoder.
        let mut wire = Vec::new();
        av_emu_worker::send_outcome(&mut wire, &out).expect("every fact encodes");
        let mut rest = wire.as_slice();
        let mut frames = Vec::new();
        while !rest.is_empty() {
            let (ty, payload, used) = split_frame(rest)
                .expect("valid header")
                .expect("complete frame");
            frames.push(FromWorker::decode(ty, payload).expect("decodable frame"));
            rest = &rest[used..];
        }
        let events: Vec<Event> = frames
            .iter()
            .filter_map(|f| match f {
                FromWorker::Event(e) => Some(e.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(events, out.events);
        assert_eq!(frames.last(), Some(&FromWorker::Done(out.done.clone())));
        for frame in &frames {
            let again = frame.encode().expect("re-encodes");
            assert!(!again.is_empty());
        }
    }
);
