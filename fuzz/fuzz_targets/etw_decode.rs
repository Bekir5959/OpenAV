// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the ETW property decoders (`av_behavior::etw_decode`) and the record
//! normalizer (`av_behavior::etw::Normalizer`). The decoders must never panic and must respect
//! their caps; the normalizer, driven by a byte-coded stream of decoded records with tiny
//! bounds, must never panic, never hold more records than its bound after a push, and account
//! for every emitted event.
#![no_main]

use std::time::Duration;

use av_behavior::EventSource;
use av_behavior::etw::{KernelStart, Normalizer, NormalizerLimits, ProcStart, RawEvent, RawKind};
use av_behavior::etw_decode::fuzz_decode;
use libfuzzer_sys::fuzz_target;

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = data.split_first_chunk::<N>()?;
    *data = rest;
    Some(*head)
}

fn name(b: u8) -> String {
    let ext = match b % 3 {
        0 => "txt",
        1 => "locked",
        _ => "exe",
    };
    format!(r"\Device\HarddiskVolume1\d\f{}.{ext}", b % 7)
}

fuzz_target!(|data: &[u8]| {
    fuzz_decode(data);

    let limits = NormalizerLimits {
        max_buffered: 8,
        max_processes: 4,
        max_file_objects: 4,
        max_registry_keys: 4,
        max_pending_renames: 2,
        rename_timeout_secs: 1,
    };
    let mut n = Normalizer::new(limits, Duration::from_millis(500));
    let mut out = Vec::new();
    let mut rest = data;
    let mut steps = 0;
    while let Some([op, a, b, t]) = take::<4>(&mut rest) {
        steps += 1;
        if steps > 512 {
            break;
        }
        let time = u64::from(t) * 1_000_000;
        let pid = u32::from(a % 8);
        let kind = match op % 12 {
            0 => RawKind::KernelStart(KernelStart {
                parent_pid: u32::from(b % 8),
                session_id: Some(1),
                image_file_name: name(b),
                command_line: name(a),
                command_line_truncated: false,
                user_sid: None,
            }),
            1 => RawKind::ProcStart(ProcStart {
                parent_pid: u32::from(b % 8),
                creator_pid: u32::from(b % 5),
                create_time: time.saturating_sub(u64::from(b)),
                session_id: None,
                image: name(b),
                integrity: None,
            }),
            2 => RawKind::ProcStop { exit_code: Some(0) },
            3 => RawKind::FileCreate {
                file_object: u64::from(b % 6),
                path: name(a),
                new_file: a & 1 == 0,
                truncates: a & 2 == 0,
            },
            4 => RawKind::FileWrite {
                file_object: u64::from(b % 6),
                file_key: u64::from(a % 3),
            },
            5 => RawKind::FileRename {
                file_object: u64::from(b % 6),
                file_key: u64::from(a % 3),
                path: name(b),
            },
            6 => RawKind::RegistryOpen {
                key_object: u64::from(b % 5),
                base: name(a),
                relative: name(b),
                status: u32::from(a & 1),
                created_new: b & 1 == 0,
            },
            7 => RawKind::RegistrySetValue {
                key_object: u64::from(b % 5),
                key_name: if a & 1 == 0 { String::new() } else { name(a) },
                value: "v".into(),
                data_preview: None,
            },
            8 => RawKind::RegistryDelete {
                key_object: u64::from(b % 5),
                key_name: name(a),
                value: None,
            },
            9 => RawKind::Lost {
                count: u64::from(b),
                reason: "fuzz".into(),
            },
            10 => RawKind::Snapshot {
                parent_pid: u32::from(b % 8),
                create_time: time,
                image: name(b),
                session_id: None,
            },
            _ => {
                n.drain(time, &mut out);
                continue;
            }
        };
        let raw = RawEvent {
            time,
            pid,
            thread_id: None,
            source: EventSource::Synthetic,
            kind,
        };
        n.push(raw, &mut out);
        assert!(n.buffered() <= limits.max_buffered);
    }
    n.finish(&mut out);
    assert_eq!(n.buffered(), 0);
    assert_eq!(n.stats().emitted, out.len() as u64);
});
