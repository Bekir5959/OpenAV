// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_rar_worker::serve` with an arbitrary client byte stream (a hostile or broken
//! scanner). Byte 0 selects raw input or a valid `Hello` + `Open` prefix followed by the rest as
//! further frames/bytes.
//!
//! Invariants: no panic, terminates, and everything the worker writes is a well-formed frame
//! stream that starts with `HelloAck` (or is empty) and contains at most one `Done`, at the end.
#![no_main]

use av_rar_proto::{FromWorker, Message, Open, ProtoError, ToWorker, VERSION, read_message};
use av_rar_worker::serve;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut input = Vec::new();
    if mode & 1 != 0 {
        input.extend(ToWorker::Hello { version: VERSION }.encode().unwrap());
        input.extend(
            ToWorker::Open(Open {
                max_total: 1 << 20,
                max_entry: 256 << 10,
                max_entries: 32,
                max_ratio: 200,
                ratio_floor: 64 << 10,
                deadline_ms: Some(5_000),
                max_dict_kb: 64 * 1024,
                container_len: u64::from(mode >> 1),
            })
            .encode()
            .unwrap(),
        );
    }
    input.extend_from_slice(rest);
    let mut output = Vec::new();
    let _ = serve(input.as_slice(), &mut output);

    let mut reader = output.as_slice();
    let mut frames = Vec::new();
    loop {
        match read_message::<FromWorker, _>(&mut reader) {
            Ok(frame) => frames.push(frame),
            Err(ProtoError::Eof) => break,
            Err(e) => panic!("worker output is not a frame stream: {e}"),
        }
    }
    if let Some(first) = frames.first() {
        assert!(matches!(first, FromWorker::HelloAck { .. }), "{first:?}");
    }
    let dones = frames
        .iter()
        .filter(|f| matches!(f, FromWorker::Done(_)))
        .count();
    assert!(dones <= 1);
    if dones == 1 {
        assert!(matches!(frames.last(), Some(FromWorker::Done(_))));
    }
});
