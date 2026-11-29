// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! End-to-end tests of the `av-rar-worker` program over real pipes. Payloads are harmless
//! markers; the archive is never extracted to disk and nothing is executed but the worker.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use av_rar_proto::{
    DoneStatus, EntryEnd, FromWorker, Message, Next, Open, ProtoError, ToWorker, VERSION,
    read_message,
};

#[path = "../src/testkit.rs"]
#[allow(dead_code)]
mod testkit;

const MARKER: &[u8] = b"harmless worker test payload";

fn run(input: &[u8]) -> (Option<i32>, Vec<u8>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_av-rar-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    // Write on another thread: the worker may answer before it has read everything.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut output)
        .unwrap();
    writer.join().unwrap();
    let status = child.wait().unwrap();
    (status.code(), output)
}

fn frames(output: &[u8]) -> Vec<FromWorker> {
    let mut reader = output;
    let mut out = Vec::new();
    loop {
        match read_message::<FromWorker, _>(&mut reader) {
            Ok(frame) => out.push(frame),
            Err(ProtoError::Eof) => return out,
            Err(e) => panic!("stdout carries something other than frames: {e}"),
        }
    }
}

fn session(container: &[u8], answers: usize) -> Vec<u8> {
    let mut msgs = vec![
        ToWorker::Hello { version: VERSION },
        ToWorker::Open(Open {
            max_total: 1 << 20,
            max_entry: 1 << 20,
            max_entries: 100,
            max_ratio: 200,
            ratio_floor: 64 << 10,
            deadline_ms: Some(30_000),
            max_dict_kb: 64 * 1024,
            container_len: container.len() as u64,
        }),
        ToWorker::Data(container.to_vec()),
        ToWorker::End,
    ];
    msgs.extend((0..answers).map(|_| ToWorker::Next(Next::Continue)));
    msgs.iter().flat_map(|m| m.encode().unwrap()).collect()
}

#[test]
fn the_program_walks_a_container_over_its_pipes() {
    let container = testkit::rar5(&[
        testkit::Rar5Entry::dir("dir"),
        testkit::Rar5Entry::file("dir/marker.bin", MARKER),
    ]);
    let (code, output) = run(&session(&container, 1));
    assert_eq!(code, Some(0));
    let frames = frames(&output);
    assert!(matches!(
        frames.first(),
        Some(FromWorker::HelloAck {
            version: VERSION,
            ..
        })
    ));
    let data: Vec<u8> = frames
        .iter()
        .filter_map(|f| match f {
            FromWorker::Data(d) => Some(d.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(data, MARKER);
    assert!(frames.iter().any(|f| matches!(
        f,
        FromWorker::EntryEnd(EntryEnd::Delivered {
            error: None,
            hit: None,
            ..
        })
    )));
    match frames.last() {
        Some(FromWorker::Done(done)) => assert_eq!(done.status, DoneStatus::Complete),
        other => panic!("no Done frame: {other:?}"),
    }
}

#[test]
fn the_program_refuses_a_broken_session() {
    let (code, output) = run(b"definitely not a frame");
    assert_eq!(code, Some(2));
    assert!(output.is_empty(), "nothing is sent before a valid Hello");
    // The client disappears in the middle of the walk.
    let container = testkit::rar5_stored("marker.bin", MARKER);
    let (code, output) = run(&session(&container, 0));
    assert_eq!(code, Some(2));
    assert!(
        !frames(&output)
            .iter()
            .any(|f| matches!(f, FromWorker::Done(_)))
    );
}
