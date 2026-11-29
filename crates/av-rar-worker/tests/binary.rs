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

/// Starts the program with `--spool-dir dir` (D-89).
fn spawn_in(dir: &std::path::Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_av-rar-worker"))
        .arg("--spool-dir")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn open_for(container: &[u8]) -> Open {
    Open {
        max_total: 1 << 20,
        max_entry: 1 << 20,
        max_entries: 100,
        max_ratio: 200,
        ratio_floor: 64 << 10,
        deadline_ms: Some(30_000),
        max_dict_kb: 64 * 1024,
        container_len: container.len() as u64,
    }
}

fn spool_files(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// Sends `Hello`, `Open` and the first half of `container` (not `End`) and waits until the
/// spool file exists in `dir`.
fn start_spooling(child: &mut std::process::Child, dir: &std::path::Path, container: &[u8]) {
    let stdin = child.stdin.as_mut().unwrap();
    for msg in [
        ToWorker::Hello { version: VERSION },
        ToWorker::Open(open_for(container)),
        ToWorker::Data(container[..container.len() / 2].to_vec()),
    ] {
        stdin.write_all(&msg.encode().unwrap()).unwrap();
    }
    stdin.flush().unwrap();
    let start = std::time::Instant::now();
    while spool_files(dir).is_empty() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "no spool file appeared"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// M-1 (D-89): with `--spool-dir` the spool file is created in that directory (named like
/// the default one), and a worker whose client hangs up mid-walk ends by itself and removes it.
#[test]
fn spool_goes_into_the_given_directory_and_a_cooperative_end_removes_it() {
    let dir = tempfile::tempdir().unwrap();
    let container = testkit::rar5(&[
        testkit::Rar5Entry::file("one.txt", MARKER),
        testkit::Rar5Entry::file("two.txt", MARKER),
    ]);
    let mut child = spawn_in(dir.path());
    start_spooling(&mut child, dir.path(), &container);
    let files = spool_files(dir.path());
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(
        files[0].starts_with("av-spool-") && files[0].ends_with(".bin"),
        "{files:?}"
    );
    let mut stdin = child.stdin.take().unwrap();
    for msg in [
        ToWorker::Data(container[container.len() / 2..].to_vec()),
        ToWorker::End,
    ] {
        stdin.write_all(&msg.encode().unwrap()).unwrap();
    }
    stdin.flush().unwrap();
    // Read up to the first entry's end; the worker now waits for `Next`.
    let mut stdout = child.stdout.take().unwrap();
    loop {
        match read_message::<FromWorker, _>(&mut stdout).unwrap() {
            FromWorker::EntryEnd(_) => break,
            FromWorker::Done(_) => panic!("the walk ended before the first entry's end"),
            _ => {}
        }
    }
    // The client hangs up (as the scanner does when it stops a walk).
    drop(stdin);
    drop(stdout);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(2), "a session cut short");
    assert!(
        spool_files(dir.path()).is_empty(),
        "the worker removed its spool"
    );
}

/// M-1 (D-89): a killed worker cannot remove its spool file — only the client's removal of
/// its private spool directory does (`av_scan::archive::rar`), which is why the client owns it.
#[test]
fn killed_worker_leaves_its_spool_behind() {
    let dir = tempfile::tempdir().unwrap();
    let container = testkit::rar5_stored("one.txt", MARKER);
    let mut child = spawn_in(dir.path());
    start_spooling(&mut child, dir.path(), &container);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(spool_files(dir.path()).len(), 1);
}

#[test]
fn invalid_arguments_are_refused_before_a_session() {
    for args in [
        &["--bogus"][..],
        &["--spool-dir"][..],
        &["--spool-dir", "a", "b"][..],
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_av-rar-worker"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(64), "{args:?}");
        assert!(status.stdout.is_empty());
    }
}
