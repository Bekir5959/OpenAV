// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A noisy emulation cannot corrupt protocol frames (D-98 (a), D-107).
//!
//! No libtest harness (`harness = false`): the test binary starts itself as a child with
//! `--child`. The child isolates its standard handles exactly like the worker program
//! (`av_emu_worker::isolate_stdio`), then makes noise on every channel libmwemu could use —
//! `println!`/`eprintln!`, direct writes to the standard output and error, libmwemu's own
//! unconditional `println!` (`Maps::print_maps`), a read from standard input — and serves a full
//! session on the private pipes with the testkit write → execute stub. The parent checks that
//! the child's standard output carries exactly the protocol frames (handshake, facts, the EICAR
//! dump, `Done`) and nothing else, and that its standard error is empty.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{BufReader, Read, Write};
use std::process::{Command, Stdio};

use av_emu_proto::{
    Arch, FromWorker, Limits, MAX_DATA, Message, Request, SampleKind, ToWorker, VERSION,
    split_frame,
};
use av_testkit::emu::{StubArch, write_execute_stub};

const NOISE: &str = "NOISE-THAT-MUST-NOT-REACH-THE-CLIENT";

fn child() {
    let pipes = av_emu_worker::isolate_stdio().expect("isolate the standard handles");
    println!("{NOISE} println");
    eprintln!("{NOISE} eprintln");
    std::io::stdout()
        .write_all(format!("{NOISE} stdout\n").as_bytes())
        .unwrap();
    std::io::stderr()
        .write_all(format!("{NOISE} stderr\n").as_bytes())
        .unwrap();
    // libmwemu's own unconditional output.
    let emu = libmwemu::emu64();
    emu.maps.print_maps();
    // Standard input is the null device now: nothing of the protocol can be consumed here.
    let mut stolen = Vec::new();
    std::io::stdin().read_to_end(&mut stolen).unwrap();
    assert!(
        stolen.is_empty(),
        "standard input still reaches the protocol"
    );
    std::io::stdout().flush().unwrap();
    av_emu_worker::serve(BufReader::new(pipes.input), pipes.output).expect("serve the session");
    println!("{NOISE} after the session");
}

fn parent() {
    let sample = write_execute_stub(StubArch::X64);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg("--child")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = Vec::new();
    input.extend(ToWorker::Hello { version: VERSION }.encode().unwrap());
    input.extend(
        ToWorker::Request(Request {
            kind: SampleKind::Code,
            arch: Arch::X64,
            limits: Limits {
                max_instructions: 1_000_000,
                max_wall_ms: 20_000,
                max_memory: 64 << 20,
                max_dumps: 4,
                max_dump_bytes: 1 << 20,
                max_trace: 16,
            },
            sample_len: u64::try_from(sample.len()).unwrap(),
            start_rva: None,
        })
        .encode()
        .unwrap(),
    );
    for chunk in sample.chunks(MAX_DATA) {
        input.extend(ToWorker::Data(chunk.to_vec()).encode().unwrap());
    }
    input.extend(ToWorker::End.encode().unwrap());
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&input).unwrap();
    drop(stdin);
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    let mut stderr = Vec::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "child failed: {status}");
    assert!(
        stderr.is_empty(),
        "standard error not isolated: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        !stdout.windows(NOISE.len()).any(|w| w == NOISE.as_bytes()),
        "noise reached the protocol"
    );
    // Exactly a sequence of whole, decodable worker frames, ending with Done.
    let mut rest = stdout.as_slice();
    let mut frames = Vec::new();
    while !rest.is_empty() {
        let (ty, payload, used) = split_frame(rest)
            .expect("a valid frame header")
            .expect("a complete frame");
        frames.push(FromWorker::decode(ty, payload).expect("a decodable frame"));
        rest = &rest[used..];
    }
    assert!(matches!(frames.first(), Some(FromWorker::HelloAck { .. })));
    assert!(matches!(frames.last(), Some(FromWorker::Done(_))));
    let dump: Vec<u8> = frames
        .iter()
        .filter_map(|f| match f {
            FromWorker::DumpData(d) => Some(d.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(dump, av_testkit::eicar());
    println!("stdio_isolation: ok ({} frames)", frames.len());
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--child") {
        child();
    } else {
        parent();
    }
}
