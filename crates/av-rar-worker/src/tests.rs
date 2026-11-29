// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tests of the worker library: the UnRAR wrapper (several moved here from `av-scan`'s
//! `archive/tests.rs` together with the code, D-80) and the session logic of [`crate::serve`].
//! Payloads are harmless markers; nothing is ever executed.

#![allow(clippy::cast_possible_truncation, clippy::arithmetic_side_effects)]

use std::io;

use av_rar_proto::{
    Done, DoneStatus, EntryEnd, Event, EventKind, FromWorker, Limit, MAX_DICT_KB, Message, Next,
    Open, ProtoError, ToWorker, VERSION, read_message,
};

use crate::rar;
use crate::testkit as kit;
use crate::{Channel, ServeError, serve, walk_container};

const MIB: u64 = 1024 * 1024;
const MARKER: &[u8] = b"harmless worker test payload";

fn open_with(container_len: usize) -> Open {
    Open {
        max_total: 8 * MIB,
        max_entry: 2 * MIB,
        max_entries: 100,
        max_ratio: 200,
        ratio_floor: 64 * 1024,
        deadline_ms: Some(60_000),
        max_dict_kb: MAX_DICT_KB,
        container_len: container_len as u64,
    }
}

/// Records every frame; answers `Stop` after `stop_after` delivered entries (0 = never).
#[derive(Default)]
struct Rec {
    frames: Vec<FromWorker>,
    stop_after: usize,
    delivered: usize,
}

impl Channel for Rec {
    fn send(&mut self, frame: &FromWorker) -> io::Result<()> {
        // Every frame the walk produces must be encodable within the caps.
        frame.encode().expect("frame within the protocol caps");
        self.frames.push(frame.clone());
        Ok(())
    }

    fn next(&mut self) -> io::Result<Next> {
        self.delivered += 1;
        Ok(
            if self.stop_after != 0 && self.delivered >= self.stop_after {
                Next::Stop
            } else {
                Next::Continue
            },
        )
    }
}

/// One delivered entry as the client would see it.
#[derive(Debug)]
struct Got {
    name: String,
    data: Vec<u8>,
    hit: Option<Limit>,
    error: Option<String>,
    declared: Option<u64>,
}

struct Walked {
    frames: Vec<FromWorker>,
    done: Done,
}

impl Walked {
    /// Checks the frame order (every entry ends exactly once, consecutive indexes, data only
    /// inside entries) and returns the delivered entries.
    fn delivered(&self) -> Vec<Got> {
        let mut out = Vec::new();
        let mut current: Option<(String, Vec<u8>)> = None;
        let mut index = 0;
        for frame in &self.frames {
            match frame {
                FromWorker::Entry(e) => {
                    assert!(current.is_none(), "entry inside an entry");
                    assert_eq!(e.index, index, "consecutive indexes");
                    index += 1;
                    current = Some((String::from_utf8(e.name.clone()).unwrap(), Vec::new()));
                }
                FromWorker::Data(d) => current.as_mut().expect("data inside an entry").1.extend(d),
                FromWorker::EntryEnd(EntryEnd::Skipped) => {
                    let (_, data) = current.take().expect("entry end inside an entry");
                    assert!(data.is_empty(), "no data for a skipped entry");
                }
                FromWorker::EntryEnd(EntryEnd::Delivered {
                    declared_size,
                    hit,
                    error,
                }) => {
                    let (name, data) = current.take().expect("entry end inside an entry");
                    out.push(Got {
                        name,
                        data,
                        hit: *hit,
                        error: error.clone(),
                        declared: *declared_size,
                    });
                }
                FromWorker::Event(_) => {}
                other => panic!("unexpected frame during a walk: {other:?}"),
            }
        }
        assert!(current.is_none(), "unfinished entry");
        out
    }

    fn names(&self) -> Vec<String> {
        self.delivered().into_iter().map(|g| g.name).collect()
    }

    fn find(&self, name: &str) -> Got {
        self.delivered()
            .into_iter()
            .find(|g| g.name == name)
            .unwrap_or_else(|| panic!("{name} not delivered: {:?}", self.names()))
    }

    fn events(&self) -> Vec<&Event> {
        self.frames
            .iter()
            .filter_map(|f| match f {
                FromWorker::Event(e) => Some(e),
                _ => None,
            })
            .collect()
    }

    fn kinds(&self) -> Vec<EventKind> {
        self.events().iter().map(|e| e.kind).collect()
    }

    fn announced(&self) -> usize {
        self.frames
            .iter()
            .filter(|f| matches!(f, FromWorker::Entry(_)))
            .count()
    }
}

fn walk_full(data: &[u8], open: &Open, stop_after: usize) -> Walked {
    let mut rec = Rec {
        stop_after,
        ..Rec::default()
    };
    let done = walk_container(data, open, &mut rec).unwrap();
    Walked {
        frames: rec.frames,
        done,
    }
}

fn walk(data: &[u8]) -> Walked {
    walk_full(data, &open_with(data.len()), 0)
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Walk
// ---------------------------------------------------------------------------------------------

#[test]
fn stored_entry_is_delivered() {
    let w = walk(&kit::rar5_stored("marker.bin", MARKER));
    let got = w.find("marker.bin");
    assert_eq!(got.data, MARKER);
    assert_eq!((got.hit, got.error.as_deref()), (None, None));
    assert_eq!(got.declared, Some(MARKER.len() as u64));
    assert!(w.events().is_empty(), "{:?}", w.events());
    assert_eq!(w.done.status, DoneStatus::Complete);
    assert_eq!(w.done.reopens, 0);
}

#[test]
fn rar_spool_file_is_private_and_removed() {
    let data = kit::rar5_stored("marker.bin", MARKER);
    let file = rar::spool_container(&data).unwrap();
    let path = file.path().to_path_buf();
    assert_eq!(std::fs::read(&path).unwrap(), data, "only the container");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    drop(file);
    assert!(!path.exists(), "spool file must be deleted");
}

/// `count` stored entries with a wrong CRC32 followed by a good entry.
fn bad_crc_then_good(count: usize) -> (Vec<String>, Vec<u8>) {
    let names: Vec<String> = (0..count).map(|i| format!("junk{i:02}.bin")).collect();
    let mut entries: Vec<kit::Rar5Entry<'_>> = names
        .iter()
        .map(|name| kit::Rar5Entry::file_bad_crc(name, b"junk"))
        .collect();
    entries.push(kit::Rar5Entry::file("good.bin", MARKER));
    let data = kit::rar5(&entries);
    (names, data)
}

#[test]
fn rar_bad_crc_entries_do_not_hide_what_follows() {
    // Regression (moved from av-scan): a checksum mismatch used to count as "read position lost"
    // and the walk gave up after 8 of them.
    for count in [10, 60] {
        let (names, data) = bad_crc_then_good(count);
        let _ = rar::take_opened_paths();
        let w = walk(&data);
        let opened = rar::take_opened_paths();
        assert_eq!(w.delivered().len(), count + 1, "every entry is delivered");
        for name in &names {
            let junk = w.find(name);
            assert_eq!(junk.data, b"junk");
            assert!(junk.error.is_some(), "{name}: checksum mismatch reported");
        }
        let good = w.find("good.bin");
        assert_eq!(good.data, MARKER);
        assert_eq!((good.hit, good.error.as_deref()), (None, None));
        // Position kept: the archive is opened once, not once per damaged entry.
        assert_eq!(w.done.reopens, 0);
        assert_eq!(opened.len(), 1, "{opened:?}");
        let spool = opened[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            spool.starts_with("av-spool-"),
            "D-35: the private spool copy: {spool}"
        );
        assert!(!opened[0].exists(), "D-35: spool copy removed afterwards");
    }
}

#[test]
fn rar_truncated_entries_do_not_hide_what_follows() {
    // Each entry above the entry-size limit aborts UnRAR mid-entry, which loses the read
    // position: the archive is reopened and fast-forwarded, bounded by the budget.
    let big = noise(4096);
    let names: Vec<String> = (0..40).map(|i| format!("big{i:02}.bin")).collect();
    let mut entries: Vec<kit::Rar5Entry<'_>> = names
        .iter()
        .map(|name| kit::Rar5Entry::file(name, &big))
        .collect();
    entries.push(kit::Rar5Entry::file("good.bin", MARKER));
    let data = kit::rar5(&entries);
    let open = Open {
        max_entry: 1024,
        ..open_with(data.len())
    };
    let w = walk_full(&data, &open, 0);
    assert_eq!(w.delivered().len(), 41);
    for name in &names {
        assert_eq!(w.find(name).hit, Some(Limit::EntrySize));
        assert_eq!(w.find(name).data, big[..1024]);
    }
    assert_eq!(w.find("good.bin").data, MARKER);
    assert_eq!(w.done.reopens, 40, "one reopen per truncated entry");
}

#[test]
fn rar_position_after_an_entry() {
    use crate::rar::{Position, position_after};
    use unrar_sys::{
        ERAR_BAD_DATA, ERAR_NO_MEMORY, ERAR_SUCCESS, ERAR_UNKNOWN, ERAR_UNKNOWN_FORMAT,
    };
    for solid in [false, true] {
        assert_eq!(position_after(ERAR_SUCCESS, false, solid), Position::Next);
        // Checksum mismatch: UnRAR finished the entry.
        assert_eq!(
            position_after(ERAR_BAD_DATA, false, solid),
            Position::NextAfterError
        );
        // The same code after our callback aborted the entry: nothing is known.
        assert_eq!(position_after(ERAR_BAD_DATA, true, solid), Position::Lost);
        assert_eq!(position_after(ERAR_UNKNOWN, true, solid), Position::Lost);
        assert_eq!(position_after(ERAR_UNKNOWN, false, solid), Position::Lost);
        assert_eq!(position_after(ERAR_NO_MEMORY, false, solid), Position::Lost);
        assert_eq!(
            position_after(ERAR_UNKNOWN_FORMAT, true, solid),
            Position::Lost
        );
    }
    assert_eq!(
        position_after(ERAR_UNKNOWN_FORMAT, false, false),
        Position::NextAfterError
    );
    assert_eq!(
        position_after(ERAR_UNKNOWN_FORMAT, false, true),
        Position::Lost
    );
}

#[test]
fn rar_volume_is_walked_from_the_private_copy() {
    // UnRAR opens the next volume before the callback can refuse; the worker only ever opens its
    // own randomly named spool copy, next to which no sibling volume can exist.
    let data = kit::rar5_volume(&[kit::Rar5Entry::file("marker.bin", MARKER)]);
    let _ = rar::take_opened_paths();
    let w = walk(&data);
    let opened = rar::take_opened_paths();
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert!(
        opened[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("av-spool-")
    );
    assert!(!opened[0].exists(), "spool file removed");
    assert_eq!(w.names(), ["marker.bin"]);
    assert_eq!(w.find("marker.bin").data, MARKER);
}

#[test]
fn rar_split_entry_is_walked_from_the_private_copy() {
    // Not flagged as a volume, but the second entry claims to continue in the next volume.
    let split = kit::Rar5Entry {
        split_after: true,
        ..kit::Rar5Entry::file("split.bin", b"first half")
    };
    let data = kit::rar5(&[kit::Rar5Entry::file("marker.bin", MARKER), split]);
    let _ = rar::take_opened_paths();
    let w = walk(&data);
    let opened = rar::take_opened_paths();
    // Opened once for the walk and once more when the split entry loses the read position and
    // the (non-solid) archive is reopened to continue — always the same private spool copy.
    assert_eq!(opened.len(), 2, "{opened:?}");
    assert_eq!(opened.first(), opened.last(), "same spool copy: {opened:?}");
    for p in &opened {
        assert!(!p.exists(), "spool copy removed: {opened:?}");
    }
    assert_eq!(
        w.names().iter().filter(|n| *n == "marker.bin").count(),
        1,
        "delivered exactly once: {:?}",
        w.names()
    );
    assert!(
        w.events().iter().any(|e| e.kind == EventKind::Incomplete
            && e.detail == "rar: multi-volume archive, next volume not opened"),
        "{:?}",
        w.events()
    );
    let split = w.frames.iter().find_map(|f| match f {
        FromWorker::Entry(e) if e.name == b"split.bin" => Some(e.split_after),
        _ => None,
    });
    assert_eq!(split, Some(true), "the split flag is reported");
    assert_eq!(w.announced(), 2);
    assert_eq!(w.done.status, DoneStatus::Partial);
}

#[test]
fn rar_header_layout_matches_the_packed_c_struct() {
    // Canary for the FFI layout (see `RawHeader`): a stored RAR5 entry declares the minimum
    // dictionary of 128 KiB. With an unpacked struct this field would read the hash type (1).
    let file = rar::spool_container(&kit::rar5_stored("marker.bin", MARKER)).unwrap();
    assert_eq!(rar::first_header_dict_kb(file.path()), Some(128));
    let big = kit::Rar5Entry {
        dict_log: 4,
        ..kit::Rar5Entry::file("a", b"b")
    };
    let file = rar::spool_container(&kit::rar5(&[big])).unwrap();
    assert_eq!(rar::first_header_dict_kb(file.path()), Some(2048));
}

#[test]
fn concurrent_rar_walks_are_serialized() {
    let data = kit::rar5_stored("marker.bin", MARKER);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..20 {
                    let w = walk(&data);
                    assert_eq!(w.find("marker.bin").data, MARKER);
                    assert_eq!(w.done.status, DoneStatus::Complete);
                }
            });
        }
    });
}

#[test]
fn dictionary_limit_comes_from_open() {
    let wide = kit::Rar5Entry {
        dict_log: 1, // 256 KiB
        ..kit::Rar5Entry::file("wide.bin", b"data")
    };
    let data = kit::rar5(&[wide, kit::Rar5Entry::file("marker.bin", MARKER)]);
    let open = Open {
        max_dict_kb: 128,
        ..open_with(data.len())
    };
    let w = walk_full(&data, &open, 0);
    assert_eq!(w.names(), ["marker.bin"]);
    assert_eq!(w.kinds(), [EventKind::Unsupported]);
    assert_eq!(
        w.events()[0].detail,
        "rar dictionary of 256 KiB is above the limit"
    );
    // The default (64 MiB) accepts it.
    assert_eq!(walk(&data).names(), ["wide.bin", "marker.bin"]);
}

#[test]
fn encrypted_entry_is_skipped_and_the_rest_is_delivered() {
    let secret = kit::Rar5Entry {
        encrypted: true,
        ..kit::Rar5Entry::file("secret.bin", b"opaque bytes")
    };
    let data = kit::rar5(&[secret, kit::Rar5Entry::file("marker.bin", MARKER)]);
    let w = walk(&data);
    assert_eq!(w.names(), ["marker.bin"]);
    assert_eq!(w.kinds(), [EventKind::Encrypted]);
    assert_eq!(w.announced(), 2);
    assert!(
        w.frames
            .iter()
            .any(|f| matches!(f, FromWorker::Entry(e) if e.encrypted))
    );
    assert_eq!(w.done.status, DoneStatus::Partial);
}

#[test]
fn directories_are_announced_but_not_delivered() {
    let data = kit::rar5(&[
        kit::Rar5Entry::dir("dir"),
        kit::Rar5Entry::file("dir/marker.bin", MARKER),
    ]);
    let w = walk(&data);
    assert_eq!(w.names(), ["dir/marker.bin"]);
    assert_eq!(w.announced(), 2);
    assert!(
        w.frames
            .iter()
            .any(|f| matches!(f, FromWorker::Entry(e) if e.is_dir))
    );
    assert_eq!(w.done.status, DoneStatus::Complete);
}

#[test]
fn worker_limits_are_enforced() {
    let entries: Vec<(String, Vec<u8>)> = (0..30).map(|i| (format!("f{i}"), vec![1])).collect();
    let rar: Vec<kit::Rar5Entry<'_>> = entries
        .iter()
        .map(|(n, d)| kit::Rar5Entry::file(n, d))
        .collect();
    let data = kit::rar5(&rar);
    let open = Open {
        max_entries: 10,
        ..open_with(data.len())
    };
    let w = walk_full(&data, &open, 0);
    assert_eq!(w.delivered().len(), 10);
    assert_eq!(w.announced(), 10, "the 11th entry is never announced");
    assert_eq!(w.kinds(), [EventKind::Limit(Limit::Entries)]);

    let big = noise(3 * 1024 * 1024 / 2);
    let data = kit::rar5(&[
        kit::Rar5Entry::file("a", &big),
        kit::Rar5Entry::file("b", &big),
        kit::Rar5Entry::file("c", &big),
        kit::Rar5Entry::file("d", &big),
    ]);
    let open = Open {
        max_total: 4 * MIB,
        ..open_with(data.len())
    };
    let w = walk_full(&data, &open, 0);
    // The client answers Continue here (the recording channel); a real client halts on a
    // total-bytes hit, but the worker's own budget is exhausted either way.
    let got = w.delivered();
    assert_eq!(got[2].hit, Some(Limit::TotalBytes));
    assert_eq!(got[2].data.len() as u64, MIB);
    let total: u64 = got.iter().map(|g| g.data.len() as u64).sum();
    assert_eq!(total, 4 * MIB, "never more than the total budget");
}

#[test]
fn stop_reports_whether_entries_remained() {
    let three = kit::rar5(&[
        kit::Rar5Entry::file("a", MARKER),
        kit::Rar5Entry::file("b", MARKER),
        kit::Rar5Entry::file("c", MARKER),
    ]);
    let w = walk_full(&three, &open_with(three.len()), 1);
    assert_eq!(w.names(), ["a"]);
    assert!(w.done.entries_remained);
    let w = walk_full(&three, &open_with(three.len()), 3);
    assert_eq!(w.names(), ["a", "b", "c"]);
    assert!(!w.done.entries_remained);
}

#[test]
fn expired_deadline_stops_the_walk() {
    let data = kit::rar5_stored("marker.bin", MARKER);
    let open = Open {
        deadline_ms: Some(0),
        ..open_with(data.len())
    };
    // The worker's clock starts when the walk starts; spooling alone takes longer than 0 ms.
    let w = walk_full(&data, &open, 0);
    assert!(w.delivered().is_empty());
    assert_eq!(w.announced(), 0);
    assert_eq!(w.kinds()[0], EventKind::Limit(Limit::Deadline));
    // Only when another test thread held the UnRAR lock: the lock-wait note (module docs).
    for e in &w.events()[1..] {
        assert_eq!(e.kind, EventKind::Incomplete, "{:?}", w.events());
        assert!(e.detail.contains("waiting for another RAR scan"), "{e:?}");
    }
    assert_eq!(w.done.status, DoneStatus::Partial);
}

#[test]
fn garbage_is_unscanned_and_malformed() {
    for data in [noise(4096), Vec::new()] {
        let w = walk(&data);
        assert!(w.delivered().is_empty());
        assert_eq!(w.done.status, DoneStatus::Unscanned);
        assert!(w.kinds().contains(&EventKind::Unscanned), "{:?}", w.kinds());
    }
    assert!(walk(&noise(4096)).kinds().contains(&EventKind::Malformed));
}

#[test]
fn every_truncation_and_bit_flip_respects_the_frame_rules() {
    let data = kit::rar5(&[
        kit::Rar5Entry::dir("dir"),
        kit::Rar5Entry::file("dir/marker.bin", MARKER),
        kit::Rar5Entry::file("b.txt", b"hello world"),
    ]);
    let mut inputs: Vec<Vec<u8>> = (0..data.len()).map(|len| data[..len].to_vec()).collect();
    let mut x = 0x2545_F491_4F6C_DD1Du64;
    for _ in 0..200 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut mutated = data.clone();
        let pos = (x % mutated.len() as u64) as usize;
        mutated[pos] ^= 1 << (x % 8);
        inputs.push(mutated);
    }
    for input in inputs {
        let w = walk(&input);
        // `delivered` asserts the frame order; the budget bounds every entry.
        for got in w.delivered() {
            assert!(got.data.len() as u64 <= 2 * MIB);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

fn client_stream(frames: &[ToWorker]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        out.extend(f.encode().unwrap());
    }
    out
}

fn session(container: &[u8], answers: usize) -> Vec<ToWorker> {
    let mut frames = vec![
        ToWorker::Hello { version: VERSION },
        ToWorker::Open(open_with(container.len())),
    ];
    frames.extend(container.chunks(7).map(|c| ToWorker::Data(c.to_vec())));
    frames.push(ToWorker::End);
    frames.extend((0..answers).map(|_| ToWorker::Next(Next::Continue)));
    frames
}

fn worker_frames(output: &[u8]) -> Vec<FromWorker> {
    let mut reader = output;
    let mut out = Vec::new();
    loop {
        match read_message::<FromWorker, _>(&mut reader) {
            Ok(frame) => out.push(frame),
            Err(ProtoError::Eof) => return out,
            Err(e) => panic!("worker output is not a frame stream: {e}"),
        }
    }
}

#[test]
fn a_complete_session() {
    let container = kit::rar5(&[
        kit::Rar5Entry::file("a", MARKER),
        kit::Rar5Entry::file("b", MARKER),
    ]);
    let input = client_stream(&session(&container, 2));
    let mut output = Vec::new();
    serve(input.as_slice(), &mut output).unwrap();
    let frames = worker_frames(&output);
    assert!(matches!(
        frames.first(),
        Some(FromWorker::HelloAck {
            version: VERSION,
            ..
        })
    ));
    assert!(matches!(
        frames.last(),
        Some(FromWorker::Done(Done {
            status: DoneStatus::Complete,
            ..
        }))
    ));
    let data: Vec<&Vec<u8>> = frames
        .iter()
        .filter_map(|f| match f {
            FromWorker::Data(d) => Some(d),
            _ => None,
        })
        .collect();
    assert_eq!(data, [&MARKER.to_vec(), &MARKER.to_vec()]);
}

fn serve_err(input: &[u8]) -> (ServeError, Vec<FromWorker>) {
    let mut output = Vec::new();
    let err = serve(input, &mut output).unwrap_err();
    (err, worker_frames(&output))
}

#[test]
fn hostile_clients_end_the_session() {
    let container = kit::rar5_stored("a", MARKER);
    // Wrong version: the worker still answers with its own, then hangs up.
    let (err, frames) = serve_err(&client_stream(&[ToWorker::Hello { version: 2 }]));
    assert!(matches!(err, ServeError::Unexpected(_)), "{err}");
    assert!(matches!(frames.as_slice(), [FromWorker::HelloAck { .. }]));
    // Not starting with Hello.
    let (err, frames) = serve_err(&client_stream(&[ToWorker::End]));
    assert!(matches!(err, ServeError::Unexpected(_)), "{err}");
    assert!(frames.is_empty());
    // Data before Open.
    let (err, _) = serve_err(&client_stream(&[
        ToWorker::Hello { version: VERSION },
        ToWorker::Data(vec![1]),
    ]));
    assert!(matches!(err, ServeError::Unexpected(_)), "{err}");
    // More data than announced.
    let mut frames = session(&container, 0);
    frames.insert(frames.len() - 1, ToWorker::Data(vec![0]));
    let (err, _) = serve_err(&client_stream(&frames));
    assert!(matches!(err, ServeError::Unexpected(_)), "{err}");
    // Less data than announced.
    let mut frames = session(&container, 0);
    frames.remove(2);
    let (err, _) = serve_err(&client_stream(&frames));
    assert!(matches!(err, ServeError::Unexpected(_)), "{err}");
    // A Next frame in place of the container.
    let (err, _) = serve_err(&client_stream(&[
        ToWorker::Hello { version: VERSION },
        ToWorker::Open(open_with(1)),
        ToWorker::Next(Next::Continue),
    ]));
    assert!(matches!(err, ServeError::Unexpected(_)), "{err}");
    // The client vanishes instead of answering a delivered entry.
    let (err, frames) = serve_err(&client_stream(&session(&container, 0)));
    assert!(matches!(err, ServeError::Io(_)), "{err}");
    assert!(!frames.iter().any(|f| matches!(f, FromWorker::Done(_))));
    // A worker frame sent by the client, garbage, an over-long frame.
    let ack = FromWorker::HelloAck {
        version: VERSION,
        worker_version: String::new(),
    }
    .encode()
    .unwrap();
    let (err, _) = serve_err(&ack);
    assert!(
        matches!(err, ServeError::Protocol(ProtoError::UnknownType(0x81))),
        "{err}"
    );
    let (err, _) = serve_err(b"not a frame at all");
    assert!(
        matches!(err, ServeError::Protocol(ProtoError::BadMagic)),
        "{err}"
    );
    let mut long = b"AVR1\x03".to_vec();
    long.extend_from_slice(&u32::MAX.to_le_bytes());
    let mut stream = client_stream(&[
        ToWorker::Hello { version: VERSION },
        ToWorker::Open(open_with(1)),
    ]);
    stream.extend(long);
    let (err, _) = serve_err(&stream);
    assert!(
        matches!(err, ServeError::Protocol(ProtoError::FrameTooLong(_))),
        "{err}"
    );
}
