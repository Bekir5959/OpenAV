// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Unit tests and seeded round-trip property tests (no external property-testing crate: the
//! protocol crate has no dependencies, not even dev-dependencies).

// Test arithmetic on small generated values; the crate-level denial is for the codec.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::fltmgr::{FLT_HEADER_LEN, MessageHeader, ReplyHeader, USER_VERDICT_REPLY_LEN};

fn request(path: &[u16]) -> ExecRequest<'_> {
    ExecRequest {
        request_id: 7,
        pid: 4242,
        process_create_time: 133_000_000_000_000_000,
        volume_serial: 0x1234_5678_9abc_def0,
        file_id: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        flags: ExecFlags::IMAGE.union(ExecFlags::REMOVABLE),
        path: WidePath::Units(path),
    }
}

fn stats() -> Stats {
    Stats {
        requests: 10,
        allowed_verdicts: 8,
        blocked_verdicts: 1,
        denied: 1,
        no_client: 2,
        timeouts: 3,
        bad_replies: 4,
        busy: 5,
        failures: 6,
        not_sent: u64::MAX,
        process_denied: 7,
        frozen_denied: 8,
        registry_denied: 9,
        registry_audited: u64::MAX - 1,
        mode: Mode::Enforce,
        protected_pids: 2,
        frozen_pids: 3,
    }
}

fn encode(msg: &Message<'_>) -> Vec<u8> {
    let mut buf = vec![0u8; msg.encoded_len()];
    let n = msg.encode(&mut buf).unwrap();
    assert_eq!(n, buf.len());
    buf
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn port_name_constants_agree() {
    assert_eq!(PORT_NAME_UTF16.to_vec(), wide(PORT_NAME));
    assert_eq!(PORT_NAME, "\\OpenAvPort");
}

#[test]
fn exec_request_layout_is_fixed() {
    let path = wide("\\Device\\HarddiskVolume2\\a.exe");
    let mut buf = vec![0u8; MAX_EXEC_REQUEST_LEN];
    let n = encode_exec_request(&mut buf, &request(&path)).unwrap();
    buf.truncate(n);
    assert_eq!(n, HEADER_LEN + EXEC_REQUEST_FIXED_LEN + 2 * path.len());
    assert_eq!(&buf[0..4], b"OAVD");
    assert_eq!(&buf[4..6], &2u16.to_le_bytes());
    assert_eq!(&buf[6..8], &0x0101u16.to_le_bytes());
    let body_len = u32::try_from(EXEC_REQUEST_FIXED_LEN + 2 * path.len()).unwrap();
    assert_eq!(&buf[8..12], &body_len.to_le_bytes());
    assert_eq!(&buf[12..16], &[0; 4]);
    let body = &buf[HEADER_LEN..];
    assert_eq!(&body[0..8], &7u64.to_le_bytes());
    assert_eq!(&body[8..16], &4242u64.to_le_bytes());
    assert_eq!(&body[16..24], &133_000_000_000_000_000u64.to_le_bytes());
    assert_eq!(&body[24..32], &0x1234_5678_9abc_def0u64.to_le_bytes());
    assert_eq!(
        &body[32..48],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );
    assert_eq!(&body[48..50], &5u16.to_le_bytes());
    assert_eq!(
        &body[50..52],
        &u16::try_from(path.len()).unwrap().to_le_bytes()
    );
    assert_eq!(&body[52..56], &[0; 4]);
    assert_eq!(&body[56..58], &u16::from(b'\\').to_le_bytes());

    let Message::ExecRequest(back) = Message::decode_from_driver(&buf).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(back, request(&path));
    assert_eq!(
        back.path.chars().collect::<String>(),
        "\\Device\\HarddiskVolume2\\a.exe"
    );
}

#[test]
fn fixed_lengths() {
    assert_eq!(EXEC_VERDICT_LEN, 32);
    assert_eq!(STATS_LEN, 136);
    assert_eq!(MAX_CONTROL_LEN, 24);
    assert_eq!(MAX_EXEC_REQUEST_LEN, 2120);
    assert_eq!(EXEC_REQUEST_FIXED_LEN, 56);
    assert_eq!(USER_VERDICT_REPLY_LEN, 48);
    let verdict = ExecVerdict {
        request_id: u64::MAX,
        verdict: Verdict::Block,
    };
    let mut buf = [0u8; EXEC_VERDICT_LEN];
    assert_eq!(
        encode_exec_verdict(&mut buf, &verdict),
        Ok(EXEC_VERDICT_LEN)
    );
    assert_eq!(&buf[16..24], &u64::MAX.to_le_bytes());
    assert_eq!(&buf[24..28], &1u32.to_le_bytes());
    assert_eq!(&buf[28..32], &[0; 4]);
    assert_eq!(decode_exec_verdict(&buf), Ok(verdict));

    let mut buf = [0u8; STATS_LEN];
    assert_eq!(encode_stats(&mut buf, &stats()), Ok(STATS_LEN));
    assert_eq!(&buf[16..24], &10u64.to_le_bytes());
    assert_eq!(&buf[88..96], &u64::MAX.to_le_bytes());
    assert_eq!(&buf[96..104], &7u64.to_le_bytes());
    assert_eq!(&buf[120..128], &(u64::MAX - 1).to_le_bytes());
    assert_eq!(&buf[128..131], &[2, 2, 3]);
    assert_eq!(&buf[131..136], &[0; 5]);
    assert_eq!(Message::decode(&buf), Ok(Message::Stats(stats())));

    for (control, len) in [
        (Control::SetMode(Mode::Audit), 24),
        (Control::ProtectPid(1), 24),
        (Control::UnprotectPid(u64::MAX), 24),
        (Control::QueryStats, 16),
        (Control::FreezePid(1), 24),
        (Control::UnfreezePid(u64::MAX), 24),
    ] {
        let mut buf = [0u8; MAX_CONTROL_LEN];
        assert_eq!(encode_control(&mut buf, &control), Ok(len));
        assert_eq!(decode_control(&buf[..len]), Ok(control));
    }
    let mut buf = [0u8; MAX_CONTROL_LEN];
    encode_control(&mut buf, &Control::SetMode(Mode::Enforce)).unwrap();
    assert_eq!(&buf[16..20], &2u32.to_le_bytes());
}

#[test]
fn entry_points_check_the_kind_and_length() {
    let mut buf = [0u8; MAX_CONTROL_LEN];
    let n = encode_control(&mut buf, &Control::ProtectPid(5)).unwrap();
    assert_eq!(
        decode_exec_verdict(&buf[..n]),
        Err(Error::UnexpectedKind(0x0302))
    );
    let mut verdict = [0u8; EXEC_VERDICT_LEN];
    encode_exec_verdict(
        &mut verdict,
        &ExecVerdict {
            request_id: 1,
            verdict: Verdict::Allow,
        },
    )
    .unwrap();
    // A verdict is longer than any control message: refused by length first.
    assert_eq!(decode_control(&verdict), Err(Error::BadLength));
    let mut long = [0u8; MAX_CONTROL_LEN + 1];
    long[..n].copy_from_slice(&buf[..n]);
    assert_eq!(decode_control(&long), Err(Error::BadLength));
    // Directions.
    assert_eq!(
        Message::decode_from_driver(&verdict),
        Err(Error::UnexpectedKind(0x0201))
    );
    let mut st = [0u8; STATS_LEN];
    encode_stats(&mut st, &stats()).unwrap();
    assert_eq!(
        Message::decode_from_service(&st),
        Err(Error::UnexpectedKind(0x0102))
    );
}

#[test]
fn header_errors() {
    let mut good = vec![0u8; HEADER_LEN];
    encode_control(&mut good, &Control::QueryStats).unwrap();
    assert_eq!(Message::decode(&good[..15]), Err(Error::Truncated));
    assert_eq!(Message::decode(&[]), Err(Error::Truncated));
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(Message::decode(&bad), Err(Error::BadMagic));
    let mut bad = good.clone();
    bad[4] = 1;
    assert_eq!(Message::decode(&bad), Err(Error::UnsupportedVersion(1)));
    let mut bad = good.clone();
    bad[6] = 0x99;
    assert_eq!(Message::decode(&bad), Err(Error::UnknownKind(0x0399)));
    let mut bad = good.clone();
    bad[12] = 1;
    assert_eq!(Message::decode(&bad), Err(Error::ReservedNotZero));
    let mut bad = good.clone();
    bad.push(0);
    assert_eq!(Message::decode(&bad), Err(Error::TrailingBytes));
    let mut bad = good.clone();
    bad[8] = 4;
    bad.extend_from_slice(&[0; 4]);
    assert_eq!(Message::decode(&bad), Err(Error::BadLength));
    let mut bad = good;
    bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Message::decode(&bad), Err(Error::BadLength));
    // A verdict header announcing its body, with the body missing.
    let mut v = [0u8; EXEC_VERDICT_LEN];
    encode_exec_verdict(
        &mut v,
        &ExecVerdict {
            request_id: 1,
            verdict: Verdict::Allow,
        },
    )
    .unwrap();
    assert_eq!(decode_exec_verdict(&v[..20]), Err(Error::Truncated));
}

#[test]
fn exec_request_field_errors() {
    let path = wide("C");
    let base = encode(&Message::ExecRequest(request(&path)));
    let body = HEADER_LEN;
    let patch = |at: usize, bytes: &[u8]| {
        let mut b = base.clone();
        b[at..at + bytes.len()].copy_from_slice(bytes);
        Message::decode(&b).map(|_| ())
    };
    // PID zero; creation time zero is allowed (unavailable).
    assert_eq!(patch(body + 8, &0u64.to_le_bytes()), Err(Error::OutOfRange));
    assert_eq!(patch(body + 16, &0u64.to_le_bytes()), Ok(()));
    // Unknown flag bits, both or neither of IMAGE/DATA, a cut-path flag on a short path.
    assert_eq!(
        patch(body + 48, &0x10u16.to_le_bytes()),
        Err(Error::BadFlags)
    );
    assert_eq!(patch(body + 48, &3u16.to_le_bytes()), Err(Error::BadFlags));
    assert_eq!(patch(body + 48, &4u16.to_le_bytes()), Err(Error::BadFlags));
    assert_eq!(patch(body + 48, &9u16.to_le_bytes()), Err(Error::BadFlags));
    assert_eq!(patch(body + 48, &2u16.to_le_bytes()), Ok(()));
    // Unit count not matching the body length, above the cap; a NUL unit.
    assert_eq!(patch(body + 50, &2u16.to_le_bytes()), Err(Error::BadLength));
    assert_eq!(patch(body + 50, &0u16.to_le_bytes()), Err(Error::BadLength));
    assert_eq!(
        patch(
            body + 50,
            &u16::try_from(MAX_PATH_UNITS + 1).unwrap().to_le_bytes()
        ),
        Err(Error::PathTooLong)
    );
    assert_eq!(patch(body + 56, &[0, 0]), Err(Error::PathHasNul));
    // Reserved bytes after the unit count.
    assert_eq!(patch(body + 52, &[0, 0, 1, 0]), Err(Error::ReservedNotZero));
    // Body shorter than the fixed part.
    let mut short = base.clone();
    short[8..12].copy_from_slice(&55u32.to_le_bytes());
    short.truncate(HEADER_LEN + 55);
    assert_eq!(Message::decode(&short), Err(Error::BadLength));
}

#[test]
fn a_process_creation_is_always_an_image() {
    let path: Vec<u16> = "\\Device\\HarddiskVolume3\\a.exe".encode_utf16().collect();
    let mut r = request(&path);
    r.flags = ExecFlags::IMAGE.union(ExecFlags::PROCESS);
    let mut buf = vec![0u8; MAX_EXEC_REQUEST_LEN];
    let n = encode_exec_request(&mut buf, &r).unwrap();
    assert_eq!(Message::decode(&buf[..n]), Ok(Message::ExecRequest(r)));
    r.flags = ExecFlags::DATA.union(ExecFlags::PROCESS);
    assert_eq!(encode_exec_request(&mut buf, &r), Err(Error::BadFlags));
    // The same bits written by hand are refused by the decoder too.
    r.flags = ExecFlags::DATA;
    let n = encode_exec_request(&mut buf, &r).unwrap();
    let at = HEADER_LEN + 48;
    let bits = ExecFlags::DATA.union(ExecFlags::PROCESS).bits();
    buf[at..at + 2].copy_from_slice(&bits.to_le_bytes());
    assert_eq!(Message::decode(&buf[..n]), Err(Error::BadFlags));
    assert_eq!(ExecFlags::from_bits(0x20), Err(Error::BadFlags));
}

#[test]
fn path_limits() {
    let longest = vec![u16::from(b'a'); MAX_PATH_UNITS];
    let mut r = request(&longest);
    r.flags = ExecFlags::DATA.union(ExecFlags::PATH_TRUNCATED);
    let mut buf = vec![0u8; MAX_EXEC_REQUEST_LEN];
    assert_eq!(encode_exec_request(&mut buf, &r), Ok(MAX_EXEC_REQUEST_LEN));
    assert_eq!(Message::decode(&buf), Ok(Message::ExecRequest(r)));
    assert_eq!(
        encode_exec_request(&mut buf[..MAX_EXEC_REQUEST_LEN - 1], &r),
        Err(Error::BufferTooSmall)
    );

    let too_long = vec![u16::from(b'a'); MAX_PATH_UNITS + 1];
    let mut big = vec![0u8; MAX_EXEC_REQUEST_LEN + 2];
    assert_eq!(
        encode_exec_request(&mut big, &request(&too_long)),
        Err(Error::PathTooLong)
    );
    assert_eq!(
        encode_exec_request(&mut big, &request(&[u16::from(b'a'), 0])),
        Err(Error::PathHasNul)
    );
    // Empty path is allowed (name unavailable); unpaired surrogates are carried as they are.
    assert!(encode_exec_request(&mut big, &request(&[])).is_ok());
    let odd = [0xd800, u16::from(b'x')];
    let n = encode_exec_request(&mut big, &request(&odd)).unwrap();
    let Message::ExecRequest(back) = Message::decode(&big[..n]).unwrap() else {
        panic!("not a request");
    };
    assert_eq!(back.path.units().collect::<Vec<_>>(), odd);
    assert_eq!(back.path.chars().collect::<String>(), "\u{fffd}x");
}

#[test]
fn code_and_reserved_errors() {
    let mut v = [0u8; EXEC_VERDICT_LEN];
    encode_exec_verdict(
        &mut v,
        &ExecVerdict {
            request_id: 1,
            verdict: Verdict::Allow,
        },
    )
    .unwrap();
    let mut bad = v;
    bad[24] = 2;
    assert_eq!(decode_exec_verdict(&bad), Err(Error::UnknownCode));
    let mut bad = v;
    bad[31] = 1;
    assert_eq!(decode_exec_verdict(&bad), Err(Error::ReservedNotZero));

    let mut c = [0u8; MAX_CONTROL_LEN];
    encode_control(&mut c, &Control::SetMode(Mode::Off)).unwrap();
    let mut bad = c;
    bad[16] = 3;
    assert_eq!(decode_control(&bad), Err(Error::UnknownCode));
    let mut bad = c;
    bad[20] = 1;
    assert_eq!(decode_control(&bad), Err(Error::ReservedNotZero));
    let mut buf = [0u8; MAX_CONTROL_LEN];
    assert_eq!(
        encode_control(&mut buf, &Control::ProtectPid(0)),
        Err(Error::OutOfRange)
    );
    encode_control(&mut buf, &Control::UnprotectPid(9)).unwrap();
    buf[16..24].fill(0);
    assert_eq!(decode_control(&buf), Err(Error::OutOfRange));
    for control in [Control::FreezePid(0), Control::UnfreezePid(0)] {
        assert_eq!(encode_control(&mut buf, &control), Err(Error::OutOfRange));
    }
    encode_control(&mut buf, &Control::FreezePid(9)).unwrap();
    assert_eq!(decode_control(&buf), Ok(Control::FreezePid(9)));
    buf[16..24].fill(0);
    assert_eq!(decode_control(&buf), Err(Error::OutOfRange));

    let mut s = [0u8; STATS_LEN];
    encode_stats(&mut s, &stats()).unwrap();
    let mut bad = s;
    bad[128] = 3;
    assert_eq!(Message::decode(&bad), Err(Error::UnknownCode));
    let mut bad = s;
    bad[135] = 1;
    assert_eq!(Message::decode(&bad), Err(Error::ReservedNotZero));
}

#[test]
fn fltmgr_headers() {
    let mut buf = [0xffu8; FLT_HEADER_LEN + 2];
    MessageHeader {
        reply_length: 32,
        message_id: 0x0102_0304_0506_0708,
    }
    .write(&mut buf)
    .unwrap();
    assert_eq!(&buf[..4], &32u32.to_le_bytes());
    assert_eq!(&buf[4..8], &[0; 4]);
    assert_eq!(&buf[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
    let (header, rest) = MessageHeader::split(&buf).unwrap();
    assert_eq!(header.reply_length, 32);
    assert_eq!(header.message_id, 0x0102_0304_0506_0708);
    assert_eq!(rest, &[0xff, 0xff]);
    assert_eq!(MessageHeader::split(&buf[..15]), Err(Error::Truncated));
    let mut reply = [0u8; FLT_HEADER_LEN];
    ReplyHeader {
        status: -1,
        message_id: 9,
    }
    .write(&mut reply)
    .unwrap();
    assert_eq!(
        ReplyHeader::split(&reply).unwrap().0,
        ReplyHeader {
            status: -1,
            message_id: 9
        }
    );
    assert_eq!(
        ReplyHeader {
            status: 0,
            message_id: 1
        }
        .write(&mut [0u8; 8]),
        Err(Error::BufferTooSmall)
    );
}

// ------------------------------------------------------------------------------------------
// Seeded property tests

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, all: &[T]) -> T {
        all[usize::try_from(self.below(all.len() as u64)).unwrap()]
    }
}

fn random_message<'a>(rng: &mut Rng, path: &'a mut Vec<u16>) -> Message<'a> {
    let pid = rng.next() | 1;
    match rng.below(9) {
        0 => {
            let len = match rng.below(4) {
                0 => 0,
                1 => MAX_PATH_UNITS,
                _ => usize::try_from(rng.below(300)).unwrap(),
            };
            path.clear();
            // Any non-NUL unit, surrogates included.
            path.extend((0..len).map(|_| u16::try_from(rng.below(0xffff)).unwrap() + 1));
            let mut flags = rng.pick(&[ExecFlags::IMAGE, ExecFlags::DATA]);
            if rng.below(2) == 0 {
                flags = flags.union(ExecFlags::REMOVABLE);
            }
            if len == MAX_PATH_UNITS && rng.below(2) == 0 {
                flags = flags.union(ExecFlags::PATH_TRUNCATED);
            }
            if flags.contains(ExecFlags::IMAGE) && rng.below(2) == 0 {
                flags = flags.union(ExecFlags::PROCESS);
            }
            Message::ExecRequest(ExecRequest {
                request_id: rng.next(),
                pid,
                process_create_time: rng.next(),
                volume_serial: rng.next(),
                file_id: {
                    let mut id = [0u8; 16];
                    id[..8].copy_from_slice(&rng.next().to_le_bytes());
                    id[8..].copy_from_slice(&rng.next().to_le_bytes());
                    id
                },
                flags,
                path: WidePath::Units(path),
            })
        }
        1 => Message::Stats(Stats {
            requests: rng.next(),
            allowed_verdicts: rng.next(),
            blocked_verdicts: rng.next(),
            denied: rng.next(),
            no_client: rng.next(),
            timeouts: rng.next(),
            bad_replies: rng.next(),
            busy: rng.next(),
            failures: rng.next(),
            not_sent: rng.next(),
            process_denied: rng.next(),
            frozen_denied: rng.next(),
            registry_denied: rng.next(),
            registry_audited: rng.next(),
            mode: rng.pick(Mode::ALL),
            protected_pids: u8::try_from(rng.below(256)).unwrap(),
            frozen_pids: u8::try_from(rng.below(256)).unwrap(),
        }),
        2 => Message::ExecVerdict(ExecVerdict {
            request_id: rng.next(),
            verdict: rng.pick(&[Verdict::Allow, Verdict::Block]),
        }),
        3 => Message::Control(Control::SetMode(rng.pick(Mode::ALL))),
        4 => Message::Control(Control::ProtectPid(pid)),
        5 => Message::Control(Control::UnprotectPid(pid)),
        6 => Message::Control(Control::FreezePid(pid)),
        7 => Message::Control(Control::UnfreezePid(pid)),
        _ => Message::Control(Control::QueryStats),
    }
}

/// Every valid message round-trips, and its encoding is the only one accepted.
#[test]
fn property_round_trip_is_canonical() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut path = Vec::new();
    for _ in 0..20_000 {
        let msg = random_message(&mut rng, &mut path);
        let buf = encode(&msg);
        let back = Message::decode(&buf).unwrap();
        assert_eq!(back, msg);
        assert_eq!(encode(&back), buf);
        assert_eq!(Message::decode_from_driver(&buf).is_ok(), msg.from_driver());
        assert_eq!(
            Message::decode_from_service(&buf).is_ok(),
            !msg.from_driver()
        );
        if let Message::Control(c) = msg {
            assert!(buf.len() <= MAX_CONTROL_LEN);
            assert_eq!(decode_control(&buf), Ok(c));
        }
        let cut = usize::try_from(rng.below(buf.len() as u64)).unwrap();
        assert!(Message::decode(&buf[..cut]).is_err());
        let mut longer = buf.clone();
        longer.push(0);
        assert!(Message::decode(&longer).is_err());
    }
}

/// Flipping any single byte of a valid message gives either an error or a message that
/// re-encodes to exactly the mutated bytes (never a second encoding of some message).
#[test]
fn property_single_byte_mutations_stay_canonical() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut path = Vec::new();
    for _ in 0..5_000 {
        let msg = random_message(&mut rng, &mut path);
        let mut buf = encode(&msg);
        let at = usize::try_from(rng.below(buf.len() as u64)).unwrap();
        buf[at] ^= u8::try_from(rng.below(255)).unwrap() + 1;
        if let Ok(mutated) = Message::decode(&buf) {
            assert_eq!(encode(&mutated), buf);
        }
    }
}

/// Random bytes behind a valid header never panic and are canonical when accepted.
#[test]
fn property_random_bodies() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let kinds = [
        KIND_EXEC_REQUEST,
        KIND_STATS,
        KIND_EXEC_VERDICT,
        KIND_SET_MODE,
        KIND_PROTECT_PID,
        KIND_UNPROTECT_PID,
        KIND_QUERY_STATS,
    ];
    let mut accepted = 0u32;
    for _ in 0..50_000 {
        // Usually a length some kind accepts (a request with a path of 0..=3 units).
        let lengths = [0, 8, 16, 56, 58, 60, 62, 88];
        let body_len = if rng.below(4) == 0 {
            usize::try_from(rng.below(128)).unwrap()
        } else {
            rng.pick(&lengths)
        };
        let mut buf = Vec::with_capacity(HEADER_LEN + body_len);
        buf.extend_from_slice(&MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        buf.extend_from_slice(&rng.pick(&kinds).to_le_bytes());
        buf.extend_from_slice(&u32::try_from(body_len).unwrap().to_le_bytes());
        buf.extend_from_slice(&[0; 4]);
        // Mostly small values so that codes and reserved fields are often valid.
        buf.extend((0..body_len).map(|_| {
            if rng.below(3) == 0 {
                u8::try_from(rng.below(256)).unwrap()
            } else {
                u8::try_from(rng.below(2)).unwrap()
            }
        }));
        if let Ok(msg) = Message::decode(&buf) {
            accepted += 1;
            assert_eq!(encode(&msg), buf);
        }
    }
    // The generator must reach the accepting paths, or the property says nothing.
    assert!(accepted > 1_000, "only {accepted} accepted");
}
