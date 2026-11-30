// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: every decoder of `av-driver-proto`, the driver <-> service messages (Phase 10,
//! D-205, D-210).
//!
//! 1. `Message::decode` (and the direction-checking variants) never panic; every accepted
//!    message re-encodes to exactly the input bytes (one encoding per message), passes
//!    `validate` and is accepted by exactly one direction; a one-byte-short buffer is refused.
//! 2. The driver's entry points `decode_exec_verdict` and `decode_control` never panic, agree
//!    with `Message::decode`, and `decode_control` never accepts more than `MAX_CONTROL_LEN`
//!    bytes.
//! 3. The Filter Manager header split (`fltmgr::MessageHeader::split`) never panics and the
//!    split-off message obeys (1) — what the user-mode client does with `FilterGetMessage`
//!    output.
#![no_main]

use av_driver_proto::fltmgr::{FLT_HEADER_LEN, MessageHeader};
use av_driver_proto::{
    MAX_CONTROL_LEN, MAX_MESSAGE_LEN, Message, decode_control, decode_exec_verdict,
};
use libfuzzer_sys::fuzz_target;

fn check(bytes: &[u8]) {
    match Message::decode(bytes) {
        Ok(msg) => {
            assert!(
                bytes.len() <= MAX_MESSAGE_LEN,
                "accepted an over-long message"
            );
            assert_eq!(msg.validate(), Ok(()));
            assert_eq!(msg.encoded_len(), bytes.len());
            let mut out = vec![0u8; msg.encoded_len()];
            assert_eq!(msg.encode(&mut out), Ok(bytes.len()));
            assert_eq!(out, bytes, "non-canonical message");
            let mut short = vec![0u8; bytes.len() - 1];
            assert!(msg.encode(&mut short).is_err());
            assert_ne!(
                Message::decode_from_driver(bytes).is_ok(),
                Message::decode_from_service(bytes).is_ok()
            );
            match msg {
                Message::ExecVerdict(v) => assert_eq!(decode_exec_verdict(bytes), Ok(v)),
                Message::Control(c) => assert_eq!(decode_control(bytes), Ok(c)),
                Message::ExecRequest(r) => {
                    assert_eq!(r.path.units().count(), r.path.len_units());
                    assert!(r.path.units().all(|u| u != 0));
                    let _ = r.path.chars().count();
                }
                Message::Stats(_) => {}
            }
            if !matches!(msg, Message::ExecVerdict(_)) {
                assert!(decode_exec_verdict(bytes).is_err());
            }
            if !matches!(msg, Message::Control(_)) {
                assert!(decode_control(bytes).is_err());
            }
        }
        Err(_) => {
            assert!(Message::decode_from_driver(bytes).is_err());
            assert!(Message::decode_from_service(bytes).is_err());
            assert!(decode_exec_verdict(bytes).is_err());
            assert!(decode_control(bytes).is_err());
        }
    }
    if bytes.len() > MAX_CONTROL_LEN {
        assert!(decode_control(bytes).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    match MessageHeader::split(data) {
        Ok((_, rest)) => {
            assert_eq!(rest.len(), data.len() - FLT_HEADER_LEN);
            check(rest);
        }
        Err(_) => assert!(data.len() < FLT_HEADER_LEN),
    }
});
