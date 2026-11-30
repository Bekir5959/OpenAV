// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: IPC frames and messages (Phase 9 WP C, D-168).
//!
//! Requests come from other processes (the service decodes them before authorization) and
//! responses come from whatever serves the pipe (a client decodes them after verifying the
//! server). Arbitrary bytes as a frame stream and as bare payloads: never a panic; any accepted
//! message re-encodes and decodes to the same value and passes its own validation.
#![no_main]

use av_ipc::frame::split_frame;
use av_ipc::message::{decode_request, decode_response, encode_request, encode_response};
use libfuzzer_sys::fuzz_target;

fn check(payload: &[u8]) {
    if let Ok(r) = decode_request(payload) {
        r.validate().unwrap();
        let again = encode_request(&r).unwrap();
        assert_eq!(decode_request(&again).unwrap(), r);
    }
    if let Ok(r) = decode_response(payload) {
        assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut rest = data;
    for _ in 0..8 {
        match split_frame(rest) {
            Ok((payload, tail)) => {
                check(payload);
                rest = tail;
            }
            Err(_) => break,
        }
    }
});
