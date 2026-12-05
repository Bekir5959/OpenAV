// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the parsing worker's pipe protocol (Phase 9 WP D, D-169).
//!
//! The service decodes what a possibly compromised worker writes; the worker decodes the
//! service's requests. Arbitrary bytes as a frame stream, as request and response bodies and as
//! a report: never a panic; an accepted response re-encodes to an equal value; an accepted
//! report passes its validation; an accepted request re-encodes to the same bytes. `Match`
//! requests and `Matched` answers (Phase 9.5 WP 0) go through the same decoders; a match report
//! that passes its validation converts to engine signals without a panic.
#![no_main]

use av_worker::proto::{
    MAX_RESPONSE, decode_request, decode_response, encode_request, encode_response, read_frame,
};
use av_worker::report::{MatchReport, WorkerReport};
use libfuzzer_sys::fuzz_target;

fn check(body: &[u8]) {
    if let Ok(r) = decode_request(body) {
        assert_eq!(encode_request(&r).unwrap(), body);
    }
    if let Ok(r) = decode_response(body) {
        let again = encode_response(&r).unwrap();
        assert_eq!(decode_response(&again).unwrap(), r);
    }
    if let Ok(report) = serde_json::from_slice::<WorkerReport>(body) {
        let _ = report.validate();
    }
    if let Ok(report) = serde_json::from_slice::<MatchReport>(body)
        && report.validate().is_ok()
    {
        let _ = report.to_signals();
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut r = data;
    for _ in 0..4 {
        match read_frame(&mut r, MAX_RESPONSE) {
            Ok(Some(body)) => check(&body),
            _ => break,
        }
    }
});
