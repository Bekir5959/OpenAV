// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: TLSH (`tlsh2` through `av_scan::fuzzy::TlshDigest`, D-75) is third-party code on
//! untrusted bytes. `compute` and `distance` never panic; a digest exists only for inputs of
//! `TLSH_MIN_SIZE` … `TLSH_MAX_SIZE` bytes, is `T1` + 70 upper-case hex digits, parses back to
//! itself, is deterministic, and distances are symmetric with 0 to itself.
//!
//! The input is split in two at byte 0 (as a fraction) so that two related inputs are compared;
//! short inputs are repeated up to the minimum size so the hashing path is reached.
#![no_main]

use av_scan::fuzzy::{TLSH_MAX_SIZE, TLSH_MIN_SIZE, TLSH_TEXT_LEN, TlshDigest};
use libfuzzer_sys::fuzz_target;

fn check(bytes: &[u8]) -> Option<TlshDigest> {
    let d = TlshDigest::compute(bytes);
    if !(TLSH_MIN_SIZE..=TLSH_MAX_SIZE).contains(&bytes.len()) {
        assert!(d.is_none());
    }
    if let Some(d) = &d {
        let text = d.as_str();
        assert_eq!(text.len(), TLSH_TEXT_LEN);
        assert!(text.starts_with("T1"));
        assert!(
            text[2..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        );
        assert_eq!(TlshDigest::parse(text).as_ref(), Some(d));
        assert_eq!(
            TlshDigest::compute(bytes).as_ref(),
            Some(d),
            "deterministic"
        );
        assert_eq!(d.distance(d), 0);
    }
    d
}

fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let at = rest.len() * usize::from(split) / 255;
    let (a, b) = rest.split_at(at.min(rest.len()));
    let da = check(a);
    let db = check(b);
    // Repeated up to the minimum size, so short inputs reach the hashing code.
    if !rest.is_empty() && rest.len() < TLSH_MIN_SIZE {
        let long: Vec<u8> = rest
            .iter()
            .copied()
            .cycle()
            .take(TLSH_MIN_SIZE * 2)
            .collect();
        check(&long);
    }
    let whole = check(rest);
    if let (Some(x), Some(y)) = (&da, &db) {
        assert_eq!(x.distance(y), y.distance(x), "symmetric");
    }
    if let (Some(x), Some(w)) = (&da, &whole) {
        let _ = x.distance(w);
    }
});
