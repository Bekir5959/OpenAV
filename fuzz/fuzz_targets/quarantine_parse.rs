// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the quarantine item (`.q`) parser and decryptor must never panic on arbitrary
//! bytes, with a fixed key.
//!
//! A `.q` file is untrusted input (anyone who can write to the store directory can plant one).
//! The audit log (`audit.jsonl`) lives in the same directory and is just as untrusted.
//! Four views of the same input are exercised:
//!
//! 1. the bytes as a whole container (`format::open`) — header checks and AEAD rejection;
//! 2. the bytes as decrypted plaintext (`format::parse_plaintext`) — the length/JSON/field
//!    parser that sits behind the authentication tag, which random bytes would never reach;
//! 3. the bytes sealed into a genuine container and opened again — `open` must agree with
//!    `parse_plaintext`, and anything accepted must re-seal and round-trip unchanged;
//! 4. the bytes as an audit log (`audit::verify`) — the JSON Lines parser and hash-chain check.
#![no_main]

use av_quarantine::audit;
use av_quarantine::format::{self, FormatError, KEY_LEN, NONCE_LEN, SALT_LEN};
use libfuzzer_sys::fuzz_target;

const KEY: [u8; KEY_LEN] = [0x5a; KEY_LEN];
const SALT: [u8; SALT_LEN] = [0x3c; SALT_LEN];
const NONCE: [u8; NONCE_LEN] = [0xa5; NONCE_LEN];

fuzz_target!(|data: &[u8]| {
    // 4. Arbitrary bytes as an audit log.
    if let Ok(records) = audit::verify(data) {
        // An accepted log is fully newline-terminated, one record per line, and chained from
        // the genesis value.
        assert_eq!(records.len(), data.iter().filter(|&&b| b == b'\n').count());
        if let Some(first) = records.first() {
            assert_eq!(first.prev, audit::GENESIS);
        }
        for (record, line) in records.iter().zip(data.split(|&b| b == b'\n')) {
            assert!(line.len() <= audit::MAX_LINE_LEN);
            // Re-encoding never produces a line break or an over-long line.
            let again = record.to_line().expect("encode");
            assert!(!again.contains('\n'));
        }
    }

    // 1. Arbitrary bytes as a container. Forging a valid tag is infeasible, so success here
    //    would mean the authentication is broken.
    match format::open(&KEY, data.to_vec()) {
        Ok(_) => panic!("unauthenticated container accepted"),
        Err(FormatError::Truncated) => assert!(
            data.len() < format::HEADER_LEN + format::TAG_LEN,
            "long input reported as truncated"
        ),
        Err(_) => {}
    }

    // 2. Arbitrary bytes as plaintext.
    let direct = format::parse_plaintext(data);

    // 3. The same bytes behind a valid tag.
    let Ok(sealed) = format::seal_raw(&KEY, &SALT, &NONCE, data) else {
        return;
    };
    assert_eq!(
        sealed.len(),
        data.len() + format::HEADER_LEN + format::TAG_LEN
    );
    match (format::open(&KEY, sealed), direct) {
        (Ok(unsealed), Ok((metadata, payload))) => {
            assert_eq!(unsealed.metadata, metadata);
            assert_eq!(unsealed.payload(), payload);
            assert!(format::is_valid_id(&metadata.id));
            assert_eq!(metadata.size, payload.len() as u64);
            assert_eq!(
                format::hex_decode(&metadata.sha256).as_deref(),
                Some(&format::sha256(payload)[..])
            );
            // Decoding the recorded path must not panic either.
            let _ = metadata.original_path.to_path();
            // Accepted items survive a re-seal unchanged.
            let again = format::seal(&KEY, &SALT, &NONCE, &metadata, payload).expect("re-seal");
            let reopened = format::open(&KEY, again).expect("re-open");
            assert_eq!(reopened.metadata, metadata);
            assert_eq!(reopened.payload(), payload);
        }
        (Err(a), Err(b)) => assert_eq!(a, b),
        (a, b) => panic!("open and parse_plaintext disagree: {a:?} vs {b:?}"),
    }
});
