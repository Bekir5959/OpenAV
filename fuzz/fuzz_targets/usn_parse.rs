// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target for the USN change-journal parsers of `av-device`: record framing of
//! `FSCTL_READ_USN_JOURNAL` output (USN_RECORD_V2/V3, other versions stepped over) and
//! `USN_JOURNAL_DATA`. They must never panic, read out of bounds or loop without consuming input.
#![no_main]

use av_device::usn::{UsnItem, UsnRecords, map_reason, parse_journal_data, parse_read_output};
use libfuzzer_sys::fuzz_target;

/// Walks a USN record buffer and checks the framing invariants.
fn walk_usn(records: UsnRecords<'_>, len: usize) {
    let mut items = 0usize;
    let mut failed = false;
    for item in records {
        assert!(!failed, "the iterator must stop after an error");
        items += 1;
        match item {
            Ok(UsnItem::Record(record)) => {
                assert!(matches!(record.major, 2 | 3));
                // A V2 reference number is 64 bits wide.
                assert!(record.major == 3 || record.file <= u128::from(u64::MAX));
                assert!(record.major == 3 || record.parent <= u128::from(u64::MAX));
                // The name lies inside the record, and the record inside the buffer.
                assert!(record.name.len() * 2 <= len);
                let _ = (
                    record.name_lossy(),
                    record.is_directory(),
                    map_reason(record.reason),
                );
            }
            Ok(UsnItem::Skipped { major }) => assert!(!matches!(major, 2 | 3)),
            Err(_) => failed = true,
        }
    }
    // Every item consumes at least a common header (8 bytes), except a final error.
    assert!(items <= len / 8 + 1);
}

fuzz_target!(|data: &[u8]| {
    // With and without the leading "next USN".
    if let Some((_next, records)) = parse_read_output(data) {
        walk_usn(records, data.len());
    } else {
        assert!(data.len() < 8);
    }
    walk_usn(UsnRecords::new(data), data.len());
    assert_eq!(parse_journal_data(data).is_some(), data.len() >= 24);
});
