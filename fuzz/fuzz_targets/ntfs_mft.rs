// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the NTFS undelete reader of the recovery assistant (Phase 8 WP E, D-150) must
//! never panic, loop or allocate without bound on arbitrary bytes.
//!
//! The input is used twice: as a single FILE record for the pure parsers (fixup, header,
//! attributes, data runs, `$FILE_NAME`, `$ATTRIBUTE_LIST`) and as a whole volume image for the
//! scan, single-record inspection and extraction (with small limits). Invariants: a scan never lists more than
//! `max_listed` files; extraction never writes more than `max_extract` bytes.
#![no_main]

use std::io::Cursor;
use std::time::Duration;

use av_ransom::recovery::ntfs::{
    AttrValue, apply_fixup, decode_runs, parse_attribute_list, parse_attributes,
    parse_boot_sector, parse_file_name, parse_record_header,
};
use av_ransom::recovery::undelete::{Filter, NtfsVolume, RecordView, UndeleteLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_boot_sector(data);
    let _ = decode_runs(data, 64);
    let _ = parse_file_name(data);
    let _ = parse_attribute_list(data);
    let len = data.len() / 512 * 512;
    if len > 0 && len <= 64 * 1024 {
        let mut rec = data[..len].to_vec();
        if apply_fixup(&mut rec).is_ok()
            && let Ok(hdr) = parse_record_header(&rec)
            && let Ok(attrs) = parse_attributes(&rec, &hdr)
        {
            for a in attrs {
                match a.value {
                    AttrValue::Resident(v) => {
                        let _ = parse_file_name(v);
                        let _ = parse_attribute_list(v);
                    }
                    AttrValue::NonResident { runs, .. } => {
                        let _ = decode_runs(runs, 64);
                    }
                }
            }
        }
    }

    let limits = UndeleteLimits {
        max_records: 64,
        max_listed: 8,
        max_read_bytes: 4 * 1024 * 1024,
        max_duration: Duration::from_secs(2),
        max_path_depth: 8,
        max_extract: 64 * 1024,
    };
    if let Ok(mut vol) = NtfsVolume::open(Cursor::new(data.to_vec())) {
        // Single-record inspection: metadata records, the first user records and one record
        // number taken from the input.
        let derived = data
            .get(..8)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u64::from_le_bytes)
            % vol.record_count().max(1);
        for n in [0, 5, 6, 16, 17, 18, derived] {
            if let Ok(RecordView::Deleted(f)) = vol.inspect(n, &limits) {
                assert_eq!(f.record, n);
            }
        }
        if let Ok(out) = vol.scan(&Filter::default(), &limits) {
            assert!(out.files.len() <= limits.max_listed);
            for f in out.files {
                let mut sink = Vec::new();
                if let Ok(x) = vol.extract(f.record, f.sequence, &mut sink, &limits) {
                    assert!(x.bytes <= limits.max_extract);
                    assert_eq!(x.bytes, sink.len() as u64);
                }
            }
        }
    }
});
