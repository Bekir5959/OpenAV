// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: overlay carving and padding removal helpers (Phase 1.5 WP A, D-55..D-58).
//!
//! - `av_scan::carve::next_candidate` terminates, returns strictly increasing offsets inside the
//!   window, only carve kinds for embedded objects, and the magic it claims is really there;
//! - `av_scan::pe::image_extent` stays inside the carved bytes and is never zero;
//! - `av_scan::carve::trailing_run` and `trailing_run_reader` (backwards over a `Cursor`) agree
//!   with a naive count;
//! - `av_scan::pe::analyze_pe_layout`: the layout exists exactly when the facts do, its regions
//!   are non-empty, ascending, disjoint, outside the image and outside the certificate table,
//!   and the report equals `analyze_pe`;
//! - `av_scan::pe::recognise_installer` never panics on any region;
//! - D-58: section slack lies inside the image and outside the certificate table, unverified
//!   certificate bytes lie inside the table, all carve regions are ascending and disjoint;
//!   `av_scan::carve::RegionCarver` plans non-empty objects of embedded kinds inside the
//!   region and terminates (on every region and on the raw input); `mapped_image_end` never
//!   panics.
#![no_main]

use std::io::Cursor;

use av_core::{Budget, ScanLimits};
use av_scan::carve::{
    CarveKind, RegionCarver, TrailingRun, next_candidate, trailing_run, trailing_run_reader,
};
use av_scan::pe::{
    analyze_pe, analyze_pe_layout, image_extent, mapped_image_end, recognise_installer,
};
use libfuzzer_sys::fuzz_target;

fn naive_run(data: &[u8]) -> Option<TrailingRun> {
    let byte = *data.last()?;
    let len = data.iter().rev().take_while(|&&b| b == byte).count() as u64;
    Some(TrailingRun { byte, len })
}

fn check_candidates(data: &[u8]) {
    // Window = first half, so candidates whose header crosses the border are exercised too.
    let window = data.len() / 2 + 1;
    let mut from = 0usize;
    let mut last = None;
    while let Some(c) = next_candidate(data, from, window) {
        assert!(c.offset >= from && c.offset < window.min(data.len()));
        assert!(last.is_none_or(|l| c.offset > l));
        let at = &data[c.offset..];
        match c.kind {
            CarveKind::Pe => {
                assert!(at.starts_with(b"MZ"));
                if let Some(extent) = image_extent(at) {
                    assert!(extent >= 1 && extent <= at.len());
                }
            }
            CarveKind::Cab => assert!(at.starts_with(b"MSCF\0\0\0\0")),
            CarveKind::Zip => assert!(at.starts_with(b"PK\x03\x04")),
            CarveKind::SevenZip => assert!(at.starts_with(b"7z\xbc\xaf\x27\x1c")),
            CarveKind::Rar => assert!(at.starts_with(b"Rar!\x1a\x07")),
            CarveKind::Gzip => assert!(at.starts_with(b"\x1f\x8b\x08")),
            CarveKind::Tar => assert!(at.len() >= 512 && &at[257..262] == b"ustar"),
            CarveKind::Overlay | CarveKind::Trimmed | CarveKind::Slack | CarveKind::Certificate => {
                panic!("not an embedded kind")
            }
        }
        last = Some(c.offset);
        from = c.offset + 1;
    }
}

fn check_runs(data: &[u8]) {
    let naive = naive_run(data);
    assert_eq!(trailing_run(data), naive);
    let budget = Budget::new(ScanLimits::default());
    let scan =
        trailing_run_reader(&mut Cursor::new(data), data.len() as u64, u64::MAX, &budget).unwrap();
    assert_eq!(scan.run, naive);
    assert_eq!(scan.stopped, None);
    // A scan cap below the run either stops early with a lower bound or (when the chunk that
    // reached the cap already found the run's end) reports the exact run.
    if let Some(run) = naive.filter(|r| r.len > 1) {
        let capped =
            trailing_run_reader(&mut Cursor::new(data), data.len() as u64, 1, &budget).unwrap();
        match capped.stopped {
            Some(_) => {
                assert!(
                    capped
                        .run
                        .is_some_and(|r| r.byte == run.byte && r.len <= run.len)
                );
            }
            None => assert_eq!(capped.run, Some(run)),
        }
    }
}

fn check_layout(data: &[u8]) {
    let limits = ScanLimits::default();
    let (report, layout) = analyze_pe_layout(data, &limits);
    assert_eq!(layout.is_some(), report.facts.is_some());
    let plain = analyze_pe(data, &limits);
    assert_eq!(plain.facts, report.facts);
    assert_eq!(plain.signals, report.signals);
    assert_eq!(plain.status, report.status);
    let Some(layout) = layout else {
        return;
    };
    assert!(layout.image_end <= data.len());
    if let Some(cert) = &layout.cert_table {
        assert!(cert.start <= cert.end && cert.end <= data.len());
    }
    let mut previous_end = layout.image_end;
    for region in &layout.regions {
        assert!(!region.is_empty());
        assert!(region.start >= previous_end && region.end <= data.len());
        if let Some(cert) = &layout.cert_table {
            assert!(region.end <= cert.start || region.start >= cert.end);
        }
        previous_end = region.end;
        let _ = recognise_installer(&data[region.clone()]);
    }
    // Section slack: inside the image, outside the certificate table, ascending, disjoint.
    let mut previous_end = 0;
    for slack in &layout.slack {
        assert!(!slack.is_empty());
        assert!(slack.start >= previous_end && slack.end <= layout.image_end);
        if let Some(cert) = &layout.cert_table {
            assert!(slack.end <= cert.start || slack.start >= cert.end);
        }
        previous_end = slack.end;
    }
    // Unverified certificate bytes: inside the table, ascending, disjoint; a malformed table
    // has a reason.
    let mut previous_end = 0;
    for part in &layout.cert_unverified {
        let cert = layout
            .cert_table
            .as_ref()
            .expect("unverified bytes need a table");
        assert!(!part.is_empty());
        assert!(part.start >= previous_end.max(cert.start) && part.end <= cert.end);
        previous_end = part.end;
    }
    // All carve regions together: ascending and pairwise disjoint.
    let all = layout.carve_regions();
    for pair in all.windows(2) {
        assert!(pair[0].1.end <= pair[1].1.start, "{all:?}");
    }
    for (_, region) in &all {
        check_plan(&data[region.clone()], region.start);
    }
    let _ = mapped_image_end(data);
}

/// `RegionCarver`: planned objects are non-empty, inside the region, of an embedded kind, start
/// at or before the candidate that produced them, and the plan terminates.
fn check_plan(bytes: &[u8], base: usize) {
    let budget = Budget::new(ScanLimits::default());
    let mut plan = RegionCarver::new(bytes, base, bytes.len() / 2 + 1, 1 << 20);
    let head = plan.head(&budget);
    if let Some(child) = &head.child {
        assert!(!head.walk_container);
        assert_eq!(child.range.start, 0);
        assert!(!child.range.is_empty() && child.range.end <= bytes.len());
    }
    let mut count = 0usize;
    while let Some(p) = plan.next_object(&budget) {
        assert!(!p.range.is_empty() && p.range.end <= bytes.len(), "{p:?}");
        assert!(!matches!(
            p.kind,
            CarveKind::Overlay | CarveKind::Trimmed | CarveKind::Slack | CarveKind::Certificate
        ));
        count += 1;
        assert!(count <= bytes.len(), "the plan does not terminate");
    }
    if head.done {
        assert_eq!(count, 0);
    }
}

fuzz_target!(|data: &[u8]| {
    check_candidates(data);
    check_runs(data);
    check_layout(data);
    check_plan(data, 0);
    let _ = recognise_installer(data);
});
