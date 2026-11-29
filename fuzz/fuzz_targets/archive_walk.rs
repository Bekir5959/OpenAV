// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_scan::archive::walk` must never panic, never exceed the budget and must
//! terminate, for every container kind. Byte 0 selects the container kind, byte 1 drives the
//! sink's behavior (when to return `Flow::Stop`).
//!
//! RAR is read by the separate `av-rar-worker` program (D-80), which is not linked into this
//! AGPL fuzz workspace: here the worker is configured as unavailable, so RAR inputs check the
//! never-silent fallback (`Unscanned`, no entries). The worker's output is fuzzed by
//! `rar_proto_decode`, the worker itself by `rar_worker_walk` in `crates/av-rar-worker/fuzz`.
//! Bit 7 of the selector byte is ignored (it used to choose path or spool for RAR).
//!
//! Seed corpus: `AV_FUZZ_SEED_DIR=$PWD/fuzz/corpus/archive_walk cargo test -p av-scan
//! write_fuzz_seeds -- --ignored` (built with av-testkit; harmless payloads).
#![no_main]

use std::cell::Cell;
use std::time::Duration;

use av_core::{Budget, ScanLimits, ScanStatus};
use av_scan::archive::{Flow, RarWorker, walk_with};
use av_scan::filetype::FileType;
use libfuzzer_sys::fuzz_target;

const KINDS: [FileType; 10] = [
    FileType::Zip,
    FileType::SevenZip,
    FileType::Rar4,
    FileType::Rar5,
    FileType::Gzip,
    FileType::Tar,
    FileType::Ooxml,
    FileType::Jar,
    FileType::Apk,
    FileType::Msix,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Some((&stop_after, body)) = rest.split_first() else {
        return;
    };
    let kind = KINDS[usize::from(selector) % KINDS.len()];
    let limits = ScanLimits {
        max_file_size: 1 << 20,
        max_total_unpacked: 4 << 20,
        max_entry_size: 1 << 20,
        max_depth: 2,
        max_entries: 64,
        max_ratio: 200,
        ratio_floor: 64 << 10,
        max_duration: Duration::from_secs(5),
    };
    let (max_total, max_entry, max_entries) = (
        limits.max_total_unpacked,
        limits.max_entry_size,
        limits.max_entries,
    );

    let is_rar = matches!(kind, FileType::Rar4 | FileType::Rar5);
    let no_worker = RarWorker::Unavailable("not part of this fuzz target".to_owned());

    let mut budget = Budget::new(limits);
    let calls = Cell::new(0u64);
    let any_hit = Cell::new(false);
    let outcome = walk_with(
        kind,
        body,
        None,
        &mut budget,
        &no_worker,
        &mut |meta, read, _budget| {
            calls.set(calls.get() + 1);
            assert!(!meta.is_dir, "sink must not receive directories");
            assert!(
                read.data.len() as u64 <= max_entry,
                "entry exceeds max_entry_size"
            );
            if read.hit.is_some() || read.error.is_some() {
                any_hit.set(true);
            }
            if stop_after != 0 && calls.get() >= u64::from(stop_after) {
                Flow::Stop
            } else {
                Flow::Continue
            }
        },
    );

    assert!(budget.unpacked() <= max_total, "total budget exceeded");
    assert!(
        calls.get() <= max_entries,
        "sink called more often than max_entries"
    );
    if any_hit.get() {
        assert!(
            !matches!(outcome.status, ScanStatus::Complete),
            "limit hit reported as complete"
        );
    }
    assert!(
        budget.entries() <= max_entries + 1,
        "entries charged past the limit"
    );
    if matches!(outcome.status, ScanStatus::Unscanned { .. }) {
        assert_eq!(calls.get(), 0, "unscanned container delivered entries");
    }
    if is_rar {
        assert!(
            matches!(outcome.status, ScanStatus::Unscanned { .. }) && outcome.signals.is_empty(),
            "RAR without a worker must be unscanned, without a signal"
        );
    }
    assert!(
        outcome.status.reasons().len() <= 32,
        "status reasons are not capped"
    );
    for (i, s) in outcome.signals.iter().enumerate() {
        assert!(
            s.id.starts_with("ARCHIVE-") || s.id.starts_with("LIMIT-"),
            "unexpected signal id {}",
            s.id
        );
        assert!(
            s.score > 0,
            "archive signals are suspicious, never benign/info"
        );
        assert!(
            outcome.signals[..i].iter().all(|o| o.id != s.id),
            "signal id {} emitted twice",
            s.id
        );
    }
});
