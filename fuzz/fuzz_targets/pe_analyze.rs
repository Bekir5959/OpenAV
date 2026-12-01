// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_scan::pe::analyze_pe` must never panic or abort on malformed PEs, must keep
//! the overlay range inside the input, must keep facts and status consistent ("not analyzed"
//! never looks like "clean"), must only emit known `PE-` signals, and PE heuristics alone must
//! never reach `Suspicious`. The import count goblin returns must stay within the bound the
//! table pre-walk enforces (`av_scan::pe::bounds`, D-248): a larger count would mean the
//! pre-walk under-counted what goblin visits.
#![no_main]

use av_core::{Direction, Policy, ScanLimits, ScanStatus, SignalSource, Verdict, decide};
use av_scan::pe::{PeReport, analyze_pe};
use libfuzzer_sys::fuzz_target;

const KNOWN: [(&str, i32); 10] = [
    ("PE-WX-SECTION", 20),
    ("PE-ENTRY-OUTSIDE", 20),
    ("PE-PACKER-SECTION", 25),
    ("PE-HIGH-ENTROPY-CODE", 15),
    ("PE-FEW-IMPORTS", 10),
    ("PE-OVERLAY-HIGH-ENTROPY", 10),
    ("PE-MALFORMED", 15),
    ("PE-DOTNET", 0),
    ("PE-TLS-CALLBACKS", 0),
    ("PE-OVERLAY", 0),
];

/// `visible`: number of leading bytes the analyzer was allowed to look at.
fn check(data: &[u8], visible: usize, report: &PeReport) {
    let has = |id: &str| report.signals.iter().any(|s| s.id == id);
    match &report.facts {
        Some(facts) => {
            assert!(
                !matches!(report.status, ScanStatus::Unscanned { .. }),
                "facts but Unscanned"
            );
            assert!(!has("PE-MALFORMED"), "parsed but PE-MALFORMED");
            assert!(data.starts_with(b"MZ"), "facts for a non-MZ file");
            match &facts.overlay {
                Some(overlay) => {
                    assert!(overlay.start < overlay.end && overlay.end <= visible);
                    assert!(has("PE-OVERLAY"));
                }
                None => assert!(!has("PE-OVERLAY") && !has("PE-OVERLAY-HIGH-ENTROPY")),
            }
            assert!(
                facts.imports <= av_scan::pe::bounds::MAX_IMPORT_THUNKS,
                "{} imports parsed past the table bound",
                facts.imports
            );
            assert_eq!(facts.is_dotnet, has("PE-DOTNET"));
            if has("PE-FEW-IMPORTS") {
                assert!(facts.imports < 3);
                assert!(has("PE-PACKER-SECTION") || has("PE-HIGH-ENTROPY-CODE"));
            }
            if has("PE-OVERLAY-HIGH-ENTROPY") {
                assert!(facts.overlay.as_ref().is_some_and(|o| o.len() >= 64 * 1024));
            }
            if facts.sections == 0 {
                assert!(facts.entry_section.is_none());
                assert!(!has("PE-WX-SECTION") && !has("PE-PACKER-SECTION"));
            }
            if visible < data.len() {
                assert!(
                    !report.status.is_complete(),
                    "size-capped scan reported Complete"
                );
            }
        }
        None => {
            assert!(
                matches!(report.status, ScanStatus::Unscanned { .. }),
                "no facts but not Unscanned"
            );
            assert!(report.signals.iter().all(|s| s.id == "PE-MALFORMED"));
            if has("PE-MALFORMED") {
                assert!(data.starts_with(b"MZ"));
            }
        }
    }
    for s in &report.signals {
        let expected = KNOWN.iter().find(|(id, _)| *id == s.id);
        let (_, score) = expected.unwrap_or_else(|| panic!("unexpected signal id {}", s.id));
        assert_eq!(s.score, *score);
        assert_eq!(s.source, SignalSource::Pe);
        assert_eq!(s.direction == Direction::Info, *score == 0);
        assert_eq!(report.signals.iter().filter(|o| o.id == s.id).count(), 1);
    }
    assert_eq!(
        decide(&report.signals, &Policy::default()).verdict,
        Verdict::Clean,
        "PE heuristics alone must not reach Suspicious"
    );
}

fuzz_target!(|data: &[u8]| {
    let limits = ScanLimits::default();
    let report = analyze_pe(data, &limits);
    check(data, data.len(), &report);

    // Deterministic.
    let again = analyze_pe(data, &limits);
    assert_eq!(report.facts, again.facts);
    assert_eq!(report.signals, again.signals);
    assert_eq!(report.status, again.status);

    // A size limit below the file size: only the prefix is visible.
    let cap = data.len() / 2;
    let capped = ScanLimits {
        max_file_size: cap as u64,
        ..ScanLimits::default()
    };
    check(data, cap, &analyze_pe(data, &capped));
});
