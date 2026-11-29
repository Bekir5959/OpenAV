// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: capa rule loading (`av_scan::capa::CapaRules::from_sources`, Phase 6.5 WP D,
//! D-114): bounded YAML, the rule format, subscope extraction, `match` resolution over names
//! and namespaces, cycles and the exactness analysis. The input is split at `0xFF` bytes into
//! up to eight rule files (several files exercise dependencies, namespaces and duplicates).
//! No panic, abort or hang; every file is either matched or listed with a reason; the counts
//! per scope never exceed the matched rules; a loaded set then matches facts built from the
//! input without panicking, and every match is an `Info` capability signal.
#![no_main]

use av_scan::capa::{CapaLimits, CapaRules, FileFacts};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sources: Vec<(String, String)> = data
        .split(|b| *b == 0xff)
        .take(8)
        .enumerate()
        .map(|(i, part)| {
            (
                format!("r{i}.yml"),
                String::from_utf8_lossy(part).into_owned(),
            )
        })
        .collect();
    let files = sources.len();
    let rules = CapaRules::from_sources(sources);
    let r = rules.report();
    assert_eq!(r.files, files);
    assert_eq!(r.supported + r.skipped.len(), files, "{r:?}");
    assert!(r.file_scope <= r.supported && r.call_scope <= r.supported);
    assert!(r.span_scope <= r.supported);
    assert_eq!(rules.len(), r.supported);
    for s in &r.skipped {
        assert!(!s.reason.to_string().is_empty());
        assert!(!s.reason.category().is_empty());
    }
    // Words of the input as facts and trace: whatever the rules ask for may be present.
    let words: Vec<String> = data
        .split(|b| !b.is_ascii_graphic())
        .filter(|w| !w.is_empty() && w.len() <= 64)
        .take(64)
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect();
    let facts = FileFacts {
        imports: words.iter().map(|w| (w.clone(), 0x1000)).collect(),
        exports: words.iter().take(8).map(|w| (w.clone(), 0x2000)).collect(),
        sections: words.iter().take(8).map(|w| (w.clone(), 0x3000)).collect(),
        arch: Some("amd64".to_owned()),
    };
    let limits = CapaLimits {
        max_strings: 10_000,
        max_string_bytes: 1 << 20,
        max_work: 200_000,
    };
    let out = rules.match_facts(&facts, data, &words, &limits, &mut || true);
    assert_eq!(out.matches.len(), out.signals.len());
    for s in &out.signals {
        assert!(s.id.starts_with("CAPA-"));
        assert_eq!(s.score, 0);
        assert_eq!(s.source, av_core::SignalSource::Capability);
    }
});
