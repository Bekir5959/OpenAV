// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: capability matching (`av_scan::capa`, Phase 6.5 WP D, D-114) with the vendored
//! capa-rules over random facts. The input is both the scanned object (static PE facts and the
//! string pass of [`CapaRules::scan`]) and a source of facts for [`CapaRules::match_facts`]:
//! names picked from a dictionary of imports, sections and API names the rules use, plus raw
//! words, and an API trace of up to 256 calls. No panic, abort or hang; the result is
//! deterministic; matches and signals agree and are `Info` capability signals; a work limit of
//! a few evaluations ends incomplete instead of running on.
#![no_main]

use av_scan::capa::{CAPA_ID_PREFIX, CapaLimits, CapaRules, FileFacts, Scope};
use libfuzzer_sys::fuzz_target;

const DICTIONARY: &[&str] = &[
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateThread",
    "CreateProcessW",
    "CreateMutexA",
    "OpenProcess",
    "CreateFileW",
    "WriteFile",
    "ReadFile",
    "RegSetValueExW",
    "RegOpenKeyExA",
    "InternetOpenA",
    "InternetOpenUrlW",
    "WinHttpOpen",
    "socket",
    "connect",
    "send",
    "recv",
    "GetProcAddress",
    "LoadLibraryA",
    "IsDebuggerPresent",
    "GetTickCount",
    "Sleep",
    "CryptEncrypt",
    "SetWindowsHookExA",
    "GetAsyncKeyState",
    "ShellExecuteW",
    "UPX0",
    "UPX1",
    ".text",
    "kernel32.CreateFile",
    "ws2_32.#1",
];

fn name(byte: u8, words: &[String]) -> String {
    match DICTIONARY.get(usize::from(byte)) {
        Some(n) => (*n).to_owned(),
        None => words
            .get(usize::from(byte) % words.len().max(1))
            .cloned()
            .unwrap_or_default(),
    }
}

fn check(out: &av_scan::capa::CapaOutcome) {
    assert_eq!(out.matches.len(), out.signals.len());
    for (m, s) in out.matches.iter().zip(&out.signals) {
        assert!(s.id.starts_with(CAPA_ID_PREFIX));
        assert_eq!(s.id, CapaRules::signal_id(&m.name));
        assert_eq!((s.score, s.source), (0, av_core::SignalSource::Capability));
        assert!(!m.scopes.is_empty());
        assert!(
            m.scopes
                .iter()
                .all(|sc| matches!(sc, Scope::File | Scope::Call | Scope::SpanOfCalls))
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let rules = CapaRules::bundled();
    let limits = CapaLimits {
        max_strings: 20_000,
        max_string_bytes: 1 << 20,
        max_work: 2_000_000,
    };
    // The input as an object (PE facts when it parses, strings in any case).
    let out = rules.scan(data, None, &limits, &mut || true);
    check(&out);

    let words: Vec<String> = data
        .split(|b| !b.is_ascii_graphic())
        .filter(|w| !w.is_empty() && w.len() <= 64)
        .take(32)
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect();
    let (head, rest) = data.split_at(data.len().min(48));
    let facts = FileFacts {
        imports: head
            .iter()
            .take(16)
            .map(|b| (name(*b, &words), u64::from(*b)))
            .collect(),
        exports: head
            .iter()
            .skip(16)
            .take(8)
            .map(|b| (name(*b, &words), 0x2000))
            .collect(),
        sections: head
            .iter()
            .skip(24)
            .take(8)
            .map(|b| (name(*b, &words), 0x3000))
            .collect(),
        arch: match head.first() {
            Some(b) if b % 3 == 0 => Some("i386".to_owned()),
            Some(b) if b % 3 == 1 => Some("amd64".to_owned()),
            _ => None,
        },
    };
    let trace: Vec<String> = rest
        .iter()
        .take(256)
        .map(|b| format!("kernel32!{}", name(*b, &words)))
        .collect();
    let a = rules.match_facts(&facts, rest, &trace, &limits, &mut || true);
    check(&a);
    let b = rules.match_facts(&facts, rest, &trace, &limits, &mut || true);
    assert_eq!(a, b, "matching is deterministic");
    let tight = CapaLimits {
        max_work: 3,
        ..limits
    };
    let c = rules.match_facts(&facts, rest, &trace, &tight, &mut || true);
    check(&c);
    assert!(c.incomplete.is_some(), "a tiny work limit is reported");
});
