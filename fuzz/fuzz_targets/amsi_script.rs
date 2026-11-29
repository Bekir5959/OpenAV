// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the AMSI provider's script path (`av_amsi::script`, `av_amsi::deobf`,
//! `av_amsi::session` and `av_amsi::record`). The first byte selects the mode: content scanning
//! with the built-in rule pack (decoder, normaliser, both match views, evaluation record), the
//! script-rule TOML parser, or the deobfuscation view plus streaming and session memory.
//! Invariants: no panic; normalised text, the deobfuscated view and excerpts respect their caps;
//! excerpts contain no control/bidi characters; accepted rules satisfy the schema; records
//! serialise to exactly one line; feeding the content in small chunks gives the same outcome as
//! one call; the session memory stays within its bounds.
#![no_main]

use std::sync::OnceLock;

use av_amsi::builtin::builtin_engine;
use std::time::Duration;

use av_amsi::deobf::deobfuscate;
use av_amsi::record::{MAX_NAME_CHARS, Meta, ScanInput, evaluate, evaluate_outcome};
use av_amsi::script::{
    MAX_EXCERPT_CHARS, MAX_HITS, MAX_LITERAL_BYTES, MAX_RULE_SCORE, MIN_LITERAL_BYTES, ScanLimits,
    ScriptEngine, decode, normalize, parse_rules_bytes,
};
use av_amsi::session::{MAX_ENTRIES, MAX_SESSIONS, SessionMemory};
use libfuzzer_sys::fuzz_target;

fn engine() -> &'static ScriptEngine {
    static E: OnceLock<ScriptEngine> = OnceLock::new();
    E.get_or_init(|| builtin_engine().expect("built-in pack compiles"))
}

fn bad_excerpt_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let prefer_utf16 = mode & 0x80 != 0;
            let text = decode(rest, prefer_utf16);
            let norm = normalize(&text, 4096);
            assert!(norm.len() <= 4096 + 16, "normalised output cap");
            assert!(!norm.starts_with(' ') && !norm.contains("  "));
            let app = String::from_utf8_lossy(rest.get(..rest.len().min(400)).unwrap_or(&[]));
            let input = ScanInput {
                app: app.into_owned(),
                content_name: String::new(),
                session: 1,
                size: rest.len() as u64,
                partial: false,
            };
            let ev = evaluate(engine(), rest, &input, "scan", mode & 0x40 != 0, 1, 1);
            if let Some(rec) = ev.record {
                assert!(!rec.findings.is_empty() || rec.partial);
                assert!(rec.findings.len() <= MAX_HITS);
                assert!(rec.app.chars().count() <= MAX_NAME_CHARS);
                for h in &rec.findings {
                    assert!(h.excerpt.chars().count() <= MAX_EXCERPT_CHARS);
                    assert!(!h.excerpt.chars().any(bad_excerpt_char));
                }
                let line = rec.to_line().expect("serialises");
                assert_eq!(line.matches('\n').count(), 1);
            } else {
                assert!(!ev.block);
            }
        }
        2 => {
            let text = String::from_utf8_lossy(rest);
            let norm = normalize(&text, 1 << 16);
            let mut view = String::new();
            deobfuscate(&norm, &mut view, 4096);
            assert!(view.len() <= 4096 + 16, "deobfuscated view cap");
            // Streaming in small chunks equals one call (no wall-clock budget in play).
            let limits = ScanLimits {
                max_bytes: u64::MAX,
                time_budget: Duration::from_secs(3600),
            };
            let prefer_utf16 = mode & 0x80 != 0;
            let whole = engine().scan_content(rest, prefer_utf16, limits);
            let mut scan = engine().start(prefer_utf16, limits);
            for c in rest.chunks(usize::from(mode >> 4).max(1)) {
                scan.feed(c);
            }
            let chunked = scan.finish();
            assert_eq!(whole, chunked, "chunked scan differs");
            // Session memory: replay the outcome under several sessions; bounds hold.
            let mut memory = SessionMemory::new();
            for (i, s) in rest.iter().take(200).enumerate() {
                let input = ScanInput {
                    session: u64::from(*s),
                    ..ScanInput::default()
                };
                let meta = Meta {
                    event: "scan",
                    block_enabled: false,
                    pid: 1,
                    ts_unix_ms: i as u64,
                };
                let ev = evaluate_outcome(engine(), &whole, &input, &meta, Some(&mut memory));
                if let Some(rec) = ev.record {
                    assert!(rec.findings.len() <= MAX_HITS);
                }
                assert!(memory.sessions() <= MAX_SESSIONS);
                assert!(memory.entries(u64::from(*s)) <= MAX_ENTRIES);
            }
        }
        _ => {
            if let Ok(rules) = parse_rules_bytes(rest, "<fuzz>") {
                for r in &rules {
                    assert!(r.id.starts_with("S-") && r.id.len() == 6);
                    assert!(!r.attack.is_empty() && !r.false_positives.is_empty());
                    assert!(!r.tests.positive.is_empty() && !r.tests.negative.is_empty());
                    assert!((1..=MAX_RULE_SCORE).contains(&i64::from(r.score)));
                    for c in &r.conditions {
                        for lit in &c.any {
                            assert!((MIN_LITERAL_BYTES..=MAX_LITERAL_BYTES).contains(&lit.len()));
                        }
                    }
                }
                if let Ok(engine) = ScriptEngine::new(rules) {
                    let hits = engine.scan_bytes(rest, false);
                    assert!(hits.len() <= MAX_HITS);
                }
            }
        }
    }
});
