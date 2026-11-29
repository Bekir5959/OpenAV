//! Fuzz target: the AMSI provider's script path (`av_amsi::script` and `av_amsi::record`).
//! The first byte selects the mode: content scanning with the built-in rule pack (decoder,
//! normaliser, matcher, evaluation record) or the script-rule TOML parser. Invariants: no panic;
//! normalised text and excerpts respect their caps and contain no control/bidi characters in
//! excerpts; accepted rules satisfy the schema; records serialise to exactly one line.
#![no_main]

use std::sync::OnceLock;

use av_amsi::builtin::builtin_engine;
use av_amsi::record::{MAX_NAME_CHARS, ScanInput, evaluate};
use av_amsi::script::{
    MAX_EXCERPT_CHARS, MAX_HITS, MAX_LITERAL_BYTES, MAX_RULE_SCORE, MIN_LITERAL_BYTES,
    ScriptEngine, decode, normalize, parse_rules_bytes,
};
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
    match mode % 2 {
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
                assert!(!rec.findings.is_empty() && rec.findings.len() <= MAX_HITS);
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
