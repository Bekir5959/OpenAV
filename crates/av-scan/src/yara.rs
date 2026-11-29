// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! YARA-X rule loading, validation and scanning.
//!
//! `yara_x::Rules` is `Send + Sync` and shared via [`RuleSet`]; `yara_x::Scanner` is `!Send`, so
//! every thread creates its own [`YaraScanner`] and reuses it across files.
//!
//! Every rule must carry the meta fields documented in `rules/yara/eicar.yar` (`id`, `verdict`,
//! `confidence`, `score`, `attack`, `description`); [`RuleSet::compile`] rejects rule sets that
//! do not. The signal id of a match is the rule's `id` meta.
//!
//! Every signal carries the byte ranges of its pattern matches as [`av_core::Evidence`]
//! (`offset`, `length`, `pattern_id`; never the matched bytes, D-60): at most
//! [`av_core::MAX_EVIDENCE_PER_SIGNAL`] entries, the rest counted in `evidence_truncated`.
//! Offsets are relative to the scanned data. The work per rule is bounded by the cap (the
//! number of matches is read from yara-x's exact-size iterators, never by walking them), and
//! yara-x itself keeps at most 1,000 matches per pattern.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use av_core::{Evidence, MAX_EVIDENCE_PER_SIGNAL, ScanStatus, Signal, SignalSource};

use crate::hashdb::{sha256, to_hex};

/// Built-in rule pack compiled into the binary.
pub const BUILTIN_RULES: &[(&str, &str)] = &[(
    "builtin/eicar.yar",
    include_str!("../../../rules/yara/eicar.yar"),
)];

/// Largest accepted rule file (protects the compiler from pathological inputs).
const MAX_RULE_FILE: u64 = 4 * 1024 * 1024;

/// One rule source file.
#[derive(Debug, Clone)]
pub struct RuleSource {
    /// Origin shown in error messages (file name).
    pub origin: String,
    /// Rule text.
    pub text: String,
}

/// Error while loading or compiling rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// Human-readable error messages (compiler errors and meta validation problems).
    pub messages: Vec<String>,
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid YARA rules: {}", self.messages.join("; "))
    }
}

impl std::error::Error for RuleError {}

/// Validated meta of one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RuleMeta {
    id: String,
    verdict: Verdict,
    confidence: u8,
    score: u16,
    attack: Vec<String>,
    description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Malicious,
    Suspicious,
    Info,
}

fn parse_meta(rule: &yara_x::Rule<'_, '_>) -> Result<RuleMeta, String> {
    use yara_x::MetaValue;
    let name = rule.identifier();
    let (mut id, mut verdict, mut confidence, mut score, mut attack, mut description) =
        (None, None, None, None, None, None);
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("id", MetaValue::String(s)) => id = Some(s.to_string()),
            ("verdict", MetaValue::String(s)) => {
                verdict = Some(match s {
                    "malicious" => Verdict::Malicious,
                    "suspicious" => Verdict::Suspicious,
                    "info" => Verdict::Info,
                    other => return Err(format!("rule {name}: unknown verdict {other:?}")),
                });
            }
            ("confidence", MetaValue::Integer(i)) => {
                confidence = Some(
                    u8::try_from(i)
                        .ok()
                        .filter(|c| *c <= 100)
                        .ok_or_else(|| format!("rule {name}: confidence {i} not in 0..=100"))?,
                );
            }
            ("score", MetaValue::Integer(i)) => {
                score = Some(
                    u16::try_from(i)
                        .ok()
                        .filter(|s| *s <= 1000)
                        .ok_or_else(|| format!("rule {name}: score {i} not in 0..=1000"))?,
                );
            }
            ("attack", MetaValue::String(s)) => {
                attack = Some(
                    s.split(',')
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>(),
                );
            }
            ("description", MetaValue::String(s)) => description = Some(s.to_string()),
            _ => {}
        }
    }
    let missing = |f: &str| format!("rule {name}: missing or mistyped meta field `{f}`");
    Ok(RuleMeta {
        id: id.ok_or_else(|| missing("id"))?,
        verdict: verdict.ok_or_else(|| missing("verdict"))?,
        confidence: confidence.ok_or_else(|| missing("confidence"))?,
        score: score.ok_or_else(|| missing("score"))?,
        attack: attack.ok_or_else(|| missing("attack"))?,
        description: description.ok_or_else(|| missing("description"))?,
    })
}

/// A compiled and validated rule set, cheap to clone and share between threads.
#[derive(Clone)]
pub struct RuleSet {
    rules: Arc<yara_x::Rules>,
    fingerprint: String,
    count: usize,
}

impl std::fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field("fingerprint", &self.fingerprint)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

impl RuleSet {
    /// Compiles rule sources. Includes are disabled. Every rule's meta is validated.
    ///
    /// # Errors
    /// Compiler errors or invalid/missing meta fields.
    pub fn compile(sources: &[RuleSource]) -> Result<Self, RuleError> {
        let mut compiler = yara_x::Compiler::new();
        compiler.enable_includes(false);
        let mut messages = Vec::new();
        let mut fingerprint_input = Vec::new();
        for src in sources {
            fingerprint_input.extend_from_slice(src.origin.as_bytes());
            fingerprint_input.push(0);
            fingerprint_input.extend_from_slice(src.text.as_bytes());
            fingerprint_input.push(0);
            let code = yara_x::SourceCode::from(src.text.as_str()).with_origin(src.origin.clone());
            if let Err(e) = compiler.add_source(code) {
                messages.push(e.to_string());
            }
        }
        if !messages.is_empty() {
            return Err(RuleError { messages });
        }
        let rules = compiler.build();
        let mut ids = std::collections::BTreeSet::new();
        for rule in rules.iter() {
            match parse_meta(&rule) {
                Ok(meta) => {
                    if !ids.insert(meta.id.clone()) {
                        messages.push(format!("duplicate rule id {:?}", meta.id));
                    }
                }
                Err(m) => messages.push(m),
            }
        }
        if !messages.is_empty() {
            return Err(RuleError { messages });
        }
        let count = rules.iter().len();
        Ok(Self {
            rules: Arc::new(rules),
            fingerprint: to_hex(&sha256(&fingerprint_input)),
            count,
        })
    }

    /// The built-in rule pack.
    ///
    /// # Errors
    /// Only if the built-in rules are broken (caught by tests).
    pub fn builtin() -> Result<Self, RuleError> {
        Self::compile(&builtin_sources())
    }

    /// SHA-256 over all rule sources (recorded in reports).
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Number of rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Creates a per-thread scanner.
    #[must_use]
    pub fn scanner(&self) -> YaraScanner<'_> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.max_matches_per_pattern(1_000);
        YaraScanner { scanner }
    }
}

/// The built-in rule sources.
#[must_use]
pub fn builtin_sources() -> Vec<RuleSource> {
    BUILTIN_RULES
        .iter()
        .map(|(origin, text)| RuleSource {
            origin: (*origin).to_string(),
            text: (*text).to_string(),
        })
        .collect()
}

/// Loads every `*.yar` / `*.yara` file directly inside `dir` (not recursive), sorted by name.
///
/// # Errors
/// I/O errors, non-UTF-8 files or files larger than 4 MiB.
pub fn load_dir(dir: &Path) -> Result<Vec<RuleSource>, RuleError> {
    let io = |e: std::io::Error, what: &Path| RuleError {
        messages: vec![format!("{}: {e}", what.display())],
    };
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| io(e, dir))? {
        let path = entry.map_err(|e| io(e, dir))?.path();
        let is_rule = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
        if is_rule && path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let len = std::fs::metadata(&path).map_err(|e| io(e, &path))?.len();
        if len > MAX_RULE_FILE {
            return Err(RuleError {
                messages: vec![format!("{}: rule file larger than 4 MiB", path.display())],
            });
        }
        let text = std::fs::read_to_string(&path).map_err(|e| io(e, &path))?;
        out.push(RuleSource {
            origin: path.display().to_string(),
            text,
        });
    }
    Ok(out)
}

/// A per-thread YARA scanner (not `Send`).
pub struct YaraScanner<'r> {
    scanner: yara_x::Scanner<'r>,
}

impl std::fmt::Debug for YaraScanner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraScanner").finish_non_exhaustive()
    }
}

impl YaraScanner<'_> {
    /// Scans in-memory data with a timeout. A timeout or scan error yields a `Partial` status
    /// (never a silent "no match").
    pub fn scan(&mut self, data: &[u8], timeout: Duration) -> (Vec<Signal>, ScanStatus) {
        self.scanner
            .set_timeout(timeout.max(Duration::from_millis(100)));
        let results = match self.scanner.scan(data) {
            Ok(r) => r,
            Err(yara_x::errors::ScanError::Timeout) => {
                return (Vec::new(), ScanStatus::partial("YARA scan timed out"));
            }
            Err(e) => {
                return (
                    Vec::new(),
                    ScanStatus::partial(format!("YARA scan error: {e}")),
                );
            }
        };
        let mut signals = Vec::new();
        let mut status = ScanStatus::Complete;
        for rule in results.matching_rules() {
            match parse_meta(&rule) {
                Ok(m) => {
                    let s = match m.verdict {
                        Verdict::Malicious => Signal::malicious(
                            SignalSource::Yara,
                            m.confidence,
                            m.score,
                            m.id,
                            m.description,
                        ),
                        Verdict::Suspicious => Signal::suspicious(
                            SignalSource::Yara,
                            m.confidence,
                            m.score,
                            m.id,
                            m.description,
                        ),
                        Verdict::Info => Signal::info(SignalSource::Yara, m.id, m.description),
                    };
                    signals.push(with_match_evidence(s.with_attack(m.attack), &rule));
                }
                // Validated at compile time; keep going if it ever happens.
                Err(e) => status = status.with_partial(e),
            }
        }
        (signals, status)
    }
}

/// Attaches the match ranges of `rule` to `signal` (bounded, see the module docs).
fn with_match_evidence(mut signal: Signal, rule: &yara_x::Rule<'_, '_>) -> Signal {
    let mut total: u64 = 0;
    let mut kept: u64 = 0;
    for pattern in rule.patterns().include_private(true) {
        let matches = pattern.matches();
        total = total.saturating_add(matches.len() as u64);
        let room = MAX_EVIDENCE_PER_SIGNAL.saturating_sub(signal.evidence.len());
        for m in matches.take(room) {
            let range = m.range();
            signal.push_evidence(Evidence::pattern(
                range.start as u64,
                range.len() as u64,
                pattern.identifier(),
            ));
            kept = kept.saturating_add(1);
        }
    }
    signal.evidence_truncated = signal
        .evidence_truncated
        .saturating_add(total.saturating_sub(kept));
    signal
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_core::Direction;

    fn scan(data: &[u8]) -> Vec<Signal> {
        let rules = RuleSet::builtin().unwrap();
        let mut sc = rules.scanner();
        let (signals, status) = sc.scan(data, Duration::from_secs(5));
        assert!(status.is_complete());
        signals
    }

    #[test]
    fn builtin_rules_compile_and_have_fingerprint() {
        let r = RuleSet::builtin().unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r.fingerprint().len(), 64);
    }

    #[test]
    fn strict_eicar() {
        let e = av_testkit::eicar();
        let s = scan(&e);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].id, "EICAR_TEST_FILE");
        assert_eq!(s[0].direction, Direction::Malicious);
        // Trailing whitespace / Ctrl-Z is still the strict test file.
        let mut padded = e.clone();
        padded.extend_from_slice(b"  \r\n\x1a");
        assert_eq!(scan(&padded)[0].id, "EICAR_TEST_FILE");
    }

    #[test]
    fn embedded_eicar_is_only_suspicious() {
        let e = av_testkit::eicar();
        let mut prefixed = b"junk".to_vec();
        prefixed.extend_from_slice(&e);
        let mut suffixed = e.clone();
        suffixed.extend_from_slice(b"not whitespace");
        let mut large = e.clone();
        large.extend(std::iter::repeat_n(b' ', 200));
        for data in [prefixed, suffixed, large] {
            let s = scan(&data);
            assert_eq!(s.len(), 1);
            assert_eq!(s[0].id, "EICAR_EMBEDDED");
            assert_eq!(s[0].direction, Direction::Suspicious);
        }
    }

    /// Exact EICAR definition (eicar.org): the file starts with the 68-byte string, may be
    /// followed only by space, tab, LF, CR or CTRL-Z, and is at most 128 bytes long. Anything
    /// else must not be reported as the strict test file (it may be reported as embedded).
    #[test]
    fn eicar_definition_boundaries() {
        let e = av_testkit::eicar();
        let strict = |data: &[u8]| scan(data).iter().any(|s| s.id == "EICAR_TEST_FILE");
        // Positive: 68, 70 and exactly 128 bytes with allowed trailing characters.
        assert!(strict(&e));
        let mut v = e.clone();
        v.extend_from_slice(b"\r\n");
        assert!(strict(&v));
        for filler in [b' ', b'\t', b'\n', b'\r', 0x1A] {
            let mut v = e.clone();
            v.resize(128, filler);
            assert!(strict(&v), "128 bytes padded with {filler:#04x}");
        }
        // Negative: 129 bytes, a disallowed trailing byte, non-zero offset.
        let mut v = e.clone();
        v.resize(129, b' ');
        assert!(!strict(&v), "129 bytes is not the test file");
        let mut v = e.clone();
        v.push(b'x');
        assert!(!strict(&v), "garbage suffix");
        let mut v = e.clone();
        v.push(0);
        assert!(!strict(&v), "NUL is not an allowed trailing character");
        let mut v = b" ".to_vec();
        v.extend_from_slice(&e);
        assert!(!strict(&v), "must start at offset 0");
        // Truncated string is nothing at all.
        assert!(scan(e.get(..67).unwrap()).is_empty());
    }

    /// H-11 acceptance: the bare EICAR file reports its match at offset 0, length 68, with the
    /// pattern identifier; the matched bytes are never part of the signal.
    #[test]
    fn eicar_evidence_is_offset_0_length_68() {
        let s = scan(&av_testkit::eicar());
        assert_eq!(
            s[0].evidence,
            vec![Evidence::pattern(0, 68, "$eicar")],
            "{:?}",
            s[0]
        );
        assert_eq!(s[0].evidence_truncated, 0);
        let json = serde_json::to_string(&s[0]).unwrap();
        let head = String::from_utf8(av_testkit::eicar()[..16].to_vec()).unwrap();
        assert!(!json.contains(&head), "matched bytes leaked: {json}");

        let mut prefixed = vec![b'.'; 300];
        prefixed.extend_from_slice(&av_testkit::eicar());
        let s = scan(&prefixed);
        assert_eq!(s[0].id, "EICAR_EMBEDDED");
        assert_eq!(s[0].evidence, vec![Evidence::pattern(300, 68, "$eicar")]);
    }

    /// Evidence per signal is capped; every dropped match is counted.
    #[test]
    fn evidence_cap_counts_truncated_matches() {
        let rules = RuleSet::compile(&[RuleSource {
            origin: "t.yar".into(),
            text: r#"rule many { meta: id = "MANY" verdict = "info" confidence = 1 score = 0 attack = "" description = "" strings: $a = "ab" $b = "cd" condition: $a or $b }"#.into(),
        }])
        .unwrap();
        let mut sc = rules.scanner();
        let data = "ab".repeat(30) + &"cd".repeat(5);
        let (s, status) = sc.scan(data.as_bytes(), Duration::from_secs(5));
        assert!(status.is_complete());
        assert_eq!(s[0].evidence.len(), MAX_EVIDENCE_PER_SIGNAL);
        assert_eq!(s[0].evidence_truncated, 35 - MAX_EVIDENCE_PER_SIGNAL as u64);
        assert!(s[0].evidence.iter().all(|e| e.length == 2));
        assert_eq!(s[0].evidence[1].offset, 2);
    }

    #[test]
    fn clean_data_has_no_match() {
        assert!(scan(b"hello world").is_empty());
        assert!(scan(&[]).is_empty());
    }

    #[test]
    fn meta_validation() {
        let bad = |text: &str| {
            RuleSet::compile(&[RuleSource {
                origin: "t.yar".into(),
                text: text.into(),
            }])
            .unwrap_err()
        };
        let e = bad(r#"rule a { condition: true }"#);
        assert!(e.messages.iter().any(|m| m.contains("missing")));
        let e = bad(
            r#"rule a { meta: id = "A" verdict = "evil" confidence = 1 score = 1 attack = "" description = "" condition: true }"#,
        );
        assert!(e.messages[0].contains("unknown verdict"));
        let e = bad(
            r#"rule a { meta: id = "A" verdict = "info" confidence = 101 score = 1 attack = "" description = "" condition: true }"#,
        );
        assert!(e.messages[0].contains("confidence"));
        let e = bad(r#"rule a { condition: "#);
        assert!(!e.messages.is_empty());
        let e = bad(r#"include "x.yar" rule a { condition: true }"#);
        assert!(!e.messages.is_empty(), "includes must be disabled");
    }

    #[test]
    fn duplicate_ids_rejected() {
        let r = r#"rule a { meta: id = "X" verdict = "info" confidence = 1 score = 0 attack = "" description = "" condition: true }
                   rule b { meta: id = "X" verdict = "info" confidence = 1 score = 0 attack = "" description = "" condition: true }"#;
        let e = RuleSet::compile(&[RuleSource {
            origin: "t".into(),
            text: r.into(),
        }])
        .unwrap_err();
        assert!(e.messages[0].contains("duplicate"));
    }
}
