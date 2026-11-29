//! Platform-neutral script scanning for the AMSI provider: decoding, normalisation, the TOML
//! script-rule schema (`rules/amsi/*.toml`, `docs/RULES.md` §3) and bounded literal matching.
//!
//! Everything here treats its input as hostile: content is size-capped by the caller
//! ([`MAX_CONTENT_BYTES`]), normalisation is a single linear pass with an output cap, matching is
//! one Aho-Corasick pass, and excerpts are bounded and stripped of control/bidi characters.
#![deny(clippy::indexing_slicing)]

use std::collections::HashMap;
use std::fmt;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::{Deserialize, Serialize};

/// Largest content the provider scans; larger content is scanned as a prefix (partial).
pub const MAX_CONTENT_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound of the normalised text in bytes (lowercasing can grow non-ASCII text).
pub const MAX_NORMALIZED_BYTES: usize = 2 * MAX_CONTENT_BYTES;
/// Excerpt length in characters around a hit.
pub const MAX_EXCERPT_CHARS: usize = 256;
/// Largest rule file in bytes.
pub const MAX_RULE_FILE_BYTES: usize = 64 * 1024;
/// Most rules in one engine.
pub const MAX_RULES: usize = 256;
/// Most conditions per rule.
pub const MAX_CONDITIONS: usize = 8;
/// Most literals per condition.
pub const MAX_LITERALS: usize = 32;
/// Shortest literal after normalisation (shorter literals match too much).
pub const MIN_LITERAL_BYTES: usize = 3;
/// Longest literal after normalisation.
pub const MAX_LITERAL_BYTES: usize = 128;
/// Longest free-text field (name, description, false-positive note).
pub const MAX_TEXT_BYTES: usize = 1024;
/// Most entries in a list field (attack, false_positives, tests).
pub const MAX_LIST: usize = 32;
/// Highest rule score (same cap as behaviour rules, D-46).
pub const MAX_RULE_SCORE: i64 = 90;
/// Most hits reported for one scan.
pub const MAX_HITS: usize = 16;

/// Rule severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational.
    Low,
    /// Worth a look.
    Medium,
    /// Likely malicious; blocks when blocking is enabled.
    High,
    /// Malicious; blocks when blocking is enabled.
    Critical,
}

impl Severity {
    /// Lowercase name as used in rule files and logs.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Whether a hit of this severity is blocked when blocking is enabled.
    #[must_use]
    pub fn blocks(self) -> bool {
        self >= Self::High
    }
}

/// Why a rule file was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// File name (or `<input>`).
    pub origin: String,
    /// Rule id, when the error concerns one rule.
    pub rule: Option<String>,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule {
            Some(r) => write!(f, "{}: rule {r}: {}", self.origin, self.message),
            None => write!(f, "{}: {}", self.origin, self.message),
        }
    }
}

impl std::error::Error for RuleError {}

fn err(origin: &str, rule: Option<&str>, message: impl Into<String>) -> RuleError {
    RuleError {
        origin: origin.to_owned(),
        rule: rule.map(str::to_owned),
        message: message.into(),
    }
}

/// Named positive and negative test fixtures of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTests {
    /// Fixtures the rule must match.
    pub positive: Vec<String>,
    /// Fixtures the rule must not match.
    pub negative: Vec<String>,
}

/// One condition: matches when any of its (normalised) literals occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// Condition name (unique within the rule).
    pub name: String,
    /// Normalised literals.
    pub any: Vec<String>,
}

/// A validated script rule; it fires when every condition matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRule {
    /// `S-NNNN`.
    pub id: String,
    /// Short name.
    pub name: String,
    /// Optional longer description.
    pub description: Option<String>,
    /// MITRE ATT&CK technique ids.
    pub attack: Vec<String>,
    /// Known false positives ("none known" allowed).
    pub false_positives: Vec<String>,
    /// Severity.
    pub severity: Severity,
    /// Score 1..=90.
    pub score: u8,
    /// Conditions (all must match).
    pub conditions: Vec<Condition>,
    /// Test fixture names.
    pub tests: RuleTests,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RuleSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    attack: Vec<String>,
    false_positives: Vec<String>,
    severity: Severity,
    score: i64,
    condition: Vec<ConditionSpec>,
    tests: RuleTests,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionSpec {
    name: String,
    any: Vec<String>,
}

/// Parses rule-file bytes (size limit and UTF-8 checked first).
///
/// # Errors
/// Oversized input, invalid UTF-8, TOML syntax errors and schema violations.
pub fn parse_rules_bytes(bytes: &[u8], origin: &str) -> Result<Vec<ScriptRule>, RuleError> {
    if bytes.len() > MAX_RULE_FILE_BYTES {
        return Err(err(
            origin,
            None,
            format!("rule file larger than {MAX_RULE_FILE_BYTES} bytes"),
        ));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| err(origin, None, "rule file is not UTF-8"))?;
    parse_rules(text, origin)
}

/// Parses and validates the rules of one TOML document.
///
/// # Errors
/// Oversized input, TOML syntax errors and schema violations (first error only).
pub fn parse_rules(text: &str, origin: &str) -> Result<Vec<ScriptRule>, RuleError> {
    if text.len() > MAX_RULE_FILE_BYTES {
        return Err(err(
            origin,
            None,
            format!("rule file larger than {MAX_RULE_FILE_BYTES} bytes"),
        ));
    }
    let file: RuleFile = toml::from_str(text)
        .map_err(|e| err(origin, None, format!("TOML error: {}", e.message())))?;
    if file.rule.is_empty() {
        return Err(err(origin, None, "no [[rule]] in file"));
    }
    if file.rule.len() > MAX_RULES {
        return Err(err(origin, None, format!("more than {MAX_RULES} rules")));
    }
    file.rule
        .into_iter()
        .map(|spec| compile_rule(spec, origin))
        .collect()
}

fn valid_id(id: &str) -> bool {
    id.len() == 6 && id.starts_with("S-") && id.bytes().skip(2).all(|b| b.is_ascii_digit())
}

fn valid_attack(t: &str) -> bool {
    let b = t.as_bytes();
    match b {
        [b'T', d @ ..] if d.len() == 4 => d.iter().all(u8::is_ascii_digit),
        [b'T', d @ .., b'.', s1, s2, s3] if d.len() == 4 => {
            d.iter().all(u8::is_ascii_digit) && [s1, s2, s3].iter().all(|c| c.is_ascii_digit())
        }
        _ => false,
    }
}

fn check_text(origin: &str, id: &str, field: &str, value: &str) -> Result<(), RuleError> {
    if value.trim().is_empty() {
        return Err(err(origin, Some(id), format!("`{field}` is empty")));
    }
    if value.len() > MAX_TEXT_BYTES {
        return Err(err(
            origin,
            Some(id),
            format!("`{field}` longer than {MAX_TEXT_BYTES} bytes"),
        ));
    }
    Ok(())
}

fn check_list(origin: &str, id: &str, field: &str, list: &[String]) -> Result<(), RuleError> {
    if list.is_empty() {
        return Err(err(
            origin,
            Some(id),
            format!("`{field}` must not be empty"),
        ));
    }
    if list.len() > MAX_LIST {
        return Err(err(
            origin,
            Some(id),
            format!("`{field}` has more than {MAX_LIST} entries"),
        ));
    }
    list.iter()
        .try_for_each(|v| check_text(origin, id, field, v))
}

fn compile_rule(spec: RuleSpec, origin: &str) -> Result<ScriptRule, RuleError> {
    let id = spec.id;
    if !valid_id(&id) {
        return Err(err(
            origin,
            None,
            format!("invalid rule id {id:?} (expected S-NNNN)"),
        ));
    }
    check_text(origin, &id, "name", &spec.name)?;
    if let Some(d) = &spec.description {
        check_text(origin, &id, "description", d)?;
    }
    check_list(origin, &id, "attack", &spec.attack)?;
    if let Some(bad) = spec.attack.iter().find(|t| !valid_attack(t)) {
        return Err(err(
            origin,
            Some(&id),
            format!("invalid ATT&CK id {bad:?} (expected Tnnnn or Tnnnn.nnn)"),
        ));
    }
    check_list(origin, &id, "false_positives", &spec.false_positives)?;
    check_list(origin, &id, "tests.positive", &spec.tests.positive)?;
    check_list(origin, &id, "tests.negative", &spec.tests.negative)?;
    if !(1..=MAX_RULE_SCORE).contains(&spec.score) {
        return Err(err(
            origin,
            Some(&id),
            format!("score must be 1..={MAX_RULE_SCORE}"),
        ));
    }
    let score = u8::try_from(spec.score).map_err(|_| err(origin, Some(&id), "score range"))?;
    if spec.condition.is_empty() || spec.condition.len() > MAX_CONDITIONS {
        return Err(err(
            origin,
            Some(&id),
            format!("a rule needs 1..={MAX_CONDITIONS} conditions"),
        ));
    }
    let mut conditions: Vec<Condition> = Vec::with_capacity(spec.condition.len());
    for c in spec.condition {
        check_text(origin, &id, "condition.name", &c.name)?;
        if conditions.iter().any(|o| o.name == c.name) {
            return Err(err(
                origin,
                Some(&id),
                format!("duplicate condition name {:?}", c.name),
            ));
        }
        if c.any.is_empty() || c.any.len() > MAX_LITERALS {
            return Err(err(
                origin,
                Some(&id),
                format!("condition {:?} needs 1..={MAX_LITERALS} literals", c.name),
            ));
        }
        let mut any = Vec::with_capacity(c.any.len());
        for lit in &c.any {
            let n = normalize(lit, MAX_LITERAL_BYTES.saturating_add(4));
            let n = n.trim().to_owned();
            if n.len() < MIN_LITERAL_BYTES || n.len() > MAX_LITERAL_BYTES {
                return Err(err(
                    origin,
                    Some(&id),
                    format!(
                        "literal {lit:?} must be {MIN_LITERAL_BYTES}..={MAX_LITERAL_BYTES} bytes after normalisation"
                    ),
                ));
            }
            if !any.contains(&n) {
                any.push(n);
            }
        }
        conditions.push(Condition { name: c.name, any });
    }
    Ok(ScriptRule {
        id,
        name: spec.name,
        description: spec.description,
        attack: spec.attack,
        false_positives: spec.false_positives,
        severity: spec.severity,
        score,
        conditions,
        tests: spec.tests,
    })
}

// ---------------------------------------------------------------------------------------------
// Decoding and normalisation.

/// Decodes AMSI content: BOMs first; then UTF-16LE when `prefer_utf16` (hosts known to pass
/// UTF-16, e.g. PowerShell and the script hosts) or when at least 30 % of the high bytes in the
/// first 1 KiB are zero; otherwise lossy UTF-8. Never fails; invalid sequences become U+FFFD.
#[must_use]
pub fn decode(bytes: &[u8], prefer_utf16: bool) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16le(rest);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if (prefer_utf16 && bytes.len() >= 2) || looks_utf16le(bytes) {
        utf16le(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn looks_utf16le(bytes: &[u8]) -> bool {
    let sample = bytes.get(..bytes.len().min(1024)).unwrap_or(bytes);
    let pairs = sample.len() / 2;
    if pairs == 0 {
        return false;
    }
    let zeros = sample
        .chunks_exact(2)
        .filter(|p| matches!(p, [_, 0]))
        .count();
    zeros.saturating_mul(10) >= pairs.saturating_mul(3)
}

fn utf16le(bytes: &[u8]) -> String {
    let units = bytes.chunks_exact(2).map(|p| match p {
        [a, b] => u16::from_le_bytes([*a, *b]),
        _ => 0xFFFD,
    });
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Normalises script text for matching: lowercase, drops `` ` `` (PowerShell escape), `^` (cmd
/// escape) and NUL, collapses whitespace runs into one space and trims the start. Stops once the
/// output reaches `max_bytes` (rounded to a character boundary).
#[must_use]
pub fn normalize(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    let mut pending_space = false;
    for c in text.chars() {
        if out.len() >= max_bytes {
            break;
        }
        if matches!(c, '`' | '^' | '\0') {
            continue;
        }
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// Characters never written to an excerpt verbatim (controls, bidi overrides, zero-width).
pub(crate) fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

/// Up to [`MAX_EXCERPT_CHARS`] characters of `text` around the byte range `start..end`, with
/// control/bidi characters replaced by `?`. Out-of-range or non-boundary offsets give an empty
/// string.
#[must_use]
pub fn excerpt(text: &str, start: usize, end: usize) -> String {
    let (Some(before), Some(hit), Some(after)) =
        (text.get(..start), text.get(start..end), text.get(end..))
    else {
        return String::new();
    };
    let hit_chars = hit.chars().count();
    let clean = |c: char| if unsafe_char(c) { '?' } else { c };
    if hit_chars >= MAX_EXCERPT_CHARS {
        return hit.chars().take(MAX_EXCERPT_CHARS).map(clean).collect();
    }
    let room = MAX_EXCERPT_CHARS.saturating_sub(hit_chars);
    let mut pre: Vec<char> = before.chars().rev().take(room / 2).collect();
    pre.reverse();
    let post_room = room.saturating_sub(pre.len());
    pre.into_iter()
        .chain(hit.chars())
        .chain(after.chars().take(post_room))
        .map(clean)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Engine.

/// One rule that fired on a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    /// Rule id.
    pub rule: String,
    /// Rule name.
    pub name: String,
    /// Rule severity.
    pub severity: Severity,
    /// ATT&CK ids.
    pub attack: Vec<String>,
    /// Bounded excerpt of the normalised text around the first condition's first hit.
    pub excerpt: String,
}

/// Compiled script rules: one Aho-Corasick automaton over every literal.
#[derive(Debug)]
pub struct ScriptEngine {
    rules: Vec<ScriptRule>,
    automaton: AhoCorasick,
    /// Pattern index → (rule index, condition index) pairs using that literal.
    owners: Vec<Vec<(usize, usize)>>,
}

impl ScriptEngine {
    /// Builds the engine; rejects duplicate ids and more than [`MAX_RULES`] rules.
    ///
    /// # Errors
    /// Duplicate rule ids, too many rules, or an automaton build failure.
    pub fn new(rules: Vec<ScriptRule>) -> Result<Self, RuleError> {
        if rules.len() > MAX_RULES {
            return Err(err(
                "<engine>",
                None,
                format!("more than {MAX_RULES} rules"),
            ));
        }
        let mut patterns: Vec<String> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut owners: Vec<Vec<(usize, usize)>> = Vec::new();
        for (ri, rule) in rules.iter().enumerate() {
            if rules.iter().take(ri).any(|r| r.id == rule.id) {
                return Err(err("<engine>", Some(&rule.id), "duplicate rule id"));
            }
            for (ci, cond) in rule.conditions.iter().enumerate() {
                for lit in &cond.any {
                    let pi = match index.get(lit) {
                        Some(&pi) => pi,
                        None => {
                            let pi = patterns.len();
                            patterns.push(lit.clone());
                            owners.push(Vec::new());
                            index.insert(lit.clone(), pi);
                            pi
                        }
                    };
                    if let Some(o) = owners.get_mut(pi) {
                        o.push((ri, ci));
                    }
                }
            }
        }
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(&patterns)
            .map_err(|e| err("<engine>", None, format!("automaton: {e}")))?;
        Ok(Self {
            rules,
            automaton,
            owners,
        })
    }

    /// The compiled rules.
    #[must_use]
    pub fn rules(&self) -> &[ScriptRule] {
        &self.rules
    }

    /// Decodes, normalises and matches raw content (the caller bounds its size).
    #[must_use]
    pub fn scan_bytes(&self, bytes: &[u8], prefer_utf16: bool) -> Vec<Hit> {
        let text = decode(bytes, prefer_utf16);
        self.scan_normalized(&normalize(&text, MAX_NORMALIZED_BYTES))
    }

    /// Matches already normalised text (see [`normalize`]). At most [`MAX_HITS`] hits, in rule
    /// order.
    #[must_use]
    pub fn scan_normalized(&self, text: &str) -> Vec<Hit> {
        // first[rule][condition] = byte range of that condition's first hit.
        let mut first: Vec<Vec<Option<(usize, usize)>>> = self
            .rules
            .iter()
            .map(|r| vec![None; r.conditions.len()])
            .collect();
        for m in self.automaton.find_overlapping_iter(text) {
            let Some(owners) = self.owners.get(m.pattern().as_usize()) else {
                continue;
            };
            for &(ri, ci) in owners {
                if let Some(slot) = first.get_mut(ri).and_then(|r| r.get_mut(ci))
                    && slot.is_none()
                {
                    *slot = Some((m.start(), m.end()));
                }
            }
        }
        self.rules
            .iter()
            .zip(first)
            .filter(|(_, conds)| conds.iter().all(Option::is_some))
            .take(MAX_HITS)
            .map(|(rule, conds)| {
                let (s, e) = conds.first().copied().flatten().unwrap_or((0, 0));
                Hit {
                    rule: rule.id.clone(),
                    name: rule.name.clone(),
                    severity: rule.severity,
                    attack: rule.attack.clone(),
                    excerpt: excerpt(text, s, e),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = r#"
[[rule]]
id = "S-9001"
name = "Test"
attack = ["T1059.001"]
false_positives = ["none known"]
severity = "high"
score = 50
[[rule.condition]]
name = "a"
any = ["Download String(", "net.webclient"]
[[rule.condition]]
name = "b"
any = ["Invoke-Expression"]
[rule.tests]
positive = ["p"]
negative = ["n"]
"#;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn decode_variants() {
        assert_eq!(decode(b"abc", false), "abc");
        assert_eq!(decode(&utf16("abc"), false), "abc");
        let mut bom = vec![0xFF, 0xFE];
        bom.extend(utf16("x\u{442}"));
        assert_eq!(decode(&bom, false), "x\u{442}");
        assert_eq!(decode(b"\xEF\xBB\xBFhi", true), "hi");
        // Cyrillic UTF-16 has no zero high bytes: only the host hint decodes it.
        assert_eq!(decode(&utf16("\u{442}\u{435}"), true), "\u{442}\u{435}");
        // Odd trailing byte and lone surrogates never panic.
        assert_eq!(decode(&[b'a', 0, b'b'], false), "a");
        assert_eq!(decode(&[0x00, 0xD8], true), "\u{FFFD}");
        assert_eq!(decode(&[], true), "");
    }

    #[test]
    fn normalize_rules() {
        assert_eq!(normalize("  I`E`X \t\r\n ( 'A^B' )", 100), "iex ( 'ab' )");
        assert_eq!(normalize("\u{0412}", 100), "\u{0432}");
        assert_eq!(normalize("abcdef", 3), "abc");
        assert_eq!(normalize("a\0b", 10), "ab");
    }

    #[test]
    fn excerpt_bounds_and_escaping() {
        let text = format!("{}HIT{}", "a".repeat(500), "b".repeat(500));
        let e = excerpt(&text, 500, 503);
        assert_eq!(e.chars().count(), MAX_EXCERPT_CHARS);
        assert!(e.contains("HIT"));
        assert_eq!(excerpt("x\u{202E}y\u{7}", 0, 1), "x?y?");
        assert_eq!(excerpt("abc", 2, 9), "");
        assert_eq!(excerpt("\u{442}", 1, 2), "");
        let long = "z".repeat(1000);
        assert_eq!(excerpt(&long, 0, 1000).len(), MAX_EXCERPT_CHARS);
    }

    #[test]
    fn rule_parses_and_matches_all_conditions() {
        let rules = parse_rules(RULE, "t").unwrap();
        assert_eq!(
            rules[0].conditions[0].any,
            ["download string(", "net.webclient"]
        );
        let engine = ScriptEngine::new(rules).unwrap();
        let hits = engine.scan_bytes(
            &utf16("IEX (New-Object Net.WebClient).DownloadString('x') ; Invoke-Expression $a"),
            true,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "S-9001");
        assert!(hits[0].excerpt.contains("net.webclient"));
        assert!(engine.scan_bytes(b"Invoke-Expression $a", false).is_empty());
        assert!(engine.scan_bytes(b"net.webclient only", false).is_empty());
    }

    #[test]
    fn schema_violations_are_rejected() {
        let cases = [
            ("id = \"S-9001\"", "id = \"B-9001\"", "invalid rule id"),
            (
                "attack = [\"T1059.001\"]",
                "attack = []",
                "`attack` must not be empty",
            ),
            (
                "attack = [\"T1059.001\"]",
                "attack = [\"X1\"]",
                "invalid ATT&CK",
            ),
            ("positive = [\"p\"]", "positive = []", "tests.positive"),
            ("score = 50", "score = 91", "score must be"),
            ("\"Invoke-Expression\"", "\"ie\"", "after normalisation"),
            ("severity = \"high\"", "severity = \"huge\"", "TOML error"),
            ("name = \"b\"", "name = \"a\"", "duplicate condition"),
            ("score = 50", "score = 50\nextra = 1", "TOML error"),
        ];
        for (from, to, want) in cases {
            let text = RULE.replacen(from, to, 1);
            let e = parse_rules(&text, "t").unwrap_err();
            assert!(e.to_string().contains(want), "{from} -> {e}");
        }
        assert!(
            parse_rules("", "t")
                .unwrap_err()
                .message
                .contains("no [[rule]]")
        );
        let big = vec![b' '; MAX_RULE_FILE_BYTES + 1];
        assert!(parse_rules_bytes(&big, "t").is_err());
        assert!(parse_rules_bytes(b"\xFF", "t").is_err());
        let mut two = parse_rules(RULE, "t").unwrap();
        two.extend(parse_rules(RULE, "t").unwrap());
        assert!(
            ScriptEngine::new(two)
                .unwrap_err()
                .message
                .contains("duplicate")
        );
    }

    #[test]
    fn hits_are_capped() {
        let mut text = String::new();
        for i in 0..20 {
            text.push_str(&RULE.replace("S-9001", &format!("S-{:04}", 9100 + i)));
        }
        let engine = ScriptEngine::new(parse_rules(&text, "t").unwrap()).unwrap();
        let hits = engine.scan_bytes(b"net.webclient invoke-expression", false);
        assert_eq!(hits.len(), MAX_HITS);
    }
}
