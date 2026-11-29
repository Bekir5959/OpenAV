// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Platform-neutral script scanning for the AMSI provider: decoding, normalisation, the TOML
//! script-rule schema (`rules/amsi/*.toml`, `docs/RULES.md` §3) and bounded literal matching.
//!
//! Everything here treats its input as hostile. Content is scanned as a stream
//! ([`ScriptEngine::start`] / [`ContentScan::feed`]): decoded (UTF-16LE and/or UTF-8), normalised
//! into a window of at most [`WINDOW_BYTES`] that is matched whenever it fills, keeping the last
//! [`CARRY_BYTES`] (more than the longest literal) as overlap, so memory is bounded whatever the
//! content size. Every window is matched in two views (as is, and deobfuscated by
//! [`crate::deobf`]), one Aho-Corasick pass each. A scan stops at [`MAX_SCAN_BYTES`] or after
//! [`SCAN_TIME_BUDGET`]; the outcome then says the rest is unscanned. Excerpts are bounded and
//! stripped of control/bidi characters.
#![deny(clippy::indexing_slicing)]

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Most raw content bytes scanned per request; the rest is reported as unscanned (`partial`).
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Wall-clock budget of one scan; content left when it runs out is reported as unscanned.
pub const SCAN_TIME_BUDGET: Duration = Duration::from_secs(2);
/// Normalised window size: matched whenever it fills.
pub const WINDOW_BYTES: usize = 256 * 1024;
/// Overlap kept between windows (bytes of normalised text): at least the longest literal, and
/// the look-back for deobfuscating expressions that straddle a window boundary.
pub const CARRY_BYTES: usize = 4096;
/// Raw bytes handed to the decoders per step by [`ScriptEngine::scan_content`].
pub const FEED_BYTES: usize = 1024 * 1024;
/// Cap of the deobfuscated view of one window.
pub const MAX_VIEW_BYTES: usize = 2 * WINDOW_BYTES + CARRY_BYTES;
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
const _: () = assert!(CARRY_BYTES > MAX_LITERAL_BYTES);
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
    /// Bounded excerpt of the matched view around the first condition's first hit.
    pub excerpt: String,
    /// The rule's conditions matched in different scans of the same AMSI session.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub across_scans: bool,
}

/// Limits of one content scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Most raw content bytes scanned; the rest is reported as unscanned.
    pub max_bytes: u64,
    /// Wall-clock budget; content left when it runs out is reported as unscanned.
    pub time_budget: Duration,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_SCAN_BYTES,
            time_budget: SCAN_TIME_BUDGET,
        }
    }
}

/// Conditions of one rule that matched in a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// Rule index in [`ScriptEngine::rules`].
    pub rule: usize,
    /// Bit `i` set = condition `i` matched.
    pub mask: u8,
    /// Excerpt around the first condition's first hit (when condition 0 matched).
    pub excerpt: Option<String>,
}

/// Result of scanning one piece of content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutcome {
    /// Rules with at least one matched condition, in rule order.
    pub matches: Vec<RuleMatch>,
    /// Raw bytes scanned.
    pub scanned: u64,
    /// SHA-256 of the scanned bytes.
    pub sha256: [u8; 32],
    /// The size or time budget ran out before the content ended (the rest is unscanned).
    pub budget_exhausted: bool,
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
    /// Duplicate rule ids, too many rules or conditions, or an automaton build failure.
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
            if rule.conditions.is_empty() || rule.conditions.len() > MAX_CONDITIONS {
                return Err(err(
                    "<engine>",
                    Some(&rule.id),
                    format!("a rule needs 1..={MAX_CONDITIONS} conditions"),
                ));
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

    /// The condition mask of rule index `rule` with every condition matched (0 if unknown).
    #[must_use]
    pub fn full_mask(&self, rule: usize) -> u8 {
        let n = self.rules.get(rule).map_or(0, |r| r.conditions.len());
        match u32::try_from(n) {
            Ok(n @ 1..=8) => u8::MAX.checked_shr(8u32.saturating_sub(n)).unwrap_or(0),
            _ => 0,
        }
    }

    /// The [`Hit`] for rule index `rule`.
    #[must_use]
    pub fn hit(&self, rule: usize, excerpt: String, across_scans: bool) -> Option<Hit> {
        let r = self.rules.get(rule)?;
        Some(Hit {
            rule: r.id.clone(),
            name: r.name.clone(),
            severity: r.severity,
            attack: r.attack.clone(),
            excerpt,
            across_scans,
        })
    }

    /// Starts a streaming scan; feed the content in chunks with [`ContentScan::feed`].
    /// `prefer_utf16`: the host is known to pass UTF-16LE (only that decoding is matched);
    /// otherwise both UTF-16LE and UTF-8 are matched unless a BOM decides.
    #[must_use]
    pub fn start(&self, prefer_utf16: bool, limits: ScanLimits) -> ContentScan<'_> {
        ContentScan {
            engine: self,
            prefer_utf16,
            limits,
            started: Instant::now(),
            head: Vec::new(),
            views: None,
            state: MatchState {
                masks: vec![0; self.rules.len()],
                excerpts: vec![None; self.rules.len()],
            },
            scratch: String::new(),
            hasher: Sha256::new(),
            scanned: 0,
            exhausted: false,
        }
    }

    /// Scans in-memory content in bounded chunks.
    #[must_use]
    pub fn scan_content(
        &self,
        bytes: &[u8],
        prefer_utf16: bool,
        limits: ScanLimits,
    ) -> ScanOutcome {
        let mut scan = self.start(prefer_utf16, limits);
        for chunk in bytes.chunks(FEED_BYTES) {
            if !scan.feed(chunk) {
                break;
            }
        }
        if scan.scanned < u64::try_from(bytes.len()).unwrap_or(u64::MAX) {
            scan.exhausted = true;
        }
        scan.finish()
    }

    /// Rules whose every condition matched in `outcome`: at most [`MAX_HITS`], in rule order.
    #[must_use]
    pub fn hits(&self, outcome: &ScanOutcome) -> Vec<Hit> {
        outcome
            .matches
            .iter()
            .filter(|m| m.mask != 0 && m.mask == self.full_mask(m.rule))
            .filter_map(|m| self.hit(m.rule, m.excerpt.clone().unwrap_or_default(), false))
            .take(MAX_HITS)
            .collect()
    }

    /// Decodes, normalises and matches raw content with the default limits.
    #[must_use]
    pub fn scan_bytes(&self, bytes: &[u8], prefer_utf16: bool) -> Vec<Hit> {
        self.hits(&self.scan_content(bytes, prefer_utf16, ScanLimits::default()))
    }

    /// Matches one normalised window in both views: as is and deobfuscated.
    fn match_window(&self, text: &str, state: &mut MatchState, scratch: &mut String) {
        self.match_text(text, state);
        crate::deobf::deobfuscate(text, scratch, MAX_VIEW_BYTES);
        self.match_text(scratch, state);
    }

    fn match_text(&self, text: &str, state: &mut MatchState) {
        for m in self.automaton.find_overlapping_iter(text) {
            let Some(owners) = self.owners.get(m.pattern().as_usize()) else {
                continue;
            };
            for &(ri, ci) in owners {
                let bit = u32::try_from(ci)
                    .ok()
                    .and_then(|ci| 1u8.checked_shl(ci))
                    .unwrap_or(0);
                if let Some(mask) = state.masks.get_mut(ri)
                    && *mask & bit == 0
                {
                    *mask |= bit;
                    if ci == 0
                        && let Some(slot) = state.excerpts.get_mut(ri)
                    {
                        *slot = Some(excerpt(text, m.start(), m.end()));
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct MatchState {
    masks: Vec<u8>,
    excerpts: Vec<Option<String>>,
}

/// Streaming text decoder (state carried across chunks).
#[derive(Debug)]
enum Decoder {
    Utf16 { odd: Option<u8>, high: Option<u16> },
    Utf8 { carry: Vec<u8> },
}

impl Decoder {
    fn feed(&mut self, bytes: &[u8], out: &mut impl FnMut(char)) {
        match self {
            Self::Utf16 { odd, high } => {
                let mut rest = bytes;
                if let Some(lo) = *odd {
                    let Some((&hi, tail)) = rest.split_first() else {
                        return;
                    };
                    *odd = None;
                    utf16_unit(u16::from_le_bytes([lo, hi]), high, out);
                    rest = tail;
                }
                let mut pairs = rest.chunks_exact(2);
                for p in &mut pairs {
                    if let [a, b] = p {
                        utf16_unit(u16::from_le_bytes([*a, *b]), high, out);
                    }
                }
                *odd = pairs.remainder().first().copied();
            }
            Self::Utf8 { carry } => {
                let mut rest = bytes;
                while !carry.is_empty() {
                    let Some((&b, tail)) = rest.split_first() else {
                        return;
                    };
                    rest = tail;
                    carry.push(b);
                    match std::str::from_utf8(carry) {
                        Ok(s) => {
                            s.chars().for_each(&mut *out);
                            carry.clear();
                        }
                        Err(e) if e.error_len().is_none() => {}
                        Err(_) => {
                            let pending = std::mem::take(carry);
                            utf8_lossy(&pending, carry, out);
                        }
                    }
                }
                utf8_lossy(rest, carry, out);
            }
        }
    }

    fn finish(&mut self, out: &mut impl FnMut(char)) {
        match self {
            Self::Utf16 { odd, high } => {
                *odd = None;
                if high.take().is_some() {
                    out(char::REPLACEMENT_CHARACTER);
                }
            }
            Self::Utf8 { carry } => {
                if !carry.is_empty() {
                    carry.clear();
                    out(char::REPLACEMENT_CHARACTER);
                }
            }
        }
    }
}

fn utf16_unit(u: u16, high: &mut Option<u16>, out: &mut impl FnMut(char)) {
    if let Some(h) = high.take() {
        if (0xDC00..=0xDFFF).contains(&u) {
            let c = 0x1_0000u32
                .saturating_add((u32::from(h) & 0x3FF) << 10)
                .saturating_add(u32::from(u) & 0x3FF);
            out(char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER));
            return;
        }
        out(char::REPLACEMENT_CHARACTER);
    }
    if (0xD800..=0xDBFF).contains(&u) {
        *high = Some(u);
    } else {
        out(char::from_u32(u32::from(u)).unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

/// Lossy UTF-8 decoding of `data`; an incomplete trailing sequence is left in `carry`.
fn utf8_lossy(mut data: &[u8], carry: &mut Vec<u8>, out: &mut impl FnMut(char)) {
    loop {
        match std::str::from_utf8(data) {
            Ok(s) => {
                s.chars().for_each(&mut *out);
                return;
            }
            Err(e) => {
                let (valid, rest) = data.split_at(e.valid_up_to().min(data.len()));
                if let Ok(s) = std::str::from_utf8(valid) {
                    s.chars().for_each(&mut *out);
                }
                match e.error_len() {
                    None => {
                        carry.extend_from_slice(rest);
                        return;
                    }
                    Some(n) => {
                        out(char::REPLACEMENT_CHARACTER);
                        data = rest.get(n..).unwrap_or(&[]);
                    }
                }
            }
        }
    }
}

/// Streaming normaliser (same rules as [`normalize`]) writing into a bounded window that is
/// matched whenever it fills; the last [`CARRY_BYTES`] stay as overlap for the next window.
#[derive(Debug, Default)]
struct Window {
    text: String,
    pending_space: bool,
    started: bool,
    fresh: bool,
}

impl Window {
    fn push(
        &mut self,
        c: char,
        engine: &ScriptEngine,
        state: &mut MatchState,
        scratch: &mut String,
    ) {
        if matches!(c, '`' | '^' | '\0') {
            return;
        }
        if c.is_whitespace() {
            self.pending_space = self.started;
            return;
        }
        if self.pending_space {
            self.text.push(' ');
            self.pending_space = false;
        }
        if c.is_ascii() {
            self.text.push(c.to_ascii_lowercase());
        } else {
            self.text.extend(c.to_lowercase());
        }
        self.started = true;
        self.fresh = true;
        if self.text.len() >= WINDOW_BYTES {
            self.flush(engine, state, scratch);
        }
    }

    fn flush(&mut self, engine: &ScriptEngine, state: &mut MatchState, scratch: &mut String) {
        if !self.fresh {
            return;
        }
        engine.match_window(&self.text, state, scratch);
        self.fresh = false;
        let mut cut = self.text.len().saturating_sub(CARRY_BYTES);
        while cut > 0 && !self.text.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        self.text.drain(..cut);
    }
}

#[derive(Debug)]
struct View {
    decoder: Decoder,
    window: Window,
}

/// A streaming scan of one piece of content (see [`ScriptEngine::start`]). Memory is bounded by
/// the window size per decoding, independent of the content size.
#[derive(Debug)]
pub struct ContentScan<'e> {
    engine: &'e ScriptEngine,
    prefer_utf16: bool,
    limits: ScanLimits,
    started: Instant,
    /// First bytes, kept until the encoding (BOM) can be decided.
    head: Vec<u8>,
    views: Option<Vec<View>>,
    state: MatchState,
    scratch: String,
    hasher: Sha256,
    scanned: u64,
    exhausted: bool,
}

impl ContentScan<'_> {
    /// Whether more content is wanted (false once a budget ran out).
    #[must_use]
    pub fn wants_more(&self) -> bool {
        !self.exhausted
    }

    /// Raw bytes scanned so far.
    #[must_use]
    pub fn scanned(&self) -> u64 {
        self.scanned
    }

    /// Scans the next chunk. Returns [`Self::wants_more`]: `false` once the size or time budget
    /// ran out (bytes beyond it are not scanned and the outcome says so).
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        if self.exhausted {
            return false;
        }
        let room = usize::try_from(self.limits.max_bytes.saturating_sub(self.scanned))
            .unwrap_or(usize::MAX);
        let mut bytes = bytes;
        if bytes.len() > room {
            bytes = bytes.get(..room).unwrap_or(&[]);
            self.exhausted = true;
        }
        self.hasher.update(bytes);
        self.scanned = self
            .scanned
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if self.views.is_none() {
            let need = 3usize.saturating_sub(self.head.len()).min(bytes.len());
            let (h, rest) = bytes.split_at(need);
            self.head.extend_from_slice(h);
            bytes = rest;
            if self.head.len() < 3 {
                return self.check_time();
            }
            self.decide();
        }
        self.push(bytes);
        self.check_time()
    }

    fn check_time(&mut self) -> bool {
        if self.started.elapsed() > self.limits.time_budget {
            self.exhausted = true;
        }
        !self.exhausted
    }

    /// Picks the decodings from the BOM and the host hint and replays the head bytes.
    fn decide(&mut self) {
        let head = std::mem::take(&mut self.head);
        let utf16 = || Decoder::Utf16 {
            odd: None,
            high: None,
        };
        let utf8 = || Decoder::Utf8 { carry: Vec::new() };
        let (decoders, skip) = if head.starts_with(&[0xFF, 0xFE]) {
            (vec![utf16()], 2)
        } else if head.starts_with(&[0xEF, 0xBB, 0xBF]) {
            (vec![utf8()], 3)
        } else if self.prefer_utf16 && head.len() >= 2 {
            (vec![utf16()], 0)
        } else {
            (vec![utf16(), utf8()], 0)
        };
        self.views = Some(
            decoders
                .into_iter()
                .map(|decoder| View {
                    decoder,
                    window: Window::default(),
                })
                .collect(),
        );
        self.push(head.get(skip..).unwrap_or(&[]));
    }

    fn push(&mut self, bytes: &[u8]) {
        let Some(views) = self.views.as_mut() else {
            return;
        };
        let (engine, state, scratch) = (self.engine, &mut self.state, &mut self.scratch);
        for view in views {
            let window = &mut view.window;
            view.decoder
                .feed(bytes, &mut |c| window.push(c, engine, state, scratch));
        }
    }

    /// Flushes the remaining text and returns the outcome.
    #[must_use]
    pub fn finish(mut self) -> ScanOutcome {
        if self.views.is_none() {
            self.decide();
        }
        let (engine, state, scratch) = (self.engine, &mut self.state, &mut self.scratch);
        if let Some(views) = self.views.as_mut() {
            for view in views {
                let window = &mut view.window;
                view.decoder
                    .finish(&mut |c| window.push(c, engine, state, scratch));
                window.flush(engine, state, scratch);
            }
        }
        let MatchState { masks, excerpts } = std::mem::replace(
            &mut self.state,
            MatchState {
                masks: Vec::new(),
                excerpts: Vec::new(),
            },
        );
        let matches = masks
            .into_iter()
            .zip(excerpts)
            .enumerate()
            .filter(|(_, (mask, _))| *mask != 0)
            .map(|(rule, (mask, excerpt))| RuleMatch {
                rule,
                mask,
                excerpt,
            })
            .collect();
        ScanOutcome {
            matches,
            scanned: self.scanned,
            sha256: self.hasher.finalize().into(),
            budget_exhausted: self.exhausted,
        }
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

    fn engine() -> ScriptEngine {
        ScriptEngine::new(parse_rules(RULE, "t").unwrap()).unwrap()
    }

    fn limits() -> ScanLimits {
        ScanLimits {
            time_budget: Duration::from_secs(600),
            ..ScanLimits::default()
        }
    }

    fn feed_in_chunks(e: &ScriptEngine, bytes: &[u8], chunk: usize, utf16: bool) -> ScanOutcome {
        let mut scan = e.start(utf16, limits());
        for c in bytes.chunks(chunk) {
            assert!(scan.feed(c));
        }
        scan.finish()
    }

    #[test]
    fn streaming_matches_across_chunk_and_window_boundaries() {
        let e = engine();
        // The first literal straddles the first window boundary; the second condition only
        // appears two windows later.
        let text = format!(
            "{} net.webclient {} invoke-expression",
            "x".repeat(WINDOW_BYTES - 6),
            "y".repeat(WINDOW_BYTES + 10)
        );
        let whole = e.scan_content(text.as_bytes(), false, limits());
        assert_eq!(e.hits(&whole).len(), 1);
        assert!(e.hits(&whole)[0].excerpt.contains("net.webclient"));
        for chunk in [1, 3, 4097, FEED_BYTES] {
            let o = feed_in_chunks(&e, text.as_bytes(), chunk, false);
            assert_eq!(o, whole, "chunk {chunk}");
        }
        let wide = utf16(&text);
        for chunk in [7, 65_536] {
            let o = feed_in_chunks(&e, &wide, chunk, true);
            assert_eq!(e.hits(&o).len(), 1, "utf16 chunk {chunk}");
            assert_eq!(o.scanned, u64::try_from(wide.len()).unwrap());
        }
        // Without the second condition nothing fires.
        let half = format!("{} net.webclient", "x".repeat(WINDOW_BYTES));
        assert!(e.scan_bytes(half.as_bytes(), false).is_empty());
    }

    #[test]
    fn split_multibyte_characters_decode_across_chunks() {
        let e = engine();
        let text = "\u{442}\u{1F600} Net.WebClient \u{442} Invoke-Expression";
        let utf8 = feed_in_chunks(&e, text.as_bytes(), 1, false);
        assert_eq!(e.hits(&utf8).len(), 1);
        assert!(e.hits(&utf8)[0].excerpt.contains('\u{442}'));
        let wide = utf16(text);
        let o = feed_in_chunks(&e, &wide, 1, true);
        assert!(e.hits(&o)[0].excerpt.contains('\u{1F600}'));
        // Invalid sequences become U+FFFD and never stop the scan.
        let mut bad = b"\xF0\x9F net.webclient \xFF\xC3".to_vec();
        bad.extend_from_slice(b" invoke-expression \xE2\x82");
        assert_eq!(
            feed_in_chunks(&e, &bad, 1, false),
            e.scan_content(&bad, false, limits())
        );
        assert_eq!(e.scan_bytes(&bad, false).len(), 1);
    }

    #[test]
    fn unknown_host_matches_both_decodings() {
        let e = engine();
        // UTF-16 text without zero high bytes in its first KiB defeated the old heuristic.
        let text = format!("{} Net.WebClient Invoke-Expression", "\u{444}".repeat(2000));
        assert_eq!(e.scan_bytes(&utf16(&text), false).len(), 1);
        assert_eq!(e.scan_bytes(text.as_bytes(), false).len(), 1);
        // A BOM decides alone.
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(text.as_bytes());
        assert_eq!(e.scan_bytes(&bom, true).len(), 1);
        // Tiny content (shorter than a BOM) is still scanned.
        let tiny = e.scan_content(b"ab", false, limits());
        assert_eq!(tiny.scanned, 2);
        assert!(!tiny.budget_exhausted);
    }

    #[test]
    fn deobfuscated_view_is_matched() {
        let e = engine();
        let hits = e.scan_bytes(
            b"(New-Object ('Net.'+'WebClient')).x(); & (\"{1}{0}\" -f 'Expression','Invoke-') $a",
            false,
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn full_mask_matches_condition_count() {
        let e = engine();
        assert_eq!(e.full_mask(0), 0b11);
        assert_eq!(e.full_mask(99), 0);
        assert!(e.hit(99, String::new(), false).is_none());
    }
}
