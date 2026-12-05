// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Signals emitted by detection layers.

use serde::{Deserialize, Serialize};

/// The layer that produced a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalSource {
    /// SHA-256 hash database.
    Hash,
    /// YARA-X rule.
    Yara,
    /// File type / extension consistency.
    FileType,
    /// Archive / container extraction.
    Archive,
    /// PE structural analysis.
    Pe,
    /// Authenticode signature.
    Signature,
    /// File name tricks (RTLO, double extension, look-alike names).
    Name,
    /// A scan limit was hit or the scan could not complete.
    Limits,
    /// Static ML model.
    Ml,
    /// Behaviour rule engine (`av-behavior`): a rule matched the runtime activity of a process.
    Behavior,
    /// Process memory heuristics (`av-memscan`): private/RWX/unbacked executable memory,
    /// modified code sections. YARA hits in memory keep the `Yara` source.
    Memory,
    /// Signer block list (D-64, conflict K-1): used **only** by `SIG-SIGNER-BLOCKLIST`, the
    /// exact SHA-256 thumbprint match of a `revoked-malicious` signer certificate whose
    /// signature binds the file. Decisive by default, like an exact hash match. Every other
    /// signer-list signal keeps the non-decisive `Signature` source.
    SignerList,
    /// Fuzzy hashing (D-75): the object's TLSH digest is close to a family list entry. Capped
    /// at 40 and never decisive: a near match alone is `Suspicious` at most, never `Malicious`.
    Fuzzy,
    /// Emulation facts (Phase 6.5, D-110): execution of memory the sample wrote itself
    /// (`EMU-WX-EXEC`) and the clean-unpacked note (`EMU-UNPACKED-CLEAN`, `Info`). Capped at 10
    /// and never decisive: legitimate packers write and then execute their payload too, so
    /// emulation alone never reaches `Suspicious`. Detections in emulation dumps keep the
    /// source of the layer that made them (YARA, hash) on the dump's own child object.
    Emulation,
    /// Capability rules (Phase 6.5 WP D, D-114): a capa rule (`CAPA-*`) matched the static
    /// facts of a PE object or its emulation trace. Every capability signal is `Info` today
    /// (it explains what a sample does); the cap of 20 bounds any later, calibrated scoring to
    /// a corroborating vote, and the source is never decisive.
    Capability,
    /// Ransomware indicators (Phase 8, `av-ransom`, D-138): distinct-file bursts, content
    /// evidence (magic loss, entropy rise), extension changes, ransom notes and touched canary
    /// files. Capped at 130 like `Behavior`, never decisive: every indicator scores at most 70,
    /// so one alone stays below `Malicious`; two independent indicators can reach it.
    Ransom,
    /// Sandbox detonation (Phase 11, D-185): facts from a CAPE report (`av-detonate`):
    /// malscore, family detections and fired signatures. Capped at 60 and never decisive, so a
    /// sandbox report alone reaches `Suspicious` at most; it never emits `Benign` signals (an
    /// empty report of a sandbox-aware sample cannot clear another layer's finding).
    Detonation,
    /// The optional LLM analyst's vote (Phase 11, D-188, `av-llm`): one `Suspicious` signal of
    /// at most 25 points or an `Info` non-vote. Capped at 25 and never decisive: the vote can
    /// only raise suspicion, never lower a verdict, and never reaches `Suspicious` on its own.
    Llm,
    /// Network telemetry (network sub-phase, D-400, D-403, `av-net`): an indicator list hit for
    /// a connection address, a DNS name or a TLS client fingerprint of a process. Capped at 60
    /// and never decisive (D-50: detect and report only): network evidence alone reaches
    /// `Suspicious` at most; it can convict only together with another layer's evidence.
    Network,
}

/// Direction of a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Direct evidence of maliciousness (e.g. a hash match).
    Malicious,
    /// An indicator that raises suspicion.
    Suspicious,
    /// An indicator of cleanliness (e.g. a valid Microsoft signature). Its effect is capped.
    Benign,
    /// Informational only; no effect on the score.
    Info,
}

/// Confidence in the range 0–100. An integer so that decisions are deterministic.
///
/// Deserialization rejects values above 100 (the invariant holds for untrusted input too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Confidence(u8);

/// Error for a confidence value above 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfidenceOutOfRange(pub u8);

impl std::fmt::Display for ConfidenceOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "confidence {} is out of range 0..=100", self.0)
    }
}

impl std::error::Error for ConfidenceOutOfRange {}

impl TryFrom<u8> for Confidence {
    type Error = ConfidenceOutOfRange;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value > 100 {
            Err(ConfidenceOutOfRange(value))
        } else {
            Ok(Self(value))
        }
    }
}

impl From<Confidence> for u8 {
    fn from(c: Confidence) -> Self {
        c.0
    }
}

impl Confidence {
    /// Maximum confidence.
    pub const CERTAIN: Self = Self(100);

    /// Values above 100 are clamped to 100.
    #[must_use]
    pub const fn new(value: u8) -> Self {
        if value > 100 { Self(100) } else { Self(value) }
    }

    /// Raw value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A single observation made by one layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    /// Producing layer.
    pub source: SignalSource,
    /// Direction.
    pub direction: Direction,
    /// Confidence.
    pub confidence: Confidence,
    /// Score contribution: positive for `Malicious`/`Suspicious`, negative for `Benign`, zero for
    /// `Info`. [`Signal::new`] normalizes the sign; [`crate::decide`] ignores wrong signs.
    pub score: i32,
    /// Stable identifier (e.g. `HASH-SHA256`, `PE-WX-SECTION`, a YARA rule name).
    pub id: String,
    /// Human-readable reason.
    pub reason: String,
    /// Related MITRE ATT&CK technique IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Location inside containers (outermost first). Empty for the top-level file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    /// Where in the object the indicator was found (D-60): at most
    /// [`MAX_EVIDENCE_PER_SIGNAL`] byte ranges, never the bytes themselves. Offsets are relative
    /// to the start of the object the signal belongs to. [`crate::decide`] ignores evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    /// Number of evidence entries dropped by the per-signal or the per-object cap (never
    /// silent).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub evidence_truncated: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Most evidence entries one signal carries; further entries are counted in
/// [`Signal::evidence_truncated`].
pub const MAX_EVIDENCE_PER_SIGNAL: usize = 16;
/// Most evidence entries all signals of one object carry together ([`cap_object_evidence`]).
pub const MAX_EVIDENCE_PER_OBJECT: usize = 64;
/// Longest [`Evidence::pattern_id`] / [`Evidence::label`] kept, in bytes. Both are printable
/// ASCII: other characters are escaped (`\u{202e}`), and a label is cut before the character
/// or escape that would cross the limit (D-62).
pub const MAX_EVIDENCE_LABEL: usize = 64;

/// A byte range inside the scanned object that supports a signal (D-60). It never contains
/// the matched bytes, so a report can be shared without leaking the content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Start of the range, relative to the start of the object the signal belongs to (for a
    /// memory region: relative to the start of the address range named in the signal's
    /// `path`).
    pub offset: u64,
    /// Length of the range in bytes.
    pub length: u64,
    /// Identifier of the rule pattern that matched (YARA: `$name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern_id: Option<String>,
    /// What the range is when it is not a pattern match (e.g. `overlay`, `section .text`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Evidence {
    /// A pattern match at `offset` of `length` bytes.
    #[must_use]
    pub fn pattern(offset: u64, length: u64, pattern_id: &str) -> Self {
        Self {
            offset,
            length,
            pattern_id: Some(bounded_label(pattern_id)),
            label: None,
        }
    }

    /// A described range (a section, the overlay, padding).
    #[must_use]
    pub fn range(offset: u64, length: u64, label: &str) -> Self {
        Self {
            offset,
            length,
            pattern_id: None,
            label: Some(bounded_label(label)),
        }
    }
}

/// Printable-ASCII, bounded form of a label or pattern id (D-60, D-62). Labels can carry
/// attacker-chosen bytes (a PE section name), so every character outside printable ASCII
/// (control, format/bidi, any other non-ASCII character) is written as a `\u{…}` escape and a
/// backslash as `\\`, instead of being copied into reports. The result is cut before the
/// character or escape that would cross [`MAX_EVIDENCE_LABEL`] bytes, never inside an escape.
fn bounded_label(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let piece = match c {
            '\\' => "\\\\".to_owned(),
            ' '..='~' => c.to_string(),
            _ => c.escape_unicode().to_string(),
        };
        if out.len().saturating_add(piece.len()) > MAX_EVIDENCE_LABEL {
            break;
        }
        out.push_str(&piece);
    }
    out
}

/// Caps the evidence of all `signals` of one object at `max` entries in total with a max-min
/// fair share (D-62): every signal keeps up to an equal share of `max`, what a signal does not
/// need is shared among the others, and an indivisible remainder goes to the earlier signals.
/// So signals with many matches cannot crowd out the evidence of the others (a PE section
/// range next to busy YARA rules). Each signal keeps its first entries; every dropped entry is
/// counted in that signal's [`Signal::evidence_truncated`].
pub fn cap_object_evidence(signals: &mut [Signal], max: usize) {
    let total = signals
        .iter()
        .map(|s| s.evidence.len())
        .fold(0usize, usize::saturating_add);
    if total <= max {
        return;
    }
    let wants: Vec<usize> = signals.iter().map(|s| s.evidence.len()).collect();
    let mut keep = vec![0usize; wants.len()];
    let mut active: Vec<usize> = (0..wants.len())
        .filter(|&i| wants.get(i).is_some_and(|&w| w > 0))
        .collect();
    let mut left = max;
    while left > 0 && !active.is_empty() {
        let share = left.checked_div(active.len()).unwrap_or(0);
        if share == 0 {
            // Fewer slots than signals still wanting some: one each, in signal order.
            for &i in active.iter().take(left) {
                if let Some(k) = keep.get_mut(i) {
                    *k = k.saturating_add(1);
                }
            }
            break;
        }
        let mut next = Vec::with_capacity(active.len());
        for &i in &active {
            let (Some(k), Some(&want)) = (keep.get_mut(i), wants.get(i)) else {
                continue;
            };
            let give = want.saturating_sub(*k).min(share);
            *k = k.saturating_add(give);
            left = left.saturating_sub(give);
            if *k < want {
                next.push(i);
            }
        }
        active = next;
    }
    for (s, &k) in signals.iter_mut().zip(&keep) {
        let dropped = s.evidence.len().saturating_sub(k);
        if dropped > 0 {
            s.evidence.truncate(k);
            s.evidence_truncated = s.evidence_truncated.saturating_add(dropped as u64);
        }
    }
}

impl Signal {
    /// Creates a signal with empty `attack` and `path`.
    ///
    /// The score sign is normalized from `direction`: `Malicious`/`Suspicious` → `|score|`,
    /// `Benign` → `-|score|`, `Info` → 0. A sign mistake therefore cannot silently invert a signal.
    #[must_use]
    pub fn new(
        source: SignalSource,
        direction: Direction,
        confidence: Confidence,
        score: i32,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let magnitude = score.saturating_abs();
        let score = match direction {
            Direction::Malicious | Direction::Suspicious => magnitude,
            Direction::Benign => magnitude.saturating_neg(),
            Direction::Info => 0,
        };
        Self {
            source,
            direction,
            confidence,
            score,
            id: id.into(),
            reason: reason.into(),
            attack: Vec::new(),
            path: Vec::new(),
            evidence: Vec::new(),
            evidence_truncated: 0,
        }
    }

    /// Direct evidence of maliciousness. Only sources listed in `Policy::decisive_sources`
    /// can make a verdict `Malicious` on their own.
    #[must_use]
    pub fn malicious(
        source: SignalSource,
        confidence: u8,
        score: u16,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            source,
            Direction::Malicious,
            Confidence::new(confidence),
            score.into(),
            id,
            reason,
        )
    }

    /// Suspicion-raising indicator worth `score` points.
    #[must_use]
    pub fn suspicious(
        source: SignalSource,
        confidence: u8,
        score: u16,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            source,
            Direction::Suspicious,
            Confidence::new(confidence),
            score.into(),
            id,
            reason,
        )
    }

    /// Cleanliness indicator that reduces the score by up to `reduction` points (capped by policy).
    #[must_use]
    pub fn benign(
        source: SignalSource,
        confidence: u8,
        reduction: u16,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            source,
            Direction::Benign,
            Confidence::new(confidence),
            reduction.into(),
            id,
            reason,
        )
    }

    /// Informational signal; no effect on the verdict.
    #[must_use]
    pub fn info(source: SignalSource, id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::new(source, Direction::Info, Confidence::CERTAIN, 0, id, reason)
    }

    /// Adds ATT&CK technique IDs.
    #[must_use]
    pub fn with_attack<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.attack.extend(ids.into_iter().map(Into::into));
        self
    }

    /// Prepends a parent container name to the location path.
    pub fn push_parent(&mut self, parent: impl Into<String>) {
        self.path.insert(0, parent.into());
    }

    /// Adds one evidence entry. An identical entry is not added twice; beyond
    /// [`MAX_EVIDENCE_PER_SIGNAL`] entries the entry is only counted in
    /// [`Signal::evidence_truncated`].
    pub fn push_evidence(&mut self, evidence: Evidence) {
        if self.evidence.contains(&evidence) {
            return;
        }
        if self.evidence.len() >= MAX_EVIDENCE_PER_SIGNAL {
            self.evidence_truncated = self.evidence_truncated.saturating_add(1);
        } else {
            self.evidence.push(evidence);
        }
    }

    /// Adds evidence entries ([`Signal::push_evidence`] for each).
    #[must_use]
    pub fn with_evidence<I: IntoIterator<Item = Evidence>>(mut self, evidence: I) -> Self {
        for e in evidence {
            self.push_evidence(e);
        }
        self
    }

    /// Takes over the evidence of `other` (the same indicator found again, e.g. in another
    /// chunk): its entries are added within the cap and its truncation count is kept, so
    /// de-duplicating signals by `(source, id)` never loses evidence silently.
    pub fn merge_evidence(&mut self, other: &Self) {
        for e in &other.evidence {
            self.push_evidence(e.clone());
        }
        self.evidence_truncated = self
            .evidence_truncated
            .saturating_add(other.evidence_truncated);
    }

    /// Moves every evidence offset by `delta` (e.g. from a chunk to its region).
    pub fn rebase_evidence(&mut self, delta: u64) {
        for e in &mut self.evidence {
            e.offset = e.offset.saturating_add(delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_deserialization_rejects_out_of_range() {
        assert!(serde_json::from_str::<Confidence>("100").is_ok());
        assert!(serde_json::from_str::<Confidence>("101").is_err());
        assert!(serde_json::from_str::<Confidence>("255").is_err());
        assert_eq!(serde_json::to_string(&Confidence::new(42)).unwrap(), "42");
    }

    #[test]
    fn new_normalizes_score_sign() {
        let c = Confidence::new(50);
        assert_eq!(
            Signal::new(SignalSource::Pe, Direction::Suspicious, c, -10, "a", "").score,
            10
        );
        assert_eq!(
            Signal::new(SignalSource::Pe, Direction::Malicious, c, -10, "a", "").score,
            10
        );
        assert_eq!(
            Signal::new(SignalSource::Signature, Direction::Benign, c, 30, "a", "").score,
            -30
        );
        assert_eq!(
            Signal::new(SignalSource::Pe, Direction::Info, c, 99, "a", "").score,
            0
        );
        assert_eq!(
            Signal::new(
                SignalSource::Pe,
                Direction::Suspicious,
                c,
                i32::MIN,
                "a",
                ""
            )
            .score,
            i32::MAX
        );
    }

    #[test]
    fn evidence_is_capped_deduplicated_and_merged() {
        let mut s = Signal::info(SignalSource::Yara, "R", "x");
        for i in 0..20u64 {
            s.push_evidence(Evidence::pattern(i, 4, "$a"));
        }
        s.push_evidence(Evidence::pattern(0, 4, "$a")); // identical to a kept entry
        assert_eq!(s.evidence.len(), MAX_EVIDENCE_PER_SIGNAL);
        assert_eq!(s.evidence_truncated, 4);

        let mut t = Signal::info(SignalSource::Yara, "R", "x")
            .with_evidence([Evidence::pattern(100, 4, "$a")]);
        t.evidence_truncated = 2;
        let mut u = Signal::info(SignalSource::Yara, "R", "x");
        u.merge_evidence(&t);
        u.merge_evidence(&t);
        assert_eq!(u.evidence, t.evidence, "identical entries are kept once");
        assert_eq!(u.evidence_truncated, 4, "truncation counts add up");
        u.rebase_evidence(10);
        assert_eq!(u.evidence[0].offset, 110);
    }

    #[test]
    fn object_cap_counts_dropped_entries() {
        let mut a = Signal::info(SignalSource::Yara, "A", "x");
        let mut b = Signal::info(SignalSource::Pe, "B", "x");
        for i in 0..10u64 {
            a.push_evidence(Evidence::pattern(i, 1, "$a"));
            b.push_evidence(Evidence::range(i, 1, "overlay"));
        }
        let mut signals = [a, b];
        cap_object_evidence(&mut signals, 12);
        // D-62 (L-4): a fair share, not first come: each signal keeps 6 of its 10 entries.
        for s in &signals {
            assert_eq!(s.evidence.len(), 6, "{}", s.id);
            assert_eq!(s.evidence_truncated, 4, "{}", s.id);
            let offsets: Vec<u64> = s.evidence.iter().map(|e| e.offset).collect();
            assert_eq!(offsets, [0, 1, 2, 3, 4, 5], "the first entries are kept");
        }
    }

    /// L-4: four signals with full per-signal lists cannot crowd out a fifth signal's few
    /// entries (a PE section range next to busy YARA rules).
    #[test]
    fn object_cap_is_shared_fairly() {
        let mut signals: Vec<Signal> = (0..4)
            .map(|i| {
                let mut s = Signal::info(SignalSource::Yara, format!("Y{i}"), "x");
                for o in 0..MAX_EVIDENCE_PER_SIGNAL as u64 {
                    s.push_evidence(Evidence::pattern(o, 1, "$a"));
                }
                s
            })
            .collect();
        signals.push(Signal::info(SignalSource::Pe, "PE", "x").with_evidence([
            Evidence::range(0, 9, "overlay"),
            Evidence::range(9, 1, "slack"),
        ]));
        cap_object_evidence(&mut signals, MAX_EVIDENCE_PER_OBJECT);
        let kept: Vec<usize> = signals.iter().map(|s| s.evidence.len()).collect();
        assert_eq!(
            kept,
            [16, 16, 15, 15, 2],
            "62 slots shared by the YARA signals, remainder to the first ones"
        );
        let dropped: Vec<u64> = signals.iter().map(|s| s.evidence_truncated).collect();
        assert_eq!(dropped, [0, 0, 1, 1, 0]);

        // Under the cap nothing changes; fewer slots than signals: one each, in order; a cap
        // of zero drops (and counts) everything.
        let one = |id: &str| {
            Signal::info(SignalSource::Pe, id, "x").with_evidence([
                Evidence::range(0, 1, "overlay"),
                Evidence::range(1, 1, "slack"),
            ])
        };
        let mut few = vec![one("A"), one("B"), one("C")];
        cap_object_evidence(&mut few, 6);
        assert!(few.iter().all(|s| s.evidence.len() == 2));
        cap_object_evidence(&mut few, 2);
        let kept: Vec<usize> = few.iter().map(|s| s.evidence.len()).collect();
        assert_eq!(kept, [1, 1, 0]);
        cap_object_evidence(&mut few, 0);
        assert!(few.iter().all(|s| s.evidence.is_empty()));
        assert!(few.iter().all(|s| s.evidence_truncated == 2));
    }

    #[test]
    fn evidence_serialization_is_additive_and_bounded() {
        let plain = Signal::info(SignalSource::Pe, "PE-OVERLAY", "x");
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("evidence").is_none());
        assert!(json.get("evidence_truncated").is_none());
        let back: Signal = serde_json::from_value(json).unwrap();
        assert_eq!(back, plain, "reports without evidence still deserialize");

        let long = "a".repeat(100);
        let s = plain.with_evidence([Evidence::range(7, 3, &long)]);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["evidence"][0]["offset"], 7);
        assert_eq!(json["evidence"][0]["length"], 3);
        assert_eq!(
            json["evidence"][0]["label"].as_str().unwrap(),
            "a".repeat(MAX_EVIDENCE_LABEL)
        );
        assert!(json["evidence"][0].get("pattern_id").is_none());
        // D-62 (L-5): non-ASCII characters are escaped; the escapes count against the limit
        // and are never cut (ten 6-byte escapes fit into 64 bytes, an eleventh does not).
        let e = Evidence::range(0, 1, &"é".repeat(100));
        assert_eq!(e.label.as_deref(), Some("\\u{e9}".repeat(10).as_str()));
    }

    /// L-5: labels can carry attacker-chosen bytes (section names); they are printable ASCII.
    #[test]
    fn evidence_labels_are_printable_ascii() {
        let e = Evidence::range(0, 1, "section .t\u{202E}x\u{7}\\\u{0}");
        let label = e.label.unwrap();
        assert_eq!(label, "section .t\\u{202e}x\\u{7}\\\\\\u{0}");
        assert!(label.bytes().all(|b| (b' '..=b'~').contains(&b)), "{label}");
        let p = Evidence::pattern(0, 1, "$a\u{1b}[31m");
        assert_eq!(p.pattern_id.as_deref(), Some("$a\\u{1b}[31m"));
    }

    #[test]
    fn named_constructors() {
        let s = Signal::benign(SignalSource::Signature, 100, 30, "SIG-MS", "x");
        assert_eq!((s.direction, s.score), (Direction::Benign, -30));
        let s = Signal::info(SignalSource::Pe, "PE-DOTNET", "x");
        assert_eq!((s.direction, s.score), (Direction::Info, 0));
    }
}
