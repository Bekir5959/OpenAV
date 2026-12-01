// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Turning signals into a verdict.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::signal::{Direction, Signal, SignalSource};

/// Final classification. A verdict is separate from the action (quarantine, block).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// No known suspicion. Does not mean "certainly clean".
    Clean,
    /// Should be monitored / reviewed by a human.
    Suspicious,
    /// Malicious.
    Malicious,
}

/// Decision thresholds. Validate configuration-loaded policies with [`Policy::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Score at or above this is `Suspicious`.
    pub suspicious_threshold: i32,
    /// Score at or above this is `Malicious`.
    pub malicious_threshold: i32,
    /// A single `Malicious` signal at or above this confidence yields `Malicious` directly —
    /// but only if its source is in `decisive_sources`.
    pub decisive_confidence: u8,
    /// Sources allowed to convict on their own (default: hash DB, YARA and the exact signer
    /// block list, D-64). Heuristic sources (PE, names, signature, ML, …) only add points, so
    /// they can never convict a file alone.
    pub decisive_sources: Vec<SignalSource>,
    /// Benign signals can lower the total score by at most this much (positive number).
    pub max_benign_reduction: i32,
    /// Per-source cap on harmful score. E.g. PE heuristics alone (uncorroborated by another
    /// source) cannot reach the `Suspicious` threshold. Sources not listed are uncapped.
    pub source_caps: Vec<(SignalSource, i32)>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            suspicious_threshold: 40,
            malicious_threshold: 100,
            decisive_confidence: 90,
            // D-64 (K-1): `SignerList` carries only the exact-thumbprint block-list hit.
            decisive_sources: vec![
                SignalSource::Hash,
                SignalSource::Yara,
                SignalSource::SignerList,
            ],
            max_benign_reduction: 30,
            source_caps: vec![
                (SignalSource::Pe, 35),
                (SignalSource::Name, 35),
                (SignalSource::FileType, 20),
                (SignalSource::Archive, 45),
                (SignalSource::Signature, 60),
                (SignalSource::Limits, 30),
                (SignalSource::Ml, 60),
                // Behaviour (D-46): 130 = malicious_threshold (100) + max_benign_reduction (30).
                // A single behaviour rule is capped at 90 points by the rule loader, so one rule
                // alone never reaches `Malicious`; two or more corroborating rules on the same
                // process can, even when a benign signal (e.g. a valid signature) applies — a
                // trusted image stays monitored (P-HD-6) because hollowed/injected trusted
                // binaries are a common disguise. The cap still bounds a flood of rule hits.
                (SignalSource::Behavior, 130),
                // Memory heuristics (D-51): JIT engines legitimately own private executable and
                // even RWX memory, so these indicators alone stay below `Suspicious`; only a YARA
                // hit (decisive source) or another corroborating source raises the verdict.
                (SignalSource::Memory, 35),
                // Fuzzy hashing (D-75): a TLSH near match (40) reaches `Suspicious` alone by
                // design, never `Malicious`; the source is not decisive.
                (SignalSource::Fuzzy, 40),
                // Emulation (D-110, D-112, D-118): `Suspicious` at most, never `Malicious`, not
                // decisive. `EMU-WX-EXEC` and `EMU-UNPACKED-CLEAN` are Info; the only scored
                // fact, `VIRUS-SELF-DECRYPT` (40, Phase 6.5 WP E: a file-infector candidate
                // decrypted and ran a body), reaches `Suspicious` alone; a signature in the
                // decrypted body convicts through its `<emu-dump:…>` child.
                (SignalSource::Emulation, 40),
                // Capability rules (D-114): only `Info` signals in Phase 6.5 WP D; the cap
                // keeps any later scored capability below `Suspicious` on its own.
                (SignalSource::Capability, 20),
                // Ransomware indicators (D-138): same shape as `Behavior`. Each indicator scores
                // at most 70 (`av-ransom` pins this), so one alone is `Suspicious`; two
                // independent indicators (e.g. a distinct-file burst and content evidence) reach
                // `Malicious`, even against the maximum benign reduction.
                (SignalSource::Ransom, 130),
                // Sandbox detonation (D-185): a report alone reaches `Suspicious` at most
                // (60 < 100); corroborating static evidence of another source can convict.
                (SignalSource::Detonation, 60),
                // LLM analyst (D-188): one vote of at most 25 points, below `Suspicious` on its
                // own; never decisive and never benign, so it can only raise a score.
                (SignalSource::Llm, 25),
                // Network telemetry (D-403): list hits for addresses, names and TLS fingerprints
                // are `Suspicious` at most (60 < 100) and never decisive; shared hosting and
                // fingerprint collisions make them corroborating evidence only.
                (SignalSource::Network, 60),
            ],
        }
    }
}

/// Why a [`Policy`] is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// `suspicious_threshold` must be > 0 and < `malicious_threshold`.
    Thresholds,
    /// `decisive_confidence` must be in 1..=100.
    DecisiveConfidence,
    /// `max_benign_reduction` must be ≥ 0.
    BenignReduction,
    /// Caps must be ≥ 0 and each source may appear at most once.
    SourceCaps,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Thresholds => "thresholds must satisfy 0 < suspicious < malicious",
            Self::DecisiveConfidence => "decisive_confidence must be in 1..=100",
            Self::BenignReduction => "max_benign_reduction must be >= 0",
            Self::SourceCaps => "source caps must be >= 0 and unique per source",
        };
        f.write_str(s)
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    /// Checks the invariants that [`decide`] relies on. Call this on every policy loaded from
    /// configuration.
    ///
    /// # Errors
    /// The first violated invariant.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.suspicious_threshold <= 0 || self.suspicious_threshold >= self.malicious_threshold {
            return Err(PolicyError::Thresholds);
        }
        if self.decisive_confidence == 0 || self.decisive_confidence > 100 {
            return Err(PolicyError::DecisiveConfidence);
        }
        if self.max_benign_reduction < 0 {
            return Err(PolicyError::BenignReduction);
        }
        let mut seen = BTreeSet::new();
        for (src, cap) in &self.source_caps {
            if *cap < 0 || !seen.insert(*src) {
                return Err(PolicyError::SourceCaps);
            }
        }
        Ok(())
    }

    fn cap_for(&self, source: SignalSource) -> i32 {
        self.source_caps
            .iter()
            .find(|(s, _)| *s == source)
            .map_or(i32::MAX, |(_, c)| (*c).max(0))
    }
}

/// A verdict together with its justification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Classification.
    pub verdict: Verdict,
    /// Total risk score (after caps and the benign reduction). On the decisive path it is raised to
    /// at least `malicious_threshold`.
    pub score: i32,
    /// IDs of the signals that determined the verdict: the decisive signals, otherwise every
    /// signal that contributed points (also for `Clean`, so a score of 39 stays explainable).
    /// Sorted and de-duplicated.
    pub reasons: Vec<String>,
}

/// Combines signals under a policy. Pure, deterministic and independent of signal order.
///
/// Rules:
/// 1. A `Malicious` signal from a source in `decisive_sources` with confidence ≥
///    `decisive_confidence` → `Malicious`. (`confidence` drives only this rule; `score` drives
///    only the score.)
/// 2. Signals with the same `(source, id)` count once (the highest-scoring one), so the same
///    indicator in 500 archive entries does not add up 500 times.
/// 3. Harmful scores are capped per source by `source_caps` and then summed.
/// 4. The benign reduction is at most `max_benign_reduction`; the score never goes below 0.
///    `Info` signals have no effect; harmful signals with a negative score count as 0.
/// 5. The score is compared against the thresholds.
///
/// For containers, call this **per object**; a container's verdict is the worst verdict of its
/// children (not the sum).
#[must_use]
pub fn decide(signals: &[Signal], policy: &Policy) -> Decision {
    let mut decisive: BTreeSet<&str> = BTreeSet::new();
    // (source, id) → highest harmful score / highest benign reduction
    let mut harmful: BTreeMap<(SignalSource, &str), i32> = BTreeMap::new();
    let mut benign: BTreeMap<(SignalSource, &str), i32> = BTreeMap::new();

    for s in signals {
        let key = (s.source, s.id.as_str());
        match s.direction {
            Direction::Malicious | Direction::Suspicious => {
                if s.direction == Direction::Malicious
                    && s.confidence.get() >= policy.decisive_confidence
                    && policy.decisive_sources.contains(&s.source)
                {
                    decisive.insert(s.id.as_str());
                }
                let e = harmful.entry(key).or_insert(0);
                *e = (*e).max(s.score.max(0));
            }
            Direction::Benign => {
                let e = benign.entry(key).or_insert(0);
                *e = (*e).max(s.score.min(0).saturating_abs());
            }
            Direction::Info => {}
        }
    }

    let mut per_source: BTreeMap<SignalSource, i32> = BTreeMap::new();
    let mut contributing: BTreeSet<&str> = BTreeSet::new();
    for ((source, id), score) in &harmful {
        if *score > 0 {
            contributing.insert(id);
            let e = per_source.entry(*source).or_insert(0);
            *e = e.saturating_add(*score);
        }
    }
    let harmful_total = per_source
        .iter()
        .map(|(src, sum)| (*sum).min(policy.cap_for(*src)))
        .fold(0i32, i32::saturating_add);
    let benign_total = benign.values().fold(0i32, |a, b| a.saturating_add(*b));
    let reduction = benign_total.min(policy.max_benign_reduction.max(0));
    let score = harmful_total.saturating_sub(reduction).max(0);

    if !decisive.is_empty() {
        return Decision {
            verdict: Verdict::Malicious,
            score: score.max(policy.malicious_threshold),
            reasons: decisive.into_iter().map(str::to_string).collect(),
        };
    }

    let verdict = if score >= policy.malicious_threshold {
        Verdict::Malicious
    } else if score >= policy.suspicious_threshold {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };
    Decision {
        verdict,
        score,
        reasons: contributing.into_iter().map(str::to_string).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::Confidence;

    fn sig_full(
        src: SignalSource,
        direction: Direction,
        confidence: u8,
        score: i32,
        id: &str,
    ) -> Signal {
        Signal::new(
            src,
            direction,
            Confidence::new(confidence),
            score,
            id,
            "test",
        )
    }

    fn sig(direction: Direction, confidence: u8, score: i32, id: &str) -> Signal {
        sig_full(SignalSource::Yara, direction, confidence, score, id)
    }

    fn sig_src(src: SignalSource, score: i32, id: &str) -> Signal {
        sig_full(src, Direction::Suspicious, 50, score, id)
    }

    /// D-60: evidence is report data only; `decide` ignores it.
    #[test]
    fn evidence_does_not_change_the_decision() {
        let plain = [
            sig(Direction::Suspicious, 60, 30, "A"),
            sig_src(SignalSource::Pe, 20, "B"),
        ];
        let mut with = plain.clone();
        for s in &mut with {
            s.push_evidence(crate::Evidence::pattern(0, 68, "$a"));
            s.evidence_truncated = 7;
        }
        assert_eq!(
            decide(&plain, &Policy::default()),
            decide(&with, &Policy::default())
        );
    }

    /// D-138: one ransom indicator (≤ 70) never convicts; two independent ones do; three still
    /// do against the maximum benign reduction (trust is applied by `plan_response`, not here);
    /// a flood of indicators is capped.
    #[test]
    fn ransom_source_needs_two_indicators() {
        let p = Policy::default();
        let one = [sig_src(SignalSource::Ransom, 70, "RANSOM-CANARY")];
        assert_eq!(decide(&one, &p).verdict, Verdict::Suspicious);
        let two = [
            sig_src(SignalSource::Ransom, 50, "RANSOM-FILE-BURST"),
            sig_src(SignalSource::Ransom, 60, "RANSOM-CONTENT"),
        ];
        let d = decide(&two, &p);
        assert_eq!(d.verdict, Verdict::Malicious, "{d:?}");
        let three_and_trust = [
            sig_src(SignalSource::Ransom, 50, "RANSOM-FILE-BURST"),
            sig_src(SignalSource::Ransom, 60, "RANSOM-CONTENT"),
            sig_src(SignalSource::Ransom, 50, "RANSOM-NOTE"),
            sig_full(
                SignalSource::Signature,
                Direction::Benign,
                100,
                -30,
                "SIG-VALID-MICROSOFT",
            ),
        ];
        let d = decide(&three_and_trust, &p);
        assert_eq!((d.verdict, d.score), (Verdict::Malicious, 100), "{d:?}");
        let flood: Vec<Signal> = (0..20)
            .map(|i| sig_src(SignalSource::Ransom, 70, &format!("RANSOM-{i}")))
            .collect();
        assert_eq!(decide(&flood, &p).score, 130);
        assert!(!p.decisive_sources.contains(&SignalSource::Ransom));
        // A Malicious-direction ransom signal is still not decisive.
        let m = [sig_full(
            SignalSource::Ransom,
            Direction::Malicious,
            100,
            70,
            "RANSOM-CANARY",
        )];
        assert_eq!(decide(&m, &p).verdict, Verdict::Suspicious);
    }

    #[test]
    fn empty_is_clean() {
        let d = decide(&[], &Policy::default());
        assert_eq!(d.verdict, Verdict::Clean);
        assert_eq!(d.score, 0);
        assert!(d.reasons.is_empty());
    }

    #[test]
    fn decisive_malicious_wins_even_with_benign() {
        let s = [
            sig_full(
                SignalSource::Hash,
                Direction::Malicious,
                100,
                100,
                "HASH-SHA256",
            ),
            sig_full(
                SignalSource::Signature,
                Direction::Benign,
                100,
                -1000,
                "SIG-MS",
            ),
        ];
        let d = decide(&s, &Policy::default());
        assert_eq!(d.verdict, Verdict::Malicious);
        assert_eq!(d.reasons, vec!["HASH-SHA256".to_string()]);
    }

    #[test]
    fn low_confidence_malicious_is_only_points() {
        let s = [sig(Direction::Malicious, 50, 45, "Y-LOW")];
        assert_eq!(decide(&s, &Policy::default()).verdict, Verdict::Suspicious);
    }

    #[test]
    fn heuristic_sources_cannot_convict_alone() {
        let p = Policy::default();
        for src in [
            SignalSource::Pe,
            SignalSource::Name,
            SignalSource::Ml,
            SignalSource::Limits,
            SignalSource::Signature,
        ] {
            let d = decide(&[sig_full(src, Direction::Malicious, 100, 100, "H")], &p);
            assert_ne!(d.verdict, Verdict::Malicious, "{src:?} convicted alone");
        }
        let d = decide(
            &[sig_full(
                SignalSource::Hash,
                Direction::Malicious,
                100,
                1,
                "H",
            )],
            &p,
        );
        assert_eq!(d.verdict, Verdict::Malicious);
    }

    /// D-64 (K-1): the exact signer block-list hit (`SignerList`) is decisive, even against
    /// the maximum benign reduction; the same signal under `Signature` is only capped points.
    #[test]
    fn signer_list_is_decisive_and_signature_is_not() {
        let p = Policy::default();
        assert!(p.decisive_sources.contains(&SignalSource::SignerList));
        assert!(!p.decisive_sources.contains(&SignalSource::Signature));
        let block = sig_full(
            SignalSource::SignerList,
            Direction::Malicious,
            100,
            100,
            "SIG-SIGNER-BLOCKLIST",
        );
        let valid = sig_full(
            SignalSource::Signature,
            Direction::Benign,
            100,
            -30,
            "SIG-VALID-MICROSOFT",
        );
        let d = decide(&[block, valid], &p);
        assert_eq!(d.verdict, Verdict::Malicious);
        assert_eq!(d.reasons, vec!["SIG-SIGNER-BLOCKLIST".to_string()]);
        // The same signal from the `Signature` source: capped at 60 → Suspicious only.
        let d = decide(
            &[sig_full(
                SignalSource::Signature,
                Direction::Malicious,
                100,
                100,
                "SIG-SIGNER-BLOCKLIST",
            )],
            &p,
        );
        assert_eq!((d.verdict, d.score), (Verdict::Suspicious, 60));
        // Below the decisive confidence a `SignerList` signal is only points as well.
        let d = decide(
            &[sig_full(
                SignalSource::SignerList,
                Direction::Malicious,
                50,
                30,
                "X",
            )],
            &p,
        );
        assert_eq!(d.verdict, Verdict::Clean);
        assert_eq!(
            serde_json::to_string(&SignalSource::SignerList).unwrap(),
            "\"signer_list\""
        );
    }

    #[test]
    fn benign_reduction_is_capped() {
        // 120 harmful points, -1000 benign → at most 30 removed → 90 → Suspicious.
        let s = [
            sig(Direction::Suspicious, 60, 60, "A"),
            sig(Direction::Suspicious, 60, 60, "B"),
            sig_full(
                SignalSource::Signature,
                Direction::Benign,
                100,
                -1000,
                "SIG",
            ),
        ];
        let d = decide(&s, &Policy::default());
        assert_eq!(d.score, 90);
        assert_eq!(d.verdict, Verdict::Suspicious);
    }

    #[test]
    fn benign_cannot_go_negative_and_info_is_ignored() {
        let s = [
            sig(Direction::Benign, 100, -50, "SIG"),
            sig(Direction::Info, 100, 500, "INFO"),
        ];
        let d = decide(&s, &Policy::default());
        assert_eq!(d.score, 0);
        assert_eq!(d.verdict, Verdict::Clean);
    }

    #[test]
    fn thresholds_are_inclusive() {
        let p = Policy::default();
        assert_eq!(
            decide(&[sig(Direction::Suspicious, 50, 39, "x")], &p).verdict,
            Verdict::Clean
        );
        assert_eq!(
            decide(&[sig(Direction::Suspicious, 50, 40, "x")], &p).verdict,
            Verdict::Suspicious
        );
        assert_eq!(
            decide(&[sig(Direction::Suspicious, 50, 100, "x")], &p).verdict,
            Verdict::Malicious
        );
    }

    #[test]
    fn negative_scores_on_harmful_signals_are_ignored() {
        // Bypass the normalizing constructor: decide() must still ignore a wrong sign.
        let mut bad = sig(Direction::Suspicious, 50, 1, "bad-config");
        bad.score = -100;
        let s = [bad, sig(Direction::Suspicious, 50, 40, "x")];
        assert_eq!(decide(&s, &Policy::default()).score, 40);
    }

    #[test]
    fn saturates_instead_of_overflowing() {
        let s = [
            sig(Direction::Suspicious, 50, i32::MAX, "a"),
            sig(Direction::Suspicious, 50, i32::MAX, "b"),
        ];
        assert_eq!(decide(&s, &Policy::default()).score, i32::MAX);
    }

    #[test]
    fn same_id_counted_once() {
        let s: Vec<_> = (0..500)
            .map(|_| sig(Direction::Suspicious, 50, 30, "ARCHIVE-X"))
            .collect();
        assert_eq!(decide(&s, &Policy::default()).score, 30);
    }

    #[test]
    fn pe_heuristics_alone_cannot_reach_suspicious() {
        let s = [
            sig_src(SignalSource::Pe, 25, "PE-A"),
            sig_src(SignalSource::Pe, 25, "PE-B"),
            sig_src(SignalSource::Pe, 25, "PE-C"),
        ];
        let d = decide(&s, &Policy::default());
        assert_eq!(d.score, 35);
        assert_eq!(d.verdict, Verdict::Clean);
    }

    #[test]
    fn corroborated_pe_reaches_suspicious() {
        let s = [
            sig_src(SignalSource::Pe, 30, "PE-A"),
            sig_src(SignalSource::Name, 20, "NAME-B"),
        ];
        assert_eq!(decide(&s, &Policy::default()).verdict, Verdict::Suspicious);
    }

    #[test]
    fn order_does_not_matter_and_sources_do_not_collide() {
        let a = sig_src(SignalSource::Pe, 50, "X");
        let b = sig_src(SignalSource::Yara, 50, "X");
        let p = Policy::default();
        let d1 = decide(&[a.clone(), b.clone()], &p);
        let d2 = decide(&[b, a], &p);
        assert_eq!(d1, d2);
        assert_eq!(d1.score, 85, "Pe capped at 35 + Yara 50");
    }

    #[test]
    fn adding_harmful_signals_never_lowers_verdict_or_score() {
        let p = Policy::default();
        let base = vec![
            sig_src(SignalSource::Yara, 50, "X"),
            sig_full(SignalSource::Signature, Direction::Benign, 100, -30, "SIG"),
        ];
        let before = decide(&base, &p);
        let extras = [
            sig_src(SignalSource::Pe, 10, "X"),
            sig_src(SignalSource::Pe, 90, "Y"),
            sig_full(SignalSource::Ml, Direction::Malicious, 100, 100, "M"),
            sig(Direction::Malicious, 10, 5, "Z"),
        ];
        for extra in extras {
            for pos in 0..=base.len() {
                let mut more = base.clone();
                more.insert(pos, extra.clone());
                let after = decide(&more, &p);
                assert!(after.verdict >= before.verdict, "{extra:?} at {pos}");
                assert!(after.score >= before.score, "{extra:?} at {pos}");
            }
        }
    }

    #[test]
    fn clean_keeps_contributing_reasons() {
        let d = decide(
            &[sig(Direction::Suspicious, 50, 39, "Y-LOW")],
            &Policy::default(),
        );
        assert_eq!(d.verdict, Verdict::Clean);
        assert_eq!(d.reasons, vec!["Y-LOW".to_string()]);
    }

    #[test]
    fn behavior_source_is_capped_and_not_decisive() {
        let p = Policy::default();
        assert!(p.validate().is_ok());
        // One behaviour rule (loader maximum 90 points) cannot convict on its own…
        let one = decide(&[sig_src(SignalSource::Behavior, 90, "B-0001")], &p);
        assert_eq!((one.verdict, one.score), (Verdict::Suspicious, 90));
        // …and a Malicious-direction behaviour signal is not decisive either.
        let m = decide(
            &[sig_full(
                SignalSource::Behavior,
                Direction::Malicious,
                100,
                90,
                "B-0001",
            )],
            &p,
        );
        assert_eq!(m.verdict, Verdict::Suspicious);
        // Two corroborating rules reach Malicious; a flood is capped at 130.
        let many: Vec<_> = (0..10)
            .map(|i| sig_src(SignalSource::Behavior, 90, &format!("B-{i:04}")))
            .collect();
        let d = decide(&many, &p);
        assert_eq!((d.verdict, d.score), (Verdict::Malicious, 130));
        // The cap leaves room for the maximum benign reduction: still Malicious.
        let mut with_benign = many;
        with_benign.push(sig_full(
            SignalSource::Signature,
            Direction::Benign,
            100,
            -1000,
            "SIG-MS",
        ));
        let d = decide(&with_benign, &p);
        assert_eq!((d.verdict, d.score), (Verdict::Malicious, 100));
    }

    /// D-75: a TLSH near match alone is Suspicious, never Malicious (cap 40, not decisive).
    #[test]
    fn fuzzy_matches_are_capped_and_never_decisive() {
        let p = Policy::default();
        let near = decide(&[sig_src(SignalSource::Fuzzy, 40, "FUZZY-TLSH-NEAR")], &p);
        assert_eq!((near.verdict, near.score), (Verdict::Suspicious, 40));
        let both = decide(
            &[
                sig_src(SignalSource::Fuzzy, 40, "FUZZY-TLSH-NEAR"),
                sig_src(SignalSource::Fuzzy, 20, "FUZZY-TLSH-FAR"),
            ],
            &p,
        );
        assert_eq!((both.verdict, both.score), (Verdict::Suspicious, 40));
        let far = decide(&[sig_src(SignalSource::Fuzzy, 20, "FUZZY-TLSH-FAR")], &p);
        assert_eq!(far.verdict, Verdict::Clean);
        let m = decide(
            &[sig_full(
                SignalSource::Fuzzy,
                Direction::Malicious,
                100,
                100,
                "FUZZY-TLSH-NEAR",
            )],
            &p,
        );
        assert_eq!((m.verdict, m.score), (Verdict::Suspicious, 40));
    }

    /// D-110, D-112, D-118: scored emulation facts are capped at 40 (raised from 10 for
    /// `VIRUS-SELF-DECRYPT`, Phase 6.5 WP E): never decisive, never `Malicious` however many
    /// fire, `Suspicious` at the cap; a fact below the threshold stays `Clean` alone and
    /// corroborates the PE source's cap (35).
    #[test]
    fn emulation_is_capped_and_never_decisive() {
        let p = Policy::default();
        assert!(!p.decisive_sources.contains(&SignalSource::Emulation));
        let wx = sig_src(SignalSource::Emulation, 10, "EMU-WX-EXEC");
        let alone = decide(std::slice::from_ref(&wx), &p);
        assert_eq!((alone.verdict, alone.score), (Verdict::Clean, 10));
        let virus = sig_src(SignalSource::Emulation, 40, "VIRUS-SELF-DECRYPT");
        let virus_alone = decide(std::slice::from_ref(&virus), &p);
        assert_eq!(
            (virus_alone.verdict, virus_alone.score),
            (Verdict::Suspicious, 40)
        );
        let flood = decide(
            &[
                wx.clone(),
                sig_src(SignalSource::Emulation, 90, "EMU-OTHER"),
                sig_full(
                    SignalSource::Emulation,
                    Direction::Malicious,
                    100,
                    100,
                    "EMU-MAL",
                ),
            ],
            &p,
        );
        assert_eq!((flood.verdict, flood.score), (Verdict::Suspicious, 40));
        let info = Signal::new(
            SignalSource::Emulation,
            Direction::Info,
            Confidence::new(100),
            0,
            "EMU-UNPACKED-CLEAN",
            "test",
        );
        assert_eq!(decide(&[info], &p).score, 0);
        // PE heuristics at their cap plus emulation reach `Suspicious` (corroboration), and
        // both sources at their caps stay below `Malicious` (35 + 40 = 75).
        let pe = sig_src(SignalSource::Pe, 35, "PE-PACKER-SECTION");
        assert_eq!(decide(&[pe.clone(), wx], &p).verdict, Verdict::Suspicious);
        let both = decide(&[pe, virus], &p);
        assert_eq!((both.verdict, both.score), (Verdict::Suspicious, 75));
    }

    /// D-114: capability signals are `Info` (0 points) in WP D; any later scored capability is
    /// capped at 20 and never decisive, so capabilities alone never reach `Suspicious`.
    #[test]
    fn capabilities_are_capped_and_never_decisive() {
        let p = Policy::default();
        assert!(!p.decisive_sources.contains(&SignalSource::Capability));
        let info = Signal::info(SignalSource::Capability, "CAPA-CREATE-PROCESS", "test");
        assert_eq!(decide(std::slice::from_ref(&info), &p).score, 0);
        let flood = decide(
            &[
                info,
                sig_src(SignalSource::Capability, 30, "CAPA-A"),
                sig_full(
                    SignalSource::Capability,
                    Direction::Malicious,
                    100,
                    100,
                    "CAPA-B",
                ),
            ],
            &p,
        );
        assert_eq!((flood.verdict, flood.score), (Verdict::Clean, 20));
    }

    /// D-185: sandbox detonation alone is `Suspicious` at most and never decisive.
    #[test]
    fn detonation_is_capped_below_malicious_and_never_decisive() {
        let p = Policy::default();
        assert!(!p.decisive_sources.contains(&SignalSource::Detonation));
        let flood = decide(
            &[
                sig_src(SignalSource::Detonation, 40, "DETONATE-MALSCORE-HIGH"),
                sig_src(SignalSource::Detonation, 40, "DETONATE-FAMILY"),
                sig_full(
                    SignalSource::Detonation,
                    Direction::Malicious,
                    100,
                    100,
                    "DETONATE-X",
                ),
            ],
            &p,
        );
        assert_eq!((flood.verdict, flood.score), (Verdict::Suspicious, 60));
        // With corroborating static evidence it can convict (60 + 35 + 35 >= 100).
        let corroborated = decide(
            &[
                sig_src(SignalSource::Detonation, 60, "DETONATE-FAMILY"),
                sig_src(SignalSource::Pe, 35, "PE-X"),
                sig_src(SignalSource::Name, 35, "NAME-X"),
            ],
            &p,
        );
        assert_eq!(corroborated.verdict, Verdict::Malicious);
    }

    /// D-403: network evidence alone is `Suspicious` at most and never decisive.
    #[test]
    fn network_is_capped_below_malicious_and_never_decisive() {
        let p = Policy::default();
        assert!(!p.decisive_sources.contains(&SignalSource::Network));
        let flood = decide(
            &[
                sig_src(SignalSource::Network, 50, "NET-C2-ADDR"),
                sig_src(SignalSource::Network, 40, "NET-C2-JA4"),
                sig_full(
                    SignalSource::Network,
                    Direction::Malicious,
                    100,
                    100,
                    "NET-X",
                ),
            ],
            &p,
        );
        assert_eq!((flood.verdict, flood.score), (Verdict::Suspicious, 60));
        let corroborated = decide(
            &[
                sig_src(SignalSource::Network, 60, "NET-C2-ADDR"),
                sig_src(SignalSource::Behavior, 40, "B-0010"),
            ],
            &p,
        );
        assert_eq!(corroborated.verdict, Verdict::Malicious);
    }

    /// D-188: the LLM vote is capped at 25, never decisive and never `Suspicious` alone.
    #[test]
    fn llm_vote_is_capped_below_suspicious_and_never_decisive() {
        let p = Policy::default();
        assert!(!p.decisive_sources.contains(&SignalSource::Llm));
        let alone = decide(
            &[
                sig_src(SignalSource::Llm, 25, "LLM-VOTE-MALICIOUS"),
                sig_src(SignalSource::Llm, 15, "LLM-VOTE-SUSPICIOUS"),
                sig_full(
                    SignalSource::Llm,
                    Direction::Malicious,
                    100,
                    1000,
                    "LLM-FORGED",
                ),
            ],
            &p,
        );
        assert_eq!((alone.verdict, alone.score), (Verdict::Clean, 25));
        // Next to a 15-point indicator it tips the object into `Suspicious`.
        let with = decide(
            &[
                sig_src(SignalSource::Llm, 25, "LLM-VOTE-MALICIOUS"),
                sig_src(SignalSource::Pe, 15, "PE-X"),
            ],
            &p,
        );
        assert_eq!(with.verdict, Verdict::Suspicious);
    }

    #[test]
    fn memory_heuristics_are_capped_below_suspicious() {
        let p = Policy::default();
        let all = [
            sig_src(SignalSource::Memory, 10, "MEM-PRIVATE-EXEC"),
            sig_src(SignalSource::Memory, 15, "MEM-RWX"),
            sig_src(SignalSource::Memory, 10, "MEM-EXEC-UNBACKED"),
            sig_src(SignalSource::Memory, 25, "MEM-CODE-MODIFIED"),
        ];
        let d = decide(&all, &p);
        assert_eq!((d.verdict, d.score), (Verdict::Clean, 35));
        // Not decisive even as a Malicious-direction signal.
        let m = decide(
            &[sig_full(
                SignalSource::Memory,
                Direction::Malicious,
                100,
                100,
                "MEM-X",
            )],
            &p,
        );
        assert_eq!((m.verdict, m.score), (Verdict::Clean, 35));
        // Corroborated by an embedded-EICAR-style YARA hit (40 points) it is Suspicious.
        let mut with_yara = all.to_vec();
        with_yara.push(sig_src(SignalSource::Yara, 40, "EICAR_EMBEDDED"));
        let d = decide(&with_yara, &p);
        assert_eq!((d.verdict, d.score), (Verdict::Suspicious, 75));
    }

    #[test]
    fn policy_validation() {
        assert!(Policy::default().validate().is_ok());
        let p = Policy {
            suspicious_threshold: 0,
            ..Policy::default()
        };
        assert_eq!(p.validate(), Err(PolicyError::Thresholds));
        let p = Policy {
            suspicious_threshold: 100,
            ..Policy::default()
        };
        assert_eq!(p.validate(), Err(PolicyError::Thresholds));
        let p = Policy {
            decisive_confidence: 0,
            ..Policy::default()
        };
        assert_eq!(p.validate(), Err(PolicyError::DecisiveConfidence));
        let p = Policy {
            max_benign_reduction: -1,
            ..Policy::default()
        };
        assert_eq!(p.validate(), Err(PolicyError::BenignReduction));
        let mut p = Policy::default();
        p.source_caps.push((SignalSource::Pe, 10));
        assert_eq!(p.validate(), Err(PolicyError::SourceCaps));
        let mut p = Policy::default();
        p.source_caps[0].1 = -1;
        assert_eq!(p.validate(), Err(PolicyError::SourceCaps));
    }

    #[test]
    fn policy_rejects_unknown_fields() {
        let json = serde_json::to_string(&Policy::default()).unwrap();
        let bad = json.replacen('{', "{\"surprise\":1,", 1);
        assert!(serde_json::from_str::<Policy>(&bad).is_err());
        assert_eq!(
            serde_json::from_str::<Policy>(&json).unwrap(),
            Policy::default()
        );
    }
}
