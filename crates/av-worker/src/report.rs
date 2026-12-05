// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The verdict summary a worker returns for one file (bounded; never file content).

use av_core::{Direction, Policy, Reputation, ScanStatus, Signal, SignalSource, Verdict};
pub use av_core::{Explanation, SignalNote};
use av_scan::engine::ObjectReport;
use serde::{Deserialize, Serialize};

/// Most signals summarised.
pub const MAX_SIGNALS: usize = 64;
/// Most incompleteness reasons.
pub const MAX_REASONS: usize = 16;
const MAX_TEXT: usize = 512;
const MAX_ID: usize = 128;

/// One signal of the scanned file or one of its objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalSummary {
    /// Producing layer.
    pub source: SignalSource,
    /// Signal id (`HASH-SHA256`, a YARA rule name, …).
    pub id: String,
    /// Direction.
    pub direction: Direction,
    /// Score contribution.
    pub score: i32,
    /// Object path inside containers (`/`-joined, empty for the file itself).
    pub path: String,
}

/// The result of scanning one file in the worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerReport {
    /// Worst verdict of the file and every object in it.
    pub verdict: Verdict,
    /// The top-level object's score.
    pub score: i32,
    /// Every object was scanned completely.
    pub complete: bool,
    /// Why not (bounded).
    pub reasons: Vec<String>,
    /// The file's reputation (D-64).
    pub reputation: Reputation,
    /// A decisive source (hash database, YARA, signer block list; `Policy::decisive_sources`)
    /// reported a Malicious signal at decisive confidence somewhere in the file.
    pub decisive: bool,
    /// A `pua` / `revoked-malicious` signer-list signal is present (P-VK-1: no softening).
    pub listed_signer: bool,
    /// An embedded signature does not match the file (`SIG-HASH-MISMATCH`; no softening).
    pub hash_mismatch: bool,
    /// Harmful signals (Malicious / Suspicious direction), bounded.
    pub signals: Vec<SignalSummary>,
    /// SHA-256 of the scanned bytes (hex).
    pub sha256: String,
    /// Objects scanned (file, archive members, carved objects, …).
    pub objects: u64,
    /// How the deciding object's verdict was reached (non-clean files only).
    #[serde(default)]
    pub explanation: Option<Box<Explanation>>,
}

fn explanation(path: &[String], obj: &ObjectReport, policy: &Policy) -> Option<Box<Explanation>> {
    let (decision, breakdown) = av_core::explain(&obj.signals, policy);
    if decision.verdict != obj.verdict || decision.score != obj.score {
        // The engine decided with more than these signals (or another policy): never show a
        // breakdown that does not reproduce its result.
        return None;
    }
    let mut breakdown = breakdown;
    breakdown.contributions.truncate(MAX_SIGNALS);
    for c in &mut breakdown.contributions {
        c.id = cut(&c.id, MAX_ID);
    }
    for d in &mut breakdown.decisive {
        *d = cut(d, MAX_ID);
    }
    breakdown.decisive.truncate(MAX_SIGNALS);
    let signals = obj
        .signals
        .iter()
        .take(MAX_SIGNALS)
        .map(|s: &Signal| SignalNote {
            source: s.source,
            id: cut(&s.id, MAX_ID),
            direction: s.direction,
            confidence: u8::from(s.confidence),
            score: s.score,
            reason: cut(&s.reason, MAX_TEXT),
            attack: s
                .attack
                .iter()
                .take(MAX_ATTACK)
                .map(|a| cut(a, MAX_ATTACK_ID))
                .collect(),
        })
        .collect();
    Some(Box::new(Explanation {
        object: cut(&path.join("/"), MAX_TEXT),
        verdict: obj.verdict,
        score: obj.score,
        breakdown,
        signals,
    }))
}

fn cut(text: &str, max: usize) -> String {
    text.get(..text.floor_char_boundary(max))
        .unwrap_or_default()
        .to_string()
}

impl WorkerReport {
    /// Summarises an engine report.
    #[must_use]
    pub fn from_report(report: &ObjectReport) -> Self {
        let policy = Policy::default();
        let mut verdict = Verdict::Clean;
        let mut complete = true;
        let mut reasons = Vec::new();
        let mut signals = Vec::new();
        let mut decisive = false;
        let mut listed_signer = false;
        let mut hash_mismatch = false;
        let mut objects = 0u64;
        // The deciding object: the worst verdict, then the highest score, then the first.
        let mut deciding: Option<(Verdict, i32, Vec<String>, &ObjectReport)> = None;
        report.walk(&mut |path: &[&str], obj| {
            objects = objects.saturating_add(1);
            verdict = verdict.max(obj.verdict);
            if obj.verdict != Verdict::Clean
                && deciding
                    .as_ref()
                    .is_none_or(|(v, sc, _, _)| (obj.verdict, obj.score) > (*v, *sc))
            {
                let path: Vec<String> = path.iter().map(|p| (*p).to_string()).collect();
                deciding = Some((obj.verdict, obj.score, path, obj));
            }
            match &obj.status {
                ScanStatus::Complete => {}
                ScanStatus::Partial { reasons: r } | ScanStatus::Unscanned { reasons: r } => {
                    complete = false;
                    for reason in r {
                        if reasons.len() < MAX_REASONS {
                            reasons.push(cut(reason, MAX_TEXT));
                        }
                    }
                }
            }
            for s in &obj.signals {
                if s.direction == Direction::Malicious
                    && policy.decisive_sources.contains(&s.source)
                    && u8::from(s.confidence) >= policy.decisive_confidence
                {
                    decisive = true;
                }
                if s.id.starts_with("SIG-SIGNER-BLOCKLIST") || s.id == "SIG-SIGNER-PUA" {
                    listed_signer = true;
                }
                if s.id == "SIG-HASH-MISMATCH" {
                    hash_mismatch = true;
                }
                let harmful = matches!(s.direction, Direction::Malicious | Direction::Suspicious);
                if harmful && signals.len() < MAX_SIGNALS {
                    signals.push(SignalSummary {
                        source: s.source,
                        id: cut(&s.id, MAX_ID),
                        direction: s.direction,
                        score: s.score,
                        path: cut(&path.join("/"), MAX_TEXT),
                    });
                }
            }
        });
        let explanation = deciding.and_then(|(_, _, path, obj)| explanation(&path, obj, &policy));
        Self {
            verdict,
            score: report.score,
            complete,
            reasons,
            reputation: report.reputation,
            decisive,
            listed_signer,
            hash_mismatch,
            signals,
            sha256: cut(&report.sha256, 64),
            objects,
            explanation,
        }
    }

    /// Checks every bound (the service calls this on what a worker sent).
    ///
    /// # Errors
    /// The first violated bound.
    pub fn validate(&self) -> Result<(), String> {
        if self.reasons.len() > MAX_REASONS || self.reasons.iter().any(|r| r.len() > MAX_TEXT) {
            return Err("too many or too long reasons".into());
        }
        if self.signals.len() > MAX_SIGNALS {
            return Err("too many signals".into());
        }
        if self
            .signals
            .iter()
            .any(|s| s.id.len() > MAX_ID || s.path.len() > MAX_TEXT)
        {
            return Err("signal text too long".into());
        }
        if let Some(e) = &self.explanation {
            let b = &e.breakdown;
            let too_long = e.object.len() > MAX_TEXT
                || e.signals.len() > MAX_SIGNALS
                || b.contributions.len() > MAX_SIGNALS
                || b.decisive.len() > MAX_SIGNALS
                || b.sources.len() > MAX_SIGNALS
                || b.contributions.iter().any(|c| c.id.len() > MAX_ID)
                || b.decisive.iter().any(|d| d.len() > MAX_ID)
                || e.signals.iter().any(|s| {
                    s.id.len() > MAX_ID
                        || s.reason.len() > MAX_TEXT
                        || s.confidence > 100
                        || s.attack.len() > MAX_ATTACK
                        || s.attack.iter().any(|a| a.len() > MAX_ATTACK_ID)
                });
            if too_long {
                return Err("explanation out of bounds".into());
            }
            if e.verdict == Verdict::Clean || e.verdict > self.verdict {
                return Err("explanation does not match the verdict".into());
            }
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bad sha256".into());
        }
        if self.complete && !self.reasons.is_empty() {
            return Err("complete report with reasons".into());
        }
        // The flags the service acts on must agree with the signals (D-258): a report that
        // claims a decisive detection without a decisive Malicious signal, or a non-clean
        // verdict without any harmful signal, is refused.
        if self.decisive {
            let decisive_sources = av_core::Policy::default().decisive_sources;
            let backed = self.signals.iter().any(|s| {
                s.direction == Direction::Malicious && decisive_sources.contains(&s.source)
            });
            if self.verdict != Verdict::Malicious || !backed {
                return Err("decisive flag without a decisive Malicious signal".into());
            }
        }
        if self.verdict != Verdict::Clean && self.signals.is_empty() {
            return Err("non-clean verdict without a harmful signal".into());
        }
        Ok(())
    }

    /// A small valid report (tests).
    #[must_use]
    pub fn example() -> Self {
        Self {
            verdict: Verdict::Malicious,
            score: 100,
            complete: true,
            reasons: Vec::new(),
            reputation: Reputation::Unknown,
            decisive: true,
            listed_signer: false,
            hash_mismatch: false,
            signals: vec![SignalSummary {
                source: SignalSource::Yara,
                id: "EICAR_TEST_FILE".into(),
                direction: Direction::Malicious,
                score: 100,
                path: String::new(),
            }],
            sha256: "ab".repeat(32),
            objects: 1,
            explanation: None,
        }
    }
}

/// Most ATT&CK ids per matched rule.
pub const MAX_ATTACK: usize = 16;
const MAX_ATTACK_ID: usize = 16;

/// One rule that matched in a [`MatchReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchSignal {
    /// Rule id.
    pub id: String,
    /// Direction (`Malicious`, `Suspicious` or `Info`; a rule never lowers a score).
    pub direction: Direction,
    /// Confidence 0..=100.
    pub confidence: u8,
    /// Score contribution (0 for `Info`).
    pub score: u16,
    /// ATT&CK technique ids, bounded.
    pub attack: Vec<String>,
}

/// The result of a `Match` request: the YARA rules alone over one chunk of bytes (a memory
/// region; Phase 9.5 WP 0). Bounded like [`WorkerReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchReport {
    /// Matched rules, bounded.
    pub signals: Vec<MatchSignal>,
    /// The scan finished (no timeout, no error).
    pub complete: bool,
    /// Why not (bounded).
    pub reasons: Vec<String>,
}

impl MatchReport {
    /// Summarises a YARA scan.
    #[must_use]
    pub fn from_scan(signals: &[Signal], status: &ScanStatus) -> Self {
        let mut out = Vec::new();
        for s in signals {
            let direction = match s.direction {
                Direction::Malicious | Direction::Suspicious | Direction::Info => s.direction,
                Direction::Benign => continue,
            };
            if out.len() >= MAX_SIGNALS {
                break;
            }
            let score = if direction == Direction::Info {
                0
            } else {
                u16::try_from(s.score.max(0)).unwrap_or(u16::MAX)
            };
            out.push(MatchSignal {
                id: cut(&s.id, MAX_ID),
                direction,
                confidence: u8::from(s.confidence),
                score,
                attack: s
                    .attack
                    .iter()
                    .take(MAX_ATTACK)
                    .map(|a| cut(a, MAX_ATTACK_ID))
                    .collect(),
            });
        }
        let (complete, reasons) = match status {
            ScanStatus::Complete => (true, Vec::new()),
            ScanStatus::Partial { reasons: r } | ScanStatus::Unscanned { reasons: r } => (
                false,
                r.iter()
                    .take(MAX_REASONS)
                    .map(|x| cut(x, MAX_TEXT))
                    .collect(),
            ),
        };
        // An incomplete scan always says why.
        let reasons = if !complete && reasons.is_empty() {
            vec!["incomplete".to_string()]
        } else {
            reasons
        };
        Self {
            signals: out,
            complete,
            reasons,
        }
    }

    /// Checks every bound (the service calls this on what a worker sent).
    ///
    /// # Errors
    /// The first violated bound.
    pub fn validate(&self) -> Result<(), String> {
        if self.reasons.len() > MAX_REASONS || self.reasons.iter().any(|r| r.len() > MAX_TEXT) {
            return Err("too many or too long reasons".into());
        }
        if self.complete != self.reasons.is_empty() {
            return Err("completeness and reasons disagree".into());
        }
        if self.signals.len() > MAX_SIGNALS {
            return Err("too many signals".into());
        }
        for s in &self.signals {
            if s.id.is_empty() || s.id.len() > MAX_ID {
                return Err("bad rule id".into());
            }
            if s.confidence > 100 {
                return Err("confidence above 100".into());
            }
            match s.direction {
                Direction::Info if s.score != 0 => return Err("Info signal with a score".into()),
                Direction::Benign => return Err("a rule match cannot be benign".into()),
                _ => {}
            }
            if s.attack.len() > MAX_ATTACK || s.attack.iter().any(|a| a.len() > MAX_ATTACK_ID) {
                return Err("too many or too long ATT&CK ids".into());
            }
        }
        Ok(())
    }

    /// The matches as engine signals (source `Yara`) and the scan status, for
    /// `av_memscan::Matcher`.
    #[must_use]
    pub fn to_signals(&self) -> (Vec<Signal>, ScanStatus) {
        let signals = self
            .signals
            .iter()
            .map(|m| {
                let reason = format!("YARA rule {} matched", m.id);
                let s = match m.direction {
                    Direction::Malicious => Signal::malicious(
                        SignalSource::Yara,
                        m.confidence,
                        m.score,
                        m.id.clone(),
                        reason,
                    ),
                    Direction::Suspicious => Signal::suspicious(
                        SignalSource::Yara,
                        m.confidence,
                        m.score,
                        m.id.clone(),
                        reason,
                    ),
                    Direction::Info | Direction::Benign => {
                        Signal::info(SignalSource::Yara, m.id.clone(), reason)
                    }
                };
                s.with_attack(m.attack.iter().cloned())
            })
            .collect();
        let status = self
            .reasons
            .iter()
            .fold(ScanStatus::Complete, |st, r| st.with_partial(r.clone()));
        (signals, status)
    }

    /// A small valid report (tests).
    #[must_use]
    pub fn example() -> Self {
        Self {
            signals: vec![MatchSignal {
                id: "EICAR_TEST_FILE".into(),
                direction: Direction::Malicious,
                confidence: 100,
                score: 100,
                attack: vec!["T1027".into()],
            }],
            complete: true,
            reasons: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_reports_are_bounded_and_convert_to_signals() {
        let ok = MatchReport::example();
        ok.validate().unwrap();
        let (signals, status) = ok.to_signals();
        assert_eq!(status, ScanStatus::Complete);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].source, SignalSource::Yara);
        assert_eq!(signals[0].direction, Direction::Malicious);
        assert_eq!(signals[0].score, 100);
        assert_eq!(signals[0].attack, vec!["T1027".to_string()]);
        let mut bad = ok.clone();
        bad.signals[0].direction = Direction::Benign;
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.signals[0].confidence = 101;
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.signals[0].direction = Direction::Info;
        assert!(bad.validate().is_err(), "Info with a score");
        let mut bad = ok.clone();
        bad.signals[0].id.clear();
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.signals = vec![ok.signals[0].clone(); MAX_SIGNALS + 1];
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.signals[0].attack = vec!["T1".into(); MAX_ATTACK + 1];
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.complete = false;
        assert!(bad.validate().is_err(), "incomplete without a reason");
        bad.reasons = vec!["YARA scan timed out".into()];
        bad.validate().unwrap();
        assert!(matches!(bad.to_signals().1, ScanStatus::Partial { .. }));
        // A timed-out scan from the engine is reported as incomplete, never as a clean match.
        let r = MatchReport::from_scan(&[], &ScanStatus::partial("YARA scan timed out"));
        assert!(!r.complete);
        r.validate().unwrap();
    }

    #[test]
    fn explanations_are_bounded() {
        let mut r = WorkerReport::example();
        let note = SignalNote {
            source: SignalSource::Yara,
            id: "EICAR_TEST_FILE".into(),
            direction: Direction::Malicious,
            confidence: 100,
            score: 100,
            reason: "test".into(),
            attack: vec!["T1027".into()],
        };
        let (_, breakdown) = av_core::explain(&[], &Policy::default());
        r.explanation = Some(Box::new(Explanation {
            object: String::new(),
            verdict: Verdict::Malicious,
            score: 100,
            breakdown,
            signals: vec![note],
        }));
        r.validate().unwrap();
        let mut bad = r.clone();
        bad.explanation.as_mut().unwrap().signals[0].reason = "x".repeat(MAX_TEXT + 1);
        assert!(bad.validate().is_err());
        let mut bad = r.clone();
        bad.explanation.as_mut().unwrap().signals[0].attack = vec!["T1".into(); MAX_ATTACK + 1];
        assert!(bad.validate().is_err());
        let mut bad = r.clone();
        bad.explanation.as_mut().unwrap().signals[0].confidence = 101;
        assert!(bad.validate().is_err());
        let mut bad = r.clone();
        bad.explanation.as_mut().unwrap().verdict = Verdict::Clean;
        assert!(bad.validate().is_err(), "a clean object explains nothing");
        let mut bad = r.clone();
        bad.verdict = Verdict::Suspicious;
        bad.decisive = false;
        assert!(
            bad.validate().is_err(),
            "explanation worse than the verdict"
        );
    }

    #[test]
    fn flags_that_contradict_the_signals_are_refused() {
        assert!(WorkerReport::example().validate().is_ok());
        // Decisive without a decisive Malicious signal.
        let mut r = WorkerReport::example();
        r.signals.clear();
        assert!(r.validate().is_err());
        let mut r = WorkerReport::example();
        for s in &mut r.signals {
            s.source = SignalSource::Pe;
        }
        assert!(r.validate().is_err());
        // Decisive on a non-Malicious verdict.
        let mut r = WorkerReport::example();
        r.verdict = Verdict::Suspicious;
        assert!(r.validate().is_err());
        // A non-clean verdict without any harmful signal.
        let mut r = WorkerReport::example();
        r.decisive = false;
        r.signals.clear();
        assert!(r.validate().is_err());
        // A clean report needs no signals.
        r.verdict = Verdict::Clean;
        assert!(r.validate().is_ok());
    }

    #[test]
    fn validation_bounds() {
        let ok = WorkerReport::example();
        ok.validate().unwrap();
        let mut bad = ok.clone();
        bad.sha256 = "x".into();
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.reasons = vec!["r".into()];
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.signals = vec![ok.signals[0].clone(); MAX_SIGNALS + 1];
        assert!(bad.validate().is_err());
        let json = serde_json::to_string(&ok).unwrap();
        assert!(serde_json::from_str::<WorkerReport>(&json.replacen('{', "{\"x\":1,", 1)).is_err());
    }
}
