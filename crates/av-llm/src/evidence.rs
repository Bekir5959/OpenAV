// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The minimised evidence summary sent to the LLM (D-186, `docs/PRIVACY.md`).
//!
//! What is included: the object's SHA-256, size and file type; the current verdict and score;
//! per signal its source, id, direction, score, ATT&CK ids and reason; and, if a sandbox report
//! exists, its malscore, families, signature names/severities, ATT&CK ids, network indicators and
//! counts. What is **never** included: file bytes, container member paths (`Signal::path`),
//! evidence byte ranges, the scanned path or the file name — reasons are redacted (every
//! occurrence of the scanned path and the file name is replaced by `<file>`). Every list and
//! string is capped; the serialized summary is at most [`MAX_EVIDENCE_BYTES`] (reasons, then
//! network indicators are dropped to fit, and the summary says so).

use av_core::{Decision, Direction, Signal, SignalSource, Verdict};
use av_detonate::report::DetonationFacts;
use serde::{Deserialize, Serialize};

/// Largest serialized summary.
pub const MAX_EVIDENCE_BYTES: usize = 32 * 1024;
/// Most signals included.
pub const MAX_SIGNALS: usize = 64;
/// Longest reason text included.
pub const MAX_REASON: usize = 200;
/// Most items per detonation list included.
pub const MAX_LIST: usize = 32;

/// What is known about the object without its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo<'a> {
    /// SHA-256 (hex).
    pub sha256: &'a str,
    /// Size in bytes.
    pub size: u64,
    /// File type text (e.g. from the scanner), if any.
    pub file_type: Option<&'a str>,
    /// The scanned path as text (used only for redaction, never sent).
    pub path: Option<&'a str>,
}

/// One signal as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSignal {
    /// Producing layer.
    pub source: SignalSource,
    /// Signal id.
    pub id: String,
    /// Direction.
    pub direction: Direction,
    /// Score contribution.
    pub score: i32,
    /// ATT&CK ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Redacted, truncated reason (omitted when the summary had to shrink).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The sandbox part.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceDetonation {
    /// Malscore 0..=10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malscore: Option<f64>,
    /// Families.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub families: Vec<String>,
    /// `name (severity N)` per signature.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<String>,
    /// ATT&CK ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Contacted domains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Contacted IP addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// HTTP requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http: Vec<String>,
    /// Executed commands (sample).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    /// Number of files written, registry keys written, services, dropped files.
    pub counts: DetonationCounts,
}

/// Counts from the behaviour summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetonationCounts {
    /// Files written.
    pub files_written: u64,
    /// Registry keys written.
    pub keys_written: u64,
    /// Services created or started.
    pub services: u64,
    /// Dropped files and payloads.
    pub dropped: u64,
}

/// The whole summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSummary {
    /// SHA-256 of the object.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// File type text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<String>,
    /// Verdict before the LLM vote.
    pub verdict: Verdict,
    /// Score before the LLM vote.
    pub score: i32,
    /// Signals (at most [`MAX_SIGNALS`]).
    pub signals: Vec<EvidenceSignal>,
    /// Signals left out by the cap.
    pub signals_omitted: u64,
    /// Sandbox summary, if a report exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detonation: Option<EvidenceDetonation>,
    /// Parts dropped to stay within [`MAX_EVIDENCE_BYTES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reduced: Vec<String>,
}

fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = if c.is_control()
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
        {
            '?'
        } else {
            c
        };
        if out.len().saturating_add(c.len_utf8()) > max {
            break;
        }
        out.push(c);
    }
    out
}

/// Replaces the scanned path, its file name and its file stem (when at least 4 characters)
/// by `<file>`.
#[must_use]
pub fn redact(text: &str, path: Option<&str>) -> String {
    let Some(path) = path.filter(|p| !p.is_empty()) else {
        return redact_paths(text);
    };
    let mut out = text.replace(path, "<file>");
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if !name.is_empty() {
        out = out.replace(name, "<file>");
        let stem = name.split('.').next().unwrap_or(name);
        if stem.chars().count() >= 4 {
            out = out.replace(stem, "<file>");
        }
    }
    redact_paths(&out)
}

/// Replaces every path-like token (other paths than the scanned file's: archive members,
/// embedded objects, directories) with `<path>` (D-258). A token is path-like when it contains
/// a backslash, starts with `/` and has a second `/`, or names a member after a `/`
/// (`a.zip/x.exe`).
fn redact_paths(text: &str) -> String {
    let path_like = |token: &str| {
        let t = token.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | ':'));
        t.contains('\\')
            || (t.starts_with('/') && t.get(1..).is_some_and(|r| r.contains('/')))
            || t.split_once('/').is_some_and(|(a, b)| {
                !a.is_empty() && b.contains('.') && !b.starts_with('.') && a.contains('.')
            })
    };
    let mut out = String::with_capacity(text.len());
    for (i, token) in text.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if token != "<file>" && path_like(token) {
            out.push_str("<path>");
        } else {
            out.push_str(token);
        }
    }
    out
}

fn list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .take(MAX_LIST)
        .map(|s| clean(s, MAX_REASON))
        .collect()
}

impl EvidenceSummary {
    /// Builds the summary for one object.
    #[must_use]
    pub fn build(
        object: &ObjectInfo<'_>,
        decision: &Decision,
        signals: &[Signal],
        detonation: Option<&DetonationFacts>,
    ) -> Self {
        let mut sorted: Vec<&Signal> = signals.iter().collect();
        // Most significant first, so the cap drops Info signals before scored ones.
        sorted.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        let kept: Vec<EvidenceSignal> = sorted
            .iter()
            .take(MAX_SIGNALS)
            .map(|s| EvidenceSignal {
                source: s.source,
                id: clean(&s.id, 96),
                direction: s.direction,
                score: s.score,
                attack: s.attack.iter().take(16).map(|a| clean(a, 16)).collect(),
                reason: Some(clean(&redact(&s.reason, object.path), MAX_REASON)),
            })
            .collect();
        let omitted = u64::try_from(signals.len().saturating_sub(kept.len())).unwrap_or(u64::MAX);
        let detonation = detonation.map(|f| EvidenceDetonation {
            malscore: f.malscore,
            families: list(&f.families),
            signatures: f
                .signatures
                .iter()
                .take(MAX_LIST)
                .map(|s| clean(&format!("{} (severity {})", s.name, s.severity), MAX_REASON))
                .collect(),
            attack: list(&f.attack),
            domains: list(&f.network.domains),
            hosts: list(&f.network.hosts),
            http: list(&f.network.http),
            commands: f
                .behavior
                .command_samples
                .iter()
                .take(MAX_LIST)
                .map(|c| clean(&redact(c, object.path), MAX_REASON))
                .collect(),
            counts: DetonationCounts {
                files_written: f.behavior.files_written,
                keys_written: f.behavior.keys_written,
                services: f.behavior.services,
                dropped: u64::try_from(f.dropped.len()).unwrap_or(u64::MAX),
            },
        });
        let mut summary = Self {
            sha256: clean(object.sha256, 64),
            size: object.size,
            file_type: object
                .file_type
                .map(|t| clean(&redact(t, object.path), MAX_REASON)),
            verdict: decision.verdict,
            score: decision.score,
            signals: kept,
            signals_omitted: omitted,
            detonation,
            reduced: Vec::new(),
        };
        summary.shrink_to_fit();
        summary
    }

    fn len(&self) -> usize {
        serde_json::to_string(self).map_or(usize::MAX, |s| s.len())
    }

    fn shrink_to_fit(&mut self) {
        if self.len() <= MAX_EVIDENCE_BYTES {
            return;
        }
        for s in &mut self.signals {
            s.reason = None;
        }
        self.reduced.push("signal reasons".to_string());
        if self.len() <= MAX_EVIDENCE_BYTES {
            return;
        }
        if let Some(d) = &mut self.detonation {
            d.http.clear();
            d.commands.clear();
            d.domains.clear();
            d.hosts.clear();
            self.reduced
                .push("sandbox network indicators and commands".to_string());
        }
        while self.len() > MAX_EVIDENCE_BYTES && !self.signals.is_empty() {
            self.signals.pop();
            self.signals_omitted = self.signals_omitted.saturating_add(1);
        }
    }

    /// The exact JSON text that is sent (and logged): compact JSON with `<` and `>` escaped as
    /// `\u003c`/`\u003e`, so the evidence can never contain anything that looks like a fence.
    ///
    /// # Errors
    /// A serialization error (not expected for this type).
    pub fn to_wire_json(&self) -> Result<String, serde_json::Error> {
        let json = serde_json::to_string(self)?;
        Ok(json.replace('<', "\\u003c").replace('>', "\\u003e"))
    }
}

#[cfg(test)]
mod tests {
    use av_core::{Policy, decide};

    use super::*;

    fn sigs() -> Vec<Signal> {
        vec![
            Signal::suspicious(
                SignalSource::Name,
                80,
                30,
                "NAME-DOUBLE-EXT",
                "C:\\Users\\alice\\invoice.pdf.exe has a double extension",
            ),
            Signal::suspicious(
                SignalSource::Pe,
                60,
                15,
                "PE-HIGH-ENTROPY",
                "code entropy 7.9 in invoice.pdf.exe",
            ),
            Signal::info(SignalSource::Signature, "SIG-UNSIGNED", "no signature"),
        ]
    }

    #[test]
    fn paths_and_names_are_redacted_and_no_container_paths_are_sent() {
        let mut s = sigs();
        s[0].push_parent("secret-archive.zip");
        let d = decide(&s, &Policy::default());
        let obj = ObjectInfo {
            sha256: &"a".repeat(64),
            size: 10,
            file_type: Some("PE32"),
            path: Some("C:\\Users\\alice\\invoice.pdf.exe"),
        };
        let e = EvidenceSummary::build(&obj, &d, &s, None);
        let json = e.to_wire_json().unwrap();
        assert!(!json.contains("alice"), "{json}");
        assert!(!json.contains("invoice"), "{json}");
        assert!(!json.contains("secret-archive"), "{json}");
        assert!(json.contains("\\u003cfile\\u003e has a double extension"));
        assert!(!json.contains('<') && !json.contains('>'));
        assert_eq!(e.signals[0].id, "NAME-DOUBLE-EXT", "highest score first");
        assert_eq!(e.verdict, d.verdict);
    }

    #[test]
    fn size_is_bounded() {
        let many: Vec<Signal> = (0..500)
            .map(|i| {
                Signal::suspicious(
                    SignalSource::Yara,
                    50,
                    1,
                    format!("RULE_{i}"),
                    "r".repeat(1000),
                )
            })
            .collect();
        let d = decide(&many, &Policy::default());
        let obj = ObjectInfo {
            sha256: "x",
            size: 1,
            file_type: None,
            path: None,
        };
        let mut facts = DetonationFacts::default();
        facts.network.http = (0..64)
            .map(|i| format!("GET http://example.net/{}", "p".repeat(200 + i)))
            .collect();
        let e = EvidenceSummary::build(&obj, &d, &many, Some(&facts));
        assert_eq!(e.signals_omitted, 500 - e.signals.len() as u64);
        assert!(e.to_wire_json().unwrap().len() <= MAX_EVIDENCE_BYTES);
        assert!(e.signals.len() <= MAX_SIGNALS);
        assert!(e.detonation.as_ref().unwrap().http.len() <= MAX_LIST);
    }

    #[test]
    fn redaction_rules() {
        assert_eq!(
            redact("x /home/u/abc.bin y abc.bin z", Some("/home/u/abc.bin")),
            "x <file> y <file> z"
        );
        assert_eq!(
            redact("report.docx and report", Some("/t/report.docx")),
            "<file> and <file>"
        );
        assert_eq!(
            redact("a b", Some("/t/a.b")),
            "a b",
            "short stems are kept to avoid mangling text"
        );
        assert_eq!(redact("same", None), "same");
    }

    #[test]
    fn other_paths_are_redacted_too() {
        assert_eq!(
            redact(r"member C:\Users\x\secret.doc in <file>", Some("/t/a.zip")),
            "member <path> in <file>"
        );
        assert_eq!(
            redact("in /home/user/docs/plan.txt now", None),
            "in <path> now"
        );
        assert_eq!(
            redact("child report.zip/inner.exe found", None),
            "child <path> found"
        );
        // Ordinary reasons are left alone.
        assert_eq!(
            redact("score 3/5 for T1059.001 at 0x1000", None),
            "score 3/5 for T1059.001 at 0x1000"
        );
    }
}
