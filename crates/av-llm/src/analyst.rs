// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! One analysis: consent → log the exact evidence → ask the provider → parse the vote → log the
//! vote (D-189). Every failure is logged before it is returned (acceptance: votes are logged,
//! including non-votes).

use std::fmt;

use av_core::Signal;
use av_remote::consent::{self, ConsentError, Scope};
use av_remote::log::{AnalysisLog, LogError, LogRecord, Outcome, RecordKind};
use serde_json::json;

use crate::evidence::EvidenceSummary;
use crate::prompt::{self, PromptError};
use crate::provider::{LlmProvider, ProviderError};
use crate::vote::{Vote, VoteError, parse_vote, vote_signal};

/// Longest excerpt of a rejected answer kept in the log.
pub const MAX_EXCERPT: usize = 1024;

/// A successful analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    /// The accepted vote.
    pub vote: Vote,
    /// Its signal (source `Llm`).
    pub signal: Signal,
}

/// Why there is no vote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalystError {
    /// Consent missing (logged) or the log failed.
    Consent(ConsentError),
    /// The prompt could not be built.
    Prompt(PromptError),
    /// The provider failed (logged).
    Provider(ProviderError),
    /// The answer was rejected (logged).
    Vote(VoteError),
    /// The analysis log could not be written.
    Log(LogError),
    /// The evidence could not be serialized.
    Evidence(String),
}

impl fmt::Display for AnalystError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Consent(e) => write!(f, "{e}"),
            Self::Prompt(e) => write!(f, "{e}"),
            Self::Provider(e) => write!(f, "{e}"),
            Self::Vote(e) => write!(f, "LLM answer rejected: {e}"),
            Self::Log(e) => write!(f, "{e}"),
            Self::Evidence(e) => write!(f, "cannot serialize the evidence: {e}"),
        }
    }
}

impl std::error::Error for AnalystError {}

fn excerpt(text: &str) -> String {
    let cut = text
        .get(..text.floor_char_boundary(MAX_EXCERPT))
        .unwrap_or_default();
    cut.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Runs one analysis of `evidence` with `provider`, logging into `log`.
///
/// # Errors
/// See [`AnalystError`]; every error after the consent check has been logged as `llm_failure`
/// (or is an [`AnalystError::Log`]).
pub fn analyze(
    log: &mut AnalysisLog,
    provider: &dyn LlmProvider,
    evidence: &EvidenceSummary,
    once: bool,
) -> Result<Analysis, AnalystError> {
    let endpoint = provider.endpoint().to_string();
    consent::require(log, Scope::Llm, &endpoint, once, Some(&evidence.sha256))
        .map_err(AnalystError::Consent)?;
    let wire = evidence
        .to_wire_json()
        .map_err(|e| AnalystError::Evidence(e.to_string()))?;
    let prompt = prompt::build(&wire).map_err(AnalystError::Prompt)?;
    let sent: serde_json::Value =
        serde_json::from_str(&wire).map_err(|e| AnalystError::Evidence(e.to_string()))?;
    log.append(
        LogRecord::new(RecordKind::LlmRequest, Outcome::Ok)
            .sha256(&evidence.sha256)
            .endpoint(&endpoint)
            .scope(Scope::Llm.as_str())
            .detail(&format!("model {}", provider.model()))
            .data(json!({ "model": provider.model(), "prompt_sha256": prompt.sha256(), "evidence": sent })),
    )
    .map_err(AnalystError::Log)?;

    let fail = |log: &mut AnalysisLog,
                outcome: Outcome,
                detail: String,
                data: Option<serde_json::Value>,
                err: AnalystError| {
        let mut rec = LogRecord::new(RecordKind::LlmFailure, outcome)
            .sha256(&evidence.sha256)
            .endpoint(&endpoint)
            .detail(&detail);
        if let Some(d) = data {
            rec = rec.data(d);
        }
        match log.append(rec) {
            Ok(()) => err,
            Err(e) => AnalystError::Log(e),
        }
    };

    let answer = match provider.complete(&prompt) {
        Ok(a) => a,
        Err(e) => {
            let outcome = if e.is_timeout() {
                Outcome::Timeout
            } else {
                Outcome::Failed
            };
            return Err(fail(
                log,
                outcome,
                e.to_string(),
                None,
                AnalystError::Provider(e),
            ));
        }
    };
    let vote = match parse_vote(&answer) {
        Ok(v) => v,
        Err(e) => {
            let data = json!({ "answer_excerpt": excerpt(&answer), "answer_bytes": answer.len() });
            return Err(fail(
                log,
                Outcome::Failed,
                format!("answer rejected: {e}"),
                Some(data),
                AnalystError::Vote(e),
            ));
        }
    };
    let signal = vote_signal(&vote);
    log.append(
        LogRecord::new(RecordKind::LlmVote, Outcome::Ok)
            .sha256(&evidence.sha256)
            .endpoint(&endpoint)
            .data(json!({
                "model": provider.model(),
                "vote": vote,
                "signal": { "id": signal.id, "direction": signal.direction, "score": signal.score },
            })),
    )
    .map_err(AnalystError::Log)?;
    Ok(Analysis { vote, signal })
}
