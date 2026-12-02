// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Consent for sending data off the device (D-182, `docs/PRIVACY.md`).
//!
//! Nothing is sent unless the analysis log holds a consent for the scope **and** the exact
//! endpoint: a persistent `consent_granted` record (the latest record for that pair decides, so a
//! later `consent_revoked` withdraws it) or a `consent_once` record written for the current run.
//! Each grant records the version and SHA-256 of the notice text the user was shown. A missing
//! consent is itself logged (`consent_missing`, outcome `refused`) — refusals are never silent.

use std::fmt;

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::log::{AnalysisLog, LogError, LogRecord, Outcome, RecordKind};

/// Version of the notice texts below; bump it whenever a text changes.
pub const NOTICE_VERSION: u32 = 2;

/// What may be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The SHA-256 of a file is sent to the sandbox to look up an existing report.
    CapeLookup,
    /// The file itself is uploaded to the sandbox (implies [`Scope::CapeLookup`]).
    CapeUpload,
    /// A minimised evidence summary is sent to an LLM provider.
    Llm,
    /// The file is executed in a local Windows Sandbox on this PC (D-421).
    LocalSandbox,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 4] = [
        Self::CapeLookup,
        Self::CapeUpload,
        Self::Llm,
        Self::LocalSandbox,
    ];

    /// Stable name used in the log and on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CapeLookup => "cape-lookup",
            Self::CapeUpload => "cape-upload",
            Self::Llm => "llm",
            Self::LocalSandbox => "local-sandbox",
        }
    }

    /// Parses [`Scope::as_str`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == text)
    }

    /// The notice shown before consent is recorded.
    #[must_use]
    pub const fn notice(self) -> &'static str {
        match self {
            Self::CapeLookup => {
                "OpenAV will send the SHA-256 hash of each file you submit (no content, no file name, \
no path) to the CAPE sandbox server named below, to look up an existing analysis report. The \
server operator can see which hashes you asked about. Every lookup and its result are recorded in \
the local analysis log. You can revoke this consent at any time."
            }
            Self::CapeUpload => {
                "OpenAV will upload the complete content of each file you submit to the CAPE sandbox \
server named below, where it is executed inside the sandbox's analysis machine. The file is sent \
under a neutral name (\"sample\" plus its extension); its path and original name are not sent. \
The file may contain personal or confidential data, and the server operator can read it and \
keep it. The SHA-256 is looked up first and nothing is uploaded when a report already exists. \
Every submission and report is recorded in the local analysis log. You can revoke this consent at \
any time."
            }
            Self::Llm => {
                "OpenAV will send a minimised evidence summary to the LLM provider named below: the \
file's SHA-256, size and type, the scanner's verdict, score and signal identifiers with their \
reasons (the scanned path and file name replaced by <file>), and, if available, a summary of the \
sandbox report (signature names, ATT&CK techniques, network indicators including HTTP request \
lines, command lines of processes started in the sandbox, dropped-file hashes). \
File contents are never sent. The exact data sent is shown and recorded in the local analysis \
log. The provider may store it according to its own terms. You can revoke this consent at any \
time."
            }
            Self::LocalSandbox => {
                "OpenAV will EXECUTE each file you submit inside Windows Sandbox, a disposable virtual \
machine on this PC, and record what it does there for the number of seconds you choose. The file \
runs with administrator rights inside the sandbox. With the endpoint windows-sandbox:offline the \
sandbox has no network adapter and nothing leaves this PC; with windows-sandbox:networked the \
file can reach your network and the internet. The sandbox is closed after every run and its \
contents are discarded, but a sandbox escape through an unknown vulnerability of Windows cannot \
be ruled out. Every run and its result are recorded in the local analysis log. You can revoke \
this consent at any time."
            }
        }
    }

    /// SHA-256 (hex) of [`Scope::notice`].
    #[must_use]
    pub fn notice_sha256(self) -> String {
        let digest: [u8; 32] = Sha256::digest(self.notice().as_bytes()).into();
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Scopes whose grant also covers this one.
    const fn covered_by(self) -> &'static [Self] {
        match self {
            Self::CapeLookup => &[Self::CapeLookup, Self::CapeUpload],
            Self::CapeUpload => &[Self::CapeUpload],
            Self::Llm => &[Self::Llm],
            Self::LocalSandbox => &[Self::LocalSandbox],
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The persistent consent state of one (scope, endpoint) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentState {
    /// Never granted.
    NotGranted,
    /// Granted (the latest record is a grant).
    Granted,
    /// Revoked (the latest record is a revocation).
    Revoked,
}

/// The persistent state for exactly this scope (no implied scopes) and endpoint.
#[must_use]
pub fn state(records: &[LogRecord], scope: Scope, endpoint: &str) -> ConsentState {
    records
        .iter()
        .rev()
        .filter(|r| {
            r.scope.as_deref() == Some(scope.as_str()) && r.endpoint.as_deref() == Some(endpoint)
        })
        .find_map(|r| match r.kind {
            RecordKind::ConsentGranted => Some(ConsentState::Granted),
            RecordKind::ConsentRevoked => Some(ConsentState::Revoked),
            _ => None,
        })
        .unwrap_or(ConsentState::NotGranted)
}

/// Whether a persistent grant (of this scope or one that covers it) is in force.
#[must_use]
pub fn is_granted(records: &[LogRecord], scope: Scope, endpoint: &str) -> bool {
    scope
        .covered_by()
        .iter()
        .any(|s| state(records, *s, endpoint) == ConsentState::Granted)
}

fn notice_data(scope: Scope) -> serde_json::Value {
    json!({ "notice_version": NOTICE_VERSION, "notice_sha256": scope.notice_sha256() })
}

/// A persistent grant record.
#[must_use]
pub fn grant_record(scope: Scope, endpoint: &str) -> LogRecord {
    LogRecord::new(RecordKind::ConsentGranted, Outcome::Ok)
        .scope(scope.as_str())
        .endpoint(endpoint)
        .data(notice_data(scope))
}

/// A revocation record.
#[must_use]
pub fn revoke_record(scope: Scope, endpoint: &str) -> LogRecord {
    LogRecord::new(RecordKind::ConsentRevoked, Outcome::Ok)
        .scope(scope.as_str())
        .endpoint(endpoint)
}

/// A one-run grant record.
#[must_use]
pub fn once_record(scope: Scope, endpoint: &str) -> LogRecord {
    LogRecord::new(RecordKind::ConsentOnce, Outcome::Ok)
        .scope(scope.as_str())
        .endpoint(endpoint)
        .data(notice_data(scope))
}

/// Why an action may not proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentError {
    /// No consent for the scope and endpoint (the refusal was logged).
    Missing {
        /// The scope that was needed.
        scope: Scope,
        /// The endpoint.
        endpoint: String,
    },
    /// The log could not be written (nothing was sent).
    Log(LogError),
}

impl fmt::Display for ConsentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { scope, endpoint } => write!(
                f,
                "no consent recorded for {scope} at {endpoint} (grant it with `consent grant` or pass --consent-once)"
            ),
            Self::Log(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ConsentError {}

/// Checks consent before sending; `once` records a one-run consent instead. A missing consent is
/// logged as `consent_missing` and returned as an error.
///
/// # Errors
/// [`ConsentError::Missing`] or [`ConsentError::Log`].
pub fn require(
    log: &mut AnalysisLog,
    scope: Scope,
    endpoint: &str,
    once: bool,
    sha256: Option<&str>,
) -> Result<(), ConsentError> {
    if once {
        return log
            .append(once_record(scope, endpoint))
            .map_err(ConsentError::Log);
    }
    if is_granted(log.records(), scope, endpoint) {
        return Ok(());
    }
    let mut refusal = LogRecord::new(RecordKind::ConsentMissing, Outcome::Refused)
        .scope(scope.as_str())
        .endpoint(endpoint)
        .detail("nothing was sent");
    if let Some(h) = sha256 {
        refusal = refusal.sha256(h);
    }
    log.append(refusal).map_err(ConsentError::Log)?;
    Err(ConsentError::Missing {
        scope,
        endpoint: endpoint.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EP: &str = "https://cape.lab.example";

    #[test]
    fn grant_revoke_and_implied_scopes() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AnalysisLog::open(&dir.path().join("a.jsonl")).unwrap();
        assert!(!is_granted(log.records(), Scope::CapeLookup, EP));
        log.append(grant_record(Scope::CapeUpload, EP)).unwrap();
        assert!(is_granted(log.records(), Scope::CapeUpload, EP));
        assert!(
            is_granted(log.records(), Scope::CapeLookup, EP),
            "upload implies lookup"
        );
        assert!(!is_granted(log.records(), Scope::Llm, EP));
        assert!(!is_granted(
            log.records(),
            Scope::CapeUpload,
            "https://other.example"
        ));
        log.append(revoke_record(Scope::CapeUpload, EP)).unwrap();
        assert_eq!(
            state(log.records(), Scope::CapeUpload, EP),
            ConsentState::Revoked
        );
        assert!(!is_granted(log.records(), Scope::CapeLookup, EP));
    }

    #[test]
    fn missing_consent_is_logged_and_once_is_not_persistent() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AnalysisLog::open(&dir.path().join("a.jsonl")).unwrap();
        let err = require(&mut log, Scope::Llm, EP, false, Some("ab")).unwrap_err();
        assert!(matches!(
            err,
            ConsentError::Missing {
                scope: Scope::Llm,
                ..
            }
        ));
        let last = log.records().last().unwrap();
        assert_eq!(last.kind, RecordKind::ConsentMissing);
        assert_eq!(last.outcome, Outcome::Refused);

        require(&mut log, Scope::Llm, EP, true, None).unwrap();
        assert_eq!(log.records().last().unwrap().kind, RecordKind::ConsentOnce);
        assert!(
            !is_granted(log.records(), Scope::Llm, EP),
            "once does not persist"
        );
        assert!(require(&mut log, Scope::Llm, EP, false, None).is_err());
    }

    #[test]
    fn notices_are_hashed_and_named() {
        for s in Scope::ALL {
            assert_eq!(Scope::parse(s.as_str()), Some(s));
            assert_eq!(s.notice_sha256().len(), 64);
        }
        assert!(Scope::Llm.notice().contains("never sent"));
        assert!(Scope::LocalSandbox.notice().contains("EXECUTE"));
        assert!(
            Scope::LocalSandbox
                .notice()
                .contains("windows-sandbox:offline")
        );
        assert_eq!(Scope::parse("everything"), None);
    }
}
