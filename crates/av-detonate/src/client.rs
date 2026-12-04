// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The CAPE client (D-184): consent check → hash lookup → (upload) → poll → report → facts →
//! signals, with every step written to the analysis log.
//!
//! Order and privacy: the SHA-256 is looked up first (`cape-lookup` consent); only when no usable
//! task exists and uploads are allowed is the file uploaded (`cape-upload` consent), under the
//! neutral name `sample.<ext>`. Polling uses exponential backoff up to a maximum interval and an
//! overall deadline; time is read through [`Clock`] so tests run without sleeping. Every failure
//! — consent, transport, API error, task failure, timeout, oversized or malformed report — is
//! logged before it is returned (never silent); if even the log cannot be written, the log error
//! is returned instead.

use std::fmt;
use std::time::{Duration, Instant};

use av_core::Signal;
use av_remote::consent::{self, ConsentError, Scope};
use av_remote::endpoint::Endpoint;
use av_remote::http::{Header, HttpError, HttpLimits, HttpTransport, Request, Response};
use av_remote::log::{AnalysisLog, LogError, LogRecord, Outcome, RecordKind};
use av_remote::multipart::{self, Part};
use av_remote::secret::Secret;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::api::{self, ApiError, TaskState};
use crate::report::{self, DetonationFacts, ReportError};
use crate::signals;

/// Monotonic time and sleeping, injectable for tests.
pub trait Clock {
    /// Time since an arbitrary fixed start.
    fn elapsed(&self) -> Duration;
    /// Waits `d`.
    fn sleep(&self, d: Duration);
}

/// The real clock.
#[derive(Debug)]
pub struct SystemClock(Instant);

impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock for SystemClock {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Client configuration.
#[derive(Debug, Clone)]
pub struct CapeConfig {
    /// The CAPE `apiv2` base URL (e.g. `https://cape.lab.example/apiv2`).
    pub endpoint: Endpoint,
    /// API token (`Authorization: Token …`), if the server requires one.
    pub token: Option<Secret>,
    /// First poll interval.
    pub poll_initial: Duration,
    /// Longest poll interval (the interval doubles up to this).
    pub poll_max: Duration,
    /// Overall deadline from the first request to the report.
    pub deadline: Duration,
    /// Largest report body accepted.
    pub max_report_bytes: usize,
    /// Limits of the small API requests.
    pub api_limits: HttpLimits,
    /// Timeout of the report download.
    pub report_timeout: Duration,
}

impl CapeConfig {
    /// Defaults: polls every 10 s doubling to 60 s, 20 minutes overall, reports up to 64 MiB.
    #[must_use]
    pub fn new(endpoint: Endpoint, token: Option<Secret>) -> Self {
        Self {
            endpoint,
            token,
            poll_initial: Duration::from_secs(10),
            poll_max: Duration::from_secs(60),
            deadline: Duration::from_secs(20 * 60),
            max_report_bytes: 64 * 1024 * 1024,
            api_limits: HttpLimits {
                max_body_bytes: api::MAX_API_BODY,
                timeout: Duration::from_secs(120),
                ..HttpLimits::default()
            },
            report_timeout: Duration::from_secs(300),
        }
    }
}

/// How consent is obtained for this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConsentMode {
    /// Record a one-run consent for the hash lookup instead of requiring a persistent one.
    pub once: bool,
    /// Record a one-run consent for the upload; a one-run lookup consent never covers an upload
    /// (D-258).
    pub once_upload: bool,
    /// Uploads are allowed when the lookup finds nothing (otherwise lookup only).
    pub allow_upload: bool,
}

/// The sample to analyse.
#[derive(Debug, Clone, Copy)]
pub struct Sample<'a> {
    /// File content.
    pub data: &'a [u8],
    /// Original extension (only `[a-z0-9]{1,8}` is used; the name and path are never sent).
    pub extension: Option<&'a str>,
}

/// A finished detonation.
#[derive(Debug, Clone, PartialEq)]
pub struct Detonation {
    /// SHA-256 of the sample.
    pub sha256: String,
    /// CAPE task id.
    pub task_id: u64,
    /// The report came from an earlier task found by the hash lookup (nothing uploaded).
    pub reused: bool,
    /// SHA-256 of the report body.
    pub report_sha256: String,
    /// Facts kept from the report.
    pub facts: DetonationFacts,
    /// Signals of source `Detonation`.
    pub signals: Vec<Signal>,
}

/// Which step failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Hash search.
    Lookup,
    /// Upload.
    Submit,
    /// Status polling.
    Poll,
    /// Report download/parse.
    Report,
}

impl Stage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Lookup => "lookup",
            Self::Submit => "submit",
            Self::Poll => "poll",
            Self::Report => "report",
        }
    }
}

/// Why a detonation did not produce a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetonateError {
    /// Consent missing (logged) or the log failed.
    Consent(ConsentError),
    /// The hash is unknown to the sandbox and uploads were not allowed (logged).
    NotFound,
    /// Transport failure.
    Http(Stage, HttpError),
    /// Non-2xx status.
    Status(Stage, u16),
    /// Unexpected or error answer.
    Api(Stage, ApiError),
    /// The task failed in the sandbox (status text).
    TaskFailed(String),
    /// The deadline passed.
    Timeout,
    /// The report was rejected.
    Report(ReportError),
    /// The analysis log could not be written.
    Log(LogError),
    /// Building the upload failed.
    Upload(String),
}

impl fmt::Display for DetonateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Consent(e) => write!(f, "{e}"),
            Self::NotFound => {
                f.write_str("no report for this hash at the sandbox and uploads are not allowed")
            }
            Self::Http(s, e) => write!(f, "sandbox {}: {e}", s.as_str()),
            Self::Status(s, c) => write!(f, "sandbox {}: HTTP status {c}", s.as_str()),
            Self::Api(s, e) => write!(f, "sandbox {}: {e}", s.as_str()),
            Self::TaskFailed(s) => write!(f, "sandbox task failed: {s}"),
            Self::Timeout => f.write_str("sandbox analysis did not finish before the deadline"),
            Self::Report(e) => write!(f, "{e}"),
            Self::Log(e) => write!(f, "{e}"),
            Self::Upload(e) => write!(f, "cannot build the upload: {e}"),
        }
    }
}

impl std::error::Error for DetonateError {}

/// SHA-256 (lower-case hex).
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(data).into();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The neutral upload name: `sample.<ext>` for a short alphanumeric extension, else `sample.bin`.
#[must_use]
pub fn upload_name(extension: Option<&str>) -> String {
    match extension.map(str::to_ascii_lowercase) {
        Some(e)
            if !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            format!("sample.{e}")
        }
        _ => "sample.bin".to_string(),
    }
}

/// The CAPE client.
pub struct CapeClient<'a> {
    config: &'a CapeConfig,
    transport: &'a dyn HttpTransport,
    clock: &'a dyn Clock,
}

impl fmt::Debug for CapeClient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapeClient")
            .field("endpoint", &self.config.endpoint.to_string())
            .finish_non_exhaustive()
    }
}

impl<'a> CapeClient<'a> {
    /// A client over `transport`.
    #[must_use]
    pub fn new(
        config: &'a CapeConfig,
        transport: &'a dyn HttpTransport,
        clock: &'a dyn Clock,
    ) -> Self {
        Self {
            config,
            transport,
            clock,
        }
    }

    fn endpoint_text(&self) -> String {
        self.config.endpoint.to_string()
    }

    fn headers(&self) -> Vec<Header> {
        let mut h = vec![Header::new("Accept", "application/json")];
        if let Some(t) = &self.config.token {
            h.push(Header::secret(
                "Authorization",
                &format!("Token {}", t.expose()),
            ));
        }
        h
    }

    fn deadline_left(&self) -> Option<Duration> {
        self.config
            .deadline
            .checked_sub(self.clock.elapsed())
            .filter(|d| !d.is_zero())
    }

    fn get(&self, stage: Stage, path: &str, limits: HttpLimits) -> Result<Response, DetonateError> {
        let left = self.deadline_left().ok_or(DetonateError::Timeout)?;
        let limits = HttpLimits {
            timeout: limits.timeout.min(left),
            ..limits
        };
        let req = Request::get(self.config.endpoint.request_path(path), self.headers());
        let resp = self
            .transport
            .send(&self.config.endpoint, &req, &limits)
            .map_err(|e| match e {
                HttpError::Timeout if self.deadline_left().is_none() => DetonateError::Timeout,
                other => DetonateError::Http(stage, other),
            })?;
        if !resp.is_success() {
            return Err(DetonateError::Status(stage, resp.status));
        }
        Ok(resp)
    }

    fn fail(
        &self,
        log: &mut AnalysisLog,
        sha256: &str,
        task: Option<u64>,
        err: DetonateError,
    ) -> DetonateError {
        let outcome = if err == DetonateError::Timeout {
            Outcome::Timeout
        } else {
            Outcome::Failed
        };
        let mut rec = LogRecord::new(RecordKind::DetonationFailure, outcome)
            .sha256(sha256)
            .endpoint(&self.endpoint_text())
            .detail(&err.to_string());
        if let Some(t) = task {
            rec = rec.task_id(t);
        }
        match log.append(rec) {
            Ok(()) => err,
            Err(e) => DetonateError::Log(e),
        }
    }

    /// Runs one detonation.
    ///
    /// # Errors
    /// See [`DetonateError`]; every error has been logged (or is a [`DetonateError::Log`]).
    pub fn detonate(
        &self,
        log: &mut AnalysisLog,
        sample: Sample<'_>,
        mode: ConsentMode,
    ) -> Result<Detonation, DetonateError> {
        let sha256 = sha256_hex(sample.data);
        let endpoint = self.endpoint_text();
        consent::require(log, Scope::CapeLookup, &endpoint, mode.once, Some(&sha256))
            .map_err(DetonateError::Consent)?;

        // 1. Hash lookup (only the SHA-256 leaves the machine).
        let found = self
            .get(
                Stage::Lookup,
                &format!("/tasks/search/sha256/{sha256}/"),
                self.config.api_limits,
            )
            .and_then(|r| {
                api::parse_search(&r.body).map_err(|e| DetonateError::Api(Stage::Lookup, e))
            });
        let found = match found {
            Ok(f) => f,
            Err(e) => return Err(self.fail(log, &sha256, None, e)),
        };
        let mut lookup = LogRecord::new(RecordKind::DetonationLookup, Outcome::Ok)
            .sha256(&sha256)
            .endpoint(&endpoint);
        lookup = match &found {
            Some((id, state)) => lookup.task_id(*id).detail(match state {
                TaskState::Reported => "existing report found",
                _ => "existing task still running",
            }),
            None => lookup.detail("no existing task"),
        };
        log.append(lookup).map_err(DetonateError::Log)?;

        // 2. Upload only when nothing usable exists.
        let (task_id, reused) = if let Some((id, _)) = found {
            (id, true)
        } else {
            if !mode.allow_upload {
                return Err(self.fail(log, &sha256, None, DetonateError::NotFound));
            }
            consent::require(
                log,
                Scope::CapeUpload,
                &endpoint,
                mode.once_upload,
                Some(&sha256),
            )
            .map_err(DetonateError::Consent)?;
            let id = match self.submit(sample) {
                Ok(id) => id,
                Err(e) => return Err(self.fail(log, &sha256, None, e)),
            };
            log.append(
                LogRecord::new(RecordKind::DetonationSubmission, Outcome::Ok)
                    .sha256(&sha256)
                    .endpoint(&endpoint)
                    .task_id(id)
                    .data(json!({ "bytes": sample.data.len(), "sent_name": upload_name(sample.extension) })),
            )
            .map_err(DetonateError::Log)?;
            (id, false)
        };

        // 3. Poll, 4. fetch and parse the report.
        let result = self.wait(task_id).and_then(|()| self.fetch_report(task_id));
        let (body_sha, bytes, facts) = match result {
            Ok(v) => v,
            Err(e) => return Err(self.fail(log, &sha256, Some(task_id), e)),
        };
        let signals = signals::signals(task_id, &facts);
        let net = &facts.network;
        let network_iocs = [&net.hosts, &net.domains, &net.http, &net.dns]
            .iter()
            .map(|l| l.len())
            .fold(0usize, usize::saturating_add);
        log.append(
            LogRecord::new(RecordKind::DetonationReport, Outcome::Ok)
                .sha256(&sha256)
                .endpoint(&endpoint)
                .task_id(task_id)
                .data(json!({
                    "reused": reused,
                    "report_sha256": body_sha,
                    "report_bytes": bytes,
                    "malscore": facts.malscore,
                    "families": facts.families,
                    "signatures": facts.signatures.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
                    "signatures_total": facts.signatures_total,
                    "attack": facts.attack,
                    "network_iocs": network_iocs,
                    "dropped": facts.dropped.len(),
                    "truncated": facts.truncated,
                    "signals": signals.iter().filter(|s| s.score > 0).map(|s| json!({"id": s.id, "score": s.score})).collect::<Vec<_>>(),
                })),
        )
        .map_err(DetonateError::Log)?;
        Ok(Detonation {
            sha256,
            task_id,
            reused,
            report_sha256: body_sha,
            facts,
            signals,
        })
    }

    fn submit(&self, sample: Sample<'_>) -> Result<u64, DetonateError> {
        let name = upload_name(sample.extension);
        let form = multipart::encode(&[Part::File {
            name: "file",
            filename: &name,
            content_type: "application/octet-stream",
            data: sample.data,
        }])
        .map_err(|e| DetonateError::Upload(e.to_string()))?;
        let left = self.deadline_left().ok_or(DetonateError::Timeout)?;
        let mut headers = self.headers();
        headers.push(Header::new("Content-Type", &form.content_type));
        let req = Request::post(
            self.config.endpoint.request_path("/tasks/create/file/"),
            headers,
            form.body,
        );
        let limits = HttpLimits {
            timeout: self.config.api_limits.timeout.min(left),
            ..self.config.api_limits
        };
        let resp = self
            .transport
            .send(&self.config.endpoint, &req, &limits)
            .map_err(|e| DetonateError::Http(Stage::Submit, e))?;
        if !resp.is_success() {
            return Err(DetonateError::Status(Stage::Submit, resp.status));
        }
        api::parse_create(&resp.body).map_err(|e| DetonateError::Api(Stage::Submit, e))
    }

    fn wait(&self, task_id: u64) -> Result<(), DetonateError> {
        let mut interval = self.config.poll_initial;
        loop {
            let resp = self.get(
                Stage::Poll,
                &format!("/tasks/status/{task_id}/"),
                self.config.api_limits,
            )?;
            match api::parse_status(&resp.body).map_err(|e| DetonateError::Api(Stage::Poll, e))? {
                TaskState::Reported => return Ok(()),
                TaskState::Failed(s) => return Err(DetonateError::TaskFailed(s)),
                TaskState::Pending(_) => {}
            }
            let left = self.deadline_left().ok_or(DetonateError::Timeout)?;
            self.clock.sleep(interval.min(left));
            interval = interval.saturating_mul(2).min(self.config.poll_max);
        }
    }

    fn fetch_report(
        &self,
        task_id: u64,
    ) -> Result<(String, usize, DetonationFacts), DetonateError> {
        let limits = HttpLimits {
            max_body_bytes: self.config.max_report_bytes,
            timeout: self.config.report_timeout,
            ..self.config.api_limits
        };
        let resp = self
            .get(
                Stage::Report,
                &format!("/tasks/get/report/{task_id}/json/"),
                limits,
            )
            .map_err(|e| match e {
                DetonateError::Http(s, HttpError::BodyTooLarge) => {
                    let _ = s;
                    DetonateError::Report(ReportError::TooLarge)
                }
                other => other,
            })?;
        let facts = report::parse_report(&resp.body, self.config.max_report_bytes)
            .map_err(DetonateError::Report)?;
        Ok((sha256_hex(&resp.body), resp.body.len(), facts))
    }
}
