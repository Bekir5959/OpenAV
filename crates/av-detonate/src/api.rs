// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Parsers for the small CAPEv2 `apiv2` answers (D-184): task creation, hash search and task
//! status. CAPE's `error` field is a boolean on some endpoints and a list on others; both are
//! accepted. Every answer is untrusted (fuzz target `cape_api_parse`).

use serde::Deserialize;

use crate::bounded::{Capped, LStr};

/// Largest API answer accepted (the report has its own cap).
pub const MAX_API_BODY: usize = 1024 * 1024;

/// Why an API answer was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// Not the expected JSON (message).
    Malformed(String),
    /// The server reported an error (its cleaned `error_value`).
    Server(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "unexpected sandbox API answer: {e}"),
            Self::Server(e) => write!(f, "sandbox API error: {e}"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Deserialize)]
struct Envelope<T> {
    #[serde(default)]
    error: Option<serde_json::Value>,
    #[serde(default)]
    error_value: LStr,
    // Missing `data` is `None` without a `Default` bound on `T`.
    data: Option<T>,
}

fn is_error(v: Option<&serde_json::Value>) -> bool {
    match v {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Array(a)) => !a.is_empty(),
        Some(serde_json::Value::Null) | None => false,
        Some(_) => true,
    }
}

fn envelope<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, ApiError> {
    if body.len() > MAX_API_BODY {
        return Err(ApiError::Malformed("answer too large".to_string()));
    }
    // serde would also accept a JSON array for a struct (fields by position): only objects.
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(ApiError::Malformed(
            "answer is not a JSON object".to_string(),
        ));
    }
    let env: Envelope<T> =
        serde_json::from_slice(body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    if is_error(env.error.as_ref()) {
        return Err(ApiError::Server(
            env.error_value.get().unwrap_or("unspecified").to_string(),
        ));
    }
    env.data
        .ok_or_else(|| ApiError::Malformed("no data".to_string()))
}

/// The task id from a `tasks/create/file/` answer.
///
/// # Errors
/// [`ApiError`] when there is not exactly one positive task id.
pub fn parse_create(body: &[u8]) -> Result<u64, ApiError> {
    #[derive(Deserialize)]
    struct Data {
        #[serde(default)]
        task_ids: Capped<u64, 8>,
    }
    let data: Data = envelope(body)?;
    match data.task_ids.items.as_slice() {
        [id] if *id > 0 && data.task_ids.total == 1 => Ok(*id),
        _ => Err(ApiError::Malformed(format!(
            "expected one task id, got {}",
            data.task_ids.total
        ))),
    }
}

/// Task state as reported by CAPE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskState {
    /// The report is ready.
    Reported,
    /// Still queued, running, processing or completed but not yet reported.
    Pending(String),
    /// Analysis, processing or reporting failed, or the task was banned.
    Failed(String),
}

/// Classifies a CAPE status string.
#[must_use]
pub fn classify(status: &str) -> TaskState {
    let s = crate::bounded::clean_text(status);
    if s == "reported" {
        TaskState::Reported
    } else if s.starts_with("failed") || s == "banned" {
        TaskState::Failed(s)
    } else {
        TaskState::Pending(s)
    }
}

/// The state from a `tasks/status/<id>/` answer.
///
/// # Errors
/// [`ApiError`] for errors or a non-string status.
pub fn parse_status(body: &[u8]) -> Result<TaskState, ApiError> {
    let status: LStr = envelope(body)?;
    status
        .get()
        .map(classify)
        .ok_or_else(|| ApiError::Malformed("status is not a string".to_string()))
}

/// The best existing task from a `tasks/search/sha256/<hash>/` answer: the newest reported task,
/// else the newest pending one; `None` when there is no usable task (failed tasks are ignored).
///
/// # Errors
/// [`ApiError`] for errors or a malformed answer.
pub fn parse_search(body: &[u8]) -> Result<Option<(u64, TaskState)>, ApiError> {
    #[derive(Deserialize)]
    struct Task {
        id: u64,
        #[serde(default)]
        status: LStr,
    }
    let tasks: Capped<Task, 256> = envelope(body)?;
    let mut best_reported: Option<u64> = None;
    let mut best_pending: Option<(u64, String)> = None;
    for t in tasks.items.into_iter().filter(|t| t.id > 0) {
        match classify(t.status.get().unwrap_or("unknown")) {
            TaskState::Reported => best_reported = best_reported.max(Some(t.id)),
            TaskState::Pending(s) => {
                if best_pending.as_ref().is_none_or(|(id, _)| t.id > *id) {
                    best_pending = Some((t.id, s));
                }
            }
            TaskState::Failed(_) => {}
        }
    }
    Ok(match (best_reported, best_pending) {
        (Some(id), _) => Some((id, TaskState::Reported)),
        (None, Some((id, s))) => Some((id, TaskState::Pending(s))),
        (None, None) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_answers() {
        assert_eq!(
            parse_create(br#"{"data":{"task_ids":[42],"message":"ok"},"errors":[]}"#),
            Ok(42)
        );
        assert!(matches!(
            parse_create(br#"{"data":{"task_ids":[1,2]}}"#),
            Err(ApiError::Malformed(_))
        ));
        assert!(matches!(
            parse_create(br#"{"data":{"task_ids":[0]}}"#),
            Err(ApiError::Malformed(_))
        ));
        assert_eq!(
            parse_create(br#"{"error":true,"error_value":"File Create API is Disabled"}"#),
            Err(ApiError::Server("File Create API is Disabled".into()))
        );
        assert!(matches!(
            parse_create(b"<html>"),
            Err(ApiError::Malformed(_))
        ));
    }

    #[test]
    fn status_answers() {
        assert_eq!(
            parse_status(br#"{"error":false,"data":"reported"}"#),
            Ok(TaskState::Reported)
        );
        assert_eq!(
            parse_status(br#"{"error":false,"data":"running"}"#),
            Ok(TaskState::Pending("running".into()))
        );
        assert_eq!(
            parse_status(br#"{"error":false,"data":"failed_analysis"}"#),
            Ok(TaskState::Failed("failed_analysis".into()))
        );
        assert_eq!(
            parse_status(br#"{"error":true,"error_value":"Task does not exist"}"#),
            Err(ApiError::Server("Task does not exist".into()))
        );
        assert!(parse_status(br#"{"error":false,"data":{"x":1}}"#).is_err());
    }

    #[test]
    fn search_answers() {
        assert_eq!(parse_search(br#"{"data":[],"error":false}"#), Ok(None));
        assert_eq!(
            parse_search(br#"{"error":[],"data":[{"id":3,"status":"reported"},{"id":9,"status":"running"},{"id":5,"status":"reported"},{"id":11,"status":"failed_analysis"}]}"#),
            Ok(Some((5, TaskState::Reported)))
        );
        assert_eq!(
            parse_search(br#"{"error":false,"data":[{"id":9,"status":"pending"},{"id":4,"status":"running"}]}"#),
            Ok(Some((9, TaskState::Pending("pending".into()))))
        );
        assert_eq!(
            parse_search(br#"{"error":true,"error_value":"Task Search API is Disabled"}"#),
            Err(ApiError::Server("Task Search API is Disabled".into()))
        );
    }
}
