// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The message schema: a closed list of verbs, JSON in frames, version 1.

use serde::{Deserialize, Serialize};

use crate::frame::MAX_FRAME;

/// Protocol version carried in every message.
pub const PROTOCOL_VERSION: u32 = 1;
/// Most alarm records in one response.
pub const MAX_ALARMS: u32 = 256;
/// Longest free text in a request (reason, detail).
pub const MAX_TEXT: usize = 1024;
/// Longest configuration text of [`Request::SetConfig`] (the service's own limit is the same).
pub const MAX_CONFIG_TEXT: usize = 64 * 1024;
/// Longest path in a request.
pub const MAX_PATH_TEXT: usize = 4096;

/// What a client asks for. Every verb is listed here; there is no generic command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Service status (any verified client).
    Status,
    /// Liveness and progress (watchdog; any verified client).
    Ping,
    /// Alarm and detection records with `seq > since` from the current log segment (any
    /// verified client).
    Alarms {
        /// Last sequence number the client has seen.
        since: u64,
        /// At most this many records (capped at [`MAX_ALARMS`]).
        max: u32,
    },
    /// Run the self-protection checks now and return the findings (administrator).
    CheckIntegrity,
    /// Allow the next service stop request within a minute (administrator; the SCM stop
    /// that follows is otherwise refused and raises an alarm).
    AuthoriseStop {
        /// Why (logged).
        reason: String,
    },
    /// Verify and install the update in this directory (administrator).
    ApplyUpdate {
        /// The update directory (`manifest.bin` + artefacts).
        dir: String,
    },
    /// Replace the service configuration (administrator CLI; Phase 9.5 WP D): validated,
    /// written, re-baselined in the integrity monitor, `config.changed` recorded and the
    /// affected components restarted.
    SetConfig {
        /// The whole configuration file (TOML).
        text: String,
    },
    /// An alarm observed by the watchdog while the service was unreachable (watchdog image
    /// only).
    ReportAlarm {
        /// Dotted kind (`service.restarted`, …).
        kind: String,
        /// Text.
        detail: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    v: u32,
    msg: T,
}

/// Definition set state in [`ServiceStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionsStatus {
    /// Active set's release counter (`None`: definitions compiled into the program).
    pub active: Option<u64>,
    /// Highest accepted release counter.
    pub counter: u64,
    /// Active set's expiry (Unix seconds).
    pub expires_at: Option<i64>,
    /// The active set has expired (no updates, or a freeze attack).
    pub stale: bool,
    /// Engine definitions fingerprint (hex).
    pub fingerprint: String,
}

/// Event log state in [`ServiceStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStatus {
    /// Sequence number of the last record.
    pub head_seq: u64,
    /// Records that could not be written since the service started.
    pub lost_records: u64,
    /// The last check found the log intact.
    pub intact: bool,
}

/// Real-time state in [`ServiceStatus`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealtimeStatus {
    /// Watched roots.
    pub roots: Vec<String>,
    /// Files scanned.
    pub scanned: u64,
    /// Suspicious or malicious files.
    pub detections: u64,
    /// Work lost or abandoned by the pipeline (never silent).
    pub lost: u64,
}

/// One supervised component of the service in [`ServiceStatus`] (Phase 9.5 WP 1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentStatus {
    /// Component name (`monitor`, `realtime`, …).
    pub name: String,
    /// `starting`, `running`, `degraded` or `disabled`.
    pub state: String,
    /// Why it is degraded or disabled.
    pub reason: Option<String>,
    /// Its progress counter.
    pub progress: u64,
    /// Restarts after a failure or panic since the service started.
    pub restarts: u64,
}

/// The driver dispatcher in [`ServiceStatus`] (Phase 9.5 WP C).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverStatus {
    /// Connected to the driver's port.
    pub connected: bool,
    /// `audit` or `enforce`.
    pub mode: String,
    /// Requests received.
    pub received: u64,
    /// Verdicts that said `Block`.
    pub blocks: u64,
    /// Fallback `Allow` answers (timeout, overload, error).
    pub fallbacks: u64,
    /// Answers from the shared verdict cache.
    pub cache_hits: u64,
    /// Connections made (reconnects included).
    pub connects: u64,
    /// Decision latency percentiles over the recent requests (milliseconds).
    pub p50_ms: u64,
    /// 95th percentile.
    pub p95_ms: u64,
    /// 99th percentile.
    pub p99_ms: u64,
}

/// The answer to [`Request::Status`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStatus {
    /// Program version.
    pub version: String,
    /// Service process id.
    pub pid: u32,
    /// Seconds since start.
    pub uptime_secs: u64,
    /// `policy` (P-VK-1 default) or `passive`.
    pub response_mode: String,
    /// Definitions.
    pub definitions: DefinitionsStatus,
    /// Event log.
    pub log: LogStatus,
    /// Alarms recorded since start.
    pub alarms: u64,
    /// The last self-protection check found nothing.
    pub integrity_ok: bool,
    /// Real-time protection (`None` when off).
    pub realtime: Option<RealtimeStatus>,
    /// The supervised components.
    #[serde(default)]
    pub components: Vec<ComponentStatus>,
    /// The driver dispatcher (`None` when it is off).
    #[serde(default)]
    pub driver: Option<Box<DriverStatus>>,
}

/// The answer to a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// [`Request::Status`].
    Status(ServiceStatus),
    /// [`Request::Ping`]: `progress` grows while the service's loops make progress.
    Pong {
        /// Progress counter.
        progress: u64,
        /// Service process id.
        pid: u32,
    },
    /// [`Request::Alarms`].
    Alarms {
        /// Records.
        records: Vec<av_tlog::Record>,
        /// Sequence number of the last record in the log (poll with `since` = this).
        head: u64,
        /// Records after `since` were in a log segment that was sealed (rotated) since, and are
        /// not in this answer: the client says so instead of skipping them silently.
        #[serde(default)]
        gap: bool,
    },
    /// [`Request::CheckIntegrity`]: one line per finding (empty: intact).
    Integrity {
        /// Findings.
        findings: Vec<String>,
    },
    /// Success with a message.
    Done {
        /// Text.
        message: String,
    },
    /// Refused or failed.
    Error {
        /// Stable code: `denied`, `bad_request`, `failed`, `unavailable`.
        code: String,
        /// Text.
        message: String,
    },
}

impl Request {
    /// Checks the bounds of free-text fields after parsing.
    ///
    /// # Errors
    /// A field that is too long or empty where text is required.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Status | Self::Ping | Self::CheckIntegrity => Ok(()),
            Self::Alarms { max, .. } if *max == 0 => Err("max must be at least 1".into()),
            Self::Alarms { .. } => Ok(()),
            Self::AuthoriseStop { reason } if reason.len() > MAX_TEXT => {
                Err("reason too long".into())
            }
            Self::AuthoriseStop { .. } => Ok(()),
            Self::ApplyUpdate { dir } if dir.is_empty() || dir.len() > MAX_PATH_TEXT => {
                Err("bad update directory".into())
            }
            Self::ApplyUpdate { .. } => Ok(()),
            Self::SetConfig { text } if text.is_empty() || text.len() > MAX_CONFIG_TEXT => {
                Err("bad configuration text".into())
            }
            Self::SetConfig { .. } => Ok(()),
            Self::ReportAlarm { kind, detail } => {
                if kind.is_empty() || kind.len() > 64 || detail.len() > MAX_TEXT {
                    Err("bad alarm report".into())
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Stable verb name for logs.
    #[must_use]
    pub fn verb(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Ping => "ping",
            Self::Alarms { .. } => "alarms",
            Self::CheckIntegrity => "check_integrity",
            Self::AuthoriseStop { .. } => "authorise_stop",
            Self::ApplyUpdate { .. } => "apply_update",
            Self::SetConfig { .. } => "set_config",
            Self::ReportAlarm { .. } => "report_alarm",
        }
    }
}

fn encode<T: Serialize>(body: T) -> Result<Vec<u8>, String> {
    let bytes = serde_json::to_vec(&Envelope {
        v: PROTOCOL_VERSION,
        msg: body,
    })
    .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FRAME {
        return Err("message too large".into());
    }
    Ok(bytes)
}

fn decode<T: for<'de> Deserialize<'de> + Serialize>(bytes: &[u8]) -> Result<T, String> {
    if bytes.len() > MAX_FRAME {
        return Err("message too large".into());
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let env: Envelope<T> = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    if env.v != PROTOCOL_VERSION {
        return Err(format!("protocol version {} not supported", env.v));
    }
    // Strictness beyond serde's `deny_unknown_fields` (which unit variants of an internally
    // tagged enum ignore): the message must re-encode to the same JSON value.
    if serde_json::to_value(&env).map_err(|e| e.to_string())? != value {
        return Err("unknown or non-canonical fields".into());
    }
    Ok(env.msg)
}

/// Encodes a request.
///
/// # Errors
/// The message is too large.
pub fn encode_request(r: &Request) -> Result<Vec<u8>, String> {
    encode(r)
}

/// Decodes and validates a request (untrusted input).
///
/// # Errors
/// Malformed JSON, unknown verbs or fields, a wrong version, out-of-bounds fields.
pub fn decode_request(bytes: &[u8]) -> Result<Request, String> {
    let r: Request = decode(bytes)?;
    r.validate()?;
    Ok(r)
}

/// Encodes a response; an oversized one becomes an error response.
#[must_use]
pub fn encode_response(r: &Response) -> Vec<u8> {
    encode(r).unwrap_or_else(|e| {
        encode(&Response::Error {
            code: "failed".into(),
            message: e,
        })
        .unwrap_or_default()
    })
}

/// Decodes a response (untrusted input on the client side).
///
/// # Errors
/// Malformed JSON, unknown kinds or fields, a wrong version.
pub fn decode_response(bytes: &[u8]) -> Result<Response, String> {
    decode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip_and_unknowns_are_rejected() {
        for r in [
            Request::Status,
            Request::Ping,
            Request::Alarms { since: 3, max: 10 },
            Request::CheckIntegrity,
            Request::AuthoriseStop {
                reason: "upgrade".into(),
            },
            Request::ApplyUpdate { dir: "/u".into() },
            Request::ReportAlarm {
                kind: "service.restarted".into(),
                detail: "x".into(),
            },
        ] {
            let b = encode_request(&r).unwrap();
            assert_eq!(decode_request(&b).unwrap(), r, "{}", r.verb());
        }
        assert_eq!(
            String::from_utf8(encode_request(&Request::Ping).unwrap()).unwrap(),
            r#"{"v":1,"msg":{"op":"ping"}}"#
        );
        assert!(decode_request(br#"{"v":1,"msg":{"op":"run","cmd":"x"}}"#).is_err());
        assert!(decode_request(br#"{"v":2,"msg":{"op":"ping"}}"#).is_err());
        assert!(decode_request(br#"{"v":1,"msg":{"op":"ping","x":1}}"#).is_err());
        assert!(decode_request(br#"{"msg":{"op":"ping"}}"#).is_err());
        assert!(decode_request(br#"{"v":1,"msg":{"op":"alarms","since":0,"max":0}}"#).is_err());
        let long = format!(
            r#"{{"v":1,"msg":{{"op":"authorise_stop","reason":"{}"}}}}"#,
            "a".repeat(2000)
        );
        assert!(decode_request(long.as_bytes()).is_err());
        assert!(decode_request(br#"{"v":1,"msg":{"op":"apply_update","dir":""}}"#).is_err());
    }

    #[test]
    fn responses_round_trip() {
        let s = Response::Status(ServiceStatus {
            version: "0.0.1".into(),
            realtime: Some(RealtimeStatus::default()),
            ..ServiceStatus::default()
        });
        for r in [
            s,
            Response::Pong {
                progress: 9,
                pid: 1,
            },
            Response::Alarms {
                records: Vec::new(),
                head: 4,
                gap: true,
            },
            Response::Integrity {
                findings: vec!["x".into()],
            },
            Response::Done {
                message: "ok".into(),
            },
            Response::Error {
                code: "denied".into(),
                message: "no".into(),
            },
        ] {
            assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
        }
        assert!(decode_response(br#"{"v":1,"msg":{"kind":"pong","progress":1}}"#).is_err());
    }
}
