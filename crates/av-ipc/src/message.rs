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
    /// A page of findings, newest first, with `id < before` (any verified client; Phase 12
    /// WP E).
    Findings {
        /// Only findings older than this one (`None`: from the newest).
        before: Option<u64>,
        /// At most this many (capped at [`crate::app::MAX_FINDINGS_PAGE`]).
        max: u32,
    },
    /// One finding with its explanation (any verified client).
    Finding {
        /// Its identifier.
        id: u64,
    },
    /// Marks a finding as looked at (agent or CLI).
    ReviewFinding {
        /// Its identifier.
        id: u64,
    },
    /// Moves a finding's file into the vault if it is still the file that was found (agent or
    /// CLI; the never-touch list applies).
    QuarantineFinding {
        /// Its identifier.
        id: u64,
    },
    /// The vault's entries (any verified client).
    Vault,
    /// Restores a vault entry to where it was (administrator CLI).
    VaultRestore {
        /// Entry identifier.
        id: String,
    },
    /// Deletes a vault entry for good (administrator CLI).
    VaultDelete {
        /// Entry identifier.
        id: String,
    },
    /// Trusts a finding's SHA-256: later detections of the same content get no response
    /// (administrator CLI).
    TrustFinding {
        /// Its identifier.
        id: u64,
    },
    /// Hourly counters of the last days, past scans and the number of unreviewed findings (any
    /// verified client).
    Activity,
    /// Starts an on-demand scan as the requesting user (agent or CLI).
    ScanStart {
        /// What to scan.
        kind: crate::app::ScanKind,
        /// The folder for [`crate::app::ScanKind::Folder`] (absolute).
        path: Option<String>,
    },
    /// The current or last scan job (any verified client).
    ScanStatus,
    /// Pauses, resumes or stops the running scan (agent or CLI).
    ScanControl {
        /// What to do.
        action: crate::app::ScanAction,
    },
    /// The configuration switches (any verified client).
    Settings,
    /// Changes one switch of the configuration (administrator CLI; recorded like
    /// [`Request::SetConfig`]).
    SetSwitch {
        /// Which.
        switch: crate::app::Switch,
        /// On or off.
        on: bool,
    },
    /// Network exposure, the script scanning provider and Secure Boot (any verified client;
    /// Phase 12 WP F, D-313).
    Posture,
    /// Verifies the event log now (agent or CLI; D-314).
    VerifyLog,
    /// Checks the system disk's boot records against the service's baseline (agent or CLI;
    /// D-315).
    BootStatus,
    /// Takes a new boot-record baseline of the system disk (administrator CLI; D-315).
    BootBaseline,
    /// The shadow copies of this machine (any verified client; D-316).
    ShadowCopies,
    /// Queues a memory scan of one process for the service's memory scanner (agent or CLI;
    /// D-319); the result is an event log record.
    ScanMemory {
        /// Process id.
        pid: u32,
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
    /// [`Request::Findings`].
    Findings {
        /// Newest first.
        items: Vec<crate::app::FindingSummary>,
        /// Older findings exist.
        more: bool,
    },
    /// [`Request::Finding`].
    Finding(Box<crate::app::FindingRecord>),
    /// [`Request::Vault`].
    Vault {
        /// Newest first.
        items: Vec<crate::app::VaultItem>,
    },
    /// [`Request::Activity`].
    Activity {
        /// Hourly counters, oldest first.
        hours: Vec<crate::app::HourCounts>,
        /// Past scans, newest first.
        scans: Vec<crate::app::ScanSummary>,
        /// Findings nobody has looked at.
        unreviewed: u64,
    },
    /// [`Request::ScanStatus`] (and the answer to [`Request::ScanStart`] /
    /// [`Request::ScanControl`]).
    Scan {
        /// The current or last job (`None`: no scan since the service started).
        state: Option<Box<crate::app::ScanState>>,
    },
    /// [`Request::Settings`].
    Settings(crate::app::Switches),
    /// [`Request::Posture`].
    Posture {
        /// The checks.
        checks: Vec<crate::checks::Check>,
    },
    /// [`Request::VerifyLog`].
    LogCheck(crate::checks::LogCheck),
    /// [`Request::BootStatus`] (and the answer to [`Request::BootBaseline`]).
    Boot(Box<crate::checks::BootReport>),
    /// [`Request::ShadowCopies`].
    ShadowCopies {
        /// Newest first.
        items: Vec<crate::checks::ShadowCopy>,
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
            Self::Findings { max, .. } if *max == 0 => Err("max must be at least 1".into()),
            Self::Findings { .. }
            | Self::Finding { .. }
            | Self::ReviewFinding { .. }
            | Self::QuarantineFinding { .. }
            | Self::TrustFinding { .. }
            | Self::Vault
            | Self::Activity
            | Self::ScanStatus
            | Self::ScanControl { .. }
            | Self::Settings
            | Self::SetSwitch { .. }
            | Self::Posture
            | Self::VerifyLog
            | Self::BootStatus
            | Self::BootBaseline
            | Self::ShadowCopies => Ok(()),
            Self::ScanMemory { pid } if *pid == 0 => Err("bad process id".into()),
            Self::ScanMemory { .. } => Ok(()),
            Self::VaultRestore { id } | Self::VaultDelete { id } => {
                if id.is_empty()
                    || id.len() > 64
                    || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    Err("bad vault entry id".into())
                } else {
                    Ok(())
                }
            }
            Self::ScanStart { kind, path } => match (kind, path) {
                (crate::app::ScanKind::Folder, Some(p))
                    if !p.is_empty() && p.len() <= MAX_PATH_TEXT =>
                {
                    Ok(())
                }
                (crate::app::ScanKind::Folder, _) => Err("a folder scan needs a path".into()),
                (_, None) => Ok(()),
                (_, Some(_)) => Err("only a folder scan takes a path".into()),
            },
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
            Self::Findings { .. } => "findings",
            Self::Finding { .. } => "finding",
            Self::ReviewFinding { .. } => "review_finding",
            Self::QuarantineFinding { .. } => "quarantine_finding",
            Self::Vault => "vault",
            Self::VaultRestore { .. } => "vault_restore",
            Self::VaultDelete { .. } => "vault_delete",
            Self::TrustFinding { .. } => "trust_finding",
            Self::Activity => "activity",
            Self::ScanStart { .. } => "scan_start",
            Self::ScanStatus => "scan_status",
            Self::ScanControl { .. } => "scan_control",
            Self::Settings => "settings",
            Self::SetSwitch { .. } => "set_switch",
            Self::Posture => "posture",
            Self::VerifyLog => "verify_log",
            Self::BootStatus => "boot_status",
            Self::BootBaseline => "boot_baseline",
            Self::ShadowCopies => "shadow_copies",
            Self::ScanMemory { .. } => "scan_memory",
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
    let r: Response = decode(bytes)?;
    r.check()?;
    Ok(r)
}

impl Response {
    /// Checks the bounds of the app's data (Phase 12 WP E); a client never trusts the sizes a
    /// server sends.
    ///
    /// # Errors
    /// The first violated bound.
    pub fn check(&self) -> Result<(), String> {
        use crate::app::{self, Bounded};
        match self {
            Self::Findings { items, .. } => {
                if items.len() > usize::try_from(app::MAX_FINDINGS_PAGE).unwrap_or(usize::MAX) {
                    return Err("too many findings".into());
                }
                items.iter().try_for_each(Bounded::check)
            }
            Self::Finding(f) => f.check(),
            Self::Vault { items } => {
                if items.len() > app::MAX_VAULT_ITEMS {
                    return Err("too many vault entries".into());
                }
                items.iter().try_for_each(Bounded::check)
            }
            Self::Activity { hours, scans, .. } => {
                if hours.len() > app::MAX_HOURS || scans.len() > app::MAX_SCANS {
                    return Err("too much activity".into());
                }
                scans.iter().try_for_each(Bounded::check)
            }
            Self::Scan { state } => state.as_ref().map_or(Ok(()), |s| s.check()),
            Self::Posture { checks } => {
                if checks.len() > crate::checks::MAX_CHECKS {
                    return Err("too many posture checks".into());
                }
                checks.iter().try_for_each(Bounded::check)
            }
            Self::LogCheck(l) => l.check(),
            Self::Boot(b) => b.check(),
            Self::ShadowCopies { items } => {
                if items.len() > crate::checks::MAX_SHADOW_COPIES {
                    return Err("too many shadow copies".into());
                }
                items.iter().try_for_each(Bounded::check)
            }
            Self::Settings(_)
            | Self::Status(_)
            | Self::Pong { .. }
            | Self::Alarms { .. }
            | Self::Integrity { .. }
            | Self::Done { .. }
            | Self::Error { .. } => Ok(()),
        }
    }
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
            Request::Findings {
                before: Some(9),
                max: 50,
            },
            Request::Findings {
                before: None,
                max: 1,
            },
            Request::Finding { id: 3 },
            Request::ReviewFinding { id: 3 },
            Request::QuarantineFinding { id: 3 },
            Request::Vault,
            Request::VaultRestore {
                id: "0a1b-2c".into(),
            },
            Request::VaultDelete { id: "0a1b".into() },
            Request::TrustFinding { id: 3 },
            Request::Activity,
            Request::ScanStart {
                kind: crate::app::ScanKind::Quick,
                path: None,
            },
            Request::ScanStart {
                kind: crate::app::ScanKind::Folder,
                path: Some("C:\\Users\\u\\Downloads".into()),
            },
            Request::ScanStatus,
            Request::ScanControl {
                action: crate::app::ScanAction::Pause,
            },
            Request::Settings,
            Request::SetSwitch {
                switch: crate::app::Switch::Rollback,
                on: true,
            },
            Request::Posture,
            Request::VerifyLog,
            Request::BootStatus,
            Request::BootBaseline,
            Request::ShadowCopies,
            Request::ScanMemory { pid: 4242 },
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
        // Phase 12 WP E bounds.
        assert!(
            decode_request(br#"{"v":1,"msg":{"op":"findings","before":null,"max":0}}"#).is_err()
        );
        assert!(
            decode_request(br#"{"v":1,"msg":{"op":"findings","max":5}}"#).is_err(),
            "before must be present (canonical)"
        );
        assert!(decode_request(br#"{"v":1,"msg":{"op":"vault_restore","id":"../x"}}"#).is_err());
        assert!(decode_request(br#"{"v":1,"msg":{"op":"vault_delete","id":""}}"#).is_err());
        assert!(
            decode_request(br#"{"v":1,"msg":{"op":"scan_start","kind":"folder","path":null}}"#)
                .is_err()
        );
        assert!(
            decode_request(br#"{"v":1,"msg":{"op":"scan_start","kind":"quick","path":"C:\\"}}"#)
                .is_err()
        );
        assert!(
            decode_request(br#"{"v":1,"msg":{"op":"scan_control","action":"format"}}"#).is_err()
        );
    }

    fn summary() -> crate::app::FindingSummary {
        crate::app::FindingSummary {
            id: 7,
            at: 1_796_000_000,
            found_by: crate::app::FoundBy::Realtime,
            path: "C:\\Users\\u\\Downloads\\eicar.com".into(),
            verdict: av_core::Verdict::Malicious,
            score: 100,
            complete: true,
            reviewed: false,
            trusted: false,
            in_vault: false,
            signals: vec!["EICAR_TEST_FILE".into()],
        }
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
            Response::Findings {
                items: vec![summary()],
                more: true,
            },
            Response::Finding(Box::new(crate::app::FindingRecord {
                summary: summary(),
                sha256: "ab".repeat(32),
                size: Some(68),
                zone: Some(3),
                reasons: Vec::new(),
                explanation: None,
                response_planned: "alert".into(),
                response_taken: "alert".into(),
                softened: None,
                vault_id: None,
                full_path: None,
            })),
            Response::Vault {
                items: vec![crate::app::VaultItem {
                    id: "0a1b".into(),
                    original_path: "C:\\x\\eicar.com".into(),
                    verdict: "malicious".into(),
                    quarantined_at: "2026-12-01T14:31:00Z".into(),
                    size: 68,
                    moved_by: crate::app::MovedBy::User,
                }],
            },
            Response::Activity {
                hours: vec![crate::app::HourCounts::default()],
                scans: Vec::new(),
                unreviewed: 1,
            },
            Response::Scan { state: None },
            Response::Settings(crate::app::Switches::default()),
            Response::Posture {
                checks: vec![crate::checks::Check {
                    id: "smb1_server".into(),
                    group: crate::checks::CheckGroup::Network,
                    title: "SMBv1 server".into(),
                    state: crate::checks::CheckState::Attention,
                    warning: true,
                    detail: "SMB1 = 1".into(),
                }],
            },
            Response::LogCheck(crate::checks::LogCheck {
                intact: true,
                last_record: 42,
                problem: None,
            }),
            Response::Boot(Box::new(crate::checks::BootReport {
                disk: 0,
                state: crate::checks::BootState::Warning,
                baseline_taken: Some(1_700_000_000),
                findings: vec![crate::checks::BootFinding {
                    severity: "warning".into(),
                    code: "GPT-ENTRY-CHANGED".into(),
                    message: "partition 3 changed".into(),
                }],
                detail: None,
            })),
            Response::ShadowCopies {
                items: vec![crate::checks::ShadowCopy {
                    id: "{1}".into(),
                    volume: "\\\\?\\Volume{2}\\".into(),
                    created: Some(1_700_000_000),
                    client_accessible: true,
                    device: "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3".into(),
                }],
            },
        ] {
            assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
        }
        // A server's oversized fields are refused by the client.
        let mut big = summary();
        big.path = "x".repeat(crate::app::MAX_PATH + 1);
        let r = Response::Findings {
            items: vec![big],
            more: false,
        };
        assert!(decode_response(&encode_response(&r)).is_err());
        assert!(decode_response(br#"{"v":1,"msg":{"kind":"pong","progress":1}}"#).is_err());
    }
}
