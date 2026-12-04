// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli service …` and `av-cli tlog verify`: the command-line clients of the service
//! (Phase 9 WP J, D-178).
//!
//! * `service status | alarms | check | authorise-stop | update-apply` send one request over the
//!   ACL'd IPC (`av-ipc`, D-168). Before anything is sent the client verifies that the process
//!   serving the endpoint runs the expected service program (`av-service` next to `av-cli`, or
//!   `--server`): a squatted pipe never receives a request. The service decides who may do what
//!   (administrative verbs need an administrator *and* this program's image).
//! * `tlog verify` checks an event log directory offline with the installation key: the current
//!   segment against its anchor, every rotated segment on its own, and lists the segments the
//!   service sealed after tampering.
//!
//! Everything the service or a log file says is untrusted text: human output escapes control and
//! bidi characters ([`crate::display_safe`]); JSON Lines output is serde's (escaped) encoding.
//! The rendering is pure ([`render`]) and covered by the `ipc_client_render` fuzz target.

use std::path::{Path, PathBuf};

use av_ipc::message::ServiceStatus;
use av_ipc::{Endpoint, Request, Response};
use av_tlog::{LogKey, Record, Severity};
use serde_json::json;

use crate::display_safe;

/// Exit code: success, nothing to report.
pub const EXIT_OK: u8 = 0;
/// Exit code: the service or the log reports a problem (findings, tampering, not intact).
pub const EXIT_FINDINGS: u8 = 1;
/// Exit code: the request failed or was refused, or the log could not be checked.
pub const EXIT_ERROR: u8 = 3;

/// Most records one `service alarms` call asks for.
pub const MAX_ALARMS: u32 = av_ipc::message::MAX_ALARMS;
/// Most files examined in a log directory.
const MAX_LOG_FILES: usize = 4096;

/// What a `service` subcommand asks the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `service status`.
    Status,
    /// `service alarms [--since N] [--max N]`.
    Alarms {
        /// Records with a larger sequence number.
        since: u64,
        /// At most this many (1..=256).
        max: u32,
    },
    /// `service check`.
    Check,
    /// `service authorise-stop --reason TEXT`.
    AuthoriseStop {
        /// Why (logged by the service).
        reason: String,
    },
    /// `service update-apply DIR`.
    UpdateApply {
        /// The update directory.
        dir: PathBuf,
    },
    /// `service set-config FILE`: replace the service configuration (Phase 9.5 WP D).
    SetConfig {
        /// The new configuration file (TOML).
        file: PathBuf,
    },
    /// `service vault-restore ID`: restore a vault entry (Phase 12 WP E; the desktop app runs
    /// it elevated).
    VaultRestore {
        /// Entry identifier.
        id: String,
    },
    /// `service vault-delete ID`: delete a vault entry for good.
    VaultDelete {
        /// Entry identifier.
        id: String,
    },
    /// `service trust FINDING`: trust a finding's SHA-256.
    Trust {
        /// Finding identifier.
        id: u64,
    },
    /// `service set-switch NAME on|off`: change one configuration switch.
    SetSwitch {
        /// Which.
        switch: av_ipc::app::Switch,
        /// On or off.
        on: bool,
    },
    /// `service boot-baseline`: the service takes a new baseline of the system disk's boot
    /// records (Phase 12 WP F, D-315; the desktop app runs it elevated).
    BootBaseline,
}

impl Action {
    /// Stable name used in JSON output.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Alarms { .. } => "alarms",
            Self::Check => "check",
            Self::AuthoriseStop { .. } => "authorise_stop",
            Self::UpdateApply { .. } => "update_apply",
            Self::SetConfig { .. } => "set_config",
            Self::VaultRestore { .. } => "vault_restore",
            Self::VaultDelete { .. } => "vault_delete",
            Self::Trust { .. } => "trust",
            Self::SetSwitch { .. } => "set_switch",
            Self::BootBaseline => "boot_baseline",
        }
    }

    /// The request to send. The update directory is made absolute (the service has another
    /// working directory) and must exist; the service re-opens it without following links.
    ///
    /// # Errors
    /// A missing or non-UTF-8 update directory, or a field out of bounds.
    pub fn request(&self) -> Result<Request, String> {
        let r = match self {
            Self::Status => Request::Status,
            Self::Alarms { since, max } => Request::Alarms {
                since: *since,
                max: (*max).clamp(1, MAX_ALARMS),
            },
            Self::Check => Request::CheckIntegrity,
            Self::AuthoriseStop { reason } => Request::AuthoriseStop {
                reason: reason.clone(),
            },
            Self::UpdateApply { dir } => {
                let abs = std::fs::canonicalize(dir)
                    .map_err(|e| format!("update directory {}: {e}", dir.display()))?;
                if !abs.is_dir() {
                    return Err(format!("{} is not a directory", abs.display()));
                }
                let text = abs
                    .to_str()
                    .ok_or_else(|| format!("{} is not valid Unicode", abs.display()))?;
                Request::ApplyUpdate {
                    dir: strip_verbatim(text).to_string(),
                }
            }
            Self::SetConfig { file } => Request::SetConfig {
                text: config_text(file, &mut std::io::stdin().lock())?,
            },
            Self::VaultRestore { id } => Request::VaultRestore { id: id.clone() },
            Self::VaultDelete { id } => Request::VaultDelete { id: id.clone() },
            Self::Trust { id } => Request::TrustFinding { id: *id },
            Self::SetSwitch { switch, on } => Request::SetSwitch {
                switch: *switch,
                on: *on,
            },
            Self::BootBaseline => Request::BootBaseline,
        };
        r.validate()?;
        Ok(r)
    }
}

/// `\\?\C:\x` → `C:\x` (canonicalize on Windows returns verbatim paths; the service accepts
/// both, the plain form reads better in its log).
fn strip_verbatim(p: &str) -> &str {
    match p.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest,
        _ => p,
    }
}

/// Where the service listens and which program must be serving there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTarget {
    /// The endpoint.
    pub endpoint: Endpoint,
    /// The expected server image.
    pub server: PathBuf,
}

impl ServiceTarget {
    /// The endpoint: `endpoint` if given, else the production endpoint (Windows: the fixed pipe
    /// name; elsewhere the socket in `data_dir/run`, so `--data-dir` is needed there). The
    /// server: `server` if given, else `av-service` next to this program.
    ///
    /// # Errors
    /// No endpoint can be derived, or this program's directory is unknown.
    pub fn resolve(
        data_dir: Option<&Path>,
        endpoint: Option<&str>,
        server: Option<&Path>,
    ) -> Result<Self, String> {
        let endpoint = match (endpoint, data_dir) {
            (Some(e), _) if !e.is_empty() => Endpoint(e.to_string()),
            (_, Some(d)) => Endpoint::default_for(d),
            (_, None) if cfg!(windows) => Endpoint::default_for(Path::new("")),
            (_, None) => {
                return Err(
                    "no endpoint: pass --data-dir (the service's data directory) or --endpoint"
                        .into(),
                );
            }
        };
        let server = match server {
            Some(s) => s.to_path_buf(),
            None => {
                let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
                let dir = exe.parent().ok_or("own directory unknown")?;
                dir.join(format!("av-service{}", std::env::consts::EXE_SUFFIX))
            }
        };
        Ok(Self { endpoint, server })
    }

    /// Sends one request after verifying the server.
    ///
    /// # Errors
    /// Connection, server verification, transport or protocol errors (as text).
    pub fn call(&self, request: &Request) -> Result<Response, String> {
        // Applying an update starts a worker on the new set first (the service's validation),
        // and that worker compiles the whole rule set, about 9,600 rules with the imported ones
        // (D-284): seconds in release builds, longer in debug test builds. The service's own
        // worker start limit is 120 s; the answer is awaited a little longer than that.
        let timeout = match request {
            Request::ApplyUpdate { .. } => UPDATE_TIMEOUT,
            _ => av_ipc::IO_TIMEOUT,
        };
        av_ipc::call_with_timeout(&self.endpoint, Some(&self.server), request, timeout)
            .map_err(|e| e.to_string())
    }
}

/// How long `update-apply` waits for the service's answer (see [`ServiceTarget::call`]).
pub const UPDATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(150);

/// Whether a service status shows the ransomware guard running (any state but disabled).
#[must_use]
pub fn guard_running_in(status: &ServiceStatus) -> bool {
    status
        .components
        .iter()
        .any(|c| c.name == "guard" && c.state != "disabled")
}

/// Whether the service at `target` runs the ransomware guard (Phase 9.5 WP A): `guard run`
/// refuses then, so that two guards never answer the same processes. A service that does not
/// answer within two seconds (or is not there) counts as not running it.
#[must_use]
pub fn service_runs_guard(target: &ServiceTarget) -> bool {
    matches!(
        av_ipc::call_with_timeout(
            &target.endpoint,
            Some(&target.server),
            &Request::Status,
            std::time::Duration::from_secs(2),
        ),
        Ok(Response::Status(s)) if guard_running_in(&s)
    )
}

/// Output of a command: lines for stdout, lines for stderr, the exit code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    /// Lines for standard output.
    pub out: Vec<String>,
    /// Lines for standard error.
    pub err: Vec<String>,
    /// Exit code.
    pub exit: u8,
}

impl Rendered {
    fn error(json: bool, action: &str, code: &str, message: &str) -> Self {
        let mut r = Self {
            exit: EXIT_ERROR,
            ..Self::default()
        };
        if json {
            r.out.push(
                json!({"type": "service_error", "action": action, "code": code, "message": message})
                    .to_string(),
            );
        }
        r.err.push(format!(
            "error: {action}: {} ({})",
            display_safe(message),
            display_safe(code)
        ));
        r
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Human lines of a status.
#[must_use]
pub fn status_lines(s: &ServiceStatus) -> Vec<String> {
    let d = &s.definitions;
    let defs = match (d.active, d.expires_at) {
        (Some(c), Some(e)) => format!("set {c} (expires {})", av_tlog::rfc3339_utc(e)),
        (Some(c), None) => format!("set {c}"),
        (None, _) => "compiled-in".to_string(),
    };
    let mut lines = vec![
        format!(
            "service: running, pid {}, version {}, up {} s",
            s.pid,
            display_safe(&s.version),
            s.uptime_secs
        ),
        format!("response mode: {}", display_safe(&s.response_mode)),
        format!(
            "definitions: {defs}, highest counter {}, stale {}, fingerprint {}",
            d.counter,
            yes_no(d.stale),
            display_safe(&d.fingerprint)
        ),
        format!(
            "event log: head {}, lost records {}, intact {}",
            s.log.head_seq,
            s.log.lost_records,
            yes_no(s.log.intact)
        ),
        format!(
            "alarms since start: {}, last integrity check: {}",
            s.alarms,
            if s.integrity_ok { "ok" } else { "FINDINGS" }
        ),
    ];
    lines.push(match &s.realtime {
        None => "real-time: off".to_string(),
        Some(r) => format!(
            "real-time: {} root(s), scanned {}, detections {}, lost {}",
            r.roots.len(),
            r.scanned,
            r.detections,
            r.lost
        ),
    });
    if let Some(d) = &s.driver {
        lines.push(format!(
            "driver: {}, {}, received {}, blocks {}, fallbacks {}, cache hits {}, connects {}, \
             latency p50/p95/p99 {}/{}/{} ms",
            if d.connected {
                "connected"
            } else {
                "not connected"
            },
            display_safe(&d.mode),
            d.received,
            d.blocks,
            d.fallbacks,
            d.cache_hits,
            d.connects,
            d.p50_ms,
            d.p95_ms,
            d.p99_ms
        ));
    }
    for c in &s.components {
        lines.push(format!(
            "component {}: {}{}, progress {}, restarts {}",
            display_safe(&c.name),
            display_safe(&c.state),
            c.reason
                .as_ref()
                .map(|r| format!(" ({})", display_safe(r)))
                .unwrap_or_default(),
            c.progress,
            c.restarts
        ));
    }
    lines
}

/// One human line of a log record (every text escaped).
#[must_use]
pub fn record_line(r: &Record) -> String {
    let severity = match r.severity {
        Severity::Info => "info",
        Severity::Warning => "WARNING",
        Severity::Alarm => "ALARM",
    };
    let mut line = format!(
        "#{} {} {severity} {} [{}] {}",
        r.seq,
        display_safe(&r.ts),
        display_safe(&r.kind),
        display_safe(&r.source),
        display_safe(&r.detail)
    );
    for (k, v) in &r.fields {
        line.push_str(&format!(" {}={}", display_safe(k), display_safe(v)));
    }
    if r.lost > 0 {
        line.push_str(&format!(" (lost before: {})", r.lost));
    }
    line
}

/// Renders the service's response to `action` (`json`: JSON Lines, else human text).
#[must_use]
pub fn render(action: &Action, response: &Response, json: bool) -> Rendered {
    let name = action.name();
    let mut r = Rendered::default();
    match (action, response) {
        (_, Response::Error { code, message }) => {
            return Rendered::error(json, name, code, message);
        }
        (Action::Status, Response::Status(s)) => {
            if !s.integrity_ok || !s.log.intact {
                r.exit = EXIT_FINDINGS;
            }
            if json {
                r.out
                    .push(json!({"type": "service_status", "status": s}).to_string());
            } else {
                r.out = status_lines(s);
            }
        }
        (Action::Alarms { since, .. }, Response::Alarms { records, head, gap }) => {
            let next = records.iter().map(|x| x.seq).max().unwrap_or(*since);
            if *gap {
                r.out.push(if json {
                    json!({"type": "service_alarms_gap", "since": since}).to_string()
                } else {
                    format!(
                        "records after {since} were in a sealed (rotated) log segment and are not \
                         listed; check it with `av-cli tlog verify`"
                    )
                });
            }
            for rec in records {
                r.out.push(if json {
                    json!({"type": "service_alarm", "record": rec}).to_string()
                } else {
                    record_line(rec)
                });
            }
            r.out.push(if json {
                json!({"type": "service_alarms_summary", "count": records.len(), "head": head, "next_since": next})
                    .to_string()
            } else {
                format!(
                    "{} record(s); log head {head}; next: --since {next}",
                    records.len()
                )
            });
        }
        (Action::Check, Response::Integrity { findings }) => {
            if !findings.is_empty() {
                r.exit = EXIT_FINDINGS;
            }
            if json {
                r.out.push(
                    json!({"type": "service_integrity", "intact": findings.is_empty(), "findings": findings})
                        .to_string(),
                );
            } else if findings.is_empty() {
                r.out.push("integrity: intact".to_string());
            } else {
                r.out
                    .push(format!("integrity: {} finding(s)", findings.len()));
                r.out
                    .extend(findings.iter().map(|f| format!("  {}", display_safe(f))));
            }
        }
        (
            Action::AuthoriseStop { .. }
            | Action::UpdateApply { .. }
            | Action::SetConfig { .. }
            | Action::VaultRestore { .. }
            | Action::VaultDelete { .. }
            | Action::Trust { .. },
            Response::Done { message },
        ) => {
            r.out.push(if json {
                json!({"type": "service_done", "action": name, "message": message}).to_string()
            } else {
                display_safe(message)
            });
        }
        (Action::SetSwitch { .. }, Response::Settings(sw)) => {
            r.out.push(if json {
                json!({"type": "service_settings", "switches": sw}).to_string()
            } else {
                format!(
                    "respond={} realtime={} devices={} guard={} terminate={} block_network={} memory_scan={} driver={} driver_enforce={} network={}",
                    sw.respond,
                    sw.realtime,
                    sw.devices,
                    sw.guard,
                    sw.terminate,
                    sw.block_network,
                    sw.memory_scan,
                    sw.driver,
                    sw.driver_enforce,
                    sw.network
                )
            });
        }
        (Action::BootBaseline, Response::Boot(b)) => {
            r.out.push(if json {
                json!({"type": "service_boot", "boot": b}).to_string()
            } else {
                format!(
                    "boot records of disk {}: baseline taken, state {:?}, {} finding(s)",
                    b.disk,
                    b.state,
                    b.findings.len()
                )
            });
            for f in &b.findings {
                if !json {
                    r.out.push(display_safe(&format!(
                        "  {} {}: {}",
                        f.severity, f.code, f.message
                    )));
                }
            }
        }
        (_, other) => {
            let got = match other {
                Response::Status(_) => "status",
                Response::Pong { .. } => "pong",
                Response::Alarms { .. } => "alarms",
                Response::Integrity { .. } => "integrity",
                Response::Done { .. } => "done",
                Response::Error { .. } => "error",
                Response::Findings { .. } => "findings",
                Response::Finding(_) => "finding",
                Response::Vault { .. } => "vault",
                Response::Activity { .. } => "activity",
                Response::Scan { .. } => "scan",
                Response::Settings(_) => "settings",
                Response::Posture { .. } => "posture",
                Response::LogCheck(_) => "log_check",
                Response::Boot(_) => "boot",
                Response::ShadowCopies { .. } => "shadow_copies",
            };
            return Rendered::error(
                json,
                name,
                "protocol",
                &format!("unexpected {got} response"),
            );
        }
    }
    r
}

/// Runs one `service` subcommand: request, call, render.
#[must_use]
pub fn run(target: &ServiceTarget, action: &Action, json: bool) -> Rendered {
    let request = match action.request() {
        Ok(r) => r,
        Err(e) => return Rendered::error(json, action.name(), "usage", &e),
    };
    match target.call(&request) {
        Ok(response) => render(action, &response, json),
        Err(e) => Rendered::error(json, action.name(), "unavailable", &e),
    }
}

/// What `tlog verify` found for one segment file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SegmentReport {
    /// File name.
    pub file: String,
    /// `current`, `rotated` or `sealed` (sealed by the service after tampering was found).
    pub role: &'static str,
    /// Whether it verified (for the current segment: also against the anchor).
    pub intact: bool,
    /// Records.
    pub records: u64,
    /// First and last sequence number.
    pub first_seq: u64,
    /// Last sequence number.
    pub last_seq: u64,
    /// What failed (line number and reason).
    pub problem: Option<String>,
}

/// `tlog verify`: verifies the log in `dir` with the key in `key_file` (attempted up to three
/// times for the current segment, so a record the running service appends between reading the
/// log and its anchor does not look like tampering; real tampering persists).
///
/// # Errors
/// The key or the directory cannot be read.
pub fn verify_log(dir: &Path, key_file: &Path) -> Result<Vec<SegmentReport>, String> {
    let key = LogKey::load(key_file).map_err(|e| format!("key {}: {e}", key_file.display()))?;
    let log_dir = av_fs::open_dir_no_follow(dir)
        .map_err(|e| format!("log directory {}: {e}", dir.display()))?;
    let mut names: Vec<String> = log_dir
        .child_names()
        .map_err(|e| format!("log directory {}: {e}", dir.display()))?
        .into_iter()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".jsonl") && n != av_tlog::LOG_FILE)
        .collect();
    if names.len() > MAX_LOG_FILES {
        return Err(format!("more than {MAX_LOG_FILES} log files"));
    }
    names.sort();
    let mut out = Vec::new();
    let mut current = None;
    for attempt in 0..3 {
        current = Some(av_tlog::verify_log_dir(dir, &key));
        if matches!(current, Some(Ok(_))) {
            break;
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    let file = av_tlog::LOG_FILE.to_string();
    out.push(match current {
        Some(Ok(Some((v, _)))) => SegmentReport {
            file,
            role: "current",
            intact: true,
            records: v.count,
            first_seq: v.first_seq,
            last_seq: v.last_seq,
            problem: None,
        },
        Some(Ok(None)) => {
            return Err(format!("no event log in {}", dir.display()));
        }
        Some(Err(t)) => failed(file, "current", &t),
        None => return Err("not verified".into()),
    });
    for name in names {
        let role = if name.ends_with(".damaged.jsonl") {
            "sealed"
        } else {
            "rotated"
        };
        let bytes = read_bounded(&dir.join(&name))?;
        out.push(match av_tlog::verify_from(&bytes, &key, false) {
            Ok(v) => SegmentReport {
                file: name,
                role,
                intact: true,
                records: v.count,
                first_seq: v.first_seq,
                last_seq: v.last_seq,
                problem: None,
            },
            Err(t) => failed(name, role, &t),
        });
    }
    Ok(out)
}

fn failed(file: String, role: &'static str, t: &av_tlog::Tamper) -> SegmentReport {
    SegmentReport {
        file,
        role,
        intact: false,
        records: 0,
        first_seq: 0,
        last_seq: 0,
        problem: Some(t.to_string()),
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let limit = av_tlog::MAX_LOG_LEN.saturating_add(av_tlog::MAX_LINE_LEN as u64);
    let f =
        av_fs::open_file_no_follow(path, false).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.file()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(buf)
}

/// Renders a `tlog verify` result: exit 0 when the current and every rotated segment verify,
/// 1 otherwise. Segments the service sealed after tampering are listed (that tampering was
/// already alarmed) without changing the exit code.
#[must_use]
pub fn render_verification(segments: &[SegmentReport], json: bool) -> Rendered {
    let tampered = segments.iter().any(|s| s.role != "sealed" && !s.intact);
    let sealed = segments.iter().filter(|s| s.role == "sealed").count();
    let mut r = Rendered {
        exit: if tampered { EXIT_FINDINGS } else { EXIT_OK },
        ..Rendered::default()
    };
    for s in segments {
        r.out.push(if json {
            json!({"type": "tlog_segment", "segment": s}).to_string()
        } else {
            let state = match (&s.problem, s.intact) {
                (_, true) => format!(
                    "intact ({} records, seq {}..{})",
                    s.records, s.first_seq, s.last_seq
                ),
                (Some(p), false) => format!("NOT INTACT: {}", display_safe(p)),
                (None, false) => "NOT INTACT".to_string(),
            };
            let note = if s.role == "sealed" {
                " (sealed by the service after tampering)"
            } else {
                ""
            };
            format!(
                "{} segment {}: {state}{note}",
                s.role,
                display_safe(&s.file)
            )
        });
    }
    r.out.push(if json {
        json!({"type": "tlog_summary", "intact": !tampered, "segments": segments.len(), "sealed_segments": sealed})
            .to_string()
    } else {
        format!(
            "result: {} ({} segment(s), {sealed} sealed after earlier tampering)",
            if tampered { "TAMPERED" } else { "intact" },
            segments.len()
        )
    });
    r
}

/// The configuration text of `set-config FILE`; `-` reads standard input (the tray's settings
/// window passes the text this way, so no file a user could swap sits between it and the CLI,
/// Phase 12 D-303). At most [`av_ipc::message::MAX_CONFIG_TEXT`] bytes of UTF-8.
fn config_text(file: &Path, stdin: &mut dyn std::io::Read) -> Result<String, String> {
    use std::io::Read;
    let max = av_ipc::message::MAX_CONFIG_TEXT;
    let bytes = if file == Path::new("-") {
        let mut bytes = Vec::new();
        stdin
            .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| format!("standard input: {e}"))?;
        if bytes.len() > max {
            return Err(format!("standard input is larger than {max} bytes"));
        }
        bytes
    } else {
        crate::ransom::read_bounded(file, max)?
    };
    String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: u64, severity: &str, detail: &str) -> Record {
        serde_json::from_value(json!({
            "seq": seq, "ts": "2026-11-30T00:00:00Z", "severity": severity, "kind": "tamper.config",
            "source": "monitor", "detail": detail, "fields": {"item": "configuration"},
            "lost": 0, "prev": "0".repeat(64), "mac": "0".repeat(64)
        }))
        .unwrap()
    }

    fn no_control(lines: &[String]) {
        for l in lines {
            assert!(!l.chars().any(char::is_control), "{l:?}");
        }
    }

    /// Phase 9.5 WP A: `guard run` refuses while the service's guard is not disabled.
    #[test]
    fn a_running_service_guard_is_recognised() {
        let mut s = ServiceStatus::default();
        assert!(!guard_running_in(&s));
        s.components.push(av_ipc::message::ComponentStatus {
            name: "guard".into(),
            state: "disabled".into(),
            ..Default::default()
        });
        assert!(!guard_running_in(&s));
        for state in ["starting", "running", "degraded"] {
            s.components[0].state = state.into();
            assert!(guard_running_in(&s), "{state}");
        }
    }

    /// Phase 9.5 WP 1: the components are listed, their texts escaped.
    #[test]
    fn status_lists_the_components() {
        let s = ServiceStatus {
            integrity_ok: true,
            components: vec![
                av_ipc::message::ComponentStatus {
                    name: "monitor".into(),
                    state: "running".into(),
                    reason: None,
                    progress: 7,
                    restarts: 0,
                },
                av_ipc::message::ComponentStatus {
                    name: "realtime".into(),
                    state: "degraded".into(),
                    reason: Some("1 of 2 sensors armed\u{1b}[2J".into()),
                    progress: 0,
                    restarts: 1,
                },
            ],
            ..ServiceStatus::default()
        };
        let mut s = s;
        s.driver = Some(Box::new(av_ipc::message::DriverStatus {
            connected: true,
            mode: "enforce".into(),
            received: 5,
            blocks: 1,
            p95_ms: 12,
            ..Default::default()
        }));
        let r = render(&Action::Status, &Response::Status(s), false);
        no_control(&r.out);
        assert!(
            r.out.iter().any(
                |l| l.starts_with("driver: connected, enforce, received 5, blocks 1")
                    && l.contains("p50/p95/p99 0/12/0 ms")
            ),
            "{:?}",
            r.out
        );
        assert!(
            r.out
                .iter()
                .any(|l| l == "component monitor: running, progress 7, restarts 0"),
            "{:?}",
            r.out
        );
        assert!(r.out.iter().any(|l| {
            l.starts_with("component realtime: degraded (1 of 2 sensors armed")
                && l.ends_with(", progress 0, restarts 1")
        }));
    }

    #[test]
    fn status_exit_code_follows_integrity_and_log() {
        let mut s = ServiceStatus {
            version: "0.0.1\u{1b}".into(),
            integrity_ok: true,
            ..ServiceStatus::default()
        };
        s.log.intact = true;
        let r = render(&Action::Status, &Response::Status(s.clone()), false);
        assert_eq!(r.exit, EXIT_OK);
        no_control(&r.out);
        assert!(r.out.iter().any(|l| l.contains("real-time: off")));
        s.integrity_ok = false;
        let r = render(&Action::Status, &Response::Status(s.clone()), true);
        assert_eq!(r.exit, EXIT_FINDINGS);
        let v: serde_json::Value = serde_json::from_str(&r.out[0]).unwrap();
        assert_eq!(v["type"], "service_status");
        assert_eq!(v["status"]["version"], "0.0.1\u{1b}");
        s.integrity_ok = true;
        s.log.intact = false;
        assert_eq!(
            render(&Action::Status, &Response::Status(s), false).exit,
            EXIT_FINDINGS
        );
    }

    #[test]
    fn alarms_are_escaped_and_summarised() {
        let action = Action::Alarms { since: 4, max: 9 };
        let resp = Response::Alarms {
            records: vec![
                record(5, "warning", "a\u{202E}b"),
                record(9, "alarm", "line\nbreak"),
            ],
            head: 12,
            gap: false,
        };
        let r = render(&action, &resp, false);
        assert_eq!(r.exit, EXIT_OK);
        no_control(&r.out);
        assert!(
            r.out[0]
                .starts_with("#5 2026-11-30T00:00:00Z WARNING tamper.config [monitor] a\\u{202E}b")
        );
        assert!(r.out[1].contains("ALARM") && r.out[1].contains("item=configuration"));
        assert_eq!(r.out[2], "2 record(s); log head 12; next: --since 9");
        let r = render(&action, &resp, true);
        let last: serde_json::Value = serde_json::from_str(r.out.last().unwrap()).unwrap();
        assert_eq!(last["next_since"], 9);
        let empty = Response::Alarms {
            records: Vec::new(),
            head: 12,
            gap: false,
        };
        let r = render(&action, &empty, true);
        let last: serde_json::Value = serde_json::from_str(&r.out[0]).unwrap();
        assert_eq!(last["next_since"], 4, "the cursor stays without records");
    }

    #[test]
    fn check_done_errors_and_mismatches() {
        let r = render(
            &Action::Check,
            &Response::Integrity {
                findings: vec!["tamper.binary: x\u{7}".into()],
            },
            false,
        );
        assert_eq!(r.exit, EXIT_FINDINGS);
        no_control(&r.out);
        let r = render(
            &Action::Check,
            &Response::Integrity { findings: vec![] },
            false,
        );
        assert_eq!((r.exit, r.out[0].as_str()), (EXIT_OK, "integrity: intact"));
        let stop = Action::AuthoriseStop { reason: "r".into() };
        let r = render(
            &stop,
            &Response::Done {
                message: "ok".into(),
            },
            true,
        );
        assert_eq!(r.exit, EXIT_OK);
        assert!(r.out[0].contains("\"action\":\"authorise_stop\""));
        let r = render(
            &stop,
            &Response::Error {
                code: "denied".into(),
                message: "no\u{1b}".into(),
            },
            false,
        );
        assert_eq!(r.exit, EXIT_ERROR);
        assert!(r.out.is_empty());
        no_control(&r.err);
        // A response that does not answer the request is a protocol error, not success.
        let r = render(
            &Action::Status,
            &Response::Done {
                message: "ok".into(),
            },
            true,
        );
        assert_eq!(r.exit, EXIT_ERROR);
        assert!(r.out[0].contains("\"code\":\"protocol\""));
        let r = render(
            &Action::Check,
            &Response::Pong {
                progress: 1,
                pid: 1,
            },
            false,
        );
        assert_eq!(r.exit, EXIT_ERROR);
    }

    #[test]
    fn set_config_reads_a_file_or_standard_input() {
        let max = av_ipc::message::MAX_CONFIG_TEXT;
        let mut input = std::io::Cursor::new(b"response = \"passive\"\n".to_vec());
        assert_eq!(
            config_text(Path::new("-"), &mut input).unwrap(),
            "response = \"passive\"\n"
        );
        let mut big = std::io::Cursor::new(vec![b'#'; max + 1]);
        assert!(config_text(Path::new("-"), &mut big).is_err());
        let mut exact = std::io::Cursor::new(vec![b'#'; max]);
        assert_eq!(config_text(Path::new("-"), &mut exact).unwrap().len(), max);
        let mut bad = std::io::Cursor::new(vec![0xFF, 0xFE]);
        assert!(config_text(Path::new("-"), &mut bad).is_err());
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("service.toml");
        std::fs::write(&f, b"channel = \"stable\"\n").unwrap();
        let mut unused = std::io::Cursor::new(b"ignored".to_vec());
        assert_eq!(
            config_text(&f, &mut unused).unwrap(),
            "channel = \"stable\"\n"
        );
    }

    #[test]
    fn requests_are_built_and_bounded() {
        assert_eq!(
            Action::Alarms { since: 1, max: 0 }.request().unwrap(),
            Request::Alarms { since: 1, max: 1 }
        );
        assert_eq!(
            Action::Alarms {
                since: 1,
                max: 100_000
            }
            .request()
            .unwrap(),
            Request::Alarms {
                since: 1,
                max: MAX_ALARMS
            }
        );
        assert!(
            Action::AuthoriseStop {
                reason: "x".repeat(5000)
            }
            .request()
            .is_err()
        );
        let d = tempfile::tempdir().unwrap();
        match (Action::UpdateApply {
            dir: d.path().to_path_buf(),
        })
        .request()
        .unwrap()
        {
            Request::ApplyUpdate { dir } => assert!(Path::new(&dir).is_absolute(), "{dir}"),
            other => panic!("{other:?}"),
        }
        assert!(
            Action::UpdateApply {
                dir: d.path().join("missing")
            }
            .request()
            .is_err()
        );
        let f = d.path().join("file");
        std::fs::write(&f, b"x").unwrap();
        assert!(Action::UpdateApply { dir: f }.request().is_err());
        assert_eq!(strip_verbatim(r"\\?\C:\u"), r"C:\u");
        assert_eq!(strip_verbatim(r"\\?\UNC\s\x"), r"\\?\UNC\s\x");
        assert_eq!(strip_verbatim("/u"), "/u");
    }

    #[test]
    fn targets_resolve() {
        let t =
            ServiceTarget::resolve(None, Some("/x/s"), Some(Path::new("/x/av-service"))).unwrap();
        assert_eq!(t.endpoint, Endpoint("/x/s".into()));
        assert_eq!(t.server, PathBuf::from("/x/av-service"));
        let t = ServiceTarget::resolve(Some(Path::new("/data")), None, None).unwrap();
        assert!(
            t.server
                .ends_with(format!("av-service{}", std::env::consts::EXE_SUFFIX))
        );
        if !cfg!(windows) {
            assert_eq!(t.endpoint, Endpoint("/data/run/ipc.sock".into()));
            assert!(ServiceTarget::resolve(None, None, None).is_err());
        }
    }

    #[test]
    fn verification_rendering() {
        let ok = SegmentReport {
            file: "events.jsonl".into(),
            role: "current",
            intact: true,
            records: 3,
            first_seq: 1,
            last_seq: 3,
            problem: None,
        };
        let sealed = SegmentReport {
            file: "events.9.0.damaged.jsonl".into(),
            role: "sealed",
            intact: false,
            problem: Some("line 2: bad MAC\u{1b}".into()),
            ..ok.clone()
        };
        let r = render_verification(&[ok.clone(), sealed.clone()], false);
        assert_eq!(r.exit, EXIT_OK, "sealed segments were alarmed already");
        no_control(&r.out);
        assert!(r.out[1].contains("sealed by the service"));
        let bad = SegmentReport {
            role: "rotated",
            ..sealed
        };
        let r = render_verification(&[ok, bad], true);
        assert_eq!(r.exit, EXIT_FINDINGS);
        let v: serde_json::Value = serde_json::from_str(r.out.last().unwrap()).unwrap();
        assert_eq!(v["intact"], false);
    }
}
