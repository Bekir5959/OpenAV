// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The per-session agent's alarm relay (Phase 9 WP J, D-179) and the tray (Phase 12).
//!
//! `av-agent` runs in a user's session, connects to the service over the ACL'd IPC with the
//! **agent** role (read-only verbs: `status`, `ping`, `alarms`), verifies before every request
//! that the endpoint is served by the expected service program, and relays new warning and
//! alarm records to its session: `av-agent` as one line per record on standard output (human or
//! JSON Lines), `av-tray` (Windows, Phase 12, D-301..D-303) as a notification-area icon with
//! notifications, drawn from the platform-independent [`ui`] model by `tray`; the settings
//! window ([`settings`], `settings_win`) runs elevated and applies through the administrator CLI.
//!
//! It never trusts what it reads: records are rendered with control and bidi characters escaped,
//! and a server that is not the service (pipe squatting, D-168) is reported as an
//! `untrusted_server` event and never sent a request again until it is replaced by the real
//! service. The HID keystroke-timing and clipboard sensors of P-4 stay deferred (PHASE9_PLAN §5).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use av_ipc::{CallError, Endpoint, Request, Response, ServiceStatus};
use av_tlog::{Record, Severity};

pub mod settings;
#[cfg(windows)]
pub mod settings_win;
#[cfg(windows)]
pub mod tray;
pub mod ui;

/// Default time between two polls.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
/// Records asked for per poll (the protocol maximum).
const BATCH: u32 = av_ipc::message::MAX_ALARMS;
/// Most polls in a row without waiting (a backlog larger than this waits for the next interval).
const MAX_CATCH_UP: usize = 16;

/// Where the service is and which program must serve it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The endpoint.
    pub endpoint: Endpoint,
    /// The expected server image.
    pub server: PathBuf,
}

/// Relay options.
#[derive(Debug, Clone)]
pub struct RelayOptions {
    /// Time between polls.
    pub interval: Duration,
    /// Stop after this long (`None`: run until stopped).
    pub duration: Option<Duration>,
    /// Relay records after this sequence number (`None`: only records written after the agent
    /// connected).
    pub since: Option<u64>,
}

/// What the relay reports to its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Connected to the verified service (first time or after an interruption).
    Connected {
        /// The log head at that moment.
        head: u64,
    },
    /// A warning or alarm record of the service's log.
    Record(Record),
    /// The service cannot be reached (reported once per interruption).
    Unreachable(String),
    /// The endpoint is served by a process that is not the service (reported once per
    /// interruption): possible pipe squatting.
    UntrustedServer(String),
    /// The service refused or failed a request.
    Refused(String),
    /// The log's sequence numbers went back (a new installation key, a restored log): the relay
    /// starts again from the new head.
    Reset {
        /// The new head.
        head: u64,
    },
    /// Records after `since` were in a log segment the service sealed (rotated) since the last
    /// poll; they are not relayed (Phase 9.5 WP D, audit M-10 of 8–11): read them with
    /// `av-cli tlog verify` on the sealed segment.
    Rotated {
        /// The last sequence number relayed before the gap.
        since: u64,
    },
}

/// Connection state, so each interruption is reported once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Up,
    Down,
    Untrusted,
}

/// Polls the service and hands every event to `sink` until `opts.duration` elapses or `stop`
/// returns true (checked between polls).
pub fn relay(
    target: &Target,
    opts: &RelayOptions,
    sink: &mut dyn FnMut(Event),
    stop: &dyn Fn() -> bool,
) {
    let started = Instant::now();
    let mut since = opts.since;
    let mut state = State::Start;
    loop {
        for _ in 0..MAX_CATCH_UP {
            let ask = since.unwrap_or(u64::MAX);
            let (more, next) = poll(target, ask, &mut state, sink);
            match next {
                Polled::Head(head) if since.is_none() => {
                    since = Some(head);
                }
                Polled::Head(head) if since.is_some_and(|s| head < s) => {
                    sink(Event::Reset { head });
                    since = Some(head);
                }
                Polled::Last(seq) => since = Some(seq),
                Polled::Head(_) | Polled::Nothing => {}
            }
            if !more {
                break;
            }
        }
        let remaining = opts.duration.map(|d| d.saturating_sub(started.elapsed()));
        if remaining.is_some_and(|r| r.is_zero()) || stop() {
            return;
        }
        let wait = remaining.map_or(opts.interval, |r| r.min(opts.interval));
        let waiting = Instant::now();
        while waiting.elapsed() < wait {
            if stop() {
                return;
            }
            std::thread::sleep(
                wait.saturating_sub(waiting.elapsed())
                    .min(Duration::from_millis(100)),
            );
        }
    }
}

/// What a poll moved the cursor to.
enum Polled {
    /// No records: the log head.
    Head(u64),
    /// The last relayed record.
    Last(u64),
    /// Nothing (error).
    Nothing,
}

fn poll(
    target: &Target,
    since: u64,
    state: &mut State,
    sink: &mut dyn FnMut(Event),
) -> (bool, Polled) {
    let request = Request::Alarms { since, max: BATCH };
    match av_ipc::call(&target.endpoint, Some(&target.server), &request) {
        Ok(Response::Alarms { records, head, gap }) => {
            if *state != State::Up {
                sink(Event::Connected { head });
                *state = State::Up;
            }
            if since == u64::MAX {
                return (false, Polled::Head(head));
            }
            if gap {
                sink(Event::Rotated { since });
            }
            let full = records.len() >= usize::try_from(BATCH).unwrap_or(usize::MAX);
            let last = records.iter().map(|r| r.seq).max();
            for r in records {
                if r.severity >= Severity::Warning {
                    sink(Event::Record(r));
                }
            }
            match last {
                Some(seq) => (full, Polled::Last(seq)),
                None => (false, Polled::Head(head)),
            }
        }
        Ok(Response::Error { code, message }) => {
            sink(Event::Refused(format!("{code}: {message}")));
            (false, Polled::Nothing)
        }
        Ok(_) => {
            sink(Event::Refused("unexpected response to alarms".into()));
            (false, Polled::Nothing)
        }
        Err(CallError::WrongServer(e)) => {
            if *state != State::Untrusted {
                sink(Event::UntrustedServer(e));
                *state = State::Untrusted;
            }
            (false, Polled::Nothing)
        }
        Err(e) => {
            if *state != State::Down && *state != State::Untrusted {
                sink(Event::Unreachable(e.to_string()));
                *state = State::Down;
            }
            if *state == State::Untrusted {
                *state = State::Down;
            }
            (false, Polled::Nothing)
        }
    }
}

/// Asks the verified service for its status (the tray's health poll, Phase 12).
///
/// # Errors
/// The service is unreachable, the endpoint is served by an unexpected process, or the service
/// answered with an error or something that is not a status.
pub fn fetch_status(target: &Target) -> Result<ServiceStatus, ui::StatusError> {
    match av_ipc::call(&target.endpoint, Some(&target.server), &Request::Status) {
        Ok(Response::Status(s)) => Ok(s),
        Ok(Response::Error { code, message }) => {
            Err(ui::StatusError::Refused(format!("{code}: {message}")))
        }
        Ok(_) => Err(ui::StatusError::Refused(
            "unexpected response to status".into(),
        )),
        Err(CallError::WrongServer(e)) => Err(ui::StatusError::Untrusted(e)),
        Err(e) => Err(ui::StatusError::Unreachable(e.to_string())),
    }
}

/// Resolves the target like `av-cli service` does: `endpoint`, else the production endpoint
/// (Windows: the fixed pipe; elsewhere the socket in `data_dir/run`); `server`, else
/// `av-service` next to this program.
///
/// # Errors
/// No endpoint can be derived, or this program's directory is unknown.
pub fn resolve(
    data_dir: Option<&Path>,
    endpoint: Option<&str>,
    server: Option<&Path>,
) -> Result<Target, String> {
    let endpoint = match (endpoint, data_dir) {
        (Some(e), _) if !e.is_empty() => Endpoint(e.to_string()),
        (_, Some(d)) => Endpoint::default_for(d),
        (_, None) if cfg!(windows) => Endpoint::default_for(Path::new("")),
        (_, None) => {
            return Err("no endpoint: pass --data-dir or --endpoint".into());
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
    Ok(Target { endpoint, server })
}

/// Escapes control and bidi characters (the same rule as `av-cli`'s `display_safe`, D-34).
#[must_use]
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let dangerous = c.is_control()
            || matches!(c,
                '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
        if dangerous {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// One human line for an event (all service-provided text escaped).
#[must_use]
pub fn event_line(e: &Event) -> String {
    match e {
        Event::Connected { head } => format!("connected to the OpenAV service (log head {head})"),
        Event::Record(r) => {
            let severity = if r.severity == Severity::Alarm {
                "ALARM"
            } else {
                "WARNING"
            };
            let mut line = format!(
                "{severity} #{} {} {}: {}",
                r.seq,
                escape(&r.ts),
                escape(&r.kind),
                escape(&r.detail)
            );
            for (k, v) in &r.fields {
                line.push_str(&format!(" {}={}", escape(k), escape(v)));
            }
            line
        }
        Event::Unreachable(e) => format!("service unreachable: {}", escape(e)),
        Event::UntrustedServer(e) => format!(
            "ALARM the service endpoint is served by an unexpected process (possible pipe squatting): {}",
            escape(e)
        ),
        Event::Refused(e) => format!("the service refused the request: {}", escape(e)),
        Event::Reset { head } => {
            format!("the service's log restarted its numbering (head {head}); relaying from there")
        }
        Event::Rotated { since } => format!(
            "WARNING records after {since} were in a log segment the service sealed since the last \
             poll and are not shown here; check the sealed segment with `av-cli tlog verify`"
        ),
    }
}

/// One JSON line for an event.
#[must_use]
pub fn event_json(e: &Event) -> String {
    use serde_json::json;
    match e {
        Event::Connected { head } => json!({"type": "agent_connected", "head": head}),
        Event::Record(r) => json!({"type": "agent_record", "record": r}),
        Event::Unreachable(m) => json!({"type": "agent_unreachable", "message": m}),
        Event::UntrustedServer(m) => json!({"type": "agent_untrusted_server", "message": m}),
        Event::Refused(m) => json!({"type": "agent_refused", "message": m}),
        Event::Reset { head } => json!({"type": "agent_reset", "head": head}),
        Event::Rotated { since } => json!({"type": "agent_rotated", "since": since}),
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: u64, detail: &str) -> Record {
        let v = serde_json::json!({
            "seq": seq, "ts": "2026-11-30T00:00:00Z", "severity": "alarm", "kind": "tamper.config",
            "source": "monitor", "detail": detail, "fields": {"item": "configuration\u{1b}[2J"},
            "lost": 0, "prev": "0".repeat(64), "mac": "0".repeat(64)
        });
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn lines_escape_service_text() {
        let line = event_line(&Event::Record(record(7, "evil\u{202E}txt.exe\nnext")));
        assert!(line.starts_with("ALARM #7 "), "{line}");
        assert!(!line.chars().any(char::is_control), "{line}");
        assert!(
            line.contains("\\u{202E}") && line.contains("\\u{000A}") && line.contains("\\u{001B}")
        );
        let j: serde_json::Value =
            serde_json::from_str(&event_json(&Event::Record(record(7, "x")))).unwrap();
        assert_eq!(j["type"], "agent_record");
        assert_eq!(j["record"]["seq"], 7);
        let j: serde_json::Value =
            serde_json::from_str(&event_json(&Event::UntrustedServer("pid 9".into()))).unwrap();
        assert_eq!(
            j,
            serde_json::json!({"type": "agent_untrusted_server", "message": "pid 9"})
        );
    }

    #[test]
    fn targets_resolve() {
        let t = resolve(None, Some("/x/ipc.sock"), Some(Path::new("/x/av-service"))).unwrap();
        assert_eq!(t.endpoint, Endpoint("/x/ipc.sock".into()));
        assert_eq!(t.server, PathBuf::from("/x/av-service"));
        let t = resolve(Some(Path::new("/data")), None, None).unwrap();
        assert!(
            t.server
                .ends_with(format!("av-service{}", std::env::consts::EXE_SUFFIX))
        );
        if !cfg!(windows) {
            assert_eq!(t.endpoint, Endpoint("/data/run/ipc.sock".into()));
            assert!(resolve(None, None, None).is_err());
        }
    }
}
