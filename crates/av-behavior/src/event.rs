// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Normalized behaviour events: the contract between the sensors (Windows ETW consumer, synthetic
//! test sources) and the engine (process tree, rules, scoring). Phase 4, `docs/PHASE4_PLAN.md`.
//!
//! Everything here is plain data: platform-independent, serializable, and free of OS handles.
//! Strings coming from the OS (image paths, command lines, registry keys, DNS names) are
//! attacker-influenced and kept verbatim (lossy UTF-16 → UTF-8 conversion only); matching code
//! must treat them as untrusted and compare case-insensitively where Windows does.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Identifies one process instance. Windows reuses process ids, so the id alone is not enough:
/// the start time (same clock as [`Event::time`]) disambiguates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    /// Process id.
    pub pid: u32,
    /// Process creation time in 100-ns ticks since 1601-01-01 UTC (Windows FILETIME); 0 if unknown
    /// (for example a process that started before the sensor).
    pub start_time: u64,
}

/// Mandatory integrity level of a process token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    /// Untrusted.
    Untrusted,
    /// Low (sandboxed browsers, AppContainers).
    Low,
    /// Medium (normal user).
    Medium,
    /// High (elevated administrator).
    High,
    /// System.
    System,
}

/// Network transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventKind {
    /// A process started. `Event::process` is the new process.
    ProcessStart {
        /// The reported parent process (`ParentId`; spoofable, see `creator`).
        parent: ProcessKey,
        /// Full image path as reported by the OS (may be an NT path such as
        /// `\Device\HarddiskVolume3\Windows\System32\cmd.exe`).
        image: String,
        /// Command line, verbatim (attacker-controlled; may be very long — sensors truncate to
        /// a bounded size and set `command_line_truncated`).
        command_line: String,
        /// Whether `command_line` was cut by the sensor.
        command_line_truncated: bool,
        /// Token integrity level, if known.
        integrity: Option<Integrity>,
        /// Terminal-services session id, if known.
        session_id: Option<u32>,
        /// User SID string (`S-1-5-...`), if known.
        user_sid: Option<String>,
        /// The process that really created the new one, when the sensor knows it **and** it
        /// differs from `parent` (parent-PID spoofing via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`,
        /// or brokered launches such as `runas`/COM). `parent` is the reported, spoofable parent;
        /// behaviour rules match `parent.*` conditions against both. Additive field: absent in
        /// older JSON (defaults to `None`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        creator: Option<ProcessKey>,
    },
    /// A process exited.
    ProcessStop {
        /// Exit code, if known.
        exit_code: Option<u32>,
    },
    /// An executable image (EXE/DLL) was mapped into the process.
    ImageLoad {
        /// Image path as reported by the OS.
        path: String,
    },
    /// A file was created or opened for writing.
    FileCreate {
        /// File path as reported by the OS.
        path: String,
    },
    /// Data was written to a file.
    FileWrite {
        /// File path as reported by the OS.
        path: String,
    },
    /// A file was renamed.
    FileRename {
        /// Old path.
        from: String,
        /// New path.
        to: String,
    },
    /// A file was deleted.
    FileDelete {
        /// File path as reported by the OS.
        path: String,
    },
    /// A registry key was created or opened for writing.
    RegistryCreateKey {
        /// Key path as reported by the OS (e.g. `\REGISTRY\MACHINE\SOFTWARE\...`).
        key: String,
    },
    /// A registry value was set.
    RegistrySetValue {
        /// Key path.
        key: String,
        /// Value name (empty for the default value).
        value: String,
        /// A bounded, printable preview of the data if the sensor has it (never the full data).
        data_preview: Option<String>,
    },
    /// A registry key or value was deleted.
    RegistryDelete {
        /// Key path.
        key: String,
        /// Value name, or `None` when the key itself was deleted.
        value: Option<String>,
    },
    /// An outbound connection attempt.
    NetworkConnect {
        /// Transport.
        transport: Transport,
        /// Local address.
        local: SocketAddr,
        /// Remote address.
        remote: SocketAddr,
    },
    /// A DNS name was resolved.
    DnsQuery {
        /// Queried name.
        name: String,
    },
    /// The sensor lost events (ETW buffer overrun, session restart, parser failure). The engine
    /// must treat its view of `Event::process` (or of every process when the key is the zero
    /// key) as incomplete from here on — never silently.
    Lost {
        /// Number of events lost, as far as the sensor knows (0 = unknown).
        count: u64,
        /// Why.
        reason: String,
    },
}

/// Which sensor produced an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    /// Windows ETW real-time session.
    Etw,
    /// A snapshot of processes that already ran when the sensor started.
    Snapshot,
    /// Synthetic events (tests, replays).
    Synthetic,
    /// An early copy of a `ProcessStart` the ETW sensor still holds back for ordering
    /// (`EtwConfig::early_starts`, D-456): out of order, and the ordered event follows. Only
    /// consumers that asked for early starts receive it; it must not go through code that
    /// expects ordered events.
    Early,
}

/// One normalized behaviour event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// When it happened, in 100-ns ticks since 1601-01-01 UTC (ETW's native clock).
    pub time: u64,
    /// The acting process (for `ProcessStart`: the new process).
    pub process: ProcessKey,
    /// The thread id, if the sensor knows it.
    pub thread_id: Option<u32>,
    /// What happened.
    pub kind: EventKind,
    /// Who reported it.
    pub source: EventSource,
}

impl EventKind {
    /// The snake-case name of the variant, as used in the JSON `kind` tag and in behaviour rule
    /// files (`event = "process_start"`).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::ProcessStart { .. } => "process_start",
            Self::ProcessStop { .. } => "process_stop",
            Self::ImageLoad { .. } => "image_load",
            Self::FileCreate { .. } => "file_create",
            Self::FileWrite { .. } => "file_write",
            Self::FileRename { .. } => "file_rename",
            Self::FileDelete { .. } => "file_delete",
            Self::RegistryCreateKey { .. } => "registry_create_key",
            Self::RegistrySetValue { .. } => "registry_set_value",
            Self::RegistryDelete { .. } => "registry_delete",
            Self::NetworkConnect { .. } => "network_connect",
            Self::DnsQuery { .. } => "dns_query",
            Self::Lost { .. } => "lost",
        }
    }
}

impl ProcessKey {
    /// The key used for events that concern no particular process (for example `Lost` for the
    /// whole session).
    pub const NONE: Self = Self {
        pid: 0,
        start_time: 0,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip_through_json() {
        let e = Event {
            time: 133_000_000_000_000_000,
            process: ProcessKey {
                pid: 42,
                start_time: 7,
            },
            thread_id: Some(9),
            kind: EventKind::ProcessStart {
                parent: ProcessKey {
                    pid: 4,
                    start_time: 1,
                },
                image: r"C:\Windows\System32\cmd.exe".to_owned(),
                command_line: "cmd /c echo hi".to_owned(),
                command_line_truncated: false,
                integrity: Some(Integrity::Medium),
                session_id: Some(1),
                user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
                creator: None,
            },
            source: EventSource::Synthetic,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"kind\":\"process_start\""), "{json}");
        assert_eq!(e.kind.name(), "process_start");
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);
        assert!(
            !json.contains("creator"),
            "absent creator is serialized: {json}"
        );
    }

    #[test]
    fn process_start_creator_round_trips_and_defaults_to_none() {
        let mut e: Event = serde_json::from_str(
            r#"{"time":1,"process":{"pid":2,"start_time":1},"thread_id":null,
            "kind":{"kind":"process_start","parent":{"pid":1,"start_time":0},"image":"a.exe",
            "command_line":"","command_line_truncated":false,"integrity":null,
            "session_id":null,"user_sid":null},"source":"synthetic"}"#,
        )
        .unwrap();
        let EventKind::ProcessStart { creator, .. } = &mut e.kind else {
            panic!("not a process start: {e:?}");
        };
        assert_eq!(
            *creator, None,
            "older JSON without `creator` must still parse"
        );
        *creator = Some(ProcessKey {
            pid: 77,
            start_time: 5,
        });
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains(r#""creator":{"pid":77"#), "{json}");
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);
    }
}
