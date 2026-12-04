// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! What every detonation backend shares (D-427): the backend kind, a backend-generic
//! preflight report, the request a client (CLI, desktop app over IPC) sends and the summary it
//! gets back.
//!
//! Backends: [`BackendKind::Cape`] — a CAPE server over its REST API (a remote server, or the
//! local CAPE VM of `docs/WSB_PLAN.md` WP3, reached over a host-only network), and
//! [`BackendKind::WindowsSandbox`] — the local Windows Sandbox with our own recorder
//! ([`crate::wsb`]). Both use the analysis log (D-183), consent (D-182, D-421) and the
//! `Detonation` signal source (cap 60, never decisive, never benign; D-185, D-425).
//!
//! JSON shapes (stable for clients; `deny_unknown_fields` on the request):
//!
//! ```text
//! DetonationRequest { "backend": "cape" | "windows-sandbox" | null, "file": "<path>",
//!                     "consent_once": bool, "networking": bool, "run_secs": u32 | null,
//!                     "lookup_only": bool }
//! PreflightReport   { "backend": "...", "ready": bool,
//!                     "checks": [ { "id": "...", "state": "ok" | "attention" | "blocking" | "unknown",
//!                                   "detail": "..." } ] }
//! DetonationSummary { "backend": "...", "sha256": "...", "ok": bool, "error": "..." | null,
//!                     "incomplete": bool, "decision": Decision, "signals": [Signal],
//!                     "details": { backend-specific } }
//! ```

use std::fmt;

use av_core::{Decision, Policy, Signal, decide};
use av_remote::consent::Scope;
use av_remote::endpoint::Endpoint;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::client::Detonation;
use crate::wsb::host::{HostFacts, MIN_FREE_DISK_MB, MIN_TOTAL_RAM_MB, PreflightError, Resources};
use crate::wsb::job::RUN_SECS_RANGE;
use crate::wsb::runner::WsbRun;

/// A detonation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    /// A CAPE server (`[cape]`).
    #[default]
    Cape,
    /// The local Windows Sandbox (`[wsb]`).
    WindowsSandbox,
}

impl BackendKind {
    /// Every backend.
    pub const ALL: [Self; 2] = [Self::Cape, Self::WindowsSandbox];

    /// Stable name (configuration, command line, JSON).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cape => "cape",
            Self::WindowsSandbox => "windows-sandbox",
        }
    }

    /// Parses [`BackendKind::as_str`] (also `windows` for the sandbox, as on the command line).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "windows" => Some(Self::WindowsSandbox),
            _ => Self::ALL.into_iter().find(|b| b.as_str() == text),
        }
    }

    /// The consent scopes a run may need (CAPE: the lookup, and the upload when nothing is
    /// found; Windows Sandbox: the local run).
    #[must_use]
    pub const fn consent_scopes(self) -> &'static [Scope] {
        match self {
            Self::Cape => &[Scope::CapeLookup, Scope::CapeUpload],
            Self::WindowsSandbox => &[Scope::LocalSandbox],
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// State of one preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// Fine.
    Ok,
    /// Works, but the user should know (detail says why).
    Attention,
    /// Prevents a run.
    Blocking,
    /// Could not be determined (never shown as fine).
    Unknown,
}

/// One preflight check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable id (`edition`, `feature`, `virtualization`, `instance`, `memory`, `disk`,
    /// `platform`, `endpoint`, `transport`, `token`).
    pub id: String,
    /// State.
    pub state: CheckState,
    /// Human-readable detail with the remedy for a blocking check.
    pub detail: String,
}

fn check(id: &str, state: CheckState, detail: impl Into<String>) -> Check {
    Check {
        id: id.to_string(),
        state,
        detail: detail.into(),
    }
}

/// Whether a backend can run here, with the reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    /// The backend checked.
    pub backend: BackendKind,
    /// No check is blocking.
    pub ready: bool,
    /// The checks, in a fixed order.
    pub checks: Vec<Check>,
}

impl PreflightReport {
    fn new(backend: BackendKind, checks: Vec<Check>) -> Self {
        Self {
            backend,
            ready: !checks.iter().any(|c| c.state == CheckState::Blocking),
            checks,
        }
    }
}

/// The Windows Sandbox report over the host's facts and resources (`memory_mb`: the sandbox
/// memory the run would ask for). Ready exactly when `preflight` and `check_resources` pass.
#[must_use]
pub fn windows_sandbox_report(
    facts: Result<&HostFacts, &PreflightError>,
    res: &Resources,
    memory_mb: u32,
) -> PreflightReport {
    use CheckState::{Attention, Blocking, Ok as Fine, Unknown};
    let f = match facts {
        Ok(f) => f,
        Err(e) => {
            return PreflightReport::new(
                BackendKind::WindowsSandbox,
                vec![check("platform", Blocking, e.to_string())],
            );
        }
    };
    let mut c = Vec::new();
    c.push(match &f.edition {
        Some(e) if e.to_ascii_lowercase().starts_with("core") => check(
            "edition",
            Blocking,
            PreflightError::HomeEdition(e.clone()).to_string(),
        ),
        Some(e) => check("edition", Fine, format!("Windows edition {e}")),
        None => check("edition", Unknown, "the Windows edition could not be read"),
    });
    c.push(if f.sandbox_program {
        check("feature", Fine, "Windows Sandbox is enabled")
    } else {
        check(
            "feature",
            Blocking,
            PreflightError::FeatureMissing.to_string(),
        )
    });
    c.push(if f.hypervisor_present {
        check("virtualization", Fine, "the Windows hypervisor is running")
    } else if f.firmware_virtualization == Some(false) {
        check(
            "virtualization",
            Blocking,
            PreflightError::VirtualizationOff.to_string(),
        )
    } else {
        check(
            "virtualization",
            Blocking,
            PreflightError::HypervisorNotRunning.to_string(),
        )
    });
    c.push(if f.running_sandbox_processes > 0 {
        check(
            "instance",
            Blocking,
            PreflightError::AlreadyRunning(f.running_sandbox_processes).to_string(),
        )
    } else {
        check("instance", Fine, "no other Windows Sandbox is running")
    });
    c.push(match (res.total_ram_mb, res.available_ram_mb) {
        (None, _) => check("memory", Unknown, "the installed memory could not be read"),
        (Some(t), _) if t < MIN_TOTAL_RAM_MB => {
            check("memory", Blocking, PreflightError::LowMemory(t).to_string())
        }
        (Some(t), Some(a)) if a < u64::from(memory_mb) => check(
            "memory",
            Attention,
            format!(
                "{a} of {t} MiB free; the sandbox asks for {memory_mb} MiB, so the PC may slow down or the sandbox may get less"
            ),
        ),
        (Some(t), _) => check("memory", Fine, format!("{t} MiB installed")),
    });
    c.push(match res.free_disk_mb {
        None => check("disk", Unknown, "the free disk space could not be read"),
        Some(d) if d < MIN_FREE_DISK_MB => {
            check("disk", Blocking, PreflightError::LowDisk(d).to_string())
        }
        Some(d) => check("disk", Fine, format!("{d} MiB free")),
    });
    PreflightReport::new(BackendKind::WindowsSandbox, c)
}

/// The CAPE report over the configuration: an endpoint that parses (blocking otherwise), its
/// transport (`http://` to a non-loopback host is accepted only with `allow_insecure_http` and
/// flagged: it must be a host-only network such as the local CAPE VM's internal switch), and
/// whether an API token is configured.
#[must_use]
pub fn cape_report(
    endpoint: Option<&str>,
    allow_insecure_http: bool,
    token_configured: bool,
) -> PreflightReport {
    use CheckState::{Attention, Blocking, Ok as Fine};
    let mut c = Vec::new();
    match endpoint.map(|e| Endpoint::parse(e, allow_insecure_http)) {
        None => c.push(check(
            "endpoint",
            Blocking,
            "no CAPE server configured ([cape] endpoint)",
        )),
        Some(Err(e)) => c.push(check("endpoint", Blocking, format!("[cape] endpoint: {e}"))),
        Some(Ok(ep)) => {
            c.push(check("endpoint", Fine, ep.to_string()));
            c.push(if ep.scheme() == av_remote::endpoint::Scheme::Https || ep.is_loopback() {
                check("transport", Fine, "HTTPS or loopback")
            } else {
                check(
                    "transport",
                    Attention,
                    "plain HTTP to another host: only safe on a host-only network (the local CAPE VM's internal switch)",
                )
            });
        }
    }
    c.push(if token_configured {
        check("token", Fine, "API token configured")
    } else {
        check(
            "token",
            Attention,
            "no API token configured; servers with token authentication will refuse requests",
        )
    });
    PreflightReport::new(BackendKind::Cape, c)
}

/// What a client asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetonationRequest {
    /// The backend (`None`: the configured default, `[detonation] backend`).
    #[serde(default)]
    pub backend: Option<BackendKind>,
    /// The file.
    pub file: String,
    /// Record a one-run consent (the lookup for CAPE, the run for Windows Sandbox).
    #[serde(default)]
    pub consent_once: bool,
    /// Windows Sandbox: give the sandbox a network adapter.
    #[serde(default)]
    pub networking: bool,
    /// Windows Sandbox: recording time in seconds.
    #[serde(default)]
    pub run_secs: Option<u32>,
    /// CAPE: look up the hash only, never upload.
    #[serde(default)]
    pub lookup_only: bool,
}

impl DetonationRequest {
    /// Checks that the options fit the backend `backend` (the resolved one).
    ///
    /// # Errors
    /// A message naming the misplaced option.
    pub fn validate(&self, backend: BackendKind) -> Result<(), String> {
        match backend {
            BackendKind::Cape if self.networking || self.run_secs.is_some() => {
                Err("networking and run_secs apply only to the windows-sandbox backend".into())
            }
            BackendKind::WindowsSandbox if self.lookup_only => {
                Err("lookup_only applies only to the cape backend".into())
            }
            BackendKind::WindowsSandbox
                if self.run_secs.is_some_and(|r| !RUN_SECS_RANGE.contains(&r)) =>
            {
                Err(format!(
                    "run_secs outside {}..={}",
                    RUN_SECS_RANGE.start(),
                    RUN_SECS_RANGE.end()
                ))
            }
            _ if self.file.is_empty() => Err("no file".into()),
            _ => Ok(()),
        }
    }
}

/// What a client gets back, for either backend.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DetonationSummary {
    /// The backend used.
    pub backend: BackendKind,
    /// SHA-256 of the file.
    pub sha256: String,
    /// A result was obtained.
    pub ok: bool,
    /// Why there is none.
    pub error: Option<String>,
    /// The run or report was incomplete (cut lists, lost events, sample not started).
    pub incomplete: bool,
    /// The decision over the backend's signals alone (`Suspicious` at most).
    pub decision: Decision,
    /// Signals of source `Detonation`.
    pub signals: Vec<Signal>,
    /// Backend-specific details (CAPE: task id, reuse, report hash, malscore, families;
    /// Windows Sandbox: run directory, result hash, counts, rules, whether it closed).
    pub details: serde_json::Value,
}

impl DetonationSummary {
    /// From a CAPE detonation.
    #[must_use]
    pub fn from_cape(d: &Detonation) -> Self {
        Self {
            backend: BackendKind::Cape,
            sha256: d.sha256.clone(),
            ok: true,
            error: None,
            incomplete: d.facts.truncated,
            decision: decide(&d.signals, &Policy::default()),
            signals: d.signals.clone(),
            details: json!({
                "task_id": d.task_id,
                "reused": d.reused,
                "report_sha256": d.report_sha256,
                "malscore": d.facts.malscore,
                "families": d.facts.families,
                "signatures": d.facts.signatures_total,
            }),
        }
    }

    /// From a Windows Sandbox run.
    #[must_use]
    pub fn from_windows_sandbox(r: &WsbRun) -> Self {
        let x = &r.result;
        let rules: Vec<&str> = x
            .alerts
            .iter()
            .filter(|a| a.in_tree)
            .map(|a| a.rule_id.as_str())
            .collect();
        Self {
            backend: BackendKind::WindowsSandbox,
            sha256: r.sha256.clone(),
            ok: true,
            error: None,
            incomplete: x.incomplete() || x.start_error.is_some(),
            decision: decide(&r.signals, &Policy::default()),
            signals: r.signals.clone(),
            details: json!({
                "run_dir": r.run_dir.display().to_string(),
                "result_sha256": r.result_sha256,
                "sandbox_closed": r.sandbox_closed,
                "started": x.started,
                "start_error": x.start_error,
                "processes": x.processes_total,
                "files": x.files_total,
                "registry": x.registry_total,
                "network": x.network_total,
                "alerts": x.alerts_total,
                "rules": rules,
            }),
        }
    }

    /// A failed run (`error` is the error text; nothing found).
    #[must_use]
    pub fn failed(backend: BackendKind, sha256: &str, error: &str) -> Self {
        Self {
            backend,
            sha256: sha256.to_string(),
            ok: false,
            error: Some(error.to_string()),
            incomplete: true,
            decision: decide(&[], &Policy::default()),
            signals: Vec::new(),
            details: serde_json::Value::Null,
        }
    }
}

#[cfg(test)]
mod tests {
    use av_core::Verdict;

    use super::*;
    use crate::wsb::host::{check_resources, preflight};

    fn facts() -> HostFacts {
        HostFacts {
            edition: Some("Professional".into()),
            sandbox_program: true,
            hypervisor_present: true,
            firmware_virtualization: Some(false),
            running_sandbox_processes: 0,
        }
    }

    fn res() -> Resources {
        Resources {
            total_ram_mb: Some(16_384),
            available_ram_mb: Some(8000),
            free_disk_mb: Some(50_000),
        }
    }

    #[test]
    fn backend_names() {
        for b in BackendKind::ALL {
            assert_eq!(BackendKind::parse(b.as_str()), Some(b));
            assert_eq!(
                serde_json::to_string(&b).unwrap(),
                format!("\"{}\"", b.as_str())
            );
        }
        assert_eq!(
            BackendKind::parse("windows"),
            Some(BackendKind::WindowsSandbox)
        );
        assert_eq!(BackendKind::parse("vmware"), None);
        assert_eq!(BackendKind::default(), BackendKind::Cape);
        assert_eq!(
            BackendKind::WindowsSandbox.consent_scopes(),
            [Scope::LocalSandbox]
        );
    }

    #[test]
    fn sandbox_report_matches_preflight() {
        let variants: Vec<(HostFacts, Resources)> = vec![
            (facts(), res()),
            (
                HostFacts {
                    edition: Some("Core".into()),
                    ..facts()
                },
                res(),
            ),
            (
                HostFacts {
                    sandbox_program: false,
                    ..facts()
                },
                res(),
            ),
            (
                HostFacts {
                    hypervisor_present: false,
                    ..facts()
                },
                res(),
            ),
            (
                HostFacts {
                    running_sandbox_processes: 1,
                    ..facts()
                },
                res(),
            ),
            (
                facts(),
                Resources {
                    total_ram_mb: Some(2000),
                    ..res()
                },
            ),
            (
                facts(),
                Resources {
                    free_disk_mb: Some(5),
                    ..res()
                },
            ),
            (facts(), Resources::default()),
            (
                HostFacts {
                    edition: None,
                    ..facts()
                },
                res(),
            ),
        ];
        for (f, r) in variants {
            let report = windows_sandbox_report(Ok(&f), &r, 4096);
            let gate = preflight(&f).and_then(|()| check_resources(&r));
            assert_eq!(report.ready, gate.is_ok(), "{f:?} {r:?}");
            if let Err(e) = gate {
                assert!(
                    report
                        .checks
                        .iter()
                        .any(|c| c.state == CheckState::Blocking && c.detail == e.to_string())
                );
            }
        }
        let unknown = windows_sandbox_report(Ok(&facts()), &Resources::default(), 4096);
        assert!(
            unknown
                .checks
                .iter()
                .filter(|c| c.id == "memory" || c.id == "disk")
                .all(|c| c.state == CheckState::Unknown)
        );
        let tight = windows_sandbox_report(
            Ok(&facts()),
            &Resources {
                available_ram_mb: Some(1000),
                ..res()
            },
            4096,
        );
        assert!(tight.ready);
        assert!(
            tight
                .checks
                .iter()
                .any(|c| c.id == "memory" && c.state == CheckState::Attention)
        );
        let no = windows_sandbox_report(Err(&PreflightError::NotWindows), &res(), 4096);
        assert!(!no.ready);
        assert_eq!(no.checks[0].id, "platform");
        let full = windows_sandbox_report(Ok(&facts()), &res(), 4096);
        let ids: Vec<&str> = full.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "edition",
                "feature",
                "virtualization",
                "instance",
                "memory",
                "disk"
            ]
        );
    }

    #[test]
    fn cape_report_states() {
        let r = cape_report(None, false, false);
        assert!(!r.ready);
        let r = cape_report(Some("ftp://x"), false, true);
        assert!(!r.ready);
        let r = cape_report(Some("https://cape.lab.example/apiv2"), false, true);
        assert!(r.ready && r.checks.iter().all(|c| c.state == CheckState::Ok));
        let r = cape_report(Some("http://192.168.250.2:8000/apiv2"), true, false);
        assert!(r.ready);
        let states: Vec<_> = r.checks.iter().map(|c| (c.id.as_str(), c.state)).collect();
        assert_eq!(
            states,
            [
                ("endpoint", CheckState::Ok),
                ("transport", CheckState::Attention),
                ("token", CheckState::Attention)
            ]
        );
        assert!(!cape_report(Some("http://192.168.250.2:8000/apiv2"), false, true).ready);
    }

    #[test]
    fn request_shape_and_validation() {
        let r: DetonationRequest = serde_json::from_str(
            r#"{"backend":"windows-sandbox","file":"C:\\x.exe","run_secs":30}"#,
        )
        .unwrap();
        assert_eq!(r.backend, Some(BackendKind::WindowsSandbox));
        assert!(r.validate(BackendKind::WindowsSandbox).is_ok());
        assert!(r.validate(BackendKind::Cape).is_err());
        assert!(serde_json::from_str::<DetonationRequest>(r#"{"file":"x","extra":1}"#).is_err());
        let lookup: DetonationRequest =
            serde_json::from_str(r#"{"file":"x","lookup_only":true}"#).unwrap();
        assert_eq!(lookup.backend, None);
        assert!(lookup.validate(BackendKind::Cape).is_ok());
        assert!(lookup.validate(BackendKind::WindowsSandbox).is_err());
        let bad = DetonationRequest {
            run_secs: Some(5),
            lookup_only: false,
            ..r
        };
        assert!(bad.validate(BackendKind::WindowsSandbox).is_err());
    }

    #[test]
    fn failed_summary_is_clean_and_explains() {
        let s = DetonationSummary::failed(BackendKind::WindowsSandbox, "ab", "timeout");
        assert!(!s.ok && s.incomplete);
        assert_eq!(s.decision.verdict, Verdict::Clean);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["backend"], "windows-sandbox");
        assert_eq!(v["error"], "timeout");
    }
}
