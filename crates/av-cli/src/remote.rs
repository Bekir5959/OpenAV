// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 11 commands (D-189): consent, sandbox detonation through CAPE, the optional LLM analyst
//! and the analysis log.
//!
//! ```text
//! av-cli consent --config CFG grant <cape-lookup|cape-upload|llm|local-sandbox> [--networking]
//!                 [--accept] | revoke <SCOPE> [--networking] | status
//! av-cli detonate --config CFG <FILE> [--lookup-only] [--consent-once] [--consent-once-upload]
//!                  [--format human|jsonl]
//! av-cli detonate --sandbox windows --config CFG <FILE> [--consent-once] [--run-secs N]
//!                  [--networking] [--format human|jsonl]       (local Windows Sandbox, crate::wsb)
//! av-cli analyze --config CFG <FILE> [--detonate] [--lookup-only] [--consent-once]
//!                 [--consent-once-upload] [--consent-once-llm] [--dry-run]
//!                [--rules DIR]... [--no-builtin-rules] [--hashdb FILE] [--format human|jsonl]
//! av-cli analysis-log verify (--config CFG | --log FILE) [--format human|jsonl]
//! ```
//!
//! Everything is off by default: without a configuration file nothing can be sent, and without
//! a consent recorded in the analysis log (or `--consent-once`) nothing is sent and the refusal
//! is logged. The configuration is TOML (`docs/PHASE11_PLAN.md` §3); secrets are named there
//! (environment variable or file), never written in it.
//!
//! Exit codes: 0 clean, 1 suspicious, 2 malicious (combined verdict), 3 when a requested step
//! failed or was refused and nothing worse was found, or on usage/configuration errors.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use av_core::{Decision, Policy, Signal, Verdict, decide};
use av_detonate::backend::{self, BackendKind, CheckState, DetonationRequest, PreflightReport};
use av_detonate::client::{CapeClient, CapeConfig, ConsentMode, Detonation, Sample, SystemClock};
use av_llm::analyst::{self, Analysis};
use av_llm::evidence::{EvidenceSummary, ObjectInfo};
use av_llm::provider::{
    AnthropicProvider, DEFAULT_ANTHROPIC_MODEL, LlmProvider, OpenAiCompatibleProvider,
};
use av_remote::consent::{self, ConsentState, Scope};
use av_remote::endpoint::Endpoint;
use av_remote::http::{HttpTransport, system_transport};
use av_remote::log::{AnalysisLog, LogRecord};
use av_remote::secret::{self, Secret, SecretSource};
use av_scan::engine::ObjectReport;
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::{EngineOptions, build_engine, collect_targets, display_safe, run_scan};

/// Largest file `detonate`/`analyze` read for upload (MiB) unless the configuration says less.
pub const DEFAULT_MAX_UPLOAD_MB: u64 = 128;
/// Longest configuration file accepted.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Which sandbox `detonate` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum SandboxKind {
    /// A CAPE server over its REST API (`[cape]`, Phase 11).
    #[default]
    Cape,
    /// A local Windows Sandbox on this PC (`[wsb]`, `docs/WSB_PLAN.md`).
    Windows,
}

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutFormat {
    /// Human-readable text.
    Human,
    /// One JSON object.
    Jsonl,
}

/// Phase 11 top-level commands (flattened into `av-cli`'s command list).
#[derive(Debug, Subcommand)]
pub enum RemoteCommand {
    /// Grant, revoke or show consent for sending data off the device (Phase 11).
    Consent {
        /// Phase 11 configuration file (TOML).
        #[arg(long)]
        config: PathBuf,
        /// What to do.
        #[command(subcommand)]
        command: ConsentCommand,
    },
    /// Detonate a file in the configured CAPE sandbox (hash lookup first) or, with
    /// `--sandbox windows`, in a local Windows Sandbox (opt-in, consent needed).
    Detonate {
        /// Phase 11 configuration file (TOML).
        #[arg(long)]
        config: PathBuf,
        /// The file (not needed with --preflight).
        #[arg(required_unless_present = "preflight")]
        file: Option<PathBuf>,
        /// Which sandbox: a CAPE server or a local Windows Sandbox (default: `[detonation]
        /// backend` in the configuration, else cape).
        #[arg(long, value_enum)]
        sandbox: Option<SandboxKind>,
        /// Only check whether the backend can run here and print the checks (sends nothing,
        /// starts nothing).
        #[arg(long)]
        preflight: bool,
        /// Windows Sandbox: recording time in seconds (10..=600; default `[wsb] run_secs` or 60).
        #[arg(long)]
        run_secs: Option<u32>,
        /// Windows Sandbox: give the sandbox a network adapter (needs its own consent).
        #[arg(long)]
        networking: bool,
        /// Only look up the hash; never upload the file.
        #[arg(long)]
        lookup_only: bool,
        /// Record a consent for this run only (instead of a persistent `consent grant`) for the
        /// hash lookup.
        #[arg(long)]
        consent_once: bool,
        /// Record a consent for this run only for uploading the file (separate from the lookup).
        #[arg(long)]
        consent_once_upload: bool,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutFormat::Human)]
        format: OutFormat,
    },
    /// Scan a file and ask the optional LLM analyst for one vote (opt-in, consent needed).
    Analyze {
        /// Phase 11 configuration file (TOML).
        #[arg(long)]
        config: PathBuf,
        /// The file.
        file: PathBuf,
        /// Also detonate the file in the configured sandbox first.
        #[arg(long)]
        detonate: bool,
        /// With --detonate: only look up the hash; never upload the file.
        #[arg(long)]
        lookup_only: bool,
        /// Record a consent for this run only for the hash lookup.
        #[arg(long)]
        consent_once: bool,
        /// Record a consent for this run only for uploading the file (with --detonate).
        #[arg(long)]
        consent_once_upload: bool,
        /// Record a consent for this run only for sending the evidence summary to the LLM.
        #[arg(long)]
        consent_once_llm: bool,
        /// Show the evidence that would be sent to the LLM, send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Extra YARA rule directory (repeatable).
        #[arg(long = "rules")]
        rule_dirs: Vec<PathBuf>,
        /// Do not load the built-in rule pack.
        #[arg(long)]
        no_builtin_rules: bool,
        /// SHA-256 hash database file.
        #[arg(long)]
        hashdb: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutFormat::Human)]
        format: OutFormat,
    },
    /// Inspect the analysis log of Phase 11.
    AnalysisLog {
        /// What to do.
        #[command(subcommand)]
        command: AnalysisLogCommand,
    },
}

/// `av-cli consent …`.
#[derive(Debug, Subcommand)]
pub enum ConsentCommand {
    /// Show the notice for a scope and, with --accept, record the consent.
    Grant {
        /// `cape-lookup`, `cape-upload`, `llm` or `local-sandbox`.
        scope: String,
        /// `local-sandbox` only: the consent for runs with networking.
        #[arg(long)]
        networking: bool,
        /// Accept the notice shown (without it nothing is recorded).
        #[arg(long)]
        accept: bool,
    },
    /// Withdraw a consent.
    Revoke {
        /// `cape-lookup`, `cape-upload`, `llm` or `local-sandbox`.
        scope: String,
        /// `local-sandbox` only: the consent for runs with networking.
        #[arg(long)]
        networking: bool,
    },
    /// Show the consent state of every scope for the configured endpoints.
    Status,
}

/// `av-cli analysis-log …`.
#[derive(Debug, Subcommand)]
pub enum AnalysisLogCommand {
    /// Verify the hash chain and summarise the records.
    Verify {
        /// Phase 11 configuration file (the log path is taken from it).
        #[arg(long, conflicts_with = "log")]
        config: Option<PathBuf>,
        /// The log file itself.
        #[arg(long)]
        log: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutFormat::Human)]
        format: OutFormat,
    },
}

// ---------------------------------------------------------------------------------------------
// Configuration

/// The Phase 11 configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// The analysis log.
    pub log: LogSection,
    /// Which detonation backend is the default (optional; cape when absent).
    #[serde(default)]
    pub detonation: Option<DetonationSection>,
    /// The CAPE sandbox (optional).
    #[serde(default)]
    pub cape: Option<CapeSection>,
    /// The LLM analyst (optional).
    #[serde(default)]
    pub llm: Option<LlmSection>,
    /// Local detonation in Windows Sandbox (optional; defaults apply without it).
    #[serde(default)]
    pub wsb: Option<crate::wsb::WsbSection>,
}

/// `[detonation]`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetonationSection {
    /// `cape` or `windows-sandbox`.
    pub backend: BackendKind,
}

/// `[log]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSection {
    /// Log file; relative paths are relative to the configuration file's directory.
    pub path: PathBuf,
}

/// `[cape]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapeSection {
    /// The `apiv2` base URL, e.g. `https://cape.lab.example/apiv2`.
    pub endpoint: String,
    /// Environment variable holding the API token.
    #[serde(default)]
    pub token_env: Option<String>,
    /// File holding the API token.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Allow `http://` to a non-loopback host (host-only lab network).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Overall deadline in seconds (default 1200).
    #[serde(default)]
    pub deadline_secs: Option<u64>,
    /// First poll interval in seconds (default 10).
    #[serde(default)]
    pub poll_initial_secs: Option<u64>,
    /// Longest poll interval in seconds (default 60).
    #[serde(default)]
    pub poll_max_secs: Option<u64>,
    /// Largest report in MiB (default 64).
    #[serde(default)]
    pub max_report_mb: Option<u64>,
    /// Largest file uploaded in MiB (default 128).
    #[serde(default)]
    pub max_upload_mb: Option<u64>,
}

/// LLM API flavour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    /// The Claude Messages API.
    Anthropic,
    /// An OpenAI-compatible chat-completions server (e.g. a local model on loopback).
    OpenaiCompatible,
}

/// `[llm]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmSection {
    /// API flavour.
    pub provider: ProviderKind,
    /// API base URL, e.g. `https://api.anthropic.com` or `http://127.0.0.1:11434`.
    pub endpoint: String,
    /// Model id (Anthropic default `claude-opus-5-5`; required for openai-compatible).
    #[serde(default)]
    pub model: Option<String>,
    /// Environment variable holding the API key.
    #[serde(default)]
    pub key_env: Option<String>,
    /// File holding the API key.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Allow `http://` to a non-loopback host.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Request timeout in seconds (default 120).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Output token cap (default 4096).
    #[serde(default)]
    pub max_tokens: Option<u32>,
    /// Anthropic `output_config.effort` (default `low`).
    #[serde(default)]
    pub effort: Option<String>,
    /// Anthropic server-side refusal fallback (default on).
    #[serde(default)]
    pub fallbacks: Option<bool>,
}

/// Loads and validates a configuration file.
///
/// # Errors
/// A message naming the problem (never a secret).
pub fn load_config(path: &Path) -> Result<(RemoteConfig, PathBuf), String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot open the configuration {}: {e}", path.display()))?;
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read the configuration: {e}"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err("configuration file too large".to_string());
    }
    let config: RemoteConfig =
        toml::from_str(&text).map_err(|e| format!("invalid configuration: {e}"))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let log = if config.log.path.is_absolute() {
        config.log.path.clone()
    } else {
        base.join(&config.log.path)
    };
    Ok((config, log))
}

fn secret_source(
    env: Option<&String>,
    file: Option<&PathBuf>,
    what: &str,
) -> Result<Option<SecretSource>, String> {
    match (env, file) {
        (Some(_), Some(_)) => Err(format!(
            "{what}: set either the environment variable or the file, not both"
        )),
        (Some(e), None) => Ok(Some(SecretSource::Env(e.clone()))),
        (None, Some(f)) => Ok(Some(SecretSource::File(f.clone()))),
        (None, None) => Ok(None),
    }
}

fn load_secret(source: Option<SecretSource>) -> Result<Option<Secret>, String> {
    source
        .map(|s| secret::load(&s).map_err(|e| e.to_string()))
        .transpose()
}

fn secs(v: Option<u64>, default: u64) -> Duration {
    Duration::from_secs(v.unwrap_or(default).max(1))
}

fn mib(v: Option<u64>, default: u64) -> usize {
    usize::try_from(v.unwrap_or(default).max(1).saturating_mul(1024 * 1024)).unwrap_or(usize::MAX)
}

fn cape_endpoint(section: &CapeSection) -> Result<Endpoint, String> {
    Endpoint::parse(&section.endpoint, section.allow_insecure_http)
        .map_err(|e| format!("[cape] endpoint: {e}"))
}

fn llm_endpoint(section: &LlmSection) -> Result<Endpoint, String> {
    Endpoint::parse(&section.endpoint, section.allow_insecure_http)
        .map_err(|e| format!("[llm] endpoint: {e}"))
}

fn cape_config(section: &CapeSection) -> Result<CapeConfig, String> {
    let token = load_secret(secret_source(
        section.token_env.as_ref(),
        section.token_file.as_ref(),
        "[cape] token",
    )?)?;
    let mut c = CapeConfig::new(cape_endpoint(section)?, token);
    c.deadline = secs(section.deadline_secs, 1200);
    c.poll_initial = secs(section.poll_initial_secs, 10);
    c.poll_max = secs(section.poll_max_secs, 60).max(c.poll_initial);
    c.max_report_bytes = mib(section.max_report_mb, 64);
    Ok(c)
}

/// The backend: the command line's `--sandbox`, else `[detonation] backend`, else cape.
fn resolve_backend(config_path: &Path, cli: Option<SandboxKind>) -> Result<BackendKind, String> {
    if let Some(k) = cli {
        return Ok(match k {
            SandboxKind::Cape => BackendKind::Cape,
            SandboxKind::Windows => BackendKind::WindowsSandbox,
        });
    }
    let (config, _) = load_config(config_path)?;
    Ok(config.detonation.map(|d| d.backend).unwrap_or_default())
}

/// `detonate --preflight`: the backend's checks; exit 0 ready, 3 not ready.
fn run_preflight(
    out: &mut dyn Write,
    config_path: &Path,
    backend: BackendKind,
    networking: bool,
    format: OutFormat,
) -> ExitCode {
    let (config, log_path) = match load_config(config_path) {
        Ok(c) => c,
        Err(e) => return err(out, &e),
    };
    let report: PreflightReport = match backend {
        BackendKind::Cape => {
            let c = config.cape.as_ref();
            backend::cape_report(
                c.map(|c| c.endpoint.as_str()),
                c.is_some_and(|c| c.allow_insecure_http),
                c.is_some_and(|c| c.token_env.is_some() || c.token_file.is_some()),
            )
        }
        BackendKind::WindowsSandbox => {
            let section = config.wsb.clone().unwrap_or_default();
            let base = config_path.parent().unwrap_or_else(|| Path::new("."));
            let opts = match crate::wsb::options(
                &section,
                base,
                &log_path,
                crate::wsb::WsbCli {
                    networking,
                    ..crate::wsb::WsbCli::default()
                },
                PathBuf::new(),
            ) {
                Ok(o) => o,
                Err(e) => return err(out, &e),
            };
            let mut host = av_detonate::wsb::host::system_host();
            let facts = host.facts();
            let resources = host.resources(&opts.work_dir);
            backend::windows_sandbox_report(facts.as_ref(), &resources, opts.memory_mb)
        }
    };
    match format {
        OutFormat::Jsonl => {
            if let Ok(line) = serde_json::to_string(&report) {
                let _ = writeln!(out, "{line}");
            }
        }
        OutFormat::Human => {
            let _ = writeln!(
                out,
                "{} backend: {}",
                report.backend,
                if report.ready { "ready" } else { "NOT ready" }
            );
            for c in &report.checks {
                let state = match c.state {
                    CheckState::Ok => "ok",
                    CheckState::Attention => "attention",
                    CheckState::Blocking => "BLOCKING",
                    CheckState::Unknown => "unknown",
                };
                let _ = writeln!(
                    out,
                    "  {:<15} {state:<10} {}",
                    c.id,
                    display_safe(&c.detail)
                );
            }
        }
    }
    if report.ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn endpoint_for(config: &RemoteConfig, scope: Scope, networking: bool) -> Result<String, String> {
    if networking && scope != Scope::LocalSandbox {
        return Err("--networking applies only to the local-sandbox scope".to_string());
    }
    match scope {
        Scope::LocalSandbox => Ok(av_detonate::wsb::runner::endpoint(networking).to_string()),
        Scope::CapeLookup | Scope::CapeUpload => {
            let s = config
                .cape
                .as_ref()
                .ok_or("the configuration has no [cape] section")?;
            Ok(cape_endpoint(s)?.to_string())
        }
        Scope::Llm => {
            let s = config
                .llm
                .as_ref()
                .ok_or("the configuration has no [llm] section")?;
            Ok(llm_endpoint(s)?.to_string())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Output records

/// The JSON result of `detonate` and `analyze`.
#[derive(Debug, Clone, Serialize)]
pub struct AnalysisRecord {
    /// `"analysis"`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// The file as given (display text).
    pub path: String,
    /// SHA-256 of the file.
    pub sha256: String,
    /// Static scan result (analyze only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_decision: Option<Decision>,
    /// Detonation result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detonation: Option<DetonationOut>,
    /// Why detonation gave no report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detonation_error: Option<String>,
    /// The exact evidence sent to (or, with --dry-run, prepared for) the LLM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
    /// The LLM vote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmOut>,
    /// Why there is no LLM vote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_error: Option<String>,
    /// Nothing was sent (--dry-run).
    pub dry_run: bool,
    /// The combined decision over every signal (static + detonation + LLM).
    pub combined: Decision,
    /// The analysis log written.
    pub log: String,
}

/// Detonation part of [`AnalysisRecord`].
#[derive(Debug, Clone, Serialize)]
pub struct DetonationOut {
    /// CAPE task id.
    pub task_id: u64,
    /// The report was reused (nothing uploaded).
    pub reused: bool,
    /// SHA-256 of the report body.
    pub report_sha256: String,
    /// Facts kept from the report.
    pub facts: av_detonate::report::DetonationFacts,
    /// Signals of source `Detonation`.
    pub signals: Vec<Signal>,
}

/// LLM part of [`AnalysisRecord`].
#[derive(Debug, Clone, Serialize)]
pub struct LlmOut {
    /// Model.
    pub model: String,
    /// The accepted vote.
    pub vote: av_llm::vote::Vote,
    /// Its signal.
    pub signal: Signal,
}

fn exit_for(verdict: Verdict, failed: bool) -> ExitCode {
    match verdict {
        Verdict::Malicious => ExitCode::from(2),
        Verdict::Suspicious => ExitCode::from(1),
        Verdict::Clean if failed => ExitCode::from(3),
        Verdict::Clean => ExitCode::SUCCESS,
    }
}

fn err(out: &mut dyn Write, message: &str) -> ExitCode {
    let _ = out.flush();
    eprintln!("error: {}", display_safe(message));
    ExitCode::from(3)
}

/// Runs a Phase 11 command.
pub fn run(out: &mut dyn Write, command: RemoteCommand) -> ExitCode {
    match command {
        RemoteCommand::Consent { config, command } => run_consent(out, &config, command),
        RemoteCommand::Detonate {
            config,
            file,
            sandbox,
            preflight,
            run_secs,
            networking,
            lookup_only,
            consent_once,
            consent_once_upload,
            format,
        } => {
            let backend = match resolve_backend(&config, sandbox) {
                Ok(b) => b,
                Err(e) => return err(out, &e),
            };
            let request = DetonationRequest {
                backend: Some(backend),
                file: file
                    .as_ref()
                    .map(|f| f.display().to_string())
                    .unwrap_or_else(|| "-".to_string()),
                consent_once,
                networking,
                run_secs,
                lookup_only,
            };
            if let Err(e) = request.validate(backend) {
                return err(out, &e);
            }
            if consent_once_upload && backend != BackendKind::Cape {
                return err(
                    out,
                    "--consent-once-upload applies only to the cape backend",
                );
            }
            if preflight {
                return run_preflight(out, &config, backend, networking, format);
            }
            let Some(file) = file else {
                return err(out, "no file given");
            };
            match backend {
                BackendKind::WindowsSandbox => crate::wsb::run_detonate(
                    out,
                    &config,
                    &file,
                    crate::wsb::WsbCli {
                        run_secs,
                        networking,
                        consent_once,
                    },
                    format,
                ),
                BackendKind::Cape => run_detonate(
                    out,
                    &config,
                    &file,
                    ConsentMode {
                        once: consent_once,
                        once_upload: consent_once_upload,
                        allow_upload: !lookup_only,
                    },
                    format,
                ),
            }
        }
        RemoteCommand::Analyze {
            config,
            file,
            detonate,
            lookup_only,
            consent_once,
            consent_once_upload,
            consent_once_llm,
            dry_run,
            rule_dirs,
            no_builtin_rules,
            hashdb,
            format,
        } => {
            let engine_options = EngineOptions {
                builtin_rules: !no_builtin_rules,
                rule_dirs,
                hashdb,
                ..EngineOptions::default()
            };
            let opts = AnalyzeOptions {
                detonate,
                mode: ConsentMode {
                    once: consent_once,
                    once_upload: consent_once_upload,
                    allow_upload: !lookup_only,
                },
                once_llm: consent_once_llm,
                dry_run,
                format,
            };
            run_analyze(out, &config, &file, &engine_options, opts)
        }
        RemoteCommand::AnalysisLog {
            command:
                AnalysisLogCommand::Verify {
                    config,
                    log,
                    format,
                },
        } => run_verify(out, config.as_deref(), log.as_deref(), format),
    }
}

fn run_consent(out: &mut dyn Write, config_path: &Path, command: ConsentCommand) -> ExitCode {
    let (config, log_path) = match load_config(config_path) {
        Ok(c) => c,
        Err(e) => return err(out, &e),
    };
    let mut log = match AnalysisLog::open(&log_path) {
        Ok(l) => l,
        Err(e) => return err(out, &e.to_string()),
    };
    let parse = |s: &str| {
        Scope::parse(s).ok_or_else(|| {
            format!("unknown scope {s:?} (cape-lookup, cape-upload, llm, local-sandbox)")
        })
    };
    match command {
        ConsentCommand::Grant {
            scope,
            networking,
            accept,
        } => {
            let scope = match parse(&scope) {
                Ok(s) => s,
                Err(e) => return err(out, &e),
            };
            let endpoint = match endpoint_for(&config, scope, networking) {
                Ok(e) => e,
                Err(e) => return err(out, &e),
            };
            let _ = writeln!(
                out,
                "Consent notice ({scope}, version {}):\n\n{}\n\nEndpoint: {endpoint}",
                consent::NOTICE_VERSION,
                scope.notice()
            );
            if !accept {
                let _ = writeln!(
                    out,
                    "\nNothing was recorded. Re-run with --accept to grant this consent."
                );
                return ExitCode::from(3);
            }
            match log.append(consent::grant_record(scope, &endpoint)) {
                Ok(()) => {
                    let _ = writeln!(out, "\nConsent recorded in {}.", log_path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => err(out, &e.to_string()),
            }
        }
        ConsentCommand::Revoke { scope, networking } => {
            let scope = match parse(&scope) {
                Ok(s) => s,
                Err(e) => return err(out, &e),
            };
            let endpoint = match endpoint_for(&config, scope, networking) {
                Ok(e) => e,
                Err(e) => return err(out, &e),
            };
            match log.append(consent::revoke_record(scope, &endpoint)) {
                Ok(()) => {
                    let _ = writeln!(out, "Consent for {scope} at {endpoint} revoked.");
                    ExitCode::SUCCESS
                }
                Err(e) => err(out, &e.to_string()),
            }
        }
        ConsentCommand::Status => {
            for scope in Scope::ALL {
                let modes: &[bool] = if scope == Scope::LocalSandbox {
                    &[false, true]
                } else {
                    &[false]
                };
                for networking in modes {
                    let line = match endpoint_for(&config, scope, *networking) {
                        Ok(endpoint) => {
                            let state = match consent::state(log.records(), scope, &endpoint) {
                                ConsentState::Granted => "granted",
                                ConsentState::Revoked => "revoked",
                                ConsentState::NotGranted => "not granted",
                            };
                            format!("{:<13} {state:<12} {endpoint}", scope.as_str())
                        }
                        Err(_) => {
                            format!("{:<13} {:<12} (not configured)", scope.as_str(), "-")
                        }
                    };
                    let _ = writeln!(out, "{line}");
                }
            }
            ExitCode::SUCCESS
        }
    }
}

fn read_sample(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".to_string());
    }
    if u64::try_from(max).is_ok_and(|m| len > m) {
        return Err(format!(
            "file larger than the upload limit ({} MiB)",
            max / (1024 * 1024)
        ));
    }
    let mut data = Vec::new();
    file.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > max {
        return Err("file grew beyond the upload limit while reading".to_string());
    }
    Ok(data)
}

fn extension(path: &Path) -> Option<String> {
    path.extension().map(|e| e.to_string_lossy().into_owned())
}

fn detonate_file(
    log: &mut AnalysisLog,
    section: &CapeSection,
    transport: &dyn HttpTransport,
    file: &Path,
    data: &[u8],
    mode: ConsentMode,
) -> Result<Detonation, String> {
    let config = cape_config(section)?;
    let clock = SystemClock::default();
    let ext = extension(file);
    CapeClient::new(&config, transport, &clock)
        .detonate(
            log,
            Sample {
                data,
                extension: ext.as_deref(),
            },
            mode,
        )
        .map_err(|e| e.to_string())
}

fn detonation_out(d: &Detonation) -> DetonationOut {
    DetonationOut {
        task_id: d.task_id,
        reused: d.reused,
        report_sha256: d.report_sha256.clone(),
        facts: d.facts.clone(),
        signals: d.signals.clone(),
    }
}

fn print_record(out: &mut dyn Write, record: &AnalysisRecord, format: OutFormat) {
    match format {
        OutFormat::Jsonl => {
            if let Ok(line) = serde_json::to_string(record) {
                let _ = writeln!(out, "{line}");
            }
        }
        OutFormat::Human => {
            let _ = writeln!(
                out,
                "{}  sha256 {}",
                display_safe(&record.path),
                record.sha256
            );
            if let Some(s) = &record.static_decision {
                let _ = writeln!(out, "  static scan: {:?} (score {})", s.verdict, s.score);
            }
            if let Some(d) = &record.detonation {
                let score = d
                    .facts
                    .malscore
                    .map_or_else(|| "none".to_string(), |m| format!("{m:.1}"));
                let _ = writeln!(
                    out,
                    "  sandbox: task {} ({}), malscore {score}, {} signatures",
                    d.task_id,
                    if d.reused {
                        "existing report"
                    } else {
                        "new analysis"
                    },
                    d.facts.signatures_total
                );
                for s in d.signals.iter().filter(|s| s.score > 0) {
                    let _ = writeln!(
                        out,
                        "    +{:<3} {} — {}",
                        s.score,
                        s.id,
                        display_safe(&s.reason)
                    );
                }
            }
            if let Some(e) = &record.detonation_error {
                let _ = writeln!(out, "  sandbox: no report — {}", display_safe(e));
            }
            if let Some(ev) = &record.evidence {
                let label = if record.dry_run {
                    "evidence prepared (dry run, nothing sent)"
                } else {
                    "evidence sent to the LLM"
                };
                let _ = writeln!(out, "  {label}:\n    {}", ev);
            }
            if let Some(l) = &record.llm {
                let _ = writeln!(
                    out,
                    "  LLM vote ({}): {:?}, confidence {} → {} (+{}): {}",
                    display_safe(&l.model),
                    l.vote.verdict,
                    l.vote.confidence,
                    l.signal.id,
                    l.signal.score,
                    display_safe(&l.vote.rationale)
                );
            }
            if let Some(e) = &record.llm_error {
                let _ = writeln!(out, "  LLM: no vote — {}", display_safe(e));
            }
            let _ = writeln!(
                out,
                "  combined: {:?} (score {}); {} {}",
                record.combined.verdict,
                record.combined.score,
                if record.dry_run {
                    "dry run, nothing logged; log:"
                } else {
                    "logged to"
                },
                display_safe(&record.log)
            );
        }
    }
}

fn run_detonate(
    out: &mut dyn Write,
    config_path: &Path,
    file: &Path,
    mode: ConsentMode,
    format: OutFormat,
) -> ExitCode {
    let (config, log_path) = match load_config(config_path) {
        Ok(c) => c,
        Err(e) => return err(out, &e),
    };
    let Some(section) = config.cape.as_ref() else {
        return err(out, "the configuration has no [cape] section");
    };
    let data = match read_sample(file, mib(section.max_upload_mb, DEFAULT_MAX_UPLOAD_MB)) {
        Ok(d) => d,
        Err(e) => return err(out, &e),
    };
    let mut log = match AnalysisLog::open(&log_path) {
        Ok(l) => l,
        Err(e) => return err(out, &e.to_string()),
    };
    let transport = system_transport();
    let result = detonate_file(&mut log, section, &*transport, file, &data, mode);
    let (detonation, error, signals) = match result {
        Ok(d) => {
            let s = d.signals.clone();
            (Some(detonation_out(&d)), None, s)
        }
        Err(e) => (None, Some(e), Vec::new()),
    };
    let combined = decide(&signals, &Policy::default());
    let record = AnalysisRecord {
        kind: "analysis",
        path: file.display().to_string(),
        sha256: av_detonate::client::sha256_hex(&data),
        static_decision: None,
        detonation,
        detonation_error: error.clone(),
        evidence: None,
        llm: None,
        llm_error: None,
        dry_run: false,
        combined: combined.clone(),
        log: log_path.display().to_string(),
    };
    print_record(out, &record, format);
    if let Some(e) = &error {
        eprintln!("error: {}", display_safe(e));
    }
    exit_for(combined.verdict, error.is_some())
}

/// Options of `analyze`.
#[derive(Debug, Clone, Copy)]
pub struct AnalyzeOptions {
    /// Detonate first.
    pub detonate: bool,
    /// Consent mode and upload permission.
    pub mode: ConsentMode,
    /// One-run consent for sending the evidence summary to the LLM (separate scope, D-258).
    pub once_llm: bool,
    /// Show the evidence, send nothing.
    pub dry_run: bool,
    /// Output format.
    pub format: OutFormat,
}

fn flatten_signals(report: &ObjectReport, out: &mut Vec<Signal>, depth: u32) {
    out.extend(report.signals.iter().cloned());
    if depth < 8 {
        for c in &report.children {
            flatten_signals(c, out, depth.saturating_add(1));
        }
    }
}

/// Scans one file with the engine and returns its top-level report.
///
/// # Errors
/// A message when the file could not be scanned.
pub fn scan_one(engine_options: &EngineOptions, file: &Path) -> Result<ObjectReport, String> {
    let engine = build_engine(engine_options)?;
    let collected = collect_targets(&[file.to_path_buf()]);
    let mut first: Option<Result<ObjectReport, String>> = None;
    run_scan(&engine, &collected, 1, &mut |r| {
        if first.is_none() {
            first = Some(match (&r.report, &r.error) {
                (Some(rep), _) => Ok(rep.clone()),
                (None, Some(e)) => Err(e.clone()),
                (None, None) => Err("no scan result".to_string()),
            });
        }
    });
    first.unwrap_or_else(|| Err("not a regular file or not scannable".to_string()))
}

fn llm_provider<'a>(
    section: &LlmSection,
    transport: &'a dyn HttpTransport,
) -> Result<Box<dyn LlmProvider + 'a>, String> {
    let endpoint = llm_endpoint(section)?;
    let key = load_secret(secret_source(
        section.key_env.as_ref(),
        section.key_file.as_ref(),
        "[llm] key",
    )?)?;
    let timeout = secs(section.timeout_secs, 120);
    let max_tokens = section.max_tokens.unwrap_or(4096).clamp(256, 32_000);
    match section.provider {
        ProviderKind::Anthropic => {
            let key = key.ok_or("[llm] the anthropic provider needs key_env or key_file")?;
            Ok(Box::new(AnthropicProvider {
                endpoint,
                key,
                model: section
                    .model
                    .clone()
                    .unwrap_or_else(|| DEFAULT_ANTHROPIC_MODEL.to_string()),
                max_tokens,
                effort: section.effort.clone().unwrap_or_else(|| "low".to_string()),
                fallbacks: section.fallbacks.unwrap_or(true),
                timeout,
                transport,
            }))
        }
        ProviderKind::OpenaiCompatible => Ok(Box::new(OpenAiCompatibleProvider {
            endpoint,
            key,
            model: section
                .model
                .clone()
                .ok_or("[llm] the openai-compatible provider needs a model")?,
            max_tokens,
            timeout,
            transport,
        })),
    }
}

fn run_analyze(
    out: &mut dyn Write,
    config_path: &Path,
    file: &Path,
    engine_options: &EngineOptions,
    opts: AnalyzeOptions,
) -> ExitCode {
    let (config, log_path) = match load_config(config_path) {
        Ok(c) => c,
        Err(e) => return err(out, &e),
    };
    let Some(llm_section) = config.llm.as_ref() else {
        return err(out, "the configuration has no [llm] section");
    };
    let report = match scan_one(engine_options, file) {
        Ok(r) => r,
        Err(e) => return err(out, &format!("scan failed: {e}")),
    };
    let static_decision = Decision {
        verdict: report.verdict,
        score: report.score,
        reasons: report.reasons.clone(),
    };
    let mut signals = Vec::new();
    flatten_signals(&report, &mut signals, 0);

    let mut log = match AnalysisLog::open(&log_path) {
        Ok(l) => l,
        Err(e) => return err(out, &e.to_string()),
    };
    let transport = system_transport();
    let mut failed = false;

    let mut detonation = None;
    let mut detonation_error = None;
    if opts.detonate && !opts.dry_run {
        match config.cape.as_ref() {
            None => {
                detonation_error = Some("the configuration has no [cape] section".to_string());
                failed = true;
            }
            Some(section) => {
                let data = read_sample(file, mib(section.max_upload_mb, DEFAULT_MAX_UPLOAD_MB));
                match data.and_then(|d| {
                    detonate_file(&mut log, section, &*transport, file, &d, opts.mode)
                }) {
                    Ok(d) => detonation = Some(d),
                    Err(e) => {
                        detonation_error = Some(e);
                        failed = true;
                    }
                }
            }
        }
    }

    let path_text = file.to_string_lossy();
    let file_type = format!("{:?}", report.file_type);
    let object = ObjectInfo {
        sha256: &report.sha256,
        size: report.size,
        file_type: Some(&file_type),
        path: Some(&path_text),
    };
    let evidence = EvidenceSummary::build(
        &object,
        &static_decision,
        &signals,
        detonation.as_ref().map(|d| &d.facts),
    );
    let evidence_json = evidence
        .to_wire_json()
        .ok()
        .and_then(|w| serde_json::from_str::<serde_json::Value>(&w).ok());

    let mut llm = None;
    let mut llm_error = None;
    if !opts.dry_run {
        match llm_provider(llm_section, &*transport) {
            Err(e) => {
                llm_error = Some(e);
                failed = true;
            }
            Ok(provider) => {
                match analyst::analyze(&mut log, &*provider, &evidence, opts.once_llm) {
                    Ok(Analysis { vote, signal }) => {
                        llm = Some(LlmOut {
                            model: provider.model().to_string(),
                            vote,
                            signal,
                        })
                    }
                    Err(e) => {
                        llm_error = Some(e.to_string());
                        failed = true;
                    }
                }
            }
        }
    }

    // Combined: the top-level object's signals plus detonation and LLM signals; the worst child
    // verdict still counts (a container is as bad as its worst member).
    let mut all: Vec<Signal> = report.signals.clone();
    if let Some(d) = &detonation {
        all.extend(d.signals.iter().cloned());
    }
    if let Some(l) = &llm {
        all.push(l.signal.clone());
    }
    let mut combined = decide(&all, &Policy::default());
    if report.verdict > combined.verdict {
        combined.verdict = report.verdict;
        combined.score = combined.score.max(report.score);
        combined.reasons.extend(report.reasons.iter().cloned());
        combined.reasons.sort();
        combined.reasons.dedup();
    }

    let record = AnalysisRecord {
        kind: "analysis",
        path: file.display().to_string(),
        sha256: report.sha256.clone(),
        static_decision: Some(static_decision),
        detonation: detonation.as_ref().map(detonation_out),
        detonation_error,
        evidence: evidence_json,
        llm,
        llm_error,
        dry_run: opts.dry_run,
        combined: combined.clone(),
        log: log_path.display().to_string(),
    };
    print_record(out, &record, opts.format);
    for e in [&record.detonation_error, &record.llm_error]
        .into_iter()
        .flatten()
    {
        eprintln!("error: {}", display_safe(e));
    }
    exit_for(combined.verdict, failed)
}

/// The summary printed by `analysis-log verify`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifySummary {
    /// `"analysis_log"`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// The log file.
    pub path: String,
    /// The chain verified.
    pub valid: bool,
    /// Number of records.
    pub records: usize,
    /// Records per kind.
    pub kinds: std::collections::BTreeMap<String, usize>,
    /// Verification error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn kind_name(r: &LogRecord) -> String {
    serde_json::to_value(r.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn run_verify(
    out: &mut dyn Write,
    config: Option<&Path>,
    log: Option<&Path>,
    format: OutFormat,
) -> ExitCode {
    let path = match (config, log) {
        (_, Some(l)) => l.to_path_buf(),
        (Some(c), None) => match load_config(c) {
            Ok((_, p)) => p,
            Err(e) => return err(out, &e),
        },
        (None, None) => return err(out, "pass --config or --log"),
    };
    let (valid, records, error) = match std::fs::read(&path) {
        Err(e) => (
            false,
            Vec::new(),
            Some(format!("cannot read {}: {e}", path.display())),
        ),
        Ok(bytes) => match av_remote::log::verify(&bytes) {
            Ok(r) => (true, r, None),
            Err(e) => (false, Vec::new(), Some(e.to_string())),
        },
    };
    let mut kinds = std::collections::BTreeMap::new();
    for r in &records {
        let n: &mut usize = kinds.entry(kind_name(r)).or_insert(0);
        *n = n.saturating_add(1);
    }
    let summary = VerifySummary {
        kind: "analysis_log",
        path: path.display().to_string(),
        valid,
        records: records.len(),
        kinds,
        error,
    };
    match format {
        OutFormat::Jsonl => {
            if let Ok(line) = serde_json::to_string(&summary) {
                let _ = writeln!(out, "{line}");
            }
        }
        OutFormat::Human => {
            if valid {
                let _ = writeln!(
                    out,
                    "{}: hash chain valid, {} records",
                    display_safe(&summary.path),
                    summary.records
                );
                for (k, n) in &summary.kinds {
                    let _ = writeln!(out, "  {k:<24} {n}");
                }
            } else {
                let _ = writeln!(
                    out,
                    "{}: INVALID — {}",
                    display_safe(&summary.path),
                    display_safe(summary.error.as_deref().unwrap_or(""))
                );
            }
        }
    }
    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}
