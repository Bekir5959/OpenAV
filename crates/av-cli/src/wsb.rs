// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Local detonation in Windows Sandbox (`docs/WSB_PLAN.md`, D-420..D-426).
//!
//! ```text
//! av-cli detonate --sandbox windows --config CFG <FILE> [--consent-once] [--run-secs N]
//!                 [--networking] [--format human|jsonl]
//! av-cli wsb-record --inside-windows-sandbox --job FILE --out DIR   (hidden; inside the sandbox)
//! ```
//!
//! `detonate --sandbox windows` runs on the host: it never executes the file there. It copies the
//! file, this program and a job file into a read-only folder of a fresh Windows Sandbox and
//! starts it; inside, `wsb-record` (this program again) runs the ETW sensor and the behaviour
//! engine, starts the file, records for N seconds, writes `result.json` and shuts the sandbox
//! down. The host closes the sandbox in every case and maps the bounded result to `Detonation`
//! signals (`av_detonate::wsb`).
//!
//! Configuration: the Phase 11 file's `[log]` section and an optional `[wsb]` section.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use av_behavior::{DeviceMap, Engine, EngineConfig, EtwConfig, EtwError, EtwStats, Event};
use av_core::{Decision, Policy, Signal, decide};
use av_detonate::client::{SystemClock, sha256_hex};
use av_detonate::wsb::config::{JOB_FILE, RESULT_FILE, RESULT_TEMP_FILE, SANDBOX_IN, SANDBOX_OUT};
use av_detonate::wsb::host::system_host;
use av_detonate::wsb::job::{Job, Launch, MAX_JOB_BYTES, RUN_SECS_RANGE, parse_job};
use av_detonate::wsb::record::Recorder;
use av_detonate::wsb::result::{DEFAULT_MAX_RESULT_BYTES, NetworkOp, RegistryOp, WsbResult};
use av_detonate::wsb::runner::{DEFAULT_TIMEOUT_MARGIN, WsbOptions, run};
use av_remote::log::AnalysisLog;
use serde::{Deserialize, Serialize};

use crate::display_safe;
use crate::remote::{OutFormat, load_config};

/// Largest file detonated in the sandbox unless `[wsb] max_sample_mb` says otherwise (MiB).
pub const DEFAULT_MAX_SAMPLE_MB: u64 = 128;
/// The Windows Sandbox account the recorder must run as.
pub const SANDBOX_USER: &str = "WDAGUtilityAccount";
/// How long the recorder lets the sensor start before it starts the sample.
pub const SENSOR_WARMUP: Duration = Duration::from_secs(2);
/// Extra sensor time after the run so the sensor's reorder holdback is flushed.
pub const SENSOR_FLUSH: Duration = Duration::from_secs(4);
/// Where the recorder copies the sample inside the sandbox.
pub const SANDBOX_RUN_DIR: &str = av_detonate::wsb::config::SANDBOX_RUN;

/// `[wsb]` in the Phase 11 configuration file (every key optional).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsbSection {
    /// Directory for the run directories; relative to the configuration file's directory.
    /// Default: `wsb` next to the analysis log.
    #[serde(default)]
    pub work_dir: Option<PathBuf>,
    /// Recording time in seconds (10..=600, default 60).
    #[serde(default)]
    pub run_secs: Option<u32>,
    /// Overall timeout in seconds (default run seconds + 180).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Sandbox memory in MiB (2048..=16384, default 4096).
    #[serde(default)]
    pub memory_mb: Option<u32>,
    /// Give the sandbox a network adapter by default (off unless set; its own consent).
    #[serde(default)]
    pub networking: bool,
    /// Largest result file in MiB (default 8).
    #[serde(default)]
    pub max_result_mb: Option<u64>,
    /// Largest output folder in MiB (default 64).
    #[serde(default)]
    pub max_output_mb: Option<u64>,
    /// Largest file detonated in MiB (default 128).
    #[serde(default)]
    pub max_sample_mb: Option<u64>,
}

/// Command-line choices of one `detonate --sandbox windows` run.
#[derive(Debug, Clone, Copy, Default)]
pub struct WsbCli {
    /// `--run-secs`.
    pub run_secs: Option<u32>,
    /// `--networking`.
    pub networking: bool,
    /// `--consent-once`.
    pub consent_once: bool,
}

fn mib(v: Option<u64>, default: u64) -> u64 {
    v.unwrap_or(default).max(1).saturating_mul(1024 * 1024)
}

/// The runner options for `section` and the command line; `base` is the configuration file's
/// directory, `log_path` the analysis log.
///
/// # Errors
/// Out-of-range values or a missing current program.
pub fn options(
    section: &WsbSection,
    base: &Path,
    log_path: &Path,
    cli: WsbCli,
    recorder_exe: PathBuf,
) -> Result<WsbOptions, String> {
    let work_dir = match &section.work_dir {
        Some(d) if d.is_absolute() => d.clone(),
        Some(d) => base.join(d),
        None => log_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("wsb"),
    };
    let mut o = WsbOptions::new(work_dir, recorder_exe);
    o.run_secs = cli.run_secs.or(section.run_secs).unwrap_or(o.run_secs);
    if !RUN_SECS_RANGE.contains(&o.run_secs) {
        return Err(format!(
            "run seconds {} outside {}..={}",
            o.run_secs,
            RUN_SECS_RANGE.start(),
            RUN_SECS_RANGE.end()
        ));
    }
    o.timeout = section.timeout_secs.map_or_else(
        || Duration::from_secs(u64::from(o.run_secs)).saturating_add(DEFAULT_TIMEOUT_MARGIN),
        Duration::from_secs,
    );
    if o.timeout <= Duration::from_secs(u64::from(o.run_secs)) {
        return Err("[wsb] timeout_secs must be longer than the run seconds".to_string());
    }
    o.memory_mb = section.memory_mb.unwrap_or(o.memory_mb);
    o.networking = cli.networking || section.networking;
    o.consent_once = cli.consent_once;
    o.max_result_bytes = usize::try_from(mib(section.max_result_mb, 8)).unwrap_or(usize::MAX);
    o.max_output_bytes = mib(section.max_output_mb, 64);
    Ok(o)
}

// ---------------------------------------------------------------------------------------------
// Host side

/// Sandbox part of [`WsbRecord`].
#[derive(Debug, Clone, Serialize)]
pub struct WsbOut {
    /// The run directory (the `.wsb` file and `out/result.json`).
    pub run_dir: String,
    /// SHA-256 of the result file.
    pub result_sha256: String,
    /// Whether every sandbox process was gone afterwards.
    pub sandbox_closed: bool,
    /// The parsed result.
    pub result: WsbResult,
    /// Signals of source `Detonation`.
    pub signals: Vec<Signal>,
}

/// The JSON result of `detonate --sandbox windows`.
#[derive(Debug, Clone, Serialize)]
pub struct WsbRecord {
    /// `"analysis"`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// `"windows-sandbox"`.
    pub backend: &'static str,
    /// The file as given (display text).
    pub path: String,
    /// SHA-256 of the file.
    pub sha256: String,
    /// The run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<WsbOut>,
    /// Why there is no result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_error: Option<String>,
    /// The decision over the run's signals (`Suspicious` at most, D-425).
    pub combined: Decision,
    /// The analysis log written.
    pub log: String,
}

fn read_sample(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > max {
        return Err(format!(
            "file larger than the sandbox limit ({} MiB)",
            max / (1024 * 1024)
        ));
    }
    let mut data = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > max {
        return Err("file grew beyond the sandbox limit while reading".to_string());
    }
    Ok(data)
}

/// `detonate --sandbox windows`.
pub fn run_detonate(
    out: &mut dyn Write,
    config_path: &Path,
    file: &Path,
    cli: WsbCli,
    format: OutFormat,
) -> ExitCode {
    let fail = |out: &mut dyn Write, m: &str| {
        let _ = out.flush();
        eprintln!("error: {}", display_safe(m));
        ExitCode::from(3)
    };
    let (config, log_path) = match load_config(config_path) {
        Ok(c) => c,
        Err(e) => return fail(out, &e),
    };
    let section = config.wsb.clone().unwrap_or_default();
    let base = config_path.parent().unwrap_or_else(|| Path::new("."));
    let recorder = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return fail(out, &format!("cannot find this program: {e}")),
    };
    let opts = match options(&section, base, &log_path, cli, recorder) {
        Ok(o) => o,
        Err(e) => return fail(out, &e),
    };
    let data = match read_sample(file, mib(section.max_sample_mb, DEFAULT_MAX_SAMPLE_MB)) {
        Ok(d) => d,
        Err(e) => return fail(out, &e),
    };
    let mut log = match AnalysisLog::open(&log_path) {
        Ok(l) => l,
        Err(e) => return fail(out, &e.to_string()),
    };
    let ext = file
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut host = system_host();
    let clock = SystemClock::default();
    if format == OutFormat::Human {
        let _ = writeln!(
            out,
            "Starting Windows Sandbox for {} s (network {}); the window closes by itself…",
            opts.run_secs,
            if opts.networking { "ON" } else { "off" }
        );
        let _ = out.flush();
    }
    let outcome = run(&mut *host, &clock, &mut log, &data, &ext, &opts);
    let (sandbox, error, signals, closed) = match outcome {
        Ok(r) => {
            let s = r.signals.clone();
            let closed = r.sandbox_closed;
            (
                Some(WsbOut {
                    run_dir: r.run_dir.display().to_string(),
                    result_sha256: r.result_sha256,
                    sandbox_closed: r.sandbox_closed,
                    result: r.result,
                    signals: r.signals,
                }),
                None,
                s,
                closed,
            )
        }
        Err(e) => (None, Some(e.to_string()), Vec::new(), true),
    };
    let combined = decide(&signals, &Policy::default());
    let record = WsbRecord {
        kind: "analysis",
        backend: "windows-sandbox",
        path: file.display().to_string(),
        sha256: sha256_hex(&data),
        sandbox,
        sandbox_error: error.clone(),
        combined: combined.clone(),
        log: log_path.display().to_string(),
    };
    print_record(out, &record, format);
    if let Some(e) = &error {
        eprintln!("error: {}", display_safe(e));
    }
    if !closed {
        eprintln!(
            "warning: Windows Sandbox could not be closed; close its window yourself before the next run"
        );
    }
    let failed = error.is_some() || !closed;
    match combined.verdict {
        av_core::Verdict::Malicious => ExitCode::from(2),
        av_core::Verdict::Suspicious => ExitCode::from(1),
        av_core::Verdict::Clean if failed => ExitCode::from(3),
        av_core::Verdict::Clean => ExitCode::SUCCESS,
    }
}

/// Prints a record (strings escaped for the terminal).
pub fn print_record(out: &mut dyn Write, record: &WsbRecord, format: OutFormat) {
    if format == OutFormat::Jsonl {
        if let Ok(line) = serde_json::to_string(record) {
            let _ = writeln!(out, "{line}");
        }
        return;
    }
    let _ = writeln!(
        out,
        "{}  sha256 {}",
        display_safe(&record.path),
        record.sha256
    );
    if let Some(s) = &record.sandbox {
        let r = &s.result;
        match (&r.start_error, r.sample_pid) {
            (Some(e), _) => {
                let _ = writeln!(out, "  sample not started: {}", display_safe(e));
            }
            (None, Some(pid)) => {
                let _ = writeln!(
                    out,
                    "  sample started as pid {pid}, recorded {} s",
                    r.run_secs
                );
            }
            (None, None) => {}
        }
        let _ = writeln!(
            out,
            "  process tree ({} of {}):",
            r.processes.len(),
            r.processes_total
        );
        for p in &r.processes {
            let exit = p
                .exit_code
                .map_or_else(|| "running".to_string(), |c| format!("exit {c}"));
            let _ = writeln!(
                out,
                "    pid {} (parent {}) {} [{exit}]",
                p.pid,
                p.parent_pid,
                display_safe(&p.command_line)
            );
        }
        let set_values = r
            .registry
            .iter()
            .filter(|k| k.op == RegistryOp::SetValue)
            .count();
        let dns = r.network.iter().filter(|n| n.op == NetworkOp::Dns).count();
        let _ = writeln!(
            out,
            "  file events {}, registry events {} ({set_values} values set), network attempts {} ({dns} DNS)",
            r.files_total, r.registry_total, r.network_total
        );
        for k in r
            .registry
            .iter()
            .filter(|k| k.op == RegistryOp::SetValue)
            .take(20)
        {
            let _ = writeln!(
                out,
                "    set {} \\ {}",
                display_safe(&k.key),
                display_safe(k.value.as_deref().unwrap_or(""))
            );
        }
        for a in &r.alerts {
            let _ = writeln!(
                out,
                "  ALERT {} {} [{}] pid {} — ATT&CK {}",
                a.rule_id,
                display_safe(&a.rule_name),
                if a.in_tree {
                    "sample tree"
                } else {
                    "other process"
                },
                a.pid,
                a.attack.join(", ")
            );
        }
        for sig in &s.signals {
            if sig.score > 0 || sig.id.ends_with("INCOMPLETE") {
                let _ = writeln!(
                    out,
                    "    +{:<3} {} — {}",
                    sig.score,
                    sig.id,
                    display_safe(&sig.reason)
                );
            }
        }
        let _ = writeln!(out, "  run directory: {}", display_safe(&s.run_dir));
    }
    if let Some(e) = &record.sandbox_error {
        let _ = writeln!(out, "  sandbox: no result — {}", display_safe(e));
    }
    let _ = writeln!(
        out,
        "  verdict from this run: {:?} (score {}); logged to {}",
        record.combined.verdict,
        record.combined.score,
        display_safe(&record.log)
    );
}

// ---------------------------------------------------------------------------------------------
// Inside the sandbox

/// Refuses to record unless this is clearly the Windows Sandbox run the host prepared: the
/// explicit flag, the sandbox account and the fixed paths (D-423). A guard against starting the
/// recorder by mistake on a real PC — it executes the sample and shuts the machine down.
///
/// # Errors
/// A message naming the failed condition.
pub fn guard(inside: bool, user: Option<&str>, job: &Path, out: &Path) -> Result<(), String> {
    if !inside {
        return Err(
            "wsb-record runs only inside Windows Sandbox (it executes the file and shuts the machine down); use `detonate --sandbox windows`"
                .to_string(),
        );
    }
    if !user.is_some_and(|u| u.eq_ignore_ascii_case(SANDBOX_USER)) {
        return Err(format!(
            "wsb-record refuses to run: the user is not {SANDBOX_USER}, so this is not Windows Sandbox"
        ));
    }
    let want_job = format!(r"{SANDBOX_IN}\{JOB_FILE}");
    let same = |p: &Path, want: &str| p.to_str().is_some_and(|s| s.eq_ignore_ascii_case(want));
    if !same(job, &want_job) || !same(out, SANDBOX_OUT) {
        return Err(format!(
            "wsb-record refuses to run: expected --job {want_job} --out {SANDBOX_OUT}"
        ));
    }
    Ok(())
}

/// The folders of one recording.
#[derive(Debug, Clone)]
pub struct RecordPaths {
    /// The read-only input folder (job, sample).
    pub input: PathBuf,
    /// The job file.
    pub job: PathBuf,
    /// Where the sample is copied and started.
    pub run: PathBuf,
}

fn read_job(path: &Path) -> Result<Job, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open the job: {e}"))?;
    let mut bytes = Vec::new();
    file.take(
        u64::try_from(MAX_JOB_BYTES)
            .unwrap_or(4096)
            .saturating_add(1),
    )
    .read_to_end(&mut bytes)
    .map_err(|e| format!("cannot read the job: {e}"))?;
    parse_job(&bytes).map_err(|e| e.to_string())
}

/// Copies the sample out of the read-only folder and checks its hash.
fn stage_sample(paths: &RecordPaths, job: &Job) -> Result<PathBuf, String> {
    let data = std::fs::read(paths.input.join(&job.sample))
        .map_err(|e| format!("cannot read the sample: {e}"))?;
    if sha256_hex(&data) != job.sha256 {
        return Err("the sample's SHA-256 does not match the job".to_string());
    }
    std::fs::create_dir_all(&paths.run)
        .map_err(|e| format!("cannot create {}: {e}", paths.run.display()))?;
    let target = paths.run.join(&job.sample);
    std::fs::write(&target, &data).map_err(|e| format!("cannot copy the sample: {e}"))?;
    Ok(target)
}

/// Records one run: parses the job, stages the sample, runs `sensor` (with the behaviour engine
/// and the built-in rules) and starts the sample through `launcher` after `warmup`. Sensor or
/// start failures end up in the result; only an unreadable job is an error (no result can be
/// written for it).
///
/// # Errors
/// The job cannot be read or the behaviour rules cannot be loaded.
pub fn record_with<S>(
    paths: &RecordPaths,
    recorder_pid: u32,
    warmup: Duration,
    devices: DeviceMap,
    sensor: S,
    launcher: &mut (dyn FnMut(Launch, &Path) -> Result<u32, String> + Send),
) -> Result<WsbResult, String>
where
    S: FnOnce(&EtwConfig, &mut dyn FnMut(Event) -> bool, &AtomicBool) -> Result<EtwStats, EtwError>,
{
    let job = read_job(&paths.job)?;
    let rules = crate::behave::load_rules(None)?;
    let mut engine =
        Engine::new(rules, EngineConfig::default(), devices).map_err(|e| e.to_string())?;
    let mut rec = Recorder::new(&job, recorder_pid);
    let staged = match stage_sample(paths, &job) {
        Ok(p) => Some(p),
        Err(e) => {
            rec.sample_failed(&e);
            None
        }
    };
    let cfg = EtwConfig {
        session_name: "OpenAV-WSB".to_owned(),
        max_duration: Some(
            warmup
                .saturating_add(Duration::from_secs(u64::from(job.run_secs)))
                .saturating_add(SENSOR_FLUSH),
        ),
        ..EtwConfig::default()
    };
    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Result<u32, String>>();
    let launch_kind = job.launch;
    let mut launch_failed = staged.is_none();
    let apply =
        |rec: &mut Recorder, rx: &mpsc::Receiver<Result<u32, String>>, failed: &mut bool| {
            while let Ok(r) = rx.try_recv() {
                match r {
                    Ok(pid) => rec.sample_started(pid),
                    Err(e) => {
                        rec.sample_failed(&e);
                        *failed = true;
                    }
                }
            }
        };
    let stats = std::thread::scope(|s| {
        if let Some(path) = staged {
            let stop = &stop;
            s.spawn(move || {
                let mut waited = Duration::ZERO;
                while waited < warmup && !stop.load(Ordering::Relaxed) {
                    let step = Duration::from_millis(100).min(warmup.saturating_sub(waited));
                    std::thread::sleep(step);
                    waited = waited.saturating_add(step);
                }
                let r = if stop.load(Ordering::Relaxed) {
                    Err("not started: the sensor stopped first".to_string())
                } else {
                    launcher(launch_kind, &path)
                };
                let _ = tx.send(r);
            });
        } else {
            drop(tx);
        }
        let stats = sensor(
            &cfg,
            &mut |event| {
                apply(&mut rec, &rx, &mut launch_failed);
                rec.observe(&event);
                for alert in engine.process(&event) {
                    rec.alert(&alert);
                }
                !launch_failed
            },
            &stop,
        );
        stop.store(true, Ordering::Relaxed);
        stats
    });
    apply(&mut rec, &rx, &mut launch_failed);
    let m = engine.metrics();
    let engine_incomplete = m.lost_notices > 0
        || m.tree_evictions > 0
        || m.partial_evictions > 0
        || m.score_evictions > 0;
    match stats {
        Ok(st) => rec.sensor_done(
            m.events,
            st.etw_events_lost
                .saturating_add(st.realtime_buffers_lost)
                .saturating_add(st.queue_full)
                .saturating_add(st.decode_failures),
            st.lost_any() || engine_incomplete,
            None,
        ),
        Err(e) => rec.sensor_done(m.events, 0, true, Some(&e.to_string())),
    }
    Ok(rec.finish())
}

/// Writes `result.json` atomically (`result.tmp`, flushed, renamed).
///
/// # Errors
/// I/O errors, as a message.
pub fn write_result(out_dir: &Path, result: &WsbResult) -> Result<(), String> {
    let bytes = serde_json::to_vec(result).map_err(|e| e.to_string())?;
    if bytes.len() > DEFAULT_MAX_RESULT_BYTES {
        return Err("the result is larger than the host accepts".to_string());
    }
    let tmp = out_dir.join(RESULT_TEMP_FILE);
    let mut f =
        std::fs::File::create(&tmp).map_err(|e| format!("cannot create the result: {e}"))?;
    f.write_all(&bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write the result: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, out_dir.join(RESULT_FILE))
        .map_err(|e| format!("cannot publish the result: {e}"))
}

/// `wsb-record` (inside Windows Sandbox only).
#[must_use]
pub fn run_record(inside: bool, job: &Path, out: &Path) -> ExitCode {
    let user = std::env::var("USERNAME").ok();
    if let Err(e) = guard(inside, user.as_deref(), job, out) {
        eprintln!("error: {e}");
        return ExitCode::from(3);
    }
    #[cfg(windows)]
    {
        let paths = RecordPaths {
            input: PathBuf::from(SANDBOX_IN),
            job: job.to_path_buf(),
            run: PathBuf::from(SANDBOX_RUN_DIR),
        };
        let code = match record_with(
            &paths,
            std::process::id(),
            SENSOR_WARMUP,
            crate::behave::platform_devices(),
            crate::behave::platform_sensor,
            &mut win::launch,
        )
        .and_then(|r| write_result(out, &r))
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(3)
            }
        };
        win::shutdown();
        code
    }
    #[cfg(not(windows))]
    {
        let _ = (job, out);
        eprintln!("error: wsb-record runs only inside Windows Sandbox");
        ExitCode::from(3)
    }
}

#[cfg(windows)]
mod win {
    use std::path::Path;
    use std::process::{Command, Stdio};

    use av_detonate::wsb::host::system_dir;
    use av_detonate::wsb::job::Launch;

    /// Starts the staged sample by its launch kind; returns the started process id.
    pub(super) fn launch(kind: Launch, path: &Path) -> Result<u32, String> {
        let sys = system_dir().ok_or("cannot find the system directory")?;
        let mut cmd = match kind {
            Launch::Direct => Command::new(path),
            Launch::Cmd => {
                let mut c = Command::new(sys.join("cmd.exe"));
                c.args(["/d", "/c"]).arg(path);
                c
            }
            Launch::PowerShell => {
                let mut c = Command::new(sys.join(r"WindowsPowerShell\v1.0\powershell.exe"));
                c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                    .arg(path);
                c
            }
            Launch::WScript => {
                let mut c = Command::new(sys.join("wscript.exe"));
                c.arg(path);
                c
            }
            Launch::Msi => {
                let mut c = Command::new(sys.join("msiexec.exe"));
                c.arg("/i").arg(path).arg("/qn");
                c
            }
        };
        if let Some(dir) = path.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|child| child.id())
            .map_err(|e| format!("cannot start the sample: {e}"))
    }

    /// Ends the sandbox (`shutdown.exe /s /t 0`).
    pub(super) fn shutdown() {
        if let Some(sys) = system_dir() {
            let _ = Command::new(sys.join("shutdown.exe"))
                .args(["/s", "/t", "0"])
                .status();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use av_behavior::{EventKind, EventSource, ProcessKey};
    use av_detonate::wsb::result::parse_result;

    use super::*;

    #[test]
    fn guard_needs_flag_user_and_fixed_paths() {
        let job = PathBuf::from(r"C:\OpenAV\in\job.json");
        let out = PathBuf::from(r"C:\OpenAV\out");
        assert!(guard(true, Some("WDAGUtilityAccount"), &job, &out).is_ok());
        assert!(guard(true, Some("wdagutilityaccount"), &job, &out).is_ok());
        assert!(guard(false, Some("WDAGUtilityAccount"), &job, &out).is_err());
        assert!(guard(true, Some("Admin"), &job, &out).is_err());
        assert!(guard(true, None, &job, &out).is_err());
        assert!(guard(true, Some(SANDBOX_USER), Path::new(r"C:\job.json"), &out).is_err());
        assert!(guard(true, Some(SANDBOX_USER), &job, Path::new(r"C:\Users")).is_err());
    }

    #[test]
    fn options_from_section_and_cli() {
        let log = Path::new("/cfg/analysis.jsonl");
        let o = options(
            &WsbSection::default(),
            Path::new("/cfg"),
            log,
            WsbCli::default(),
            "/bin/av-cli".into(),
        )
        .unwrap();
        assert_eq!(o.work_dir, Path::new("/cfg/wsb"));
        assert_eq!((o.run_secs, o.timeout.as_secs()), (60, 240));
        assert!(!o.networking && !o.consent_once);
        let s = WsbSection {
            work_dir: Some("runs".into()),
            run_secs: Some(30),
            timeout_secs: Some(100),
            networking: true,
            ..WsbSection::default()
        };
        let o = options(
            &s,
            Path::new("/cfg"),
            log,
            WsbCli {
                run_secs: Some(20),
                consent_once: true,
                ..WsbCli::default()
            },
            "/bin/av-cli".into(),
        )
        .unwrap();
        assert_eq!(o.work_dir, Path::new("/cfg/runs"));
        assert_eq!((o.run_secs, o.timeout.as_secs()), (20, 100));
        assert!(o.networking && o.consent_once);
        for bad in [
            WsbCli {
                run_secs: Some(5),
                ..WsbCli::default()
            },
            WsbCli {
                run_secs: Some(601),
                ..WsbCli::default()
            },
        ] {
            assert!(
                options(
                    &WsbSection::default(),
                    Path::new("/"),
                    log,
                    bad,
                    "/x".into()
                )
                .is_err()
            );
        }
        let short = WsbSection {
            timeout_secs: Some(60),
            ..WsbSection::default()
        };
        assert!(options(&short, Path::new("/"), log, WsbCli::default(), "/x".into()).is_err());
    }

    fn key(pid: u32) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: u64::from(pid),
        }
    }

    fn start(pid: u32, parent: u32, image: &str, cl: &str) -> Event {
        Event {
            time: 10,
            process: key(pid),
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent: key(parent),
                image: image.into(),
                command_line: cl.into(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: EventSource::Synthetic,
        }
    }

    fn setup(sample: &[u8], ext: &str) -> (tempfile::TempDir, RecordPaths) {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in");
        std::fs::create_dir(&input).unwrap();
        let job = Job::new(ext, &sha256_hex(sample), 10).unwrap();
        std::fs::write(input.join(&job.sample), sample).unwrap();
        std::fs::write(input.join(JOB_FILE), job.to_json().unwrap()).unwrap();
        let paths = RecordPaths {
            job: input.join(JOB_FILE),
            input,
            run: dir.path().join("run"),
        };
        (dir, paths)
    }

    #[test]
    fn records_the_sample_tree_and_alerts() {
        let sample = av_testkit::eicar();
        let (_dir, paths) = setup(&sample, "bat");
        let mut launched = Vec::new();
        let mut launcher = |kind: Launch, p: &Path| {
            launched.push((kind, p.to_path_buf()));
            Ok(100)
        };
        // A scripted sensor: waits for the launch, then reports the batch file starting reg.exe
        // that writes a Run key (the built-in Run-key rule fires).
        let sensor = |cfg: &EtwConfig, sink: &mut dyn FnMut(Event) -> bool, _stop: &AtomicBool| {
            assert_eq!(cfg.session_name, "OpenAV-WSB");
            assert_eq!(
                cfg.max_duration,
                Some(Duration::from_millis(10) + Duration::from_secs(10) + SENSOR_FLUSH)
            );
            std::thread::sleep(Duration::from_millis(100));
            let cmd = r"C:\Windows\System32\cmd.exe";
            let reg = r"C:\Windows\System32\reg.exe";
            sink(start(
                100,
                7,
                cmd,
                r"cmd.exe /d /c C:\OpenAV\run\sample.bat",
            ));
            sink(start(
                101,
                100,
                reg,
                r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d calc.exe /f",
            ));
            sink(Event {
                time: 11,
                process: key(101),
                thread_id: None,
                kind: EventKind::RegistrySetValue {
                    key: r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                    value: "x".into(),
                    data_preview: Some("calc.exe".into()),
                },
                source: EventSource::Synthetic,
            });
            sink(Event {
                time: 12,
                process: key(101),
                thread_id: None,
                kind: EventKind::ProcessStop { exit_code: Some(0) },
                source: EventSource::Synthetic,
            });
            Ok(EtwStats::default())
        };
        let r = record_with(
            &paths,
            7,
            Duration::from_millis(10),
            DeviceMap::new(),
            sensor,
            &mut launcher,
        )
        .unwrap();
        assert_eq!(launched.len(), 1);
        assert_eq!(launched[0].0, Launch::Cmd);
        assert_eq!(launched[0].1, paths.run.join("sample.bat"));
        assert_eq!(std::fs::read(paths.run.join("sample.bat")).unwrap(), sample);
        assert!(r.started && r.sample_pid == Some(100));
        assert_eq!(r.processes.len(), 2);
        assert_eq!(r.processes[1].exit_code, Some(0));
        assert_eq!(r.registry.len(), 1);
        assert!(r.sensor_error.is_none());
        assert!(
            r.alerts
                .iter()
                .any(|a| a.in_tree && a.attack.iter().any(|t| t.starts_with("T1547"))),
            "{:?}",
            r.alerts
        );
        // What the recorder writes, the host accepts.
        let out = tempfile::tempdir().unwrap();
        write_result(out.path(), &r).unwrap();
        assert!(!out.path().join(RESULT_TEMP_FILE).exists());
        let bytes = std::fs::read(out.path().join(RESULT_FILE)).unwrap();
        assert_eq!(parse_result(&bytes, DEFAULT_MAX_RESULT_BYTES).unwrap(), r);
    }

    #[test]
    fn sensor_failure_and_hash_mismatch_are_recorded() {
        let sample = b"echo hi".to_vec();
        let (_dir, paths) = setup(&sample, "cmd");
        let mut launcher = |_: Launch, _: &Path| -> Result<u32, String> {
            panic!("must not launch without a sensor")
        };
        let sensor = |_: &EtwConfig, _: &mut dyn FnMut(Event) -> bool, _: &AtomicBool| {
            Err(EtwError::Unsupported)
        };
        let r = record_with(
            &paths,
            7,
            Duration::from_secs(5),
            DeviceMap::new(),
            sensor,
            &mut launcher,
        )
        .unwrap();
        assert!(!r.started);
        assert!(r.sensor_error.is_some() && r.start_error.is_some());
        assert!(r.incomplete());

        // A tampered sample is never started.
        std::fs::write(paths.input.join("sample.cmd"), b"something else").unwrap();
        let sensor = |_: &EtwConfig, _: &mut dyn FnMut(Event) -> bool, _: &AtomicBool| {
            Ok(EtwStats::default())
        };
        let r = record_with(
            &paths,
            7,
            Duration::from_millis(1),
            DeviceMap::new(),
            sensor,
            &mut launcher,
        )
        .unwrap();
        assert!(!r.started);
        assert!(r.start_error.unwrap().contains("SHA-256"));
    }

    #[test]
    fn unreadable_job_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let paths = RecordPaths {
            input: dir.path().into(),
            job: dir.path().join(JOB_FILE),
            run: dir.path().join("run"),
        };
        std::fs::write(&paths.job, b"{\"v\":1}").unwrap();
        let mut launcher = |_: Launch, _: &Path| Ok(1);
        let sensor = |_: &EtwConfig, _: &mut dyn FnMut(Event) -> bool, _: &AtomicBool| {
            Ok(EtwStats::default())
        };
        assert!(
            record_with(
                &paths,
                7,
                Duration::ZERO,
                DeviceMap::new(),
                sensor,
                &mut launcher
            )
            .is_err()
        );
    }
}
