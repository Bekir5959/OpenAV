// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! One Windows Sandbox detonation from the host's side (D-426).
//!
//! Order: job validation → preflight (including memory and disk) → consent (`local-sandbox`, D-421) → run directory (`in/`
//! with the sample as `sample.<ext>`, the recorder program and `job.json`; `out/`; the `.wsb`
//! file next to them) → `detonation_submission` record → start → wait for `out/result.json`
//! (present and unchanged for two polls) or the timeout, watching the output folder's size →
//! **always** close the sandbox → read the result without following reparse points, parse it as
//! hostile input, check it is about this sample → signals → `detonation_report` record. Every
//! failure is logged before it is returned (refusals before anything starts with outcome
//! `refused`, the rest `failed` or `timeout`). The copies of the sample and of the recorder are
//! deleted afterwards; the `.wsb` file and the result stay in the run directory.
//!
//! Time is read through [`Clock`] and the sandbox is driven through [`SandboxHost`], so the flow
//! is tested without Windows and without sleeping.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use av_core::Signal;
use av_remote::consent::{self, ConsentError, Scope};
use av_remote::log::{AnalysisLog, LogError, LogRecord, Outcome, RecordKind};
use serde_json::json;

use crate::client::{Clock, sha256_hex};
use crate::wsb::config::{
    self, ConfigError, DEFAULT_MEMORY_MB, JOB_FILE, RECORDER_EXE, RESULT_FILE, WsbSpec,
};
use crate::wsb::host::{PreflightError, SandboxHost, check_resources, preflight};
use crate::wsb::job::{DEFAULT_RUN_SECS, Job, JobError};
use crate::wsb::result::{DEFAULT_MAX_RESULT_BYTES, ResultError, WsbResult, parse_result};
use crate::wsb::signals;

/// Consent endpoint of a run without networking.
pub const ENDPOINT_OFFLINE: &str = "windows-sandbox:offline";
/// Consent endpoint of a run with networking.
pub const ENDPOINT_NETWORKED: &str = "windows-sandbox:networked";
/// Default extra time on top of the run seconds before a run counts as timed out.
pub const DEFAULT_TIMEOUT_MARGIN: Duration = Duration::from_secs(180);
/// Default cap on the output folder (bytes).
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Default cap on the output folder (entries).
pub const DEFAULT_MAX_OUTPUT_ENTRIES: usize = 4096;
/// Name of the `.wsb` file in the run directory.
pub const WSB_FILE: &str = "openav.wsb";

/// The consent endpoint for a network mode.
#[must_use]
pub const fn endpoint(networking: bool) -> &'static str {
    if networking {
        ENDPOINT_NETWORKED
    } else {
        ENDPOINT_OFFLINE
    }
}

/// Run options.
#[derive(Debug, Clone)]
pub struct WsbOptions {
    /// Directory that holds the run directories (absolute).
    pub work_dir: PathBuf,
    /// The recorder program copied into the sandbox (the running `av-cli.exe`).
    pub recorder_exe: PathBuf,
    /// Recording time in seconds.
    pub run_secs: u32,
    /// Overall time from the start of the sandbox to the result.
    pub timeout: Duration,
    /// Sandbox memory in MiB.
    pub memory_mb: u32,
    /// Give the sandbox a network adapter.
    pub networking: bool,
    /// Largest result file read.
    pub max_result_bytes: usize,
    /// Largest total size of the output folder.
    pub max_output_bytes: u64,
    /// Most entries in the output folder.
    pub max_output_entries: usize,
    /// Poll interval while waiting.
    pub poll: Duration,
    /// How long to wait for the sandbox's processes to end after stopping it.
    pub close_wait: Duration,
    /// Record a one-run consent instead of requiring a persistent one.
    pub consent_once: bool,
}

impl WsbOptions {
    /// Defaults: 60 s recording, timeout run + 180 s, 4 GiB memory, no network, result ≤ 8 MiB,
    /// output folder ≤ 64 MiB / 4,096 entries, polls every second, 30 s to close.
    #[must_use]
    pub fn new(work_dir: PathBuf, recorder_exe: PathBuf) -> Self {
        Self {
            work_dir,
            recorder_exe,
            run_secs: DEFAULT_RUN_SECS,
            timeout: Duration::from_secs(u64::from(DEFAULT_RUN_SECS))
                .saturating_add(DEFAULT_TIMEOUT_MARGIN),
            memory_mb: DEFAULT_MEMORY_MB,
            networking: false,
            max_result_bytes: DEFAULT_MAX_RESULT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_output_entries: DEFAULT_MAX_OUTPUT_ENTRIES,
            poll: Duration::from_secs(1),
            close_wait: Duration::from_secs(30),
            consent_once: false,
        }
    }
}

/// A finished run.
#[derive(Debug, Clone, PartialEq)]
pub struct WsbRun {
    /// SHA-256 of the sample.
    pub sha256: String,
    /// The run directory (holds the `.wsb` file and `out/result.json`).
    pub run_dir: PathBuf,
    /// SHA-256 of the result file.
    pub result_sha256: String,
    /// Size of the result file.
    pub result_bytes: usize,
    /// The parsed result.
    pub result: WsbResult,
    /// Signals of source `Detonation`.
    pub signals: Vec<Signal>,
    /// Whether every sandbox process was gone after closing.
    pub sandbox_closed: bool,
}

/// Why a run produced no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsbError {
    /// The file type is not supported or the options are out of range (logged as refused).
    Job(JobError),
    /// The host cannot run Windows Sandbox (logged as refused).
    Preflight(PreflightError),
    /// Consent missing (logged) or the log failed.
    Consent(ConsentError),
    /// The configuration file could not be generated.
    Config(ConfigError),
    /// File system work on the host failed.
    Io(String),
    /// The sandbox could not be started.
    Start(String),
    /// No result before the timeout.
    Timeout,
    /// The output folder grew beyond its cap (bytes, entries).
    OutputTooLarge(u64, usize),
    /// The result was rejected.
    Result(ResultError),
    /// The result is about another file.
    WrongSample,
    /// The analysis log could not be written.
    Log(LogError),
}

impl fmt::Display for WsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Job(e) => write!(f, "{e}"),
            Self::Preflight(e) => write!(f, "{e}"),
            Self::Consent(e) => write!(f, "{e}"),
            Self::Config(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "sandbox run directory: {e}"),
            Self::Start(e) => write!(f, "{e}"),
            Self::Timeout => f.write_str(
                "Windows Sandbox wrote no result before the timeout (the sample may have stopped the recorder)",
            ),
            Self::OutputTooLarge(b, n) => write!(
                f,
                "the sandbox's output folder exceeded its cap ({b} bytes, {n} entries); the sandbox was closed"
            ),
            Self::Result(e) => write!(f, "{e}"),
            Self::WrongSample => f.write_str("the sandbox result is about another file"),
            Self::Log(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WsbError {}

fn io(context: &str, e: impl fmt::Display) -> WsbError {
    WsbError::Io(format!("{context}: {e}"))
}

/// Stops the sandbox when dropped unless it was closed explicitly (also on panics).
struct Closer<'h> {
    host: &'h mut dyn SandboxHost,
    done: bool,
}

impl Closer<'_> {
    /// Stops every sandbox process and waits up to `wait` for all of them to end.
    fn close(&mut self, clock: &dyn Clock, wait: Duration, poll: Duration) -> bool {
        self.done = true;
        let start = clock.elapsed();
        loop {
            let _ = self.host.stop_all();
            match self.host.facts() {
                Ok(f) if f.running_sandbox_processes == 0 => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
            if clock.elapsed().saturating_sub(start) >= wait {
                return false;
            }
            clock.sleep(poll);
        }
    }
}

impl Drop for Closer<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.host.stop_all();
        }
    }
}

/// Total bytes and entries below `dir`, without following links; stops counting at the caps.
fn folder_usage(dir: &Path, max_entries: usize) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut entries = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            entries = entries.saturating_add(1);
            if entries > max_entries {
                return (bytes, entries);
            }
            if let Ok(m) = std::fs::symlink_metadata(e.path()) {
                bytes = bytes.saturating_add(m.len());
                if m.is_dir() {
                    stack.push(e.path());
                }
            }
        }
    }
    (bytes, entries)
}

/// Removes every entry of the output folder `dir` except the regular file `keep`, without
/// following links: a link is removed itself, a real directory with its contents
/// (`remove_dir_all` does not follow links). Returns how many top-level entries were removed;
/// failures are added to `errors`.
fn clear_output(dir: &Path, keep: &str, errors: &mut Vec<String>) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for e in rd.flatten() {
        let path = e.path();
        let Ok(m) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if m.is_file() && e.file_name() == keep {
            continue;
        }
        let gone = if m.file_type().is_symlink() {
            // A link to a directory (or a junction) is removed with `remove_dir` on Windows.
            std::fs::remove_file(&path).or_else(|_| std::fs::remove_dir(&path))
        } else if m.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match gone {
            Ok(()) => removed = removed.saturating_add(1),
            Err(err) => errors.push(format!("{}: {err}", e.file_name().to_string_lossy())),
        }
    }
    removed
}

fn read_result(path: &Path, max: usize) -> Result<Vec<u8>, WsbError> {
    let file = av_fs::open_file_no_follow(path, false)
        .map_err(|e| io("cannot open the result without following links", e))?;
    let len = file
        .file()
        .metadata()
        .map_err(|e| io("result metadata", e))?
        .len();
    if u64::try_from(max).is_ok_and(|m| len > m) {
        return Err(WsbError::Result(ResultError::TooLarge(
            usize::try_from(len).unwrap_or(usize::MAX),
        )));
    }
    let mut data = Vec::new();
    file.file()
        .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| io("cannot read the result", e))?;
    if data.len() > max {
        return Err(WsbError::Result(ResultError::TooLarge(data.len())));
    }
    Ok(data)
}

fn path_text(p: &Path) -> Result<String, WsbError> {
    p.to_str()
        .map(str::to_string)
        .ok_or_else(|| WsbError::Io(format!("path is not valid Unicode: {}", p.display())))
}

/// Creates a fresh run directory `<work>/<UTC time>-<sha8>[-n]`.
fn make_run_dir(work: &Path, sha256: &str) -> Result<PathBuf, WsbError> {
    std::fs::create_dir_all(work).map_err(|e| io("cannot create the work directory", e))?;
    let stamp: String = av_remote::time::now_rfc3339()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let base = format!("{stamp}-{}", sha256.get(..8).unwrap_or(sha256));
    for n in 0u32..100 {
        let name = if n == 0 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        let dir = work.join(name);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io("cannot create the run directory", e)),
        }
    }
    Err(WsbError::Io("no free run directory name".to_string()))
}

struct Prepared {
    run_dir: PathBuf,
    input: PathBuf,
    output: PathBuf,
    wsb: PathBuf,
}

fn prepare(opts: &WsbOptions, job: &Job, data: &[u8], work: &Path) -> Result<Prepared, WsbError> {
    let run_dir = make_run_dir(work, &job.sha256)?;
    let input = run_dir.join("in");
    let output = run_dir.join("out");
    std::fs::create_dir(&input).map_err(|e| io("cannot create the input folder", e))?;
    std::fs::create_dir(&output).map_err(|e| io("cannot create the output folder", e))?;
    let write_new = |path: &Path, bytes: &[u8]| -> Result<(), WsbError> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| io("cannot create a run file", e))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| io("cannot write a run file", e))
    };
    write_new(&input.join(&job.sample), data)?;
    let recorder =
        std::fs::read(&opts.recorder_exe).map_err(|e| io("cannot read the recorder program", e))?;
    write_new(&input.join(RECORDER_EXE), &recorder)?;
    write_new(
        &input.join(JOB_FILE),
        job.to_json().map_err(WsbError::Job)?.as_bytes(),
    )?;
    let xml = config::render(&WsbSpec {
        input_dir: path_text(&input)?,
        output_dir: path_text(&output)?,
        networking: opts.networking,
        memory_mb: opts.memory_mb,
    })
    .map_err(WsbError::Config)?;
    let wsb = run_dir.join(WSB_FILE);
    write_new(&wsb, xml.as_bytes())?;
    Ok(Prepared {
        run_dir,
        input,
        output,
        wsb,
    })
}

/// Waits for a stable result file, the output cap or the timeout.
fn wait_for_result(
    output: &Path,
    opts: &WsbOptions,
    clock: &dyn Clock,
    started_at: Duration,
) -> Result<(), WsbError> {
    let result = output.join(RESULT_FILE);
    let mut last_len: Option<u64> = None;
    loop {
        let (bytes, entries) = folder_usage(output, opts.max_output_entries);
        if bytes > opts.max_output_bytes || entries > opts.max_output_entries {
            return Err(WsbError::OutputTooLarge(bytes, entries));
        }
        let len = std::fs::symlink_metadata(&result)
            .ok()
            .filter(std::fs::Metadata::is_file)
            .map(|m| m.len())
            .filter(|l| *l > 0);
        if len.is_some() && len == last_len {
            return Ok(());
        }
        last_len = len;
        if clock.elapsed().saturating_sub(started_at) >= opts.timeout {
            return Err(WsbError::Timeout);
        }
        clock.sleep(opts.poll);
    }
}

fn failure(
    log: &mut AnalysisLog,
    sha256: &str,
    endpoint: &str,
    outcome: Outcome,
    err: WsbError,
    data: Option<serde_json::Value>,
) -> WsbError {
    let mut rec = LogRecord::new(RecordKind::DetonationFailure, outcome)
        .sha256(sha256)
        .endpoint(endpoint)
        .detail(&err.to_string());
    if let Some(d) = data {
        rec = rec.data(d);
    }
    match log.append(rec) {
        Ok(()) => err,
        Err(e) => WsbError::Log(e),
    }
}

/// Runs one detonation of `data` (a file with extension `extension`).
///
/// # Errors
/// See [`WsbError`]; every error has been logged (or is a [`WsbError::Log`]).
pub fn run(
    host: &mut dyn SandboxHost,
    clock: &dyn Clock,
    log: &mut AnalysisLog,
    data: &[u8],
    extension: &str,
    opts: &WsbOptions,
) -> Result<WsbRun, WsbError> {
    let sha256 = sha256_hex(data);
    let ep = endpoint(opts.networking);
    let job = match Job::new(&extension.to_ascii_lowercase(), &sha256, opts.run_secs) {
        Ok(j) => j,
        Err(e) => {
            return Err(failure(
                log,
                &sha256,
                ep,
                Outcome::Refused,
                WsbError::Job(e),
                None,
            ));
        }
    };
    let work = match std::path::absolute(&opts.work_dir) {
        Ok(w) => w,
        Err(e) => {
            return Err(failure(
                log,
                &sha256,
                ep,
                Outcome::Refused,
                io("work directory", e),
                None,
            ));
        }
    };
    let resources = host.resources(&work);
    if let Err(e) = host
        .facts()
        .and_then(|f| preflight(&f))
        .and_then(|()| check_resources(&resources))
    {
        return Err(failure(
            log,
            &sha256,
            ep,
            Outcome::Refused,
            WsbError::Preflight(e),
            None,
        ));
    }
    consent::require(
        log,
        Scope::LocalSandbox,
        ep,
        opts.consent_once,
        Some(&sha256),
    )
    .map_err(WsbError::Consent)?;
    let prepared = match prepare(opts, &job, data, &work) {
        Ok(p) => p,
        Err(e) => return Err(failure(log, &sha256, ep, Outcome::Failed, e, None)),
    };
    let outcome = execute(host, clock, log, &prepared, &job, opts, ep);
    // The copies of the sample and of the recorder are not kept, and nothing the sample wrote
    // into the writable output folder stays on the host except the result (audit M-4).
    let mut cleanup = Vec::new();
    for name in [job.sample.as_str(), RECORDER_EXE] {
        if let Err(e) = std::fs::remove_file(prepared.input.join(name)) {
            cleanup.push(format!("{name}: {e}"));
        }
    }
    let output_removed = clear_output(&prepared.output, RESULT_FILE, &mut cleanup);
    let run_dir = path_text(&prepared.run_dir).unwrap_or_default();
    match outcome {
        Ok((mut run, bytes)) => {
            let r = &run.result;
            let rules: Vec<&str> = r
                .alerts
                .iter()
                .filter(|a| a.in_tree)
                .map(|a| a.rule_id.as_str())
                .collect();
            let mut attack: Vec<&str> = run
                .signals
                .iter()
                .flat_map(|s| s.attack.iter().map(String::as_str))
                .collect();
            attack.sort_unstable();
            attack.dedup();
            let rec = LogRecord::new(RecordKind::DetonationReport, Outcome::Ok)
                .sha256(&sha256)
                .endpoint(ep)
                .data(json!({
                    "backend": "windows-sandbox",
                    "run_dir": run_dir,
                    "result_sha256": run.result_sha256,
                    "result_bytes": bytes,
                    "run_secs": r.run_secs,
                    "networking": opts.networking,
                    "started": r.started,
                    "start_error": r.start_error,
                    "sensor_error": r.sensor_error,
                    "processes": r.processes_total,
                    "files": r.files_total,
                    "registry": r.registry_total,
                    "network": r.network_total,
                    "alerts": r.alerts_total,
                    "rules": rules,
                    "attack": attack,
                    "incomplete": r.incomplete(),
                    "sandbox_closed": run.sandbox_closed,
                    "cleanup_errors": cleanup,
                    "output_removed": output_removed,
                    "signals": run.signals,
                }));
            log.append(rec).map_err(WsbError::Log)?;
            run.run_dir = prepared.run_dir;
            Ok(run)
        }
        Err((e, closed)) => {
            let outcome = if e == WsbError::Timeout {
                Outcome::Timeout
            } else {
                Outcome::Failed
            };
            Err(failure(
                log,
                &sha256,
                ep,
                outcome,
                e,
                Some(json!({
                    "backend": "windows-sandbox",
                    "run_dir": run_dir,
                    "sandbox_closed": closed,
                    "cleanup_errors": cleanup,
                    "output_removed": output_removed,
                })),
            ))
        }
    }
}

/// Start → wait → close → read → parse. Returns the run and the result size, or the error and
/// whether the sandbox was closed.
fn execute(
    host: &mut dyn SandboxHost,
    clock: &dyn Clock,
    log: &mut AnalysisLog,
    p: &Prepared,
    job: &Job,
    opts: &WsbOptions,
    ep: &str,
) -> Result<(WsbRun, usize), (WsbError, bool)> {
    log.append(
        LogRecord::new(RecordKind::DetonationSubmission, Outcome::Ok)
            .sha256(&job.sha256)
            .endpoint(ep)
            .data(json!({
                "backend": "windows-sandbox",
                "run_dir": path_text(&p.run_dir).unwrap_or_default(),
                "run_secs": job.run_secs,
                "launch": job.launch,
                "networking": opts.networking,
                "memory_mb": opts.memory_mb,
                "timeout_secs": opts.timeout.as_secs(),
            })),
    )
    .map_err(|e| (WsbError::Log(e), true))?;
    let mut closer = Closer { host, done: false };
    let started_at = clock.elapsed();
    let waited = closer
        .host
        .start(&p.wsb)
        .map_err(WsbError::Start)
        .and_then(|()| wait_for_result(&p.output, opts, clock, started_at));
    // Always close, whatever happened.
    let closed = closer.close(clock, opts.close_wait, opts.poll);
    waited.map_err(|e| (e, closed))?;
    let bytes =
        read_result(&p.output.join(RESULT_FILE), opts.max_result_bytes).map_err(|e| (e, closed))?;
    let result =
        parse_result(&bytes, opts.max_result_bytes).map_err(|e| (WsbError::Result(e), closed))?;
    if result.sample_sha256 != job.sha256 || result.run_secs != job.run_secs {
        return Err((WsbError::WrongSample, closed));
    }
    let signals = signals::signals(&result);
    Ok((
        WsbRun {
            sha256: job.sha256.clone(),
            run_dir: p.run_dir.clone(),
            result_sha256: sha256_hex(&bytes),
            result_bytes: bytes.len(),
            result,
            signals,
            sandbox_closed: closed,
        },
        bytes.len(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit M-4: everything the sample wrote into the output folder is removed except the
    /// result; links are removed themselves and never followed.
    #[test]
    fn the_output_folder_keeps_only_the_result() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join(RESULT_FILE), b"{}").unwrap();
        std::fs::write(out.join("invoice.pdf.lnk"), b"x").unwrap();
        std::fs::create_dir_all(out.join("drop").join("deeper")).unwrap();
        std::fs::write(out.join("drop").join("deeper").join("copy.exe"), b"MZ").unwrap();
        let outside = t.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep.txt"), b"host file").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, out.join("link")).unwrap();
        let mut errors = Vec::new();
        let removed = clear_output(&out, RESULT_FILE, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        let left: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(RESULT_FILE)]);
        assert_eq!(removed, if cfg!(unix) { 3 } else { 2 });
        assert!(
            outside.join("keep.txt").exists(),
            "a link is never followed"
        );
        // A missing folder is not an error.
        assert_eq!(
            clear_output(&t.path().join("none"), RESULT_FILE, &mut errors),
            0
        );
    }
}
