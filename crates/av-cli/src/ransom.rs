// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli guard` (Phase 8 WP C/D, `docs/PHASE8_PLAN.md`, D-149).
//!
//! * `guard run` drives [`av_ransom::guard::Guard`] with the ETW sensor (Windows, elevated) or
//!   the polling development sensor (Linux: no per-process attribution, so machine-wide
//!   indicators only and nothing to stop). Passive by default: every response flag is opt-in.
//! * `guard rollback` plans (and with `--execute` carries out) the rollback of a named process
//!   tree from the journal alone; `guard persist` takes, compares and (confirmed, item by item)
//!   restores the persistence baseline.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use av_ransom::guard::{Guard, GuardOptions, GuardRecord, GuardSummary, ImageFacts, ImageJudge};
use av_scan::engine::Engine;

use crate::{collect_targets, run_scan};

/// Judges a process image with the static scanner (V-1 b): trusted means a clean-hash hit or an
/// OS-verified signer on the trusted list; listed signers and signature hash mismatches come
/// from the scanner's signals.
pub struct ScanJudge {
    engine: Engine,
}

impl std::fmt::Debug for ScanJudge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanJudge").finish_non_exhaustive()
    }
}

impl ScanJudge {
    /// A judge over `engine`.
    #[must_use]
    pub fn new(engine: Engine) -> Self {
        Self { engine }
    }
}

impl ImageJudge for ScanJudge {
    fn judge(&self, image: &Path) -> Option<ImageFacts> {
        let collected = collect_targets(&[image.to_path_buf()]);
        // No report (the image could not be read or scanned): not judged.
        let mut judged = None;
        let _ = run_scan(&self.engine, &collected, 1, &mut |record| {
            let Some(r) = &record.report else { return };
            let facts = judged.insert(ImageFacts::default());
            facts.trusted = matches!(
                r.reputation_basis,
                Some(av_core::ReputationBasis::CleanHash | av_core::ReputationBasis::TrustedSigner)
            );
            facts.listed_signer = r
                .signals
                .iter()
                .any(|s| s.id.starts_with("SIG-SIGNER-BLOCKLIST") || s.id == "SIG-SIGNER-PUA");
            facts.hash_mismatch = r.signals.iter().any(|s| s.id == "SIG-HASH-MISMATCH");
        });
        if let Some(facts) = &mut judged
            && (facts.listed_signer || facts.hash_mismatch)
        {
            facts.trusted = false;
        }
        judged
    }
}

/// Options of `guard run`.
#[derive(Debug, Clone)]
pub struct GuardRunOptions {
    /// The guard itself.
    pub guard: GuardOptions,
    /// Stop after this long.
    pub duration: Option<Duration>,
    /// Poll interval of the development sensor (Linux).
    pub poll: Duration,
}

/// Runs the guard until `stop` is set or the duration ends.
///
/// # Errors
/// Start-up failures (state directory, rules, WFP when requested) and sensor failures.
pub fn run_guard(
    opts: &GuardRunOptions,
    judge: Box<dyn ImageJudge + Send + Sync>,
    stop: &AtomicBool,
    on_record: &mut dyn FnMut(&GuardRecord),
) -> Result<GuardSummary, String> {
    let rules = crate::behave::load_rules(None)?;
    let devices = crate::behave::platform_devices();
    let (mut guard, records) = Guard::start(opts.guard.clone(), rules, devices, judge)?;
    for r in &records {
        on_record(r);
    }
    run_sensor(opts, &mut guard, stop, on_record)?;
    let (records, summary) = guard.finish();
    for r in &records {
        on_record(r);
    }
    Ok(summary)
}

#[cfg(windows)]
fn run_sensor(
    opts: &GuardRunOptions,
    guard: &mut Guard,
    stop: &AtomicBool,
    on_record: &mut dyn FnMut(&GuardRecord),
) -> Result<(), String> {
    use std::cell::RefCell;
    let _ = opts.poll;
    let cfg = av_behavior::EtwConfig {
        max_duration: opts.duration,
        ..av_behavior::EtwConfig::default()
    };
    // Events and the once-a-second tick are delivered on the same thread, one after the
    // other: the guard and the record sink are shared through `RefCell`s. The tick lets
    // deferred and drained rollbacks run when no event arrives (Phase 9.5 WP 0).
    let guard = RefCell::new(guard);
    let on_record = RefCell::new(on_record);
    av_behavior::win::run_etw_sensor_ticking(
        &cfg,
        &mut |event| {
            let records = guard.borrow_mut().on_event(&event);
            for r in &records {
                (on_record.borrow_mut())(r);
            }
            true
        },
        &mut || {
            let records = guard.borrow_mut().tick();
            for r in &records {
                (on_record.borrow_mut())(r);
            }
        },
        stop,
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(unix)]
fn run_sensor(
    opts: &GuardRunOptions,
    guard: &mut Guard,
    stop: &AtomicBool,
    on_record: &mut dyn FnMut(&GuardRecord),
) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    use std::time::Instant;
    let mut poller = av_ransom::devsensor::DirPoller::new(
        opts.guard.protect.clone(),
        vec![opts.guard.state_dir.clone()],
        opts.guard.baseline_max_files,
    );
    let start = Instant::now();
    while !stop.load(Ordering::SeqCst) && opts.duration.is_none_or(|d| start.elapsed() < d) {
        std::thread::sleep(opts.poll);
        // No attribution on this development sensor: machine-wide indicators only.
        // A complete scan: everything up to its start time is delivered.
        let t = av_ransom::guard::filetime_now();
        for ev in poller.poll(av_behavior::ProcessKey::NONE, t) {
            for r in guard.on_event(&ev) {
                on_record(&r);
            }
        }
        guard.advance(t);
        for r in guard.tick() {
            on_record(&r);
        }
    }
    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn run_sensor(
    _opts: &GuardRunOptions,
    _guard: &mut Guard,
    _stop: &AtomicBool,
    _on_record: &mut dyn FnMut(&GuardRecord),
) -> Result<(), String> {
    Err("no sensor on this platform".to_owned())
}

/// Parses `PID:START` (start = the creation time the journal records).
///
/// # Errors
/// A usage message.
pub fn parse_process(s: &str) -> Result<av_behavior::ProcessKey, String> {
    let (pid, start) = s
        .split_once(':')
        .ok_or_else(|| format!("{s:?}: expected PID:START"))?;
    Ok(av_behavior::ProcessKey {
        pid: pid.parse().map_err(|_| format!("{s:?}: bad pid"))?,
        start_time: start
            .parse()
            .map_err(|_| format!("{s:?}: bad start time"))?,
    })
}

/// The persistence roots for `guard persist`: the platform defaults, or the given test roots.
#[must_use]
pub fn persist_roots(
    hosts: Option<PathBuf>,
    startup: Vec<PathBuf>,
    tasks: Vec<PathBuf>,
    no_registry: bool,
) -> av_ransom::persist::Roots {
    if hosts.is_none() && startup.is_empty() && tasks.is_empty() {
        let mut r = av_ransom::persist::Roots::platform();
        if no_registry {
            r.registry = false;
        }
        return r;
    }
    av_ransom::persist::Roots {
        hosts,
        startup,
        tasks,
        registry: !no_registry && cfg!(windows),
    }
}

/// Reads a bounded file.
///
/// # Errors
/// I/O errors or a file larger than `max`.
pub fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f =
        av_fs::open_file_no_follow(path, false).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.file()
        .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(buf)
}

/// Writes `data` to a new file (create-new: never overwrites).
///
/// # Errors
/// I/O errors, `AlreadyExists`.
pub fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

/// Stop flag that is never set (runs end by duration).
#[must_use]
pub fn never() -> AtomicBool {
    AtomicBool::new(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_keys_and_roots() {
        let k = parse_process("12:345").unwrap();
        assert_eq!((k.pid, k.start_time), (12, 345));
        assert!(parse_process("12").is_err() && parse_process("x:1").is_err());
        let r = persist_roots(Some(PathBuf::from("/t/hosts")), vec![], vec![], true);
        assert!(!r.registry && r.hosts.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn guard_run_on_linux_is_passive_and_reports() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let docs = base.join("docs");
        std::fs::create_dir(&docs).unwrap();
        std::fs::write(docs.join("a.txt"), b"hello world, some document text here").unwrap();
        let opts = GuardRunOptions {
            guard: GuardOptions {
                protect: vec![docs.clone()],
                state_dir: base.join("state"),
                canaries: true,
                ..GuardOptions::default()
            },
            duration: Some(Duration::from_millis(300)),
            poll: Duration::from_millis(50),
        };
        let mut records = Vec::new();
        let summary = run_guard(
            &opts,
            Box::new(av_ransom::guard::NoTrust),
            &never(),
            &mut |r| {
                records.push(serde_json::to_string(r).unwrap());
            },
        )
        .unwrap();
        assert!(records[0].contains("\"record\":\"started\""), "{records:?}");
        assert!(records[0].contains("\"canaries\":1"));
        assert_eq!(summary.malicious, 0);
        // Canaries are gone again; the user's file is untouched.
        let left: Vec<_> = std::fs::read_dir(&docs)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("a.txt")]);
    }
}
