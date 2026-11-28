//! `av-cli watch`: real-time scanning of directories (Phase 3, `docs/PHASE3_PLAN.md`).
//!
//! The platform sensor feeds [`av_rt::Pipeline`]; the pipeline calls [`EngineTarget`], which
//! scans each file with the same engine and record format as `av-cli scan` and forwards the
//! records to the caller's thread. Passive: files are only read (opened without following links,
//! [`av_fs::open_file_no_follow`]), never modified, moved or deleted.
//!
//! Sensors: Linux uses inotify (development/test sensor). Windows uses `ReadDirectoryChangesW`
//! per root plus, with `--devices`, device arrival (both from `av-device`; type-checked, not yet
//! run on Windows). The volume-wide USN journal sensor needs elevation and is left to the
//! service (Phase 9). Mark-of-the-Web raises a file's scan priority.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use av_core::{ScanStatus, Verdict};
use av_rt::{
    DrainPolicy, JobOutcome, Metrics, Notice, Observer, Pipeline, PipelineConfig, ScanJob,
    ScanResult, ScanTarget,
};
use av_scan::engine::Engine;
use serde::Serialize;

use crate::{FileRecord, Summary, Target, display_safe, scan_target};

/// Records buffered between the scan workers and the consumer.
const RECORD_BUFFER: usize = 1024;

/// Options for [`run_watch`].
#[derive(Debug, Clone)]
pub struct WatchOptions {
    /// Directories to watch (recursively). Must exist; links are refused.
    pub roots: Vec<PathBuf>,
    /// Stop after this long (`None`: run until the process is terminated).
    pub duration: Option<Duration>,
    /// Scan the files that already exist under the roots once at start-up.
    pub initial_scan: bool,
    /// Concurrent scans.
    pub workers: usize,
    /// Also watch for newly mounted volumes (USB drives, ISO/VHD) and scan them (Windows).
    pub devices: bool,
}

/// Final statistics of a watch run (printed as the last JSON Lines record).
#[derive(Debug, Clone, Serialize)]
pub struct WatchSummary {
    /// Record type (`"watch_summary"`).
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Per-record counts, same meaning as for `av-cli scan`.
    pub summary: Summary,
    /// Pipeline counters (events, drops, rescans, ...).
    pub metrics: Metrics,
    /// Directories the sensor could not watch (inotify watch limit, access denied): scanned
    /// once when found, blind afterwards.
    pub unwatched_dirs: u64,
}

impl WatchSummary {
    /// Exit code: as for `av-cli scan`, and additionally 3 (incomplete) if the pipeline lost or
    /// abandoned work or had blind spots — a dropped event must never look like a clean run.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        let code = self.summary.exit_code();
        let m = &self.metrics;
        let lost = m.rescans_lost > 0
            || m.abandoned > 0
            || m.walks_abandoned > 0
            || m.walks_truncated > 0
            || m.sensor_errors > 0
            || m.scan_panics > 0
            || m.walk_errors > 0
            || self.unwatched_dirs > 0;
        if code == 0 && lost { 3 } else { code }
    }
}

/// Scans pipeline jobs with the engine and sends every record (file and alternate data streams)
/// to the consumer.
#[derive(Debug)]
pub struct EngineTarget {
    engine: Arc<Engine>,
    out: mpsc::SyncSender<FileRecord>,
}

impl EngineTarget {
    /// Creates a target that sends its records to `out` (bounded: a slow consumer slows the
    /// scans down instead of growing memory).
    #[must_use]
    pub fn new(engine: Arc<Engine>, out: mpsc::SyncSender<FileRecord>) -> Self {
        Self { engine, out }
    }
}

impl ScanTarget for EngineTarget {
    fn scan(&self, job: &ScanJob) -> JobOutcome {
        let mut scanner = self.engine.scanner();
        let (tx, rx) = mpsc::channel();
        let target = Target {
            path: job.path.clone(),
        };
        scan_target(&self.engine, &mut scanner, &target, &tx, true);
        drop(tx);
        let records: Vec<FileRecord> = rx.into_iter().collect();
        let outcome = outcome_of(&records);
        for record in records {
            // A closed receiver means the consumer is shutting down; the outcome still counts.
            let _ = self.out.send(record);
        }
        outcome
    }
}

/// Combines the records of one job (file + streams) into the pipeline's outcome: the worst
/// verdict, and `Complete` only if every record was scanned completely (only complete outcomes
/// are cached by the pipeline).
#[must_use]
pub fn outcome_of(records: &[FileRecord]) -> JobOutcome {
    let mut verdict = Verdict::Clean;
    let mut reasons = Vec::new();
    let mut any_scanned = false;
    for r in records {
        match &r.report {
            Some(rep) => {
                any_scanned = true;
                verdict = verdict.max(rep.verdict);
                if rep.incomplete() {
                    reasons.push(format!("{}: incomplete scan", r.path));
                }
            }
            None => reasons.push(format!(
                "{}: {}",
                r.path,
                r.error.as_deref().unwrap_or("not scanned")
            )),
        }
    }
    let status = if reasons.is_empty() {
        ScanStatus::Complete
    } else if any_scanned {
        ScanStatus::Partial { reasons }
    } else {
        ScanStatus::Unscanned { reasons }
    };
    JobOutcome {
        verdict,
        status,
        detail: None,
    }
}

/// Prints pipeline notices (rescans, lost work, sensor failures) to stderr.
struct NoticePrinter;

impl Observer for NoticePrinter {
    fn on_result(&self, _result: &ScanResult) {}

    fn on_notice(&self, notice: &Notice) {
        eprintln!("notice: {}", display_safe(&format!("{notice:?}")));
    }
}

/// Checks a watch root: it must be an existing directory reachable without links.
fn check_root(root: &Path) -> Result<PathBuf, String> {
    let abs = std::path::absolute(root)
        .map_err(|e| format!("{}: {e}", display_safe(&root.display().to_string())))?;
    av_fs::open_dir_no_follow(&abs).map_err(|e| {
        format!(
            "cannot watch {}: {e}",
            display_safe(&abs.display().to_string())
        )
    })?;
    Ok(abs)
}

/// The sensors for this platform, plus a counter of directories they could not watch.
type Sensors = (Vec<Box<dyn av_rt::Sensor>>, Option<Arc<AtomicU64>>);

#[cfg(target_os = "linux")]
fn platform_sensors(roots: &[PathBuf], devices: bool) -> Result<Sensors, String> {
    if devices {
        eprintln!("warning: --devices has no effect on this platform (Windows only)");
    }
    let sensor = av_rt::InotifySensor::new(roots.to_vec(), av_rt::InotifyConfig::default())
        .map_err(|e| format!("cannot start the inotify sensor: {e}"))?;
    let unwatched = sensor.unwatched();
    Ok((vec![Box::new(sensor)], Some(unwatched)))
}

#[cfg(windows)]
fn platform_sensors(roots: &[PathBuf], devices: bool) -> Result<Sensors, String> {
    let mut sensors: Vec<Box<dyn av_rt::Sensor>> = Vec::new();
    for root in roots {
        let cfg = av_device::DirWatchConfig::new(root.clone());
        sensors.push(Box::new(win::DeviceSensor::new(move |sink, stop| {
            av_device::run_dir_watch(&cfg, sink, stop).map(|_| ())
        })));
    }
    if devices {
        let cfg = av_device::ArrivalConfig::default();
        sensors.push(Box::new(win::DeviceSensor::new(move |sink, stop| {
            av_device::run_device_arrival(&cfg, sink, stop).map(|_| ())
        })));
    }
    Ok((sensors, None))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn platform_sensors(_roots: &[PathBuf], _devices: bool) -> Result<Sensors, String> {
    Err("real-time watching is not available on this platform".to_string())
}

/// Adapter from the blocking `av-device` sensors (`fn(&Config, &mut dyn EventSink, &AtomicBool)`)
/// to [`av_rt::Sensor`]. Not executed yet: needs a Windows host (Phase 3 open item).
#[cfg(windows)]
mod win {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use av_device::{EventSink, FnSink};
    use av_rt::{EventSender, Sensor, SensorError, StopToken};

    type RunFn = Box<
        dyn FnOnce(&mut dyn EventSink, &AtomicBool) -> Result<(), av_device::SensorError> + Send,
    >;

    pub(super) struct DeviceSensor {
        run: RunFn,
    }

    impl DeviceSensor {
        pub(super) fn new(
            run: impl FnOnce(&mut dyn EventSink, &AtomicBool) -> Result<(), av_device::SensorError>
            + Send
            + 'static,
        ) -> Self {
            Self { run: Box::new(run) }
        }
    }

    impl Sensor for DeviceSensor {
        fn run(self: Box<Self>, tx: EventSender, stop: StopToken) -> Result<(), SensorError> {
            // The av-device sensors poll an AtomicBool; relay the pipeline's stop token into one.
            let flag = Arc::new(AtomicBool::new(false));
            let done = Arc::new(AtomicBool::new(false));
            let relay = {
                let flag = Arc::clone(&flag);
                let done = Arc::clone(&done);
                std::thread::Builder::new()
                    .name("av-cli-stop-relay".to_string())
                    .spawn(move || {
                        while !done.load(Ordering::Acquire) {
                            if stop.wait(Duration::from_millis(100)) {
                                flag.store(true, Ordering::Release);
                                break;
                            }
                        }
                    })
                    .map_err(|e| SensorError::io("cannot start the stop relay thread", e))?
            };
            let mut sink = FnSink(|event| tx.send(event).is_ok());
            let result = (self.run)(&mut sink, &flag);
            done.store(true, Ordering::Release);
            // A panicking relay thread changes nothing about the sensor's own result.
            let _ = relay.join();
            result.map_err(|e| SensorError::new(e.to_string()))
        }
    }
}

/// Mark-of-the-Web lookup for scan priority (Windows `Zone.Identifier`; nothing elsewhere).
/// Advisory only: the stream is read by path (THREAT_MODEL T-21/T-22, T-64). Links and other
/// non-regular files are skipped, so a planted link cannot make the probe open a remote share
/// (credential leak, a stalled probe thread).
struct MotwProbe;

impl av_rt::OriginProbe for MotwProbe {
    fn origin(&self, path: &Path, _file: Option<av_core::FileRef>) -> av_rt::Origin {
        // `symlink_metadata` does not follow links; on Windows a reparse point is never
        // `is_file()` here.
        let regular = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file());
        let mark_of_the_web =
            regular && matches!(av_device::read_motw(path), Ok(Some(m)) if m.is_untrusted());
        av_rt::Origin { mark_of_the_web }
    }
}

/// Watches `opts.roots` until `opts.duration` elapses (or forever), calling `on_record` on the
/// calling thread for every scanned file or stream. Returns the final statistics.
///
/// # Errors
/// Invalid roots, or a sensor/pipeline that cannot start.
pub fn run_watch(
    engine: Engine,
    opts: &WatchOptions,
    on_record: &mut dyn FnMut(&FileRecord),
) -> Result<WatchSummary, String> {
    if opts.roots.is_empty() {
        return Err("no directory to watch".to_string());
    }
    let roots = opts
        .roots
        .iter()
        .map(|r| check_root(r))
        .collect::<Result<Vec<_>, _>>()?;
    let engine = Arc::new(engine);
    let mut summary = Summary::new(&engine);
    let (tx, rx) = mpsc::sync_channel::<FileRecord>(RECORD_BUFFER);
    let config = PipelineConfig {
        workers: opts.workers.max(1),
        roots: roots.clone(),
        ..PipelineConfig::default()
    };
    let (sensors, unwatched) = platform_sensors(&roots, opts.devices)?;
    let target = Arc::new(EngineTarget::new(Arc::clone(&engine), tx));
    let mut builder = Pipeline::builder(target)
        .config(config)
        .observer(Arc::new(NoticePrinter))
        .origin_probe(Arc::new(MotwProbe));
    for sensor in sensors {
        builder = builder.sensor(sensor);
    }
    let pipeline = builder
        .start()
        .map_err(|e| format!("cannot start the real-time pipeline: {e}"))?;
    if opts.initial_scan {
        for root in &roots {
            pipeline.request_walk(root, true, av_core::VolumeKind::default());
        }
    }
    // An absurd duration that overflows the clock means "run until terminated".
    let deadline = opts.duration.and_then(|d| Instant::now().checked_add(d));
    loop {
        let wait = match deadline {
            Some(d) => match d.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left.min(Duration::from_millis(200)),
                _ => break,
            },
            None => Duration::from_millis(200),
        };
        match rx.recv_timeout(wait) {
            Ok(record) => {
                summary.add(&record);
                on_record(&record);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    // Shut down on another thread and keep consuming meanwhile: the record channel is bounded,
    // so draining workers would otherwise block on it forever.
    let shutdown = std::thread::Builder::new()
        .name("av-cli-shutdown".to_string())
        .spawn(move || {
            pipeline.shutdown(DrainPolicy::Finish {
                timeout: Duration::from_secs(10),
            })
        })
        .map_err(|e| format!("cannot start the shutdown thread: {e}"))?;
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(record) => {
                summary.add(&record);
                on_record(&record);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) if shutdown.is_finished() => {
                for record in rx.try_iter() {
                    summary.add(&record);
                    on_record(&record);
                }
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    let metrics = shutdown
        .join()
        .map_err(|_| "the pipeline shutdown panicked".to_string())?;
    let unwatched_dirs = unwatched.map_or(0, |u| u.load(Ordering::Relaxed));
    if unwatched_dirs > 0 {
        eprintln!(
            "warning: {unwatched_dirs} director(y/ies) could not be watched (blind after the first scan)"
        );
    }
    Ok(WatchSummary {
        kind: "watch_summary",
        summary,
        metrics,
        unwatched_dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err_record(path: &str) -> FileRecord {
        FileRecord {
            kind: "file",
            path: path.to_string(),
            report: None,
            error: Some("gone".to_string()),
            duration_ms: 0,
        }
    }

    #[test]
    fn outcome_of_errors_only_is_unscanned_not_clean_complete() {
        let o = outcome_of(&[err_record("a")]);
        assert_eq!(o.verdict, Verdict::Clean);
        assert!(matches!(o.status, ScanStatus::Unscanned { .. }));
    }

    #[test]
    fn outcome_of_nothing_is_complete() {
        let o = outcome_of(&[]);
        assert_eq!(o.status, ScanStatus::Complete);
    }
}
