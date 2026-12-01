// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Real-time protection inside the service (Phase 9 WP I, D-174).
//!
//! The `av-rt` pipeline with the platform sensors of `av-cli watch` (inotify on Linux;
//! `ReadDirectoryChangesW`, device arrival and the MotW probe on Windows). Every file is read
//! by the service through a no-follow handle and scanned as bytes by a sandboxed worker
//! ([`ServiceCore::scan_file`]); detections go through the response policy and into the event
//! log. The verdict cache is keyed on the workers' definitions fingerprint, so an applied update
//! invalidates earlier verdicts. Pipeline notices (rescans, lost work, sensor failures), files
//! that could not be scanned and USB volume findings are logged (rate limited per kind), never
//! dropped silently. The service's own data and program directories are not scanned (the
//! event log is written there continuously; both are watched by the integrity monitor).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use av_cli::volume::VolumeNote;
use av_core::ScanStatus;
use av_rt::{
    DrainPolicy, JobOutcome, Notice, Observer, Pipeline, PipelineConfig, ScanJob, ScanResult,
    ScanTarget,
};
use av_tlog::{Entry, Severity};

use crate::components::{Component, State};
use crate::core::{Inner, ServiceCore};

/// The prefixes the service never scans: its data directory and its program directory, each as
/// given, absolute and (on Windows) in the verbatim form the sensors report.
fn own_prefixes(core: &ServiceCore) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in [&core.layout().data, &core.options().install_dir] {
        out.push(dir.clone());
        if let Ok(abs) = std::path::absolute(dir) {
            out.push(av_fs::verbatim_exact(&abs));
            out.push(abs);
        }
        if let Ok(canon) = std::fs::canonicalize(dir) {
            out.push(canon);
        }
    }
    out.sort();
    out.dedup();
    out
}

struct WorkerTarget {
    core: Weak<Inner>,
    skip: Vec<PathBuf>,
}

fn unscanned(reason: String) -> JobOutcome {
    JobOutcome {
        verdict: av_core::Verdict::Clean,
        status: ScanStatus::Unscanned {
            reasons: vec![reason],
        },
        detail: None,
        reputation: None,
    }
}

impl WorkerTarget {
    fn is_own(&self, path: &Path) -> bool {
        self.skip.iter().any(|p| path.starts_with(p))
    }
}

impl ScanTarget for WorkerTarget {
    fn scan(&self, job: &ScanJob) -> JobOutcome {
        let Some(inner) = self.core.upgrade() else {
            return unscanned("the service is shutting down".into());
        };
        if self.is_own(&job.path) {
            return unscanned("the service's own directory is not scanned".into());
        }
        let core = ServiceCore { inner };
        match core.scan_file(&job.path) {
            Ok(report) => JobOutcome {
                verdict: report.verdict,
                status: if report.complete {
                    ScanStatus::Complete
                } else {
                    ScanStatus::Partial {
                        reasons: report.reasons.clone(),
                    }
                },
                detail: (!report.signals.is_empty()).then(|| {
                    report
                        .signals
                        .iter()
                        .map(|s| s.id.as_str())
                        .take(8)
                        .collect::<Vec<_>>()
                        .join(",")
                }),
                reputation: Some(report.reputation),
            },
            Err(e) => {
                core.inner.rt.lost.fetch_add(1, Ordering::Relaxed);
                core.record(
                    Entry::new(Severity::Warning, "realtime.unscanned", "realtime", &e)
                        .field("path", job.path.display()),
                );
                unscanned(e)
            }
        }
    }

    fn definitions(&self) -> [u8; 32] {
        self.core
            .upgrade()
            .map_or([0; 32], |inner| ServiceCore { inner }.fingerprint())
    }
}

struct LogObserver {
    core: Weak<Inner>,
}

impl Observer for LogObserver {
    fn on_result(&self, _result: &ScanResult) {
        // Detections are recorded by `ServiceCore::respond`, failures by the target.
    }

    fn on_notice(&self, notice: &Notice) {
        let Some(inner) = self.core.upgrade() else {
            return;
        };
        let core = ServiceCore { inner };
        let lost = matches!(
            notice,
            Notice::RescanLost { .. }
                | Notice::WalkTruncated { .. }
                | Notice::SensorFailed { .. }
                | Notice::ScanPanicked { .. }
        );
        if lost {
            core.inner.rt.lost.fetch_add(1, Ordering::Relaxed);
        }
        let severity = if lost {
            Severity::Warning
        } else {
            Severity::Info
        };
        core.record(Entry::new(
            severity,
            "realtime.notice",
            "realtime",
            &format!("{notice:?}"),
        ));
    }
}

/// Records the USB heuristics' results of arrived volumes until the sensors are gone.
fn log_volume_notes(core: &Weak<Inner>, notes: &mpsc::Receiver<VolumeNote>) {
    for note in notes {
        let Some(inner) = core.upgrade() else {
            return;
        };
        let core = ServiceCore { inner };
        match note {
            VolumeNote::Inspected => {}
            VolumeNote::Finding(f) => core.record(
                Entry::new(Severity::Warning, "detection.volume", "realtime", &f.detail)
                    .field("id", f.id)
                    .field("volume", &f.volume)
                    .field("attack", f.attack.join(",")),
            ),
            VolumeNote::ListError { volume, error } => core.record(
                Entry::new(
                    Severity::Warning,
                    "realtime.volume_unchecked",
                    "realtime",
                    &format!("the root of {volume} could not be listed: {error}"),
                )
                .field("volume", &volume),
            ),
        }
    }
}

/// The running real-time pipeline.
pub struct Realtime {
    pipeline: Pipeline,
    notes: Option<JoinHandle<()>>,
    /// Directories the sensor could not watch (Linux inotify limits).
    unwatched: Option<Arc<AtomicU64>>,
    /// The `realtime` component.
    component: Component,
    /// Waits for the sensors to be armed.
    armed: Option<JoinHandle<()>>,
}

/// How long the sensors may take to be armed before the component shows degraded.
pub const ARM_TIMEOUT: Duration = Duration::from_secs(30);

/// Waits until every sensor is armed, then reports `realtime.started` and the component as
/// running; past [`ARM_TIMEOUT`] the component is degraded with a warning (and still becomes
/// running if the sensors arm later). Ends at shutdown.
fn wait_armed(
    weak: &Weak<Inner>,
    readiness: &av_rt::Readiness,
    component: &Component,
    roots: usize,
    workers: usize,
) {
    let begun = std::time::Instant::now();
    let mut warned = false;
    loop {
        let Some(inner) = weak.upgrade() else { return };
        let core = ServiceCore { inner };
        if readiness.all_armed() {
            let (armed, _) = readiness.counts();
            component.set(State::Running);
            core.record(
                Entry::new(
                    Severity::Info,
                    "realtime.started",
                    "realtime",
                    "real-time protection on",
                )
                .field("roots", roots)
                .field("workers", workers)
                .field("sensors", armed),
            );
            return;
        }
        if !warned && begun.elapsed() >= ARM_TIMEOUT {
            warned = true;
            let (armed, sensors) = readiness.counts();
            let why = format!(
                "{armed} of {sensors} sensors armed after {} s",
                ARM_TIMEOUT.as_secs()
            );
            component.set(State::Degraded(why.clone()));
            core.record(Entry::new(
                Severity::Warning,
                "realtime.not_armed",
                "realtime",
                &format!("real-time protection is not fully on: {why}"),
            ));
        }
        if core.sleep(Duration::from_millis(50)) {
            return;
        }
    }
}

impl std::fmt::Debug for Realtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Realtime").finish_non_exhaustive()
    }
}

/// One run of the `realtime` component: real-time protection with the current configuration
/// until shutdown or a configuration change (Phase 9.5 WP D).
///
/// # Errors
/// The sensors or the pipeline did not start (`realtime.unavailable`; the supervisor tries
/// again with back-off).
pub fn run_realtime(core: &ServiceCore, component: &Component) -> Result<(), String> {
    let epoch = core.config_epoch();
    let rt = match Realtime::start(core) {
        Ok(Some(rt)) => rt,
        Ok(None) => {
            component.set(State::Disabled(
                "off in the configuration or no roots".into(),
            ));
            core.wait_reconfigured(epoch);
            return Ok(());
        }
        Err(e) => {
            core.alarm(
                "realtime.unavailable",
                &format!("real-time protection could not start: {e}"),
            );
            return Err(e);
        }
    };
    core.wait_reconfigured(epoch);
    rt.stop(core);
    Ok(())
}

impl Realtime {
    /// Starts real-time protection on the configured roots (`None` when it is off or has no
    /// roots).
    ///
    /// # Errors
    /// A root that cannot be watched, a sensor or the pipeline that does not start.
    pub fn start(core: &ServiceCore) -> Result<Option<Self>, String> {
        let rt = &core.config().realtime;
        if !rt.enabled || rt.roots.is_empty() {
            return Ok(None);
        }
        let roots: Vec<PathBuf> = rt
            .roots
            .iter()
            .map(|r| av_cli::watch::check_root(r))
            .collect::<Result<_, _>>()?;
        let (notes_tx, notes_rx) = mpsc::channel();
        let (sensors, unwatched) = av_cli::watch::platform_sensors(&roots, rt.devices, &notes_tx)?;
        // Only the sensors hold senders from here on: the note thread ends with them.
        drop(notes_tx);
        let weak = Arc::downgrade(&core.inner);
        let notes = {
            let weak = weak.clone();
            std::thread::Builder::new()
                .name("av-service-volume-notes".into())
                .spawn(move || log_volume_notes(&weak, &notes_rx))
                .map_err(|e| format!("volume note thread: {e}"))?
        };
        let target = Arc::new(WorkerTarget {
            core: weak.clone(),
            skip: own_prefixes(core),
        });
        let mut builder = Pipeline::builder(target)
            .config(PipelineConfig {
                workers: rt.workers.max(1),
                roots: roots.clone(),
                ..PipelineConfig::default()
            })
            .observer(Arc::new(LogObserver { core: weak }))
            .origin_probe(Arc::new(av_cli::watch::MotwProbe));
        for s in sensors {
            builder = builder.sensor(s);
        }
        let component = core.components().register("realtime", None);
        let pipeline = builder
            .start()
            .map_err(|e| format!("real-time pipeline: {e}"))?;
        if rt.initial_scan {
            for root in &roots {
                pipeline.request_walk(root, true, av_core::VolumeKind::default());
            }
        }
        core.inner.rt.active.store(true, Ordering::Relaxed);
        // "Started" only once every sensor is armed (audit M-42): until then the component is
        // starting, and after ARM_TIMEOUT degraded with a warning.
        let armed = {
            let readiness = pipeline.readiness();
            let weak = Arc::downgrade(&core.inner);
            let component = component.clone();
            let (roots, workers) = (roots.len(), rt.workers.max(1));
            std::thread::Builder::new()
                .name("av-service-realtime-armed".into())
                .spawn(move || wait_armed(&weak, &readiness, &component, roots, workers))
                .map_err(|e| format!("real-time armed thread: {e}"))?
        };
        Ok(Some(Self {
            pipeline,
            notes: Some(notes),
            unwatched,
            component,
            armed: Some(armed),
        }))
    }

    /// Stops the pipeline, finishing queued work for up to ten seconds.
    pub fn stop(self, core: &ServiceCore) {
        let Self {
            pipeline,
            notes,
            unwatched,
            component,
            armed,
        } = self;
        let m = pipeline.shutdown(DrainPolicy::Finish {
            timeout: Duration::from_secs(10),
        });
        if let Some(t) = notes {
            let _ = t.join();
        }
        core.inner.rt.active.store(false, Ordering::Relaxed);
        // The armed thread ends at shutdown (the core is shutting down when this runs).
        if let Some(t) = armed {
            let _ = t.join();
        }
        component.set(State::Disabled("stopped".into()));
        core.record(
            Entry::new(
                Severity::Info,
                "realtime.stopped",
                "realtime",
                "real-time protection off",
            )
            .field("abandoned", m.abandoned)
            .field("rescans_lost", m.rescans_lost)
            .field(
                "unwatched_dirs",
                unwatched.map_or(0, |u| u.load(Ordering::Relaxed)),
            ),
        );
    }
}
