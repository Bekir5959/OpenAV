// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli driver listen`: answers the Phase 10 minifilter's execution requests with the
//! engine's verdict (`docs/PHASE10_PLAN.md` WP B2, D-211).
//!
//! Platform-neutral: [`run_listen`] drives an `av_driver_client::Dispatcher` over any
//! [`Port`] — the real communication port on Windows (`main.rs`, test-signing VM only) or the
//! mock driver in tests. [`EngineService`] is the [`ScanService`] that scans the requested
//! image with the same engine as `av-cli scan` (main stream only: an image section is mapped
//! from the file's data, never from an alternate stream).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use av_core::Verdict;
use av_driver_client::{
    Answer, Dispatcher, DispatcherConfig, Fallback, Incident, MetricsSnapshot, Port, ScanOutcome,
    ScanRequest, ScanService,
};
use av_driver_proto::{ExecFlags, Mode, Stats};
use av_scan::engine::Engine;
use serde_json::json;

use crate::{FileRecord, scan_path};

/// Longest queue of output events; when the printer falls behind, further events are counted
/// as dropped (never silently: the count is in [`ListenSummary::dropped_events`]).
const EVENT_QUEUE: usize = 4_096;

/// Something to print.
#[derive(Debug, Clone, PartialEq)]
pub enum DriverEvent {
    /// A request was scanned (the verdict may still have been sent as a fallback, see the
    /// `Fallback` incident with the same request ID).
    Scanned {
        /// Driver request ID.
        request_id: u64,
        /// Requesting process.
        pid: u64,
        /// NT path of the image.
        path: String,
        /// Image or data section.
        image: bool,
        /// Asked at a process creation (`ExecFlags::PROCESS`, D-441), not at a section creation.
        process: bool,
        /// What the scan found.
        outcome: ScanOutcome,
        /// The scan's main reason (first signal), if any.
        reason: Option<String>,
        /// Scan time in milliseconds.
        duration_ms: u64,
    },
    /// A scan finished after the fallback had been sent.
    Late {
        /// Driver request ID.
        request_id: u64,
        /// What the scan found.
        outcome: ScanOutcome,
        /// What the driver got.
        sent: Answer,
    },
    /// The driver's statistics.
    Stats(Stats),
    /// Something went wrong (fallbacks included).
    Incident(Incident),
    /// A step of the session itself failed (e.g. the final statistics request).
    Error(String),
}

fn outcome_name(outcome: ScanOutcome) -> &'static str {
    match outcome {
        ScanOutcome::Clean => "clean",
        ScanOutcome::Suspicious => "suspicious",
        ScanOutcome::Refused => "refused",
        ScanOutcome::Malicious => "malicious",
        ScanOutcome::Failed => "failed",
    }
}

fn verdict_name(verdict: av_driver_proto::Verdict) -> &'static str {
    match verdict {
        av_driver_proto::Verdict::Allow => "allow",
        av_driver_proto::Verdict::Block => "block",
    }
}

fn fallback_name(fallback: Fallback) -> &'static str {
    match fallback {
        Fallback::Timeout => "timeout",
        Fallback::Overloaded => "overloaded",
        Fallback::Error => "error",
    }
}

/// The name of a driver mode.
#[must_use]
pub fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Off => "off",
        Mode::Audit => "audit",
        Mode::Enforce => "enforce",
    }
}

/// The statistics as `(name, value)` pairs, in the driver's order.
#[must_use]
pub fn stats_fields(stats: &Stats) -> [(&'static str, u64); 14] {
    [
        ("requests", stats.requests),
        ("allowed_verdicts", stats.allowed_verdicts),
        ("blocked_verdicts", stats.blocked_verdicts),
        ("denied", stats.denied),
        ("no_client", stats.no_client),
        ("timeouts", stats.timeouts),
        ("bad_replies", stats.bad_replies),
        ("busy", stats.busy),
        ("failures", stats.failures),
        ("not_sent", stats.not_sent),
        ("process_denied", stats.process_denied),
        ("frozen_denied", stats.frozen_denied),
        ("registry_denied", stats.registry_denied),
        ("registry_audited", stats.registry_audited),
    ]
}

/// The statistics as one JSON object.
#[must_use]
pub fn stats_json(stats: &Stats) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("type".into(), json!("driver_stats"));
    for (name, value) in stats_fields(stats) {
        map.insert(name.into(), json!(value));
    }
    map.insert("mode".into(), json!(mode_name(stats.mode)));
    map.insert("protected_pids".into(), json!(stats.protected_pids));
    map.insert("frozen_pids".into(), json!(stats.frozen_pids));
    serde_json::Value::Object(map)
}

impl DriverEvent {
    /// One JSON object (JSON Lines output).
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            DriverEvent::Scanned {
                request_id,
                pid,
                path,
                image,
                process,
                outcome,
                reason,
                duration_ms,
            } => json!({
                "type": "driver_request",
                "request_id": request_id,
                "pid": pid,
                "path": path,
                "section": if *image { "image" } else { "data" },
                "process": process,
                "outcome": outcome_name(*outcome),
                "reason": reason,
                "duration_ms": duration_ms,
            }),
            DriverEvent::Late {
                request_id,
                outcome,
                sent,
            } => json!({
                "type": "driver_late_result",
                "request_id": request_id,
                "outcome": outcome_name(*outcome),
                "sent": verdict_name(sent.verdict),
                "fallback": sent.fallback.map(fallback_name),
            }),
            DriverEvent::Stats(stats) => stats_json(stats),
            DriverEvent::Incident(incident) => json!({
                "type": "driver_incident",
                "incident": format!("{incident:?}"),
            }),
            DriverEvent::Error(message) => json!({
                "type": "driver_error",
                "error": message,
            }),
        }
    }

    /// One line of text (human output; paths made safe for the terminal).
    #[must_use]
    pub fn to_human(&self) -> String {
        match self {
            DriverEvent::Scanned {
                request_id,
                pid,
                path,
                image,
                process,
                outcome,
                reason,
                duration_ms,
            } => format!(
                "#{request_id} pid {pid} {} {} -> {}{} ({duration_ms} ms)",
                match (*process, *image) {
                    (true, _) => "process",
                    (false, true) => "image",
                    (false, false) => "data",
                },
                crate::display_safe(path),
                outcome_name(*outcome),
                reason
                    .as_deref()
                    .map(|r| format!(": {}", crate::display_safe(r)))
                    .unwrap_or_default(),
            ),
            DriverEvent::Late {
                request_id,
                outcome,
                sent,
            } => format!(
                "#{request_id} late result {} (driver already got {}{})",
                outcome_name(*outcome),
                verdict_name(sent.verdict),
                sent.fallback
                    .map(|f| format!(", {} fallback", fallback_name(f)))
                    .unwrap_or_default(),
            ),
            DriverEvent::Stats(stats) => {
                let mut line = format!(
                    "driver: mode {} | protected pids {} | frozen pids {}",
                    mode_name(stats.mode),
                    stats.protected_pids,
                    stats.frozen_pids
                );
                for (name, value) in stats_fields(stats) {
                    line.push_str(&format!(" | {name} {value}"));
                }
                line
            }
            DriverEvent::Incident(incident) => format!("incident: {incident:?}"),
            DriverEvent::Error(message) => format!("error: {message}"),
        }
    }
}

/// Maps a path from a request to a Win32 path this process can open on Windows.
///
/// The driver sends NT names (`\Device\HarddiskVolumeN\...`, the opened name), which the
/// Win32 namespace reaches through the `GLOBALROOT` link; `\??\` names map to the verbatim
/// `\\?\` prefix. A path that is already a Win32 path (drive letter, UNC or verbatim prefix —
/// e.g. from the mock driver in tests) is used unchanged. The name is never normalised.
#[must_use]
pub fn win32_path_for(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("\\??\\") {
        format!("\\\\?\\{rest}")
    } else if path.starts_with('\\') && !path.starts_with("\\\\") {
        // A single leading backslash: an NT object path such as `\Device\...`.
        format!("\\\\?\\GLOBALROOT{path}")
    } else {
        path.to_owned()
    }
}

/// Maps the requested path to a path this process can open.
#[cfg(windows)]
#[must_use]
pub fn local_path(path: &str) -> PathBuf {
    PathBuf::from(win32_path_for(path))
}

/// Maps the requested path to a path this process can open (outside Windows the mock driver
/// sends ordinary paths).
#[cfg(not(windows))]
#[must_use]
pub fn local_path(path: &str) -> PathBuf {
    PathBuf::from(path)
}

/// The identity of the file a request is about: `FileIdInformation` (volume serial number and
/// 128-bit file ID) as the driver read it from the file object that is being mapped. `None`
/// when the driver could not read one and sent all zeros (a file system without file IDs,
/// T-272): such a request names its file by the path alone.
#[must_use]
pub fn requested_identity(request: &ScanRequest) -> Option<av_fs::FileId> {
    if request.volume_serial == 0 && request.file_id == [0; 16] {
        return None;
    }
    Some(av_fs::FileId::from_file_id_info(
        request.volume_serial,
        request.file_id,
    ))
}

/// The engine as the driver's [`ScanService`].
#[derive(Debug)]
pub struct EngineService {
    engine: Arc<Engine>,
    events: SyncSender<DriverEvent>,
    dropped: AtomicU64,
}

impl EngineService {
    /// A service that scans with `engine` and sends what happens to `events` (bounded).
    #[must_use]
    pub fn new(engine: Arc<Engine>, events: SyncSender<DriverEvent>) -> Self {
        Self {
            engine,
            events,
            dropped: AtomicU64::new(0),
        }
    }

    /// Events not delivered because the consumer fell behind or was gone.
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn emit(&self, event: DriverEvent) {
        // Never block a dispatcher thread on the printer.
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.events.try_send(event)
        {
            let _ = self
                .dropped
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1));
        }
    }

    fn outcome_of(record: &FileRecord) -> ScanOutcome {
        match record.verdict() {
            None => ScanOutcome::Failed,
            Some(Verdict::Malicious) => ScanOutcome::Malicious,
            Some(Verdict::Suspicious) => ScanOutcome::Suspicious,
            Some(Verdict::Clean) => ScanOutcome::Clean,
        }
    }
}

impl ScanService for EngineService {
    fn scan(&self, request: &ScanRequest) -> ScanOutcome {
        let nt_path = request.path_lossy();
        let path = local_path(&nt_path);
        let mut scanner = self.engine.scanner();
        // No-follow open: the driver names the file that is being mapped; a link in its place
        // would be another file (the mapping itself is decided by the driver's file object).
        // The file opened here must also be that very file (T-263): a name that was moved to
        // another file since the driver looked is a failed scan, never a verdict about the
        // other file.
        let record = scan_path(
            &self.engine,
            &mut scanner,
            &path,
            nt_path.clone(),
            false,
            true,
            requested_identity(request),
        );
        let outcome = Self::outcome_of(&record);
        let reason = record
            .report
            .as_ref()
            .and_then(|r| r.reasons.first().cloned())
            .or_else(|| record.error.clone());
        self.emit(DriverEvent::Scanned {
            request_id: request.request_id,
            pid: request.pid,
            path: nt_path,
            image: request.flags.contains(ExecFlags::IMAGE),
            process: request.flags.contains(ExecFlags::PROCESS),
            outcome,
            reason,
            duration_ms: record.duration_ms,
        });
        outcome
    }

    fn late_result(&self, request: &ScanRequest, outcome: ScanOutcome, sent: Answer) {
        self.emit(DriverEvent::Late {
            request_id: request.request_id,
            outcome,
            sent,
        });
    }

    fn stats(&self, stats: &Stats) {
        self.emit(DriverEvent::Stats(*stats));
    }

    fn incident(&self, incident: Incident) {
        self.emit(DriverEvent::Incident(incident));
    }
}

/// `driver listen` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenOptions {
    /// Driver mode for this session (the driver returns to audit when the client
    /// disconnects, D-203).
    pub mode: Mode,
    /// Block suspicious images too (enforce mode only has an effect).
    pub block_suspicious: bool,
    /// Stop after this long (`None`: until the driver disconnects).
    pub duration: Option<Duration>,
    /// Scan threads.
    pub workers: usize,
    /// Processes to freeze for the session (D-441).
    pub freeze: Vec<u64>,
}

/// What a `driver listen` session did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenSummary {
    /// The dispatcher's counters.
    pub metrics: MetricsSnapshot,
    /// The driver's last statistics (requested at the end of the session).
    pub stats: Option<Stats>,
    /// Whether the driver disconnected before the session ended on its own.
    pub disconnected: bool,
    /// Output events dropped because the printer fell behind.
    pub dropped_events: u64,
}

impl ListenSummary {
    /// 0 when nothing was lost; 3 when the driver disconnected early, a reply failed or was
    /// too late, a message did not decode, a port error occurred or output was dropped (the
    /// session still answered every request it received).
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        let m = &self.metrics;
        let lost = self.disconnected
            || m.reply_failures > 0
            || m.replies_too_late > 0
            || m.decode_errors > 0
            || m.port_errors > 0
            || self.dropped_events > 0;
        if lost { 3 } else { 0 }
    }
}

/// How long the end-of-session statistics may take to arrive.
const FINAL_STATS_WAIT: Duration = Duration::from_secs(2);

fn drain(
    rx: &Receiver<DriverEvent>,
    wait: Duration,
    last_stats: &mut Option<Stats>,
    on_event: &mut dyn FnMut(&DriverEvent),
) -> bool {
    match rx.recv_timeout(wait) {
        Ok(event) => {
            if let DriverEvent::Stats(stats) = &event {
                *last_stats = Some(*stats);
            }
            on_event(&event);
            true
        }
        Err(_) => false,
    }
}

/// Runs a `driver listen` session on `port`: sets the mode, answers every request with the
/// engine's verdict (fail open on timeouts, errors and overload, D-202) and calls `on_event`
/// on the calling thread for everything that happens. At the end it asks the driver for its
/// statistics.
pub fn run_listen(
    port: Arc<dyn Port>,
    engine: Arc<Engine>,
    opts: &ListenOptions,
    on_event: &mut dyn FnMut(&DriverEvent),
) -> Result<ListenSummary, String> {
    let (tx, rx) = mpsc::sync_channel(EVENT_QUEUE);
    let service = Arc::new(EngineService::new(engine, tx));
    let config = DispatcherConfig {
        mode: opts.mode,
        block_suspicious: opts.block_suspicious,
        workers: opts.workers.max(1),
        ..DispatcherConfig::default()
    };
    let dispatcher = Dispatcher::start(port, service.clone(), config)
        .map_err(|e| format!("cannot start the driver client: {e}"))?;
    for &pid in &opts.freeze {
        if let Err(e) = dispatcher.freeze_pid(pid) {
            let _ = dispatcher.stop();
            return Err(format!("cannot freeze process {pid}: {e}"));
        }
    }
    let started = Instant::now();
    let mut last_stats = None;
    let mut disconnected = false;
    loop {
        if let Some(limit) = opts.duration
            && started.elapsed() >= limit
        {
            break;
        }
        if !dispatcher.is_receiving() {
            disconnected = true;
            break;
        }
        drain(&rx, Duration::from_millis(100), &mut last_stats, on_event);
    }
    if !disconnected {
        // Final statistics; a failure is reported, the session result stands.
        match dispatcher.request_stats() {
            Ok(()) => {
                let asked = Instant::now();
                let before = last_stats;
                while asked.elapsed() < FINAL_STATS_WAIT && last_stats == before {
                    drain(&rx, Duration::from_millis(50), &mut last_stats, on_event);
                }
                if last_stats == before {
                    on_event(&DriverEvent::Error(
                        "the driver sent no statistics in time".to_owned(),
                    ));
                }
            }
            Err(e) => on_event(&DriverEvent::Error(format!(
                "final statistics not requested: {e}"
            ))),
        }
    }
    let metrics = dispatcher.stop();
    while drain(&rx, Duration::ZERO, &mut last_stats, on_event) {}
    Ok(ListenSummary {
        metrics,
        stats: last_stats,
        disconnected,
        dropped_events: service.dropped_events(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EngineOptions, build_engine};
    use av_driver_client::mock::MockPort;
    use av_driver_proto::{ExecRequest, Verdict as Wire, WidePath};

    /// The identity the driver reads from a file object, as it travels in a request: all zeros
    /// for a file that does not exist (the driver sends zeros when it cannot read one).
    fn identity_of(path: &std::path::Path) -> (u64, [u8; 16]) {
        std::fs::File::open(path)
            .and_then(|f| av_fs::file_id(&f))
            .map_or((0, [0; 16]), av_fs::FileId::to_file_id_info)
    }

    /// Sends a request for `path` that carries `identity`, encoded as the driver encodes it.
    fn request_with(port: &MockPort, id: u64, path: &std::path::Path, identity: (u64, [u8; 16])) {
        let units: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        port.push_exec_request(&ExecRequest {
            request_id: id,
            pid: 1234,
            process_create_time: 1,
            volume_serial: identity.0,
            file_id: identity.1,
            flags: ExecFlags::IMAGE,
            path: WidePath::Units(&units),
        })
        .unwrap();
    }

    /// A request as the driver sends it: the path and the identity of the file behind it.
    fn request(port: &MockPort, id: u64, path: &std::path::Path) {
        request_with(port, id, path, identity_of(path));
    }

    fn stats() -> Stats {
        Stats {
            requests: 2,
            allowed_verdicts: 1,
            blocked_verdicts: 1,
            denied: 0,
            no_client: 0,
            timeouts: 0,
            bad_replies: 0,
            busy: 0,
            failures: 0,
            not_sent: 0,
            process_denied: 2,
            frozen_denied: 3,
            registry_denied: 4,
            registry_audited: 5,
            mode: Mode::Enforce,
            protected_pids: 1,
            frozen_pids: 6,
        }
    }

    /// The engine decides: EICAR is blocked, a clean file is allowed, a missing file fails
    /// open; the session ends with the driver's statistics.
    #[test]
    fn listen_answers_with_the_engine_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let evil = dir.path().join("eicar.com");
        std::fs::write(&evil, av_testkit::eicar()).unwrap();
        let good = dir.path().join("hello.txt");
        std::fs::write(&good, b"hello world\n").unwrap();
        let missing = dir.path().join("gone.exe");

        // The engine exists before the driver sends requests, as in the service: the mock
        // driver's reply timeout starts when a request is queued.
        let engine = Arc::new(build_engine(&EngineOptions::default()).unwrap());
        let port = Arc::new(MockPort::new());
        port.set_stats(stats());
        request(&port, 1, &evil);
        request(&port, 2, &good);
        request(&port, 3, &missing);

        let opts = ListenOptions {
            mode: Mode::Enforce,
            block_suspicious: false,
            duration: Some(Duration::from_secs(3)),
            workers: 2,
            freeze: Vec::new(),
        };
        let mut events = Vec::new();
        let summary =
            run_listen(port.clone(), engine, &opts, &mut |e| events.push(e.clone())).unwrap();

        let replies = port.replies();
        assert_eq!(replies.len(), 3);
        assert!(replies.iter().all(|r| r.in_time));
        // Every outcome comes from a finished scan except the missing file (error fallback):
        // no timeout fallback, and the scan events name the cause if a scan failed.
        assert_eq!(summary.metrics.fallback_timeout, 0, "events: {events:?}");
        assert_eq!(summary.metrics.fallback_overloaded, 0, "events: {events:?}");
        let verdict = |id| {
            replies
                .iter()
                .find(|r| r.verdict.request_id == id)
                .unwrap()
                .verdict
                .verdict
        };
        assert_eq!(verdict(1), Wire::Block);
        assert_eq!(verdict(2), Wire::Allow);
        assert_eq!(verdict(3), Wire::Allow);
        assert_eq!(summary.stats, Some(stats()));
        assert_eq!(summary.metrics.scan_replies, 2);
        assert_eq!(summary.metrics.fallback_error, 1);
        assert_eq!(summary.metrics.blocks_sent, 1);
        assert!(!summary.disconnected);
        assert_eq!(summary.exit_code(), 0);
        assert_eq!(
            port.controls().first(),
            Some(&av_driver_proto::Control::SetMode(Mode::Enforce))
        );
        let scanned: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                DriverEvent::Scanned {
                    request_id,
                    outcome,
                    ..
                } => Some((*request_id, *outcome)),
                _ => None,
            })
            .collect();
        assert!(scanned.contains(&(1, ScanOutcome::Malicious)));
        assert!(scanned.contains(&(2, ScanOutcome::Clean)));
        assert!(scanned.contains(&(3, ScanOutcome::Failed)));
        // Both output forms are produced for every event.
        for event in &events {
            assert!(event.to_json().is_object());
            assert!(!event.to_human().is_empty());
        }
    }

    /// T-263 / T-272: a request is about one file, named by its identity. A path that holds
    /// another file than the one the driver identified is a failed scan (fallback, reported) —
    /// never a verdict about the other file, in either direction; without an identity (all
    /// zeros) the path alone names the file.
    #[test]
    fn a_request_is_answered_for_the_identified_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let evil = dir.path().join("eicar.com");
        std::fs::write(&evil, av_testkit::eicar()).unwrap();
        let good = dir.path().join("hello.txt");
        std::fs::write(&good, b"hello world\n").unwrap();
        assert_ne!(identity_of(&evil), identity_of(&good));
        assert_ne!(identity_of(&evil), (0, [0; 16]));

        // The engine exists before the driver sends requests, as in the service: the mock
        // driver's reply timeout starts when a request is queued.
        let engine = Arc::new(build_engine(&EngineOptions::default()).unwrap());
        let port = Arc::new(MockPort::new());
        port.set_stats(stats());
        // 1: the malicious file was mapped, its name now holds the clean file.
        request_with(&port, 1, &good, identity_of(&evil));
        // 2: the clean file was mapped, its name now holds the malicious file.
        request_with(&port, 2, &evil, identity_of(&good));
        // 3: no identity (file system without file IDs): by name.
        request_with(&port, 3, &evil, (0, [0; 16]));
        // 4: only the volume differs.
        let (volume, id) = identity_of(&good);
        request_with(&port, 4, &good, (volume ^ 1, id));
        // 5: the genuine identity.
        request(&port, 5, &good);

        let opts = ListenOptions {
            mode: Mode::Enforce,
            block_suspicious: false,
            duration: Some(Duration::from_secs(3)),
            workers: 2,
            freeze: Vec::new(),
        };
        let mut events = Vec::new();
        let summary =
            run_listen(port.clone(), engine, &opts, &mut |e| events.push(e.clone())).unwrap();

        let scanned = |id: u64| {
            events
                .iter()
                .find_map(|e| match e {
                    DriverEvent::Scanned {
                        request_id,
                        outcome,
                        reason,
                        ..
                    } if *request_id == id => Some((*outcome, reason.clone())),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no scan event for request {id}: {events:?}"))
        };
        for id in [1, 2, 4] {
            assert_eq!(
                scanned(id),
                (
                    ScanOutcome::Failed,
                    Some(crate::IDENTITY_MISMATCH.to_owned())
                ),
                "request {id}"
            );
        }
        assert_eq!(scanned(3).0, ScanOutcome::Malicious);
        assert_eq!(scanned(5).0, ScanOutcome::Clean);
        let replies = port.replies();
        assert_eq!(replies.len(), 5);
        let verdict = |id| {
            replies
                .iter()
                .find(|r| r.verdict.request_id == id)
                .unwrap()
                .verdict
                .verdict
        };
        // A failed scan fails open (D-202) and is counted as a fallback, not as a scan result.
        assert_eq!(verdict(1), Wire::Allow);
        assert_eq!(verdict(2), Wire::Allow);
        assert_eq!(verdict(3), Wire::Block);
        assert_eq!(verdict(4), Wire::Allow);
        assert_eq!(verdict(5), Wire::Allow);
        assert_eq!(summary.metrics.fallback_error, 3, "events: {events:?}");
        assert_eq!(summary.metrics.scan_replies, 2);
        assert_eq!(summary.metrics.blocks_sent, 1);
    }

    /// The identity fields of a request are `FILE_ID_INFORMATION` as the file system fills it;
    /// they travel through the protocol unchanged and give the identity that a handle to the
    /// same file has in this process.
    #[test]
    fn request_identities_keep_the_file_id_information_layout() {
        // NTFS: the 64-bit file reference (48-bit record number, 16-bit sequence number) in the
        // low half of the identifier, the high half zero. ReFS: all 128 bits.
        let ntfs_reference: u64 = (0x002a << 48) | 0x0000_0001_e240;
        let mut ntfs = [0u8; 16];
        ntfs[..8].copy_from_slice(&ntfs_reference.to_le_bytes());
        let refs: [u8; 16] = std::array::from_fn(|i| 0xf0 - u8::try_from(i).unwrap());
        for (serial, identifier) in [
            (0xa4b2_c6d8_e0f2_1436_u64, ntfs),
            (0x0000_0000_9c1e_55aa, refs),
            (0, ntfs),
            (7, [0; 16]),
        ] {
            let units: Vec<u16> = "\\Device\\HarddiskVolume4\\a.exe".encode_utf16().collect();
            let sent = ExecRequest {
                request_id: 9,
                pid: 4321,
                process_create_time: 0,
                volume_serial: serial,
                file_id: identifier,
                flags: ExecFlags::IMAGE,
                path: WidePath::Units(&units),
            };
            let mut wire = [0u8; av_driver_proto::MAX_EXEC_REQUEST_LEN];
            let len = av_driver_proto::encode_exec_request(&mut wire, &sent).unwrap();
            let av_driver_proto::Message::ExecRequest(got) =
                av_driver_proto::Message::decode_from_driver(&wire[..len]).unwrap()
            else {
                panic!("not an execution request");
            };
            assert_eq!((got.volume_serial, got.file_id), (serial, identifier));
            let now = Instant::now();
            let request = ScanRequest {
                request_id: got.request_id,
                pid: got.pid,
                process_create_time: got.process_create_time,
                volume_serial: got.volume_serial,
                file_id: got.file_id,
                flags: got.flags,
                path: units.clone(),
                received: now,
                reply_by: now,
            };
            let id = requested_identity(&request).unwrap();
            assert_eq!(id.volume, serial);
            assert_eq!(id.index, u128::from_le_bytes(identifier));
            assert_eq!(id.to_file_id_info(), (serial, identifier));
        }
        assert_eq!(
            u128::from_le_bytes(ntfs),
            u128::from(ntfs_reference),
            "an NTFS file reference is the low half"
        );
        // All zeros: the driver could not read an identity.
        let now = Instant::now();
        let unknown = ScanRequest {
            request_id: 1,
            pid: 1,
            process_create_time: 0,
            volume_serial: 0,
            file_id: [0; 16],
            flags: ExecFlags::IMAGE,
            path: Vec::new(),
            received: now,
            reply_by: now,
        };
        assert_eq!(requested_identity(&unknown), None);
    }

    #[test]
    fn disconnect_ends_the_session_with_exit_code_3() {
        let port = Arc::new(MockPort::new());
        let engine = Arc::new(build_engine(&EngineOptions::default()).unwrap());
        port.disconnect();
        // Setting the mode already fails on a disconnected port.
        let opts = ListenOptions {
            mode: Mode::Audit,
            block_suspicious: false,
            duration: None,
            workers: 1,
            freeze: Vec::new(),
        };
        assert!(run_listen(port, engine.clone(), &opts, &mut |_| {}).is_err());

        let port = Arc::new(MockPort::new());
        let p2 = port.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            p2.disconnect();
        });
        let summary = run_listen(port, engine, &opts, &mut |_| {}).unwrap();
        stopper.join().unwrap();
        assert!(summary.disconnected);
        assert_eq!(summary.exit_code(), 3);
        assert_eq!(summary.stats, None);
    }

    #[test]
    fn listen_freezes_the_named_processes() {
        let engine = Arc::new(build_engine(&EngineOptions::default()).unwrap());
        let port = Arc::new(MockPort::new());
        let opts = ListenOptions {
            mode: Mode::Enforce,
            block_suspicious: false,
            duration: Some(Duration::from_millis(300)),
            workers: 1,
            freeze: vec![4242, 4343],
        };
        run_listen(port.clone(), engine, &opts, &mut |_| {}).unwrap();
        let controls = port.controls();
        assert!(controls.contains(&av_driver_proto::Control::FreezePid(4242)));
        assert!(controls.contains(&av_driver_proto::Control::FreezePid(4343)));
    }

    #[test]
    fn request_paths_map_to_openable_win32_paths() {
        assert_eq!(
            win32_path_for("\\Device\\HarddiskVolume2\\Windows\\a.exe"),
            "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume2\\Windows\\a.exe"
        );
        assert_eq!(win32_path_for("\\??\\C:\\x\\a.exe"), "\\\\?\\C:\\x\\a.exe");
        // Win32 paths (as the mock driver sends in tests) stay unchanged.
        for unchanged in [
            "C:\\Users\\t\\eicar.com",
            "\\\\?\\C:\\x",
            "\\\\server\\share\\a.exe",
            "/tmp/a",
            "",
        ] {
            assert_eq!(win32_path_for(unchanged), unchanged);
        }
    }

    #[test]
    fn stats_render_in_the_driver_order() {
        let s = stats();
        let line = DriverEvent::Stats(s).to_human();
        assert!(
            line.starts_with(
                "driver: mode enforce | protected pids 1 | frozen pids 6 | requests 2"
            )
        );
        assert!(line.ends_with(
            "| process_denied 2 | frozen_denied 3 | registry_denied 4 | registry_audited 5"
        ));
        let json = stats_json(&s);
        assert_eq!(json["type"], "driver_stats");
        assert_eq!(json["blocked_verdicts"], 1);
        assert_eq!(json["mode"], "enforce");
        assert_eq!(json["frozen_pids"], 6);
        assert_eq!(json["process_denied"], 2);
        assert_eq!(json["registry_audited"], 5);
        assert_eq!(stats_fields(&s).len(), 14);
    }
}
