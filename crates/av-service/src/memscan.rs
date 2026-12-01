// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The memory-scanner feed (Phase 9.5 WP B, D-263): when the guard finds a process suspicious,
//! the supervised component `memscan` scans its memory while the result can still change the
//! response.
//!
//! The process is identified by pid **and** creation time, checked before and after it is
//! opened (a reused pid is skipped). The service reads the regions (`av-memscan`); the YARA
//! rules run in a dedicated sandboxed worker through the `Match` request with its own deadline;
//! the region heuristics and the main-image check run in the service (an accepted, recorded
//! exception: both are fuzzed and deny slice indexing). A finding is a `memscan.finding` alarm
//! (signal ids, never memory contents) and goes to the guard as an external result with
//! `memory_finding` (no response softening). A worker that fails makes the scan partial with a
//! `memscan.incomplete` warning, never clean. Scans are budgeted per minute; requests over the
//! budget or the queue are counted in `memscan.skipped`.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

use av_behavior::ProcessKey;
use av_core::{Policy, ScanStatus, Signal, Verdict};
use av_memscan::MemScanLimits;
use av_tlog::{Entry, Severity};

use crate::components::{Component, State};
use crate::core::ServiceCore;

/// Requests waiting at most; further ones are skipped and counted.
pub const QUEUE: usize = 16;
/// Longest time between two progress reports of the component (one scan is bounded by the
/// memory scanner's own wall clock).
pub const MEMSCAN_STALL: Duration = Duration::from_secs(300);
/// Processes remembered as scanned (not scanned again).
const RECENT: usize = 256;
/// Longest deadline of one `Match` request.
const MATCH_TIMEOUT_MAX: Duration = Duration::from_secs(60);

/// The component's inbox.
#[derive(Debug, Default)]
pub(crate) struct Inbox {
    tx: Mutex<Option<SyncSender<ProcessKey>>>,
    skipped: AtomicU64,
}

impl Inbox {
    fn set(&self, tx: Option<SyncSender<ProcessKey>>) {
        *self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tx;
    }
}

impl ServiceCore {
    /// Asks for a scan of `subject`'s memory. `false` when the feed does not run or its queue is
    /// full (then the request is counted as skipped).
    pub fn request_memscan(&self, subject: ProcessKey) -> bool {
        let inbox = &self.inner.memscan_inbox;
        let tx = inbox
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(tx) = tx else { return false };
        if tx.try_send(subject).is_ok() {
            return true;
        }
        inbox.skipped.fetch_add(1, Ordering::Relaxed);
        false
    }
}

fn key_text(k: &ProcessKey) -> String {
    format!("{}:{}", k.pid, k.start_time)
}

fn skipped(core: &ServiceCore, subject: &ProcessKey, reason: &str) {
    core.record(
        Entry::new(
            Severity::Info,
            "memscan.skipped",
            "memscan",
            &format!("memory of {} not scanned: {reason}", key_text(subject)),
        )
        .field("subject", key_text(subject))
        .field("count", 1),
    );
}

/// The same process instance (pid and creation time).
fn same_instance(subject: &ProcessKey) -> bool {
    av_ransom::process::key_of(subject.pid).is_ok_and(|k| k == *subject)
}

/// Scans one process and reports.
fn scan_one(core: &ServiceCore, subject: ProcessKey) {
    if !same_instance(&subject) {
        skipped(
            core,
            &subject,
            "the process is gone or its pid belongs to another instance",
        );
        return;
    }
    let mut source = match av_memscan::platform::open(subject.pid) {
        Ok(s) => s,
        Err(
            av_memscan::OpenError::Protected(r)
            | av_memscan::OpenError::AccessDenied(r)
            | av_memscan::OpenError::Exited(r)
            | av_memscan::OpenError::Unsupported(r)
            | av_memscan::OpenError::Failed(r),
        ) => {
            skipped(core, &subject, &r);
            return;
        }
    };
    // The opened process is the one of the request (a pid reused in between is refused).
    if !same_instance(&subject) {
        skipped(core, &subject, "the pid now belongs to another instance");
        return;
    }
    let label = format!("pid {} memory", subject.pid);
    // The first worker error, for the warning (the scanner itself only counts the chunks).
    let first_error: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    let mut matcher = |data: &[u8], timeout: Duration| -> (Vec<Signal>, ScanStatus) {
        match core.match_bytes(&label, data, timeout.min(MATCH_TIMEOUT_MAX)) {
            Ok(r) => r.to_signals(),
            Err(e) => {
                let text = format!("memory worker: {e}");
                first_error.borrow_mut().get_or_insert_with(|| text.clone());
                (Vec::new(), ScanStatus::partial(text))
            }
        }
    };
    let report = av_memscan::scan_process(
        subject.pid,
        &mut *source,
        &mut matcher,
        &MemScanLimits::default(),
        &Policy::default(),
    );
    if !matches!(report.status, ScanStatus::Complete) {
        let mut reasons = match &report.status {
            ScanStatus::Partial { reasons } | ScanStatus::Unscanned { reasons } => {
                reasons.join("; ")
            }
            ScanStatus::Complete => String::new(),
        };
        if let Some(e) = first_error.borrow().as_ref() {
            reasons.push_str("; ");
            reasons.push_str(e);
        }
        core.record(
            Entry::new(
                Severity::Warning,
                "memscan.incomplete",
                "memscan",
                &format!(
                    "memory of {} not scanned completely: {reasons}",
                    key_text(&subject)
                ),
            )
            .field("subject", key_text(&subject))
            .field("regions_scanned", report.regions_scanned)
            .field("regions_partial", report.regions_partial)
            .field("regions_over_budget", report.regions_over_budget),
        );
    }
    let mut signals: Vec<Signal> = Vec::new();
    for s in report.regions.iter().flat_map(|r| r.signals.iter()) {
        if !signals.iter().any(|k| k.source == s.source && k.id == s.id) {
            signals.push(s.clone());
        }
    }
    if report.verdict == Verdict::Clean {
        // An incomplete scan without a finding is never reported as clean (its warning above
        // says what was not scanned).
        if !matches!(report.status, ScanStatus::Complete) {
            return;
        }
        core.record(
            Entry::new(
                Severity::Info,
                "memscan.clean",
                "memscan",
                &format!("nothing found in the memory of {}", key_text(&subject)),
            )
            .field("subject", key_text(&subject))
            .field("regions_scanned", report.regions_scanned),
        );
        return;
    }
    core.record(
        Entry::new(
            Severity::Alarm,
            "memscan.finding",
            "memscan",
            &format!(
                "memory of {} is {}",
                key_text(&subject),
                if report.verdict == Verdict::Malicious {
                    "malicious"
                } else {
                    "suspicious"
                }
            ),
        )
        .field("subject", key_text(&subject))
        .field("image", report.image.as_deref().unwrap_or(""))
        .field("score", report.score)
        .field("signals", report.reasons.join(","))
        .field("regions_scanned", report.regions_scanned)
        .field("complete", matches!(report.status, ScanStatus::Complete)),
    );
    if !core.guard_external(subject, signals, true) {
        core.record(Entry::new(
            Severity::Warning,
            "memscan.undelivered",
            "memscan",
            &format!(
                "the memory finding for {} could not be handed to the guard",
                key_text(&subject)
            ),
        ));
    }
}

/// One run of the `memscan` component.
///
/// # Errors
/// None so far (the signature is the supervisor's).
pub fn run_memscan(core: &ServiceCore, component: &Component) -> Result<(), String> {
    let epoch = core.config_epoch();
    let config = core.config();
    if !(config.guard.enabled && config.guard.memory_scan) {
        component.set(State::Disabled("off in the configuration".into()));
        core.wait_reconfigured(epoch);
        return Ok(());
    }
    let (tx, rx) = mpsc::sync_channel::<ProcessKey>(QUEUE);
    core.inner.memscan_inbox.set(Some(tx));
    component.set(State::Running);
    let per_minute = core.config().guard.memory_scans_per_minute.max(1);
    let mut window = (Instant::now(), 0u32);
    let mut recent: VecDeque<ProcessKey> = VecDeque::new();
    while !core.must_stop(epoch) {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(subject) => {
                if recent.contains(&subject) {
                    continue;
                }
                if window.0.elapsed() >= Duration::from_secs(60) {
                    window = (Instant::now(), 0);
                }
                if window.1 >= per_minute {
                    core.inner
                        .memscan_inbox
                        .skipped
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                window.1 = window.1.saturating_add(1);
                if recent.len() >= RECENT {
                    recent.pop_front();
                }
                recent.push_back(subject);
                scan_one(core, subject);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        component.progress();
        let over = core.inner.memscan_inbox.skipped.swap(0, Ordering::Relaxed);
        if over > 0 {
            core.record(
                Entry::new(
                    Severity::Warning,
                    "memscan.skipped",
                    "memscan",
                    &format!(
                        "{over} memory scan request(s) over the budget or the queue were skipped"
                    ),
                )
                .field("count", over),
            );
        }
    }
    core.inner.memscan_inbox.set(None);
    Ok(())
}
