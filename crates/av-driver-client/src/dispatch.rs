// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The verdict dispatcher: driver requests in, scan requests out, exactly one verdict back to
//! the driver for every request, always before the driver's timeout.
//!
//! ```text
//!             get_message                 bounded queue           scan()
//! driver ──► receiver thread(s) ──Job──► [ capacity ] ──► worker threads ──► ScanService
//!   ▲             │  │ full: Allow now (overloaded)                │ result
//!   │             │  └──(reply_by, Pending)──► deadline watcher    │
//!   │             │                               │ reply_by passed: Allow (timeout)
//!   └─────────────┴───────── reply (first of: result | fallback; the other is "late") ◄──┘
//! ```
//!
//! * **Exactly once:** every request gets a `Pending` whose answer slot is claimed once; the
//!   worker (scan result), the watcher (deadline) and the receiver (queue full) race for it. A
//!   scan that finishes after the fallback went out is handed to [`ScanService::late_result`]
//!   (the image was let through; the service reports it and acts after the fact, as the
//!   user-mode real-time path does).
//! * **Never late on purpose:** the reply deadline is [`DispatcherConfig::reply_deadline`]
//!   (default 2 s) from receipt, below the driver's [`DRIVER_REPLY_TIMEOUT_MS`] (3 s), which
//!   also counts the time the request waited in the Filter Manager's queue.
//! * **Fail open (D-202):** every fallback is `Allow` — the driver fails open on its own
//!   timeout too, so a slow, stuck or dead service never stops the system. The queue is bounded;
//!   when it is full the request is answered at once.
//! * **Never silent:** every fallback, decode error, failed or too-late reply and port error is
//!   counted in [`MetricsSnapshot`] and reported through [`ScanService::incident`]. `Stats`
//!   messages from the driver go to [`ScanService::stats`] and are never replied to.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use av_driver_proto::fltmgr::MessageHeader;
use av_driver_proto::{
    DRIVER_REPLY_TIMEOUT_MS, EXEC_VERDICT_LEN, ExecFlags, ExecVerdict, Message, Mode, Stats,
    Verdict,
};

use crate::client::{self, ControlError};
use crate::port::{GET_BUFFER_LEN, Port, PortError, effective_len};

/// A request the service must decide, owned and decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRequest {
    /// Driver request ID.
    pub request_id: u64,
    /// Process ID of the requestor.
    pub pid: u64,
    /// Creation time of the requestor (0 = unknown).
    pub process_create_time: u64,
    /// Volume serial number.
    pub volume_serial: u64,
    /// 128-bit file ID (`FileIdInformation`).
    pub file_id: [u8; 16],
    /// Image or data section, removable media, cut path.
    pub flags: ExecFlags,
    /// NT path as UTF-16 code units (possibly cut, see the flags).
    pub path: Vec<u16>,
    /// When the message was received.
    pub received: Instant,
    /// When the verdict must be sent at the latest.
    pub reply_by: Instant,
}

impl ScanRequest {
    /// The path as text (unpaired surrogates become U+FFFD).
    pub fn path_lossy(&self) -> String {
        String::from_utf16_lossy(&self.path)
    }

    /// Time left before the verdict is due (zero once passed); a scan budget.
    pub fn time_left(&self) -> Duration {
        self.reply_by.saturating_duration_since(Instant::now())
    }
}

/// What a scan found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Nothing.
    Clean,
    /// Suspicious, not proven malicious.
    Suspicious,
    /// Malicious.
    Malicious,
    /// Suspicious, and the service's policy refuses it whatever
    /// [`DispatcherConfig::block_suspicious`] says (an unknown image started by an elevated
    /// process, Phase 13 WP 3). Answered `Block`; the driver still applies its mode.
    Refused,
    /// The scan did not complete (file unreadable, budget, engine error).
    Failed,
}

/// Why a fallback `Allow` was sent instead of a scan result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// The scan was not done by the reply deadline.
    Timeout,
    /// The queue was full.
    Overloaded,
    /// The scan failed, or the dispatcher was stopping.
    Error,
}

/// What the driver was sent for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// The verdict.
    pub verdict: Verdict,
    /// `Some` when the verdict was a fallback rather than a scan result.
    pub fallback: Option<Fallback>,
}

/// Something that went wrong without stopping the dispatcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incident {
    /// A driver message did not decode (the driver will time out and allow).
    Undecodable(av_driver_proto::Error),
    /// A valid message that does not belong on this path.
    Unexpected(u16),
    /// A request came without a reply buffer of the right size, or statistics with one.
    ReplyBufferMismatch {
        /// Request ID (0 for statistics).
        request_id: u64,
    },
    /// A reply could not be delivered.
    ReplyFailed {
        /// Request ID.
        request_id: u64,
        /// Why.
        error: PortError,
    },
    /// A fallback `Allow` was sent instead of a scan result.
    Fallback {
        /// Request ID.
        request_id: u64,
        /// Which fallback.
        reason: Fallback,
    },
    /// `get_message` failed (the receiver retries after a short pause).
    PortError(PortError),
    /// The port is gone; the receivers stopped. The service reconnects with a new port.
    Disconnected,
}

/// The integration hook for the service (PHASE10_PLAN WP B3): what the dispatcher calls.
///
/// `scan` runs on the dispatcher's worker threads and may take as long as it needs (a late
/// result is still delivered); the other methods are called on the receiver, worker or watcher
/// threads and must not block (queue the work and return).
pub trait ScanService: Send + Sync {
    /// Decides the file of `request`. [`ScanRequest::time_left`] tells how long the driver
    /// still waits; use it as the scan budget where possible.
    fn scan(&self, request: &ScanRequest) -> ScanOutcome;

    /// A scan finished after the fallback had already been sent (`sent`).
    fn late_result(&self, request: &ScanRequest, outcome: ScanOutcome, sent: Answer);

    /// The driver's statistics arrived (answer to [`Dispatcher::request_stats`]).
    fn stats(&self, stats: &Stats);

    /// Something went wrong; see [`Incident`].
    fn incident(&self, incident: Incident);
}

/// Dispatcher settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatcherConfig {
    /// The mode sent to the driver at start.
    pub mode: Mode,
    /// Answer `Block` for suspicious results (the driver still applies its mode).
    pub block_suspicious: bool,
    /// Threads waiting in `get_message` (at least 1).
    pub receivers: usize,
    /// Scan threads (at least 1).
    pub workers: usize,
    /// Queue capacity between receivers and workers (at least 1).
    pub queue_capacity: usize,
    /// Reply deadline counted from receipt; must be below [`DRIVER_REPLY_TIMEOUT_MS`].
    pub reply_deadline: Duration,
    /// How long one `get_message` waits before the receiver checks for shutdown.
    pub poll_interval: Duration,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Audit,
            block_suspicious: false,
            receivers: 2,
            workers: 4,
            queue_capacity: 64,
            reply_deadline: Duration::from_millis(2_000),
            poll_interval: Duration::from_millis(200),
        }
    }
}

/// Counters; all monotonic.
#[derive(Debug, Default)]
struct Metrics {
    received: AtomicU64,
    decode_errors: AtomicU64,
    stats_messages: AtomicU64,
    scan_replies: AtomicU64,
    blocks_sent: AtomicU64,
    fallback_timeout: AtomicU64,
    fallback_overloaded: AtomicU64,
    fallback_error: AtomicU64,
    reply_failures: AtomicU64,
    replies_too_late: AtomicU64,
    late_results: AtomicU64,
    port_errors: AtomicU64,
}

/// A copy of the dispatcher's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    /// Messages received from the driver.
    pub received: u64,
    /// Messages that did not decode or did not belong here.
    pub decode_errors: u64,
    /// Statistics messages handed to the service.
    pub stats_messages: u64,
    /// Verdicts from finished scans that were delivered.
    pub scan_replies: u64,
    /// Delivered verdicts that said `Block`.
    pub blocks_sent: u64,
    /// Fallbacks because the scan was not done before the reply deadline.
    pub fallback_timeout: u64,
    /// Fallbacks because the queue was full.
    pub fallback_overloaded: u64,
    /// Fallbacks because the scan failed or the dispatcher stopped.
    pub fallback_error: u64,
    /// Replies that could not be delivered (other than too late).
    pub reply_failures: u64,
    /// Replies the driver no longer waited for.
    pub replies_too_late: u64,
    /// Scan results that arrived after the fallback.
    pub late_results: u64,
    /// `get_message` errors.
    pub port_errors: u64,
}

fn bump(counter: &AtomicU64) {
    // Saturating: a counter at u64::MAX stays there (never wraps to zero).
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1));
}

impl Metrics {
    fn snapshot(&self) -> MetricsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        MetricsSnapshot {
            received: get(&self.received),
            decode_errors: get(&self.decode_errors),
            stats_messages: get(&self.stats_messages),
            scan_replies: get(&self.scan_replies),
            blocks_sent: get(&self.blocks_sent),
            fallback_timeout: get(&self.fallback_timeout),
            fallback_overloaded: get(&self.fallback_overloaded),
            fallback_error: get(&self.fallback_error),
            reply_failures: get(&self.reply_failures),
            replies_too_late: get(&self.replies_too_late),
            late_results: get(&self.late_results),
            port_errors: get(&self.port_errors),
        }
    }
}

/// Why the dispatcher did not start.
#[derive(Debug)]
pub enum StartError {
    /// A setting is out of range.
    Config(&'static str),
    /// The driver did not accept the mode.
    Mode(ControlError),
    /// A thread could not be started.
    Spawn(std::io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Config(what) => write!(f, "invalid dispatcher setting: {what}"),
            StartError::Mode(e) => write!(f, "driver mode not set: {e}"),
            StartError::Spawn(e) => write!(f, "dispatcher thread not started: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// A request that waits for exactly one reply.
#[derive(Debug)]
struct Pending {
    message_id: u64,
    request_id: u64,
    /// The answer chosen for it, set once by whoever claims it first.
    answer: Mutex<Option<Answer>>,
}

impl Pending {
    fn new(message_id: u64, request_id: u64) -> Self {
        Self {
            message_id,
            request_id,
            answer: Mutex::new(None),
        }
    }

    /// Records `answer` if nobody answered yet. `Ok(())` for the first caller only; later
    /// callers get the answer that was chosen.
    fn claim(&self, answer: Answer) -> Result<(), Answer> {
        let mut slot = self.answer.lock().unwrap_or_else(PoisonError::into_inner);
        match *slot {
            Some(chosen) => Err(chosen),
            None => {
                *slot = Some(answer);
                Ok(())
            }
        }
    }
}

struct Job {
    request: ScanRequest,
    pending: Arc<Pending>,
}

struct Shared {
    port: Arc<dyn Port>,
    service: Arc<dyn ScanService>,
    config: DispatcherConfig,
    metrics: Metrics,
    stop: AtomicBool,
    live_receivers: AtomicU64,
}

impl Shared {
    fn answer_for(&self, outcome: ScanOutcome) -> Answer {
        let (verdict, fallback) = match outcome {
            ScanOutcome::Clean => (Verdict::Allow, None),
            ScanOutcome::Malicious | ScanOutcome::Refused => (Verdict::Block, None),
            ScanOutcome::Suspicious if self.config.block_suspicious => (Verdict::Block, None),
            ScanOutcome::Suspicious => (Verdict::Allow, None),
            ScanOutcome::Failed => (Verdict::Allow, Some(Fallback::Error)),
        };
        Answer { verdict, fallback }
    }

    /// Answers `pending` with `answer` unless someone answered it already; returns the answer
    /// chosen earlier in that case.
    fn answer(&self, pending: &Pending, answer: Answer) -> Result<(), Answer> {
        pending.claim(answer)?;
        self.send(pending, answer);
        Ok(())
    }

    /// Answers `pending` with the fail-open fallback unless it was answered already.
    fn answer_fallback(&self, pending: &Pending, reason: Fallback) {
        let _ = self.answer(
            pending,
            Answer {
                verdict: Verdict::Allow,
                fallback: Some(reason),
            },
        );
    }

    /// Sends a claimed answer; counts and reports the result.
    fn send(&self, pending: &Pending, answer: Answer) {
        if let Some(reason) = answer.fallback {
            bump(match reason {
                Fallback::Timeout => &self.metrics.fallback_timeout,
                Fallback::Overloaded => &self.metrics.fallback_overloaded,
                Fallback::Error => &self.metrics.fallback_error,
            });
            self.service.incident(Incident::Fallback {
                request_id: pending.request_id,
                reason,
            });
        }
        let verdict = ExecVerdict {
            request_id: pending.request_id,
            verdict: answer.verdict,
        };
        match client::reply(self.port.as_ref(), pending.message_id, verdict) {
            Ok(()) => {
                if answer.fallback.is_none() {
                    bump(&self.metrics.scan_replies);
                }
                if answer.verdict == Verdict::Block {
                    bump(&self.metrics.blocks_sent);
                }
            }
            Err(PortError::NoWaiter) => {
                bump(&self.metrics.replies_too_late);
                self.service.incident(Incident::ReplyFailed {
                    request_id: pending.request_id,
                    error: PortError::NoWaiter,
                });
            }
            Err(error) => {
                bump(&self.metrics.reply_failures);
                self.service.incident(Incident::ReplyFailed {
                    request_id: pending.request_id,
                    error,
                });
            }
        }
    }
}

/// A running dispatcher. Dropping it stops it.
pub struct Dispatcher {
    shared: Arc<Shared>,
    job_tx: Option<SyncSender<Job>>,
    receivers: Vec<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
    watcher: Option<JoinHandle<()>>,
}

impl fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dispatcher")
            .field("config", &self.shared.config)
            .field("metrics", &self.shared.metrics.snapshot())
            .finish_non_exhaustive()
    }
}

impl Dispatcher {
    /// Sends the mode to the driver, then starts the receiver, worker and watcher threads.
    pub fn start(
        port: Arc<dyn Port>,
        service: Arc<dyn ScanService>,
        config: DispatcherConfig,
    ) -> Result<Self, StartError> {
        if config.receivers == 0 {
            return Err(StartError::Config("receivers must be at least 1"));
        }
        if config.workers == 0 {
            return Err(StartError::Config("workers must be at least 1"));
        }
        if config.queue_capacity == 0 {
            return Err(StartError::Config("queue capacity must be at least 1"));
        }
        if config.poll_interval.is_zero() {
            return Err(StartError::Config("poll interval must not be zero"));
        }
        if config.reply_deadline.is_zero()
            || config.reply_deadline >= Duration::from_millis(u64::from(DRIVER_REPLY_TIMEOUT_MS))
        {
            return Err(StartError::Config(
                "reply deadline must be above zero and below the driver's timeout",
            ));
        }
        client::set_mode(port.as_ref(), config.mode).map_err(StartError::Mode)?;

        let shared = Arc::new(Shared {
            port,
            service,
            config,
            metrics: Metrics::default(),
            stop: AtomicBool::new(false),
            live_receivers: AtomicU64::new(0),
        });
        let (job_tx, job_rx) = mpsc::sync_channel::<Job>(config.queue_capacity);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let (watch_tx, watch_rx) = mpsc::channel::<(Instant, Arc<Pending>)>();

        let mut dispatcher = Self {
            shared: Arc::clone(&shared),
            job_tx: Some(job_tx.clone()),
            receivers: Vec::new(),
            workers: Vec::new(),
            watcher: None,
        };
        let watcher_shared = Arc::clone(&shared);
        dispatcher.watcher = Some(
            thread::Builder::new()
                .name("av-driver-watch".into())
                .spawn(move || watch(&watcher_shared, &watch_rx))
                .map_err(StartError::Spawn)?,
        );
        for i in 0..config.workers {
            let worker_shared = Arc::clone(&shared);
            let rx = Arc::clone(&job_rx);
            let handle = thread::Builder::new()
                .name(format!("av-driver-scan-{i}"))
                .spawn(move || work(&worker_shared, &rx))
                .map_err(StartError::Spawn)?;
            dispatcher.workers.push(handle);
        }
        for i in 0..config.receivers {
            let receiver_shared = Arc::clone(&shared);
            let jobs = job_tx.clone();
            let watch = watch_tx.clone();
            shared.live_receivers.fetch_add(1, Ordering::AcqRel);
            let handle = thread::Builder::new()
                .name(format!("av-driver-recv-{i}"))
                .spawn(move || receive(&receiver_shared, &jobs, &watch))
                .map_err(|e| {
                    shared.live_receivers.fetch_sub(1, Ordering::AcqRel);
                    StartError::Spawn(e)
                })?;
            dispatcher.receivers.push(handle);
        }
        Ok(dispatcher)
    }

    /// The counters.
    pub fn metrics(&self) -> MetricsSnapshot {
        self.shared.metrics.snapshot()
    }

    /// Whether at least one receiver is still running (false after the port disconnected).
    pub fn is_receiving(&self) -> bool {
        self.shared.live_receivers.load(Ordering::Acquire) > 0
    }

    /// Changes the driver's mode.
    pub fn set_mode(&self, mode: Mode) -> Result<(), ControlError> {
        client::set_mode(self.shared.port.as_ref(), mode)
    }

    /// Asks the driver to protect process `pid`.
    pub fn protect_pid(&self, pid: u64) -> Result<(), ControlError> {
        client::protect_pid(self.shared.port.as_ref(), pid)
    }

    /// Asks the driver to stop protecting process `pid`.
    pub fn unprotect_pid(&self, pid: u64) -> Result<(), ControlError> {
        client::unprotect_pid(self.shared.port.as_ref(), pid)
    }

    /// Asks the driver to freeze process `pid` (D-441).
    pub fn freeze_pid(&self, pid: u64) -> Result<(), ControlError> {
        client::freeze_pid(self.shared.port.as_ref(), pid)
    }

    /// Asks the driver to release frozen process `pid`.
    pub fn unfreeze_pid(&self, pid: u64) -> Result<(), ControlError> {
        client::unfreeze_pid(self.shared.port.as_ref(), pid)
    }

    /// Asks the driver for its statistics; they arrive at [`ScanService::stats`].
    pub fn request_stats(&self) -> Result<(), ControlError> {
        client::request_stats(self.shared.port.as_ref())
    }

    /// Stops all threads. Queued and in-flight requests are answered `Allow` (error fallback)
    /// at once; scans already running finish and are reported as late results.
    pub fn stop(mut self) -> MetricsSnapshot {
        self.shutdown();
        self.shared.metrics.snapshot()
    }

    fn shutdown(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        for handle in self.receivers.drain(..) {
            let _ = handle.join();
        }
        // The receivers dropped their senders; dropping ours lets the workers drain and exit,
        // and the watcher exits once every sender of its channel is gone.
        self.job_tx = None;
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
        if let Some(handle) = self.watcher.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Dispatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn receive(shared: &Shared, jobs: &SyncSender<Job>, watch: &Sender<(Instant, Arc<Pending>)>) {
    let mut buf = vec![0u8; GET_BUFFER_LEN];
    while !shared.stop.load(Ordering::Acquire) {
        buf.fill(0);
        let got = match shared
            .port
            .get_message(&mut buf, shared.config.poll_interval)
        {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(PortError::Disconnected | PortError::Closed) => {
                shared.service.incident(Incident::Disconnected);
                break;
            }
            Err(error) => {
                bump(&shared.metrics.port_errors);
                shared.service.incident(Incident::PortError(error));
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let received = Instant::now();
        bump(&shared.metrics.received);
        let len = effective_len(&buf, got);
        if let Some(bytes) = buf.get(..len) {
            handle_message(shared, bytes, received, jobs, watch);
        }
    }
    shared.live_receivers.fetch_sub(1, Ordering::AcqRel);
}

fn handle_message(
    shared: &Shared,
    bytes: &[u8],
    received: Instant,
    jobs: &SyncSender<Job>,
    watch: &Sender<(Instant, Arc<Pending>)>,
) {
    let decoded = MessageHeader::split(bytes)
        .and_then(|(header, rest)| Message::decode_from_driver(rest).map(|m| (header, m)));
    let (header, request) = match decoded {
        Ok((header, Message::ExecRequest(r))) => (header, r),
        Ok((header, Message::Stats(stats))) => {
            if header.reply_length != 0 {
                bump(&shared.metrics.decode_errors);
                shared
                    .service
                    .incident(Incident::ReplyBufferMismatch { request_id: 0 });
            }
            // Statistics never get a reply.
            bump(&shared.metrics.stats_messages);
            shared.service.stats(&stats);
            return;
        }
        Ok((_, other)) => {
            bump(&shared.metrics.decode_errors);
            shared
                .service
                .incident(Incident::Unexpected(other.kind_code()));
            return;
        }
        Err(av_driver_proto::Error::UnexpectedKind(kind)) => {
            bump(&shared.metrics.decode_errors);
            shared.service.incident(Incident::Unexpected(kind));
            return;
        }
        Err(e) => {
            bump(&shared.metrics.decode_errors);
            shared.service.incident(Incident::Undecodable(e));
            return;
        }
    };
    if usize::try_from(header.reply_length).map_or(true, |n| n < EXEC_VERDICT_LEN) {
        bump(&shared.metrics.decode_errors);
        shared.service.incident(Incident::ReplyBufferMismatch {
            request_id: request.request_id,
        });
        return;
    }
    let reply_by = received
        .checked_add(shared.config.reply_deadline)
        .unwrap_or(received);
    let scan_request = ScanRequest {
        request_id: request.request_id,
        pid: request.pid,
        process_create_time: request.process_create_time,
        volume_serial: request.volume_serial,
        file_id: request.file_id,
        flags: request.flags,
        path: request.path.units().collect(),
        received,
        reply_by,
    };
    let pending = Arc::new(Pending::new(header.message_id, request.request_id));
    if watch.send((reply_by, Arc::clone(&pending))).is_err() {
        // The watcher is gone (shutting down): answer now.
        shared.answer_fallback(&pending, Fallback::Error);
        return;
    }
    match jobs.try_send(Job {
        request: scan_request,
        pending: Arc::clone(&pending),
    }) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => shared.answer_fallback(&pending, Fallback::Overloaded),
        Err(TrySendError::Disconnected(_)) => shared.answer_fallback(&pending, Fallback::Error),
    }
}

fn work(shared: &Shared, jobs: &Mutex<Receiver<Job>>) {
    loop {
        let job = {
            let rx = jobs.lock().unwrap_or_else(PoisonError::into_inner);
            rx.recv()
        };
        let Ok(job) = job else {
            return;
        };
        if shared.stop.load(Ordering::Acquire) {
            shared.answer_fallback(&job.pending, Fallback::Error);
            continue;
        }
        let outcome = shared.service.scan(&job.request);
        let answer = shared.answer_for(outcome);
        if let Err(sent) = shared.answer(&job.pending, answer) {
            bump(&shared.metrics.late_results);
            shared.service.late_result(&job.request, outcome, sent);
        }
    }
}

fn watch(shared: &Shared, rx: &Receiver<(Instant, Arc<Pending>)>) {
    let mut heap: BinaryHeap<Reverse<(Instant, u64)>> = BinaryHeap::new();
    let mut entries: HashMap<u64, Arc<Pending>> = HashMap::new();
    let mut next_key = 0u64;
    loop {
        let now = Instant::now();
        while let Some(Reverse((due, key))) = heap.peek().copied() {
            if due > now {
                break;
            }
            heap.pop();
            if let Some(pending) = entries.remove(&key) {
                shared.answer_fallback(&pending, Fallback::Timeout);
            }
        }
        let wait = heap
            .peek()
            .map_or(shared.config.poll_interval, |Reverse((due, _))| {
                due.saturating_duration_since(now)
            });
        match rx.recv_timeout(wait) {
            Ok((due, pending)) => {
                let key = next_key;
                next_key = next_key.wrapping_add(1);
                entries.insert(key, pending);
                heap.push(Reverse((due, key)));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                // Shutdown: whatever is still unanswered gets the error fallback now.
                for pending in entries.into_values() {
                    shared.answer_fallback(&pending, Fallback::Error);
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_is_claimed_once() {
        let p = Pending::new(1, 1);
        let first = Answer {
            verdict: Verdict::Allow,
            fallback: Some(Fallback::Timeout),
        };
        let second = Answer {
            verdict: Verdict::Block,
            fallback: None,
        };
        assert_eq!(p.claim(first), Ok(()));
        assert_eq!(p.claim(second), Err(first));
    }

    #[test]
    fn counters_saturate() {
        let c = AtomicU64::new(u64::MAX - 1);
        bump(&c);
        bump(&c);
        assert_eq!(c.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn default_deadline_is_below_the_driver_timeout() {
        let config = DispatcherConfig::default();
        assert!(config.reply_deadline < Duration::from_millis(u64::from(DRIVER_REPLY_TIMEOUT_MS)));
        assert_eq!(config.mode, Mode::Audit);
    }
}
