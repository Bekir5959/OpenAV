// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The service side: start sandboxed workers, send bytes, read summaries (D-169).
//!
//! Every response is untrusted (strict decoding, bounded report). A scan has one deadline that
//! covers writing the request and reading the answer: when it passes, the whole job is killed
//! and the error says so (never a silent clean result). A worker that crashed, timed out or
//! broke the protocol is discarded; the pool starts a fresh one for the next file.

use av_core::Verdict;
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use av_sandbox::{Control, SandboxCommand, SandboxPolicy};

use crate::proto::{self, MAX_MATCH_TIMEOUT_MS, MAX_RESPONSE, Request, Response};
use crate::report::{MatchReport, WorkerReport};

/// How to start a worker.
#[derive(Debug, Clone)]
pub struct WorkerSpec {
    /// Program, arguments, environment.
    pub command: SandboxCommand,
    /// Sandbox limits and grants.
    pub policy: SandboxPolicy,
    /// Time for the worker to build its engine and report ready.
    pub ready_timeout: Duration,
    /// Time for one scan (write + scan + answer).
    pub scan_timeout: Duration,
}

/// Why a worker call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerError {
    /// The worker could not be started or did not become ready.
    Start(String),
    /// The worker ended unexpectedly (crash, killed by its job limits).
    Crashed(String),
    /// The scan exceeded its deadline; the worker was killed.
    Timeout,
    /// The worker broke the protocol; it was killed.
    Protocol(String),
    /// The worker answered that it could not serve the request (it keeps running).
    Failed(String),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(e) => write!(f, "worker did not start: {e}"),
            Self::Crashed(e) => write!(f, "worker ended unexpectedly: {e}"),
            Self::Timeout => f.write_str("worker timed out and was killed"),
            Self::Protocol(e) => write!(f, "worker broke the protocol and was killed: {e}"),
            Self::Failed(e) => write!(f, "worker could not scan: {e}"),
        }
    }
}

impl std::error::Error for WorkerError {}

type Shared = Arc<Mutex<Box<dyn Control>>>;

fn kill(control: &Shared) {
    if let Ok(mut c) = control.lock() {
        c.kill();
    }
}

/// One running worker.
pub struct WorkerClient {
    stdin: Box<dyn Write + Send>,
    control: Shared,
    rx: Receiver<Result<Response, String>>,
    reader: Option<JoinHandle<()>>,
    fingerprint: [u8; 32],
    next_id: u64,
    scan_timeout: Duration,
    healthy: bool,
}

impl fmt::Debug for WorkerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerClient")
            .field("healthy", &self.healthy)
            .finish_non_exhaustive()
    }
}

impl WorkerClient {
    /// Starts a worker and waits for it to report ready.
    ///
    /// # Errors
    /// [`WorkerError::Start`].
    pub fn start(spec: &WorkerSpec) -> Result<Self, WorkerError> {
        let child = av_sandbox::spawn(&spec.command, &spec.policy)
            .map_err(|e| WorkerError::Start(e.to_string()))?;
        let control: Shared = Arc::new(Mutex::new(child.control));
        let (tx, rx) = mpsc::sync_channel::<Result<Response, String>>(4);
        let mut stdout = child.stdout;
        let reader = std::thread::Builder::new()
            .name("av-worker-reader".into())
            .spawn(move || {
                loop {
                    let msg = match proto::read_frame(&mut stdout, MAX_RESPONSE) {
                        Ok(Some(body)) => proto::decode_response(&body).map_err(|e| e.to_string()),
                        Ok(None) => Err("end of stream".to_string()),
                        Err(e) => Err(e.to_string()),
                    };
                    let stop = msg.is_err();
                    if tx.send(msg).is_err() || stop {
                        break;
                    }
                }
            })
            .map_err(|e| {
                kill(&control);
                WorkerError::Start(e.to_string())
            })?;
        let mut client = Self {
            stdin: child.stdin,
            control,
            rx,
            reader: Some(reader),
            fingerprint: [0; 32],
            next_id: 1,
            scan_timeout: spec.scan_timeout,
            healthy: false,
        };
        match client.rx.recv_timeout(spec.ready_timeout) {
            Ok(Ok(Response::Ready(fp))) => {
                client.fingerprint = fp;
                client.healthy = true;
                Ok(client)
            }
            Ok(Ok(Response::Failed { message, .. })) => Err(WorkerError::Start(message)),
            Ok(Ok(other)) => Err(WorkerError::Start(format!(
                "unexpected first message {other:?}"
            ))),
            Ok(Err(e)) => Err(WorkerError::Start(e)),
            Err(RecvTimeoutError::Timeout) => Err(WorkerError::Start("not ready in time".into())),
            Err(RecvTimeoutError::Disconnected) => Err(WorkerError::Start("ended".into())),
        }
    }

    /// The definitions fingerprint of the worker's engine.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Whether the worker can take another request.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.healthy
    }

    fn exit_text(&self) -> String {
        let code = self.control.lock().ok().and_then(|mut c| c.try_wait());
        match code {
            Some(c) => format!("exit code {c}"),
            None => "pipe closed".to_string(),
        }
    }

    /// Scans `data` named `name`.
    ///
    /// # Errors
    /// See [`WorkerError`]; every error except [`WorkerError::Failed`] leaves the client
    /// unhealthy (discard it).
    pub fn scan(&mut self, name: &str, data: &[u8]) -> Result<WorkerReport, WorkerError> {
        let id = self.take_id()?;
        let body =
            proto::encode_scan(id, name, data).map_err(|e| WorkerError::Failed(e.to_string()))?;
        match self.call(id, &body, self.scan_timeout)? {
            Response::Result { report, .. } => Ok(report),
            other => Err(self.broken(format!("unexpected answer {other:?}"))),
        }
    }

    /// Runs the YARA rules alone over `data` (a memory region, labelled `label`) with its own
    /// deadline (at most [`MAX_MATCH_TIMEOUT_MS`]); the worker is killed when it passes.
    ///
    /// # Errors
    /// See [`WorkerError`]; every error except [`WorkerError::Failed`] leaves the client
    /// unhealthy (discard it).
    pub fn match_bytes(
        &mut self,
        label: &str,
        data: &[u8],
        timeout: Duration,
    ) -> Result<MatchReport, WorkerError> {
        let id = self.take_id()?;
        let ms = u32::try_from(timeout.as_millis())
            .unwrap_or(MAX_MATCH_TIMEOUT_MS)
            .clamp(1, MAX_MATCH_TIMEOUT_MS);
        let body = proto::encode_match(id, label, ms, data)
            .map_err(|e| WorkerError::Failed(e.to_string()))?;
        match self.call(id, &body, Duration::from_millis(u64::from(ms)))? {
            Response::Matched { report, .. } => Ok(report),
            other => Err(self.broken(format!("unexpected answer {other:?}"))),
        }
    }

    fn take_id(&mut self) -> Result<u64, WorkerError> {
        if !self.healthy {
            return Err(WorkerError::Crashed("worker already discarded".into()));
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        Ok(id)
    }

    /// Marks the worker broken, kills it and returns the protocol error.
    fn broken(&mut self, message: String) -> WorkerError {
        self.healthy = false;
        kill(&self.control);
        WorkerError::Protocol(message)
    }

    /// Sends one request body and waits for the answer with id `id`. One deadline covers write
    /// + work + answer: a watchdog kills the job when it passes.
    fn call(&mut self, id: u64, body: &[u8], timeout: Duration) -> Result<Response, WorkerError> {
        let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
        let watchdog = {
            let control = Arc::clone(&self.control);
            std::thread::Builder::new()
                .name("av-worker-deadline".into())
                .spawn(move || {
                    if let Err(RecvTimeoutError::Timeout) = cancel_rx.recv_timeout(timeout) {
                        kill(&control);
                        return true;
                    }
                    false
                })
                .map_err(|e| WorkerError::Failed(e.to_string()))?
        };
        let written = proto::write_frame(&mut self.stdin, body);
        let answer = match written {
            Ok(()) => self.rx.recv(),
            Err(_) => Err(mpsc::RecvError),
        };
        let _ = cancel_tx.send(());
        let timed_out = watchdog.join().unwrap_or(false);
        let result =
            match answer {
                _ if timed_out => Err(WorkerError::Timeout),
                Ok(Ok(Response::Failed { id: got, message })) if got == id => {
                    return Err(WorkerError::Failed(message));
                }
                Ok(Ok(
                    r @ (Response::Result { id: got, .. } | Response::Matched { id: got, .. }),
                )) if got == id => Ok(r),
                Ok(Ok(other)) => Err(WorkerError::Protocol(format!(
                    "unexpected answer {other:?}"
                ))),
                Ok(Err(e)) if e == "end of stream" => Err(WorkerError::Crashed(self.exit_text())),
                Ok(Err(e)) => Err(WorkerError::Protocol(e)),
                Err(_) => Err(WorkerError::Crashed(self.exit_text())),
            };
        if result.is_err() {
            self.healthy = false;
            kill(&self.control);
        }
        result
    }
}

impl Drop for WorkerClient {
    fn drop(&mut self) {
        if self.healthy
            && let Ok(body) = proto::encode_request(&Request::Shutdown)
        {
            let _ = proto::write_frame(&mut self.stdin, &body);
        }
        // Close stdin so a healthy worker ends on its own, then make sure the job is gone.
        self.stdin = Box::new(io::sink());
        let mut ended = false;
        for _ in 0..20 {
            if self
                .control
                .lock()
                .ok()
                .and_then(|mut c| c.try_wait())
                .is_some()
            {
                ended = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !ended {
            kill(&self.control);
        }
        if let Ok(mut c) = self.control.lock() {
            let _ = c.wait();
        }
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}

/// A pool of workers for one definition set (one per concurrent scan, started on demand).
#[derive(Debug)]
pub struct WorkerPool {
    spec: WorkerSpec,
    idle: Mutex<Vec<WorkerClient>>,
    fingerprint: [u8; 32],
    /// Workers started (including the first).
    pub started: AtomicU64,
    /// Workers discarded after a crash, timeout or protocol error.
    pub discarded: AtomicU64,
}

impl WorkerPool {
    /// Starts the first worker (validating that the definitions load) and keeps it idle.
    ///
    /// # Errors
    /// The first worker does not start.
    pub fn new(spec: WorkerSpec) -> Result<Self, WorkerError> {
        let first = WorkerClient::start(&spec)?;
        Ok(Self {
            fingerprint: first.fingerprint(),
            spec,
            idle: Mutex::new(vec![first]),
            started: AtomicU64::new(1),
            discarded: AtomicU64::new(0),
        })
    }

    /// The definitions fingerprint (the same for every worker of the pool).
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Scans with an idle worker (or a new one).
    ///
    /// # Errors
    /// See [`WorkerError`].
    pub fn scan(&self, name: &str, data: &[u8]) -> Result<WorkerReport, WorkerError> {
        let mut client = self.take()?;
        let result = client.scan(name, data);
        // A worker that saw anything but a clean, complete file is not reused (D-258): if that
        // input compromised it, it must not decide about the next files. Clean results keep
        // the worker, so the normal case costs no extra start.
        let reusable = matches!(&result, Ok(r) if r.verdict == Verdict::Clean && r.complete);
        self.give_back(client, reusable);
        result
    }

    /// Runs the YARA rules alone over `data` with an idle worker (or a new one); see
    /// [`WorkerClient::match_bytes`]. A worker is reused only after a complete scan without a
    /// match (the D-258 rule).
    ///
    /// # Errors
    /// See [`WorkerError`].
    pub fn match_bytes(
        &self,
        label: &str,
        data: &[u8],
        timeout: Duration,
    ) -> Result<MatchReport, WorkerError> {
        let mut client = self.take()?;
        let result = client.match_bytes(label, data, timeout);
        let reusable = matches!(&result, Ok(r) if r.complete && r.signals.is_empty());
        self.give_back(client, reusable);
        result
    }

    fn take(&self) -> Result<WorkerClient, WorkerError> {
        if let Some(c) = self.idle.lock().ok().and_then(|mut v| v.pop()) {
            return Ok(c);
        }
        let c = WorkerClient::start(&self.spec)?;
        self.started.fetch_add(1, Ordering::Relaxed);
        if c.fingerprint() != self.fingerprint {
            return Err(WorkerError::Protocol(
                "a new worker reports other definitions".into(),
            ));
        }
        Ok(c)
    }

    fn give_back(&self, client: WorkerClient, reusable: bool) {
        if client.healthy() && reusable {
            if let Ok(mut v) = self.idle.lock() {
                v.push(client);
            }
        } else {
            self.discarded.fetch_add(1, Ordering::Relaxed);
        }
    }
}
