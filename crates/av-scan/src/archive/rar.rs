// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! RAR 4/5 through the separate `av-rar-worker` program (D-63, D-80; docs/RAR_WORKER_PLAN.md).
//!
//! UnRAR is not linked into this crate. For every RAR container a worker process is started
//! (one archive per process), the compressed container is sent to it over its stdin
//! (`av-rar-proto` frames, "archive in, entries out") and the entries come back over its stdout.
//! The worker spools the container to a private, randomly named file (D-19, D-35) and enforces
//! the limits sent in `Open`; extracted content never touches the disk.
//!
//! **Spool cleanup (audit finding M-1, D-89).** The spool is a full copy of the container, so
//! it must never outlive the scan, also when the worker is killed. Before the worker starts,
//! this side creates a private spool directory for it alone (random name in the temporary
//! directory, `0700` on Unix, an owner-only protected DACL on Windows via
//! [`av_fs::make_new_dir_private`]) and passes it as `--spool-dir` (a launcher gets it as an
//! argument). When the conversation ends, both pipes are closed and the worker gets
//! [`EXIT_GRACE`] to end by itself (it removes its spool file then); only after that is it
//! killed and reaped, and the directory is removed on **every** path — done, stopped by this
//! side, deadline, protocol violation, lost worker, and unwinding (a panicking sink). A
//! directory that cannot be removed is reported as a `Partial` reason, never silently.
//!
//! The worker reports facts; everything it sends is treated as hostile here:
//! - **Double enforcement.** `Open` carries what is left of the shared [`Budget`]; every entry
//!   and every received byte is charged to that budget again. A walk-wide limit hit on this side
//!   (the budget may have been used by nested walks meanwhile) ends the walk exactly as it would
//!   in-process; bytes beyond the per-entry limit, an entry inside an entry, data outside an
//!   entry, data for a skipped entry, out-of-order indexes, an "unscanned" fact after entries
//!   or an entry after an "unscanned" fact, a flood of events, a second handshake, or any
//!   undecodable frame are a **protocol violation**: the worker is killed and the walk ends
//!   `Partial` (`Unscanned` if the worker had already said so) with `ARCHIVE-MALFORMED`.
//! - **Deadline.** A watchdog kills the worker when the deadline plus [`GRACE`] has passed; every
//!   blocking read or write then fails and the walk ends with the time limit as reason. Without
//!   a deadline (`max_duration` too large to represent) there is no watchdog limit.
//! - **Never silent.** No worker (not configured, missing, not startable, wrong handshake) →
//!   `Unscanned` with "RAR worker unavailable: …", no signal (operational, D-21). A worker that
//!   dies after the container was sent → the "the archive parser failed unexpectedly"
//!   `ARCHIVE-MALFORMED` signal (as an in-process panic gives) and `Partial` with its exit status.
//! - Text from the worker (event details, entry errors, names) is bounded by the protocol and
//!   control/bidi characters are replaced before it reaches a report.
//!
//! The program is located by [`RarWorker`] (`EngineConfig::rar_worker`): by default next to the
//! scanner executable, never through `PATH` or an environment variable. Under the service
//! (Phase 9) the worker is started through a [`RarWorkerLauncher`] provided by `av-sandbox`
//! (AppContainer, mitigation policies, explicit handle list, job object); `av-cli` starts it as
//! a plain child process.

use std::fmt;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use av_core::{BoundedRead, LimitHit};
use av_rar_proto::{
    Done, DoneStatus, EntryEnd, Event, EventKind, FromWorker, Limit, MAX_DATA, MAX_DICT_KB, Open,
    ProtoError, ToWorker, VERSION, read_message, write_message,
};

use super::{EntryMeta, MAX_DECODER_MEMORY_KB, Next, Walker};

/// File name of the worker program (plus the platform's executable suffix).
pub const RAR_WORKER_NAME: &str = "av-rar-worker";

/// Time the worker gets after the deadline to report it itself before it is killed.
pub const GRACE: Duration = Duration::from_secs(1);

/// Time the worker gets to end by itself once both pipes are closed, before it is killed
/// (D-89): enough for a worker blocked on a pipe to notice and remove its spool file.
pub const EXIT_GRACE: Duration = Duration::from_millis(500);

/// Poll interval while waiting [`EXIT_GRACE`] for the worker to end.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// Prefix of the private per-worker spool directory (D-89).
pub const SPOOL_DIR_PREFIX: &str = "av-rar-";

/// Where the RAR worker comes from (`EngineConfig::rar_worker`, [`super::walk_with`]).
#[derive(Clone)]
pub enum RarWorker {
    /// Start this program as a plain child process. The path must be absolute; it is never
    /// searched on `PATH`.
    Program(PathBuf),
    /// Start the worker through an embedder's launcher (the Phase 9 sandbox hook; tests).
    Launcher(Arc<dyn RarWorkerLauncher>),
    /// No worker: every RAR container is reported `Unscanned` with this reason.
    Unavailable(String),
}

impl RarWorker {
    /// The program next to the running executable (`av-rar-worker[.exe]` in its directory).
    #[must_use]
    pub fn beside_current_exe() -> Self {
        match std::env::current_exe() {
            Ok(exe) => match exe.parent() {
                Some(dir) => Self::Program(
                    dir.join(format!("{RAR_WORKER_NAME}{}", std::env::consts::EXE_SUFFIX)),
                ),
                None => Self::Unavailable("the scanner's own directory is unknown".to_owned()),
            },
            Err(e) => Self::Unavailable(format!("the scanner's own path is unknown: {e}")),
        }
    }
}

impl Default for RarWorker {
    fn default() -> Self {
        Self::beside_current_exe()
    }
}

impl fmt::Debug for RarWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program(path) => f.debug_tuple("Program").field(path).finish(),
            Self::Launcher(launcher) => f.debug_tuple("Launcher").field(launcher).finish(),
            Self::Unavailable(reason) => f.debug_tuple("Unavailable").field(reason).finish(),
        }
    }
}

impl PartialEq for RarWorker {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Program(a), Self::Program(b)) => a == b,
            (Self::Launcher(a), Self::Launcher(b)) => {
                std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
            }
            (Self::Unavailable(a), Self::Unavailable(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for RarWorker {}

/// Starts a worker and hands back its pipes. Implemented by the sandbox launcher (Phase 9) and by
/// tests; [`RarWorker::Program`] uses a plain child process.
pub trait RarWorkerLauncher: Send + Sync + fmt::Debug {
    /// Starts one worker for one container. `spool_dir` is the private directory created for
    /// this worker alone (D-89); the worker must spool the container there (the program's
    /// `--spool-dir` argument; a sandbox must grant the worker access to it). The caller
    /// removes the directory after the worker has been reaped.
    ///
    /// # Errors
    /// When the worker cannot be started (the container is then `Unscanned`).
    fn launch(&self, spool_dir: &Path) -> io::Result<WorkerConnection>;
}

/// The pipes and the controller of one started worker.
pub struct WorkerConnection {
    /// The worker's input (its stdin).
    pub to_worker: Box<dyn Write + Send>,
    /// The worker's output (its stdout).
    pub from_worker: Box<dyn Read + Send>,
    /// Kills and reaps the worker.
    pub control: Box<dyn WorkerControl>,
}

impl fmt::Debug for WorkerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerConnection").finish_non_exhaustive()
    }
}

/// Controls a started worker.
pub trait WorkerControl: Send {
    /// Whether the worker has ended, without blocking: `Some(how it ended)` once it has (and
    /// then it is reaped), `None` while it runs. Used to give the worker [`EXIT_GRACE`] to end
    /// by itself before it is killed (D-89).
    fn try_wait(&mut self) -> Option<String>;
    /// Terminates the worker; its pipes then report end-of-file or a broken pipe. Must return
    /// promptly and may be called more than once, also after the worker has exited.
    fn kill(&mut self);
    /// Waits for the worker to end (called after [`WorkerControl::kill`] and after the pipes were
    /// closed) and describes how it ended.
    fn wait(&mut self) -> String;
}

/// A plain child process.
pub(crate) struct ChildControl(pub(crate) Child);

impl WorkerControl for ChildControl {
    fn try_wait(&mut self) -> Option<String> {
        match self.0.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            Ok(None) => None,
            Err(e) => Some(format!("exit status unknown: {e}")),
        }
    }

    fn kill(&mut self) {
        // An error means the process has already exited.
        let _ = self.0.kill();
    }

    fn wait(&mut self) -> String {
        match self.0.wait() {
            Ok(status) => status.to_string(),
            Err(e) => format!("exit status unknown: {e}"),
        }
    }
}

pub(super) fn launch_program(path: &Path, spool_dir: &Path) -> io::Result<WorkerConnection> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is not absolute (the worker is never searched on PATH)",
        ));
    }
    let mut child = Command::new(path)
        .arg("--spool-dir")
        .arg(spool_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    match (child.stdin.take(), child.stdout.take()) {
        (Some(to_worker), Some(from_worker)) => Ok(WorkerConnection {
            to_worker: Box::new(to_worker),
            from_worker: Box::new(from_worker),
            control: Box::new(ChildControl(child)),
        }),
        _ => {
            let mut control = ChildControl(child);
            control.kill();
            let _ = control.wait();
            Err(io::Error::other("the worker's pipes were not created"))
        }
    }
}

pub(crate) type SharedControl = Arc<Mutex<Box<dyn WorkerControl>>>;

pub(crate) fn kill(control: &SharedControl) {
    control
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .kill();
}

/// Waits up to [`EXIT_GRACE`] for the worker to end by itself (both pipes are closed by now);
/// returns how it ended, or `None` when it is still running.
pub(crate) fn wait_for_exit(control: &SharedControl) -> Option<String> {
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = control
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .try_wait()
        {
            return Some(status);
        }
        if start.elapsed() >= EXIT_GRACE {
            return None;
        }
        std::thread::sleep(EXIT_POLL);
    }
}

/// Kills and reaps the worker when the walk unwinds (a panicking sink), so that the spool
/// directory (dropped after this guard) can be removed; disarmed on the normal path, which ends
/// the worker itself.
pub(crate) struct KillOnDrop(pub(crate) Option<SharedControl>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            let mut control = control.lock().unwrap_or_else(PoisonError::into_inner);
            control.kill();
            let _ = control.wait();
        }
    }
}

/// Creates the private spool directory for one worker (D-89): a random name in the temporary
/// directory, made private to the current user ([`av_fs::make_new_dir_private`]).
fn spool_dir() -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(SPOOL_DIR_PREFIX).rand_bytes(16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir()?;
    av_fs::make_new_dir_private(dir.path())?;
    Ok(dir)
}

/// Kills the worker once `limit` has passed, unless stopped first.
pub(crate) struct Watchdog {
    stop: Option<mpsc::Sender<()>>,
    handle: Option<JoinHandle<()>>,
    fired: Arc<AtomicBool>,
}

impl Watchdog {
    pub(crate) fn start(control: SharedControl, limit: Option<Duration>) -> io::Result<Self> {
        let (stop, stopped) = mpsc::channel::<()>();
        let fired = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fired);
        let handle = std::thread::Builder::new()
            .name("rar-worker-watchdog".to_owned())
            .spawn(move || {
                let expired = match limit {
                    Some(limit) => {
                        matches!(stopped.recv_timeout(limit), Err(RecvTimeoutError::Timeout))
                    }
                    // No deadline: only the end of the walk stops the watchdog.
                    None => {
                        let _ = stopped.recv();
                        false
                    }
                };
                if expired {
                    flag.store(true, Ordering::SeqCst);
                    kill(&control);
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            handle: Some(handle),
            fired,
        })
    }

    /// Stops the watchdog; returns whether it had already killed the worker.
    pub(crate) fn stop(mut self) -> bool {
        drop(self.stop.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.fired.load(Ordering::SeqCst)
    }
}

/// How the conversation with the worker ended.
enum End {
    /// `Done` was received and applied.
    Done,
    /// This side ended the walk (a limit of the shared budget; already recorded).
    Stopped,
    /// No usable worker: the handshake failed.
    Unavailable(String),
    /// The container could not be delivered.
    SendFailed(String),
    /// The worker's output ended or failed after the container was sent.
    Lost(String),
    /// The worker broke the protocol.
    Violation(String),
}

/// Walks a RAR container through the worker. `data` is the compressed container.
pub(super) fn walk(w: &mut Walker<'_>, data: &[u8], worker: &RarWorker) {
    if let RarWorker::Unavailable(reason) = worker {
        w.unscanned(format!("RAR worker unavailable: {reason}"));
        return;
    }
    // Declared before the worker's guard: dropped (removed) only after the worker was reaped,
    // also when the walk unwinds.
    let spool = match spool_dir() {
        Ok(spool) => spool,
        Err(e) => {
            w.unscanned(format!(
                "RAR worker unavailable: cannot create its private spool directory: {e}"
            ));
            return;
        }
    };
    let launched = match worker {
        RarWorker::Unavailable(reason) => Err(reason.clone()),
        RarWorker::Program(path) => launch_program(path, spool.path())
            .map_err(|e| format!("cannot start {}: {e}", path.display())),
        RarWorker::Launcher(launcher) => launcher
            .launch(spool.path())
            .map_err(|e| format!("cannot start the worker: {e}")),
    };
    let connection = match launched {
        Ok(connection) => connection,
        Err(reason) => {
            w.unscanned(format!("RAR worker unavailable: {reason}"));
            remove_spool(w, spool);
            return;
        }
    };
    let WorkerConnection {
        to_worker,
        from_worker,
        control,
    } = connection;
    let control: SharedControl = Arc::new(Mutex::new(control));
    let mut guard = KillOnDrop(Some(Arc::clone(&control)));
    let limit = w.budget.remaining_time().map(|t| t.saturating_add(GRACE));
    let watchdog = match Watchdog::start(Arc::clone(&control), limit) {
        Ok(watchdog) => Some(watchdog),
        Err(e) => {
            w.unscanned(format!(
                "RAR worker unavailable: cannot start its watchdog: {e}"
            ));
            None
        }
    };
    let end = if watchdog.is_some() {
        let mut session = Session::new(w, to_worker, from_worker);
        let end = session.run(data);
        // Closing the pipes lets a worker that is still reading or writing finish.
        drop(session);
        Some(end)
    } else {
        drop((to_worker, from_worker));
        None
    };
    // D-89: a worker that ends by itself removes its own spool file; the watchdog still
    // guards the deadline while it may.
    let exited = wait_for_exit(&control);
    let fired = watchdog.is_some_and(Watchdog::stop);
    guard.0 = None;
    let status = match exited {
        Some(status) => status,
        None => {
            kill(&control);
            control
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .wait()
        }
    };
    remove_spool(w, spool);
    let Some(end) = end else {
        return;
    };
    match end {
        End::Done | End::Stopped => {}
        End::Unavailable(reason) => {
            if fired {
                w.limit(LimitHit::Deadline);
            }
            w.unscanned(format!("RAR worker unavailable: {reason} ({status})"));
        }
        End::SendFailed(reason) => {
            if fired {
                w.limit(LimitHit::Deadline);
            }
            w.unscanned(format!(
                "RAR worker failed while receiving the container: {reason} ({status})"
            ));
        }
        End::Lost(reason) => {
            if fired {
                w.limit(LimitHit::Deadline);
                w.partial(format!("RAR worker stopped at the deadline ({status})"));
            } else {
                // A crash on hostile input, as an in-process parser panic would be.
                w.malformed("the archive parser failed unexpectedly".to_owned());
                w.partial(format!(
                    "RAR worker ended unexpectedly: {reason} ({status})"
                ));
            }
        }
        End::Violation(reason) => {
            w.malformed(format!("RAR worker protocol violation: {reason}"));
        }
    }
}

/// Removes the worker's spool directory (after the worker was reaped). A failure is reported:
/// a copy of the container would be left on disk.
fn remove_spool(w: &mut Walker<'_>, spool: tempfile::TempDir) {
    let path = spool.path().to_path_buf();
    if let Err(e) = spool.close() {
        w.partial(format!(
            "the RAR worker's private spool directory {} could not be removed: {e}",
            path.display()
        ));
    }
}

/// The entry being received.
struct Current {
    name_raw: Vec<u8>,
    compressed: Option<u64>,
    data: Vec<u8>,
    /// A limit of the shared budget hit while receiving (wins over the worker's report).
    hit: Option<LimitHit>,
    /// Bytes received for this entry, accepted or not.
    received: u64,
}

/// One conversation with a worker.
struct Session<'s, 'w> {
    w: &'s mut Walker<'w>,
    to_worker: BufWriter<Box<dyn Write + Send>>,
    from_worker: BufReader<Box<dyn Read + Send>>,
    next_index: u64,
    events: u64,
    max_events: u64,
    stop_sent: bool,
    current: Option<Current>,
}

impl<'s, 'w> Session<'s, 'w> {
    fn new(
        w: &'s mut Walker<'w>,
        to_worker: Box<dyn Write + Send>,
        from_worker: Box<dyn Read + Send>,
    ) -> Self {
        Self {
            w,
            to_worker: BufWriter::new(to_worker),
            from_worker: BufReader::new(from_worker),
            next_index: 0,
            events: 0,
            max_events: 0,
            stop_sent: false,
            current: None,
        }
    }

    fn send(&mut self, msg: &ToWorker) -> Result<(), ProtoError> {
        write_message(&mut self.to_worker, msg)
    }

    fn flush(&mut self) -> Result<(), ProtoError> {
        self.to_worker.flush().map_err(ProtoError::from)
    }

    fn recv(&mut self) -> Result<FromWorker, ProtoError> {
        read_message::<FromWorker, _>(&mut self.from_worker)
    }

    /// The limits for the worker: what is left of the shared budget.
    fn open(&self, container_len: usize) -> Open {
        let budget = &*self.w.budget;
        let limits = budget.limits();
        Open {
            max_total: budget.remaining_bytes(),
            max_entry: limits.max_entry_size,
            max_entries: limits.max_entries.saturating_sub(budget.entries()),
            max_ratio: limits.max_ratio,
            ratio_floor: limits.ratio_floor,
            deadline_ms: budget
                .remaining_time()
                .map(|t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX)),
            max_dict_kb: MAX_DECODER_MEMORY_KB.min(MAX_DICT_KB),
            container_len: u64::try_from(container_len).unwrap_or(u64::MAX),
        }
    }

    fn run(&mut self, data: &[u8]) -> End {
        let hello = self
            .send(&ToWorker::Hello { version: VERSION })
            .and_then(|()| self.flush());
        if let Err(e) = hello {
            return End::Unavailable(format!("handshake failed: {e}"));
        }
        match self.recv() {
            Ok(FromWorker::HelloAck { version, .. }) if version == VERSION => {}
            Ok(FromWorker::HelloAck { version, .. }) => {
                return End::Unavailable(format!("protocol version {version} is not supported"));
            }
            Ok(_) => return End::Unavailable("handshake failed: unexpected frame".to_owned()),
            Err(e) => return End::Unavailable(format!("handshake failed: {e}")),
        }
        let open = self.open(data.len());
        self.max_events = open.max_entries.saturating_mul(4).saturating_add(64);
        if let Err(e) = self.send_container(open, data) {
            return End::SendFailed(e.to_string());
        }
        loop {
            let frame = match self.recv() {
                Ok(frame) => frame,
                Err(e @ (ProtoError::Eof | ProtoError::Truncated | ProtoError::Io(_))) => {
                    return End::Lost(e.to_string());
                }
                Err(e) => return End::Violation(e.to_string()),
            };
            match self.handle(frame) {
                Ok(None) => {}
                Ok(Some(end)) => return end,
                Err(violation) => return End::Violation(violation.to_owned()),
            }
        }
    }

    fn send_container(&mut self, open: Open, data: &[u8]) -> Result<(), ProtoError> {
        self.send(&ToWorker::Open(open))?;
        for chunk in data.chunks(MAX_DATA) {
            self.send(&ToWorker::Data(chunk.to_vec()))?;
        }
        self.send(&ToWorker::End)?;
        self.flush()
    }

    /// Handles one frame of the walk: `Ok(Some(_))` ends the conversation, `Err` is a violation.
    fn handle(&mut self, frame: FromWorker) -> Result<Option<End>, &'static str> {
        match frame {
            FromWorker::HelloAck { .. } => Err("a second handshake"),
            FromWorker::Event(event) => {
                self.events = self.events.saturating_add(1);
                if self.events > self.max_events {
                    return Err("too many events");
                }
                self.event(&event)?;
                Ok(None)
            }
            FromWorker::Entry(entry) => {
                if self.current.is_some() {
                    return Err("an entry inside an entry");
                }
                if entry.index != self.next_index {
                    return Err("entry indexes out of order");
                }
                // The worker already said that nothing of the container could be read; an
                // entry now would turn an `Unscanned` container into one with content.
                if self.w.unscanned {
                    return Err("an entry after nothing could be read");
                }
                self.next_index = self.next_index.saturating_add(1);
                // Charged to the shared budget; at its limit this side ends the walk.
                if !self.w.begin_entry() {
                    return Ok(Some(End::Stopped));
                }
                self.w.check_name(&String::from_utf8_lossy(&entry.name));
                self.current = Some(Current {
                    name_raw: entry.name,
                    compressed: entry.compressed_size,
                    data: Vec::new(),
                    hit: None,
                    received: 0,
                });
                Ok(None)
            }
            FromWorker::Data(chunk) => {
                let max_entry = self.w.budget.limits().max_entry_size;
                let current = self.current.as_mut().ok_or("data outside an entry")?;
                current.received = current
                    .received
                    .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if current.received > max_entry {
                    return Err("an entry larger than the entry size limit");
                }
                if current.hit.is_some() {
                    // Already cut short on this side; the rest of the entry is discarded.
                    return Ok(None);
                }
                let room = usize::try_from(self.w.budget.remaining_bytes()).unwrap_or(usize::MAX);
                let accepted = chunk.get(..room.min(chunk.len())).unwrap_or_default();
                current.data.extend_from_slice(accepted);
                let charged = self
                    .w
                    .budget
                    .charge_bytes(u64::try_from(accepted.len()).unwrap_or(u64::MAX));
                if let Err(hit) = charged {
                    current.hit = Some(hit);
                } else if accepted.len() < chunk.len() {
                    current.hit = Some(LimitHit::TotalBytes);
                }
                Ok(None)
            }
            FromWorker::EntryEnd(EntryEnd::Skipped) => {
                let current = self.current.take().ok_or("an entry end outside an entry")?;
                if current.received > 0 {
                    return Err("data for a skipped entry");
                }
                Ok(None)
            }
            FromWorker::EntryEnd(EntryEnd::Delivered {
                declared_size,
                hit,
                error,
            }) => {
                let current = self.current.take().ok_or("an entry end outside an entry")?;
                self.deliver(current, declared_size, hit, error);
                Ok(None)
            }
            FromWorker::Done(done) => {
                if self.current.is_some() {
                    return Err("the walk ended inside an entry");
                }
                self.done(done)?;
                Ok(Some(End::Done))
            }
        }
    }

    fn event(&mut self, event: &Event) -> Result<(), &'static str> {
        let detail = clean(&event.detail);
        match event.kind {
            EventKind::Unscanned => {
                if self.next_index > 0 {
                    return Err("nothing read, after entries were announced");
                }
                self.w.unscanned(detail);
            }
            EventKind::Incomplete => self.w.partial(detail),
            EventKind::Limit(limit) => self.w.limit(limit_hit(limit)),
            EventKind::Encrypted => self.w.encrypted(&detail),
            EventKind::Malformed => self.w.malformed(detail),
            EventKind::Unsupported => self.w.unsupported(&detail),
        }
        Ok(())
    }

    fn deliver(
        &mut self,
        current: Current,
        declared_size: Option<u64>,
        hit: Option<Limit>,
        error: Option<String>,
    ) {
        let name = String::from_utf8_lossy(&current.name_raw).into_owned();
        let meta = EntryMeta {
            name_raw: &current.name_raw,
            name,
            declared_size,
            compressed_size: current.compressed,
            encrypted: false,
            is_dir: false,
        };
        let read = BoundedRead {
            data: current.data,
            hit: current.hit.or(hit.map(limit_hit)),
            error: error.as_deref().map(clean),
        };
        let answer = match self.w.deliver(&meta, read) {
            Next::Continue | Next::SkipRest => av_rar_proto::Next::Continue,
            Next::Halt => av_rar_proto::Next::Halt,
            Next::SinkStop => {
                self.stop_sent = true;
                av_rar_proto::Next::Stop
            }
        };
        // A worker that is gone shows up at the next read.
        let _ = self
            .send(&ToWorker::Next(answer))
            .and_then(|()| self.flush());
    }

    fn done(&mut self, done: Done) -> Result<(), &'static str> {
        if self.stop_sent {
            self.w.stopped_by_sink(done.entries_remained);
        }
        match done.status {
            DoneStatus::Complete => {}
            DoneStatus::Partial => {
                if self.w.reasons.is_empty() {
                    self.w
                        .partial("RAR worker reported an incomplete walk".to_owned());
                }
            }
            DoneStatus::Unscanned => {
                if self.next_index > 0 {
                    return Err("nothing read, after entries were announced");
                }
                if !self.w.unscanned {
                    self.w
                        .unscanned("RAR worker could not read the archive".to_owned());
                }
            }
        }
        Ok(())
    }
}

fn limit_hit(limit: Limit) -> LimitHit {
    match limit {
        Limit::TotalBytes => LimitHit::TotalBytes,
        Limit::EntrySize => LimitHit::EntrySize,
        Limit::Entries => LimitHit::Entries,
        Limit::Ratio => LimitHit::Ratio,
        Limit::Deadline => LimitHit::Deadline,
    }
}

/// Worker text for a report: control and bidirectional-formatting characters are replaced (the
/// protocol already bounds the length).
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            let bidi = matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || bidi { '?' } else { c }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_text_is_cleaned() {
        assert_eq!(clean("rar entry"), "rar entry");
        assert_eq!(clean("a\nb\u{1b}[31m"), "a?b?[31m");
        assert_eq!(clean("x\u{202E}exe.txt"), "x?exe.txt");
    }

    #[test]
    fn worker_locations() {
        match RarWorker::beside_current_exe() {
            RarWorker::Program(path) => {
                assert!(path.is_absolute());
                assert_eq!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some(format!("{RAR_WORKER_NAME}{}", std::env::consts::EXE_SUFFIX).as_str())
                );
                assert_eq!(path.parent(), std::env::current_exe().unwrap().parent());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(RarWorker::default(), RarWorker::beside_current_exe());
        assert_ne!(
            RarWorker::Unavailable("a".into()),
            RarWorker::Program("a".into())
        );
    }
}
