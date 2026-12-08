// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows ETW real-time behaviour sensor (Phase 4, `docs/PHASE4_PLAN.md`, D-47).
//!
//! Two real-time sessions, both named after [`EtwConfig::session_name`] (a stale session with the
//! same name is stopped first):
//!
//! | Session | Source | Gives |
//! |---|---|---|
//! | `<name>` | `Microsoft-Windows-Kernel-Process` (keywords PROCESS, IMAGE) | process start (full image, creation time, integrity label), stop, image load |
//! | | `Microsoft-Windows-Kernel-File` (CREATE, WRITE, DELETE_PATH, RENAME_SETLINK_PATH, CREATE_NEW_FILE) | create (names file objects; an open that empties an existing file, disposition `FILE_OVERWRITE`, is reported as a write, D-244), write, delete, rename |
//! | | `Microsoft-Windows-Kernel-Registry` (CreateKey, OpenKey, DeleteKey, SetValueKey, DeleteValueKey) | key create, value set (service-key values without captured data are read back when released, `registry`), key/value delete |
//! | | `Microsoft-Windows-Kernel-Network` (IPV4, IPV6) | TCP connect attempts |
//! | | `Microsoft-Windows-DNS-Client` (event 3008) | DNS queries |
//! | `<name>-kernel` | private system logger, `EVENT_TRACE_FLAG_PROCESS` | process start **with command line** and user SID (not in `Kernel-Process`) |
//!
//! No Threat-Intelligence provider and no PPL (D-14): administrator rights suffice. Each session
//! has its own `ProcessTrace` thread; the callback (`decode`) decodes the wanted events by
//! property name through TDH into [`RawEvent`]s and hands them over a bounded queue to the
//! calling thread, where the platform-neutral [`Normalizer`] reorders, merges and keys them before
//! they reach the caller's sink. Losses (session `EventsLost`/buffers, real-time lost-event
//! notifications, queue overflow, decode failures, callback panics, a session stopped by someone
//! else) become [`EventKind::Lost`](crate::EventKind::Lost) events and [`EtwStats`] counters —
//! never silent. Passive: the sensor only observes.

mod decode;
mod registry;
mod session;
mod snapshot;

use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, OpenTraceW,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    ProcessTrace,
};
use windows_sys::core::GUID;

pub use snapshot::{SnapshotProcess, device_map, process_snapshot};

use self::decode::{
    CallbackCtx, DNS_CLIENT, KERNEL_FILE, KERNEL_NETWORK, KERNEL_PROCESS, KERNEL_REGISTRY,
    event_record_callback,
};
use self::session::{Session, SessionLoss};
use crate::etw::{EtwConfig, EtwError, EtwStats, Normalizer, RawEvent, RawKind};
use crate::event::{Event, EventSource};

/// Base of the control GUID of the manifest-provider session (product-specific constant).
const USER_SESSION_GUID: u128 = 0x5d1c_7a3e_9b42_4f0e_a6d1_3c8e_2b7f_0a91;
/// Base of the control GUID of the private system-logger session (product-specific constant).
const KERNEL_SESSION_GUID: u128 = 0x5d1c_7a3e_9b42_4f0e_a6d1_3c8e_2b7f_0a92;

/// The control GUID of a session: the base mixed with an FNV-1a hash of the session name, so
/// that sensors with different names (the service's guard, the CLI, tests) can run at the same
/// time — a running session's GUID cannot be reused (`StartTraceW` fails with
/// `ERROR_ALREADY_EXISTS`) — while one name always gets the same GUID (D-264).
fn session_guid(base: u128, name: &str) -> GUID {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // The low byte keeps the user/kernel distinction of the bases.
    GUID::from_u128(base ^ (u128::from(h) << 8))
}

const LEVEL_VERBOSE: u8 = 5;
const LEVEL_INFORMATION: u8 = 4;
/// Kernel-Process: WINEVENT_KEYWORD_PROCESS | WINEVENT_KEYWORD_IMAGE.
const KW_PROCESS: u64 = 0x10 | 0x40;
/// Kernel-File: CREATE | WRITE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE.
const KW_FILE: u64 = 0x80 | 0x200 | 0x400 | 0x800 | 0x1000;
/// Kernel-Registry: SetValueKey | DeleteValueKey | CreateKey | OpenKey | DeleteKey.
const KW_REGISTRY: u64 = 0x100 | 0x200 | 0x1000 | 0x2000 | 0x4000;
/// Kernel-Network: IPV4 | IPV6.
const KW_NETWORK: u64 = 0x10 | 0x20;
/// DNS-Client: event 3008 has only its channel keyword; all keywords at Informational level,
/// filtered to event 3008 in the callback.
const KW_DNS: u64 = u64::MAX;

/// FILETIME ticks between 1601-01-01 and 1970-01-01.
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Current time in FILETIME ticks.
fn now_filetime() -> u64 {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(since.as_micros())
        .unwrap_or(u64::MAX)
        .saturating_mul(10)
        .saturating_add(UNIX_EPOCH_TICKS)
}

/// A consumer handle from `OpenTraceW`; closed on drop.
struct Trace {
    handle: PROCESSTRACE_HANDLE,
    open: bool,
}

impl Trace {
    fn open(session_name: &[u16], ctx: &CallbackCtx) -> Result<Self, EtwError> {
        let mut name = session_name.to_vec();
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: name.as_mut_ptr(),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(event_record_callback),
            },
            Context: ptr::from_ref(ctx).cast_mut().cast(),
            ..EVENT_TRACE_LOGFILEW::default()
        };
        // SAFETY: `logfile` is fully initialized for a real-time consumer: `LoggerName` points to
        // the NUL-terminated `name` (alive for the call), the callback has the required ABI and
        // `Context` points to `ctx`, which the caller keeps alive until this trace is closed.
        let handle = unsafe { OpenTraceW(&raw mut logfile) };
        if handle.Value == u64::MAX || handle.Value == u64::from(u32::MAX) {
            let code = std::io::Error::last_os_error()
                .raw_os_error()
                .and_then(|c| u32::try_from(c).ok())
                .unwrap_or(0);
            return Err(
                if code == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
                    EtwError::NeedsAdministrator
                } else {
                    EtwError::Win32 {
                        call: "OpenTraceW",
                        code,
                    }
                },
            );
        }
        Ok(Self { handle, open: true })
    }

    fn close(&mut self) {
        if self.open {
            self.open = false;
            // SAFETY: the handle came from a successful OpenTraceW and is closed exactly once;
            // ERROR_CTX_CLOSE_PENDING (ProcessTrace still draining) is expected and harmless.
            let _ = unsafe { CloseTrace(self.handle) };
        }
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.close();
    }
}

/// Stops both sessions and closes both traces — explicitly at the end of the run and, through
/// `Drop`, when the consumer unwinds (a panicking sink). Without it a panic would reach the
/// thread-scope join while both `ProcessTrace` calls still run: a deadlock.
struct Shutdown<'a> {
    user: &'a mut Session,
    kernel: &'a mut Session,
    user_trace: &'a mut Trace,
    kernel_trace: &'a mut Trace,
}

impl Shutdown<'_> {
    fn sessions(&self) -> [&Session; 2] {
        [&*self.user, &*self.kernel]
    }

    /// Idempotent: stopping a stopped session and closing a closed trace do nothing.
    fn stop_all(&mut self) {
        let _ = self.user.stop();
        let _ = self.kernel.stop();
        self.user_trace.close();
        self.kernel_trace.close();
    }
}

impl Drop for Shutdown<'_> {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// How often both sessions are flushed with [`EtwConfig::early_starts`].
const EARLY_FLUSH: Duration = Duration::from_millis(100);

/// Runs `ProcessTrace` for one real-time handle until the session stops or the trace is closed.
fn process_trace(handle: PROCESSTRACE_HANDLE) -> u32 {
    // SAFETY: one valid real-time handle from OpenTraceW; real-time traces take no time range.
    unsafe { ProcessTrace(&raw const handle, 1, ptr::null(), ptr::null()) }
}

/// Consumer-side state on the calling thread.
struct Consumer<'a> {
    norm: Normalizer,
    out: Vec<Event>,
    sink: &'a mut dyn FnMut(Event) -> bool,
    sink_open: bool,
    prev: [u64; 3],
    loss: [SessionLoss; 2],
}

impl Consumer<'_> {
    fn lost(&mut self, count: u64, reason: &str) {
        let raw = RawEvent {
            time: now_filetime(),
            pid: 0,
            thread_id: None,
            source: EventSource::Etw,
            kind: RawKind::Lost {
                count,
                reason: reason.to_owned(),
            },
        };
        self.norm.push(raw, &mut self.out);
    }

    fn deliver(&mut self) {
        for event in self.out.drain(..) {
            if self.sink_open && !(self.sink)(event) {
                self.sink_open = false;
            }
        }
    }

    fn pump(&mut self, rx: &Receiver<RawEvent>) {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(raw) => {
                self.norm.push(raw, &mut self.out);
                for raw in rx.try_iter().take(16_384) {
                    self.norm.push(raw, &mut self.out);
                }
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {}
        }
    }

    /// Turns new callback-side losses and session loss counters into `Lost` events. Returns
    /// whether a session has disappeared.
    fn poll_losses(&mut self, ctx: &CallbackCtx, sessions: [&Session; 2]) -> bool {
        let now = [
            ctx.decode_failures.load(Ordering::Relaxed),
            ctx.queue_full.load(Ordering::Relaxed),
            ctx.panics.load(Ordering::Relaxed),
        ];
        let reasons = [
            "ETW records that could not be decoded",
            "ETW records dropped: consumer queue full",
            "ETW callback panicked",
        ];
        for i in 0..3 {
            let (cur, prev) = (
                now.get(i).copied().unwrap_or(0),
                self.prev.get(i).copied().unwrap_or(0),
            );
            if cur > prev {
                let reason = reasons.get(i).copied().unwrap_or("ETW loss");
                self.lost(cur.saturating_sub(prev), reason);
            }
        }
        self.prev = now;
        let mut gone = false;
        for (i, s) in sessions.iter().enumerate() {
            match s.query() {
                Ok(l) => {
                    let prev = self.loss.get(i).copied().unwrap_or_default();
                    let ev = l.events_lost.saturating_sub(prev.events_lost);
                    let rb = l
                        .realtime_buffers_lost
                        .saturating_sub(prev.realtime_buffers_lost);
                    if ev > 0 {
                        self.lost(u64::from(ev), "ETW session lost events (buffers full)");
                    }
                    if rb > 0 {
                        // Each lost buffer held at least one event: the buffer count is the best
                        // known (lower-bound) event count.
                        self.lost(
                            u64::from(rb),
                            "ETW session lost real-time buffers (count is a lower bound)",
                        );
                    }
                    if let Some(slot) = self.loss.get_mut(i) {
                        *slot = l;
                    }
                }
                Err(EtwError::Win32 { code, .. })
                    if code == windows_sys::Win32::Foundation::ERROR_WMI_INSTANCE_NOT_FOUND =>
                {
                    gone = true;
                }
                Err(_) => {}
            }
        }
        gone
    }
}

/// Set by the console control handler installed by [`ctrl_c_stop_flag`].
static CTRL_C_STOP: AtomicBool = AtomicBool::new(false);

/// Console control handler: Ctrl+C / Ctrl+Break set [`CTRL_C_STOP`] (handled); other events
/// (close, logoff, shutdown) keep the default handling.
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> windows_sys::core::BOOL {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        CTRL_C_STOP.store(true, Ordering::SeqCst);
        1
    } else {
        0
    }
}

/// Installs a console control handler that turns Ctrl+C / Ctrl+Break into a stop request and
/// returns the flag it sets, to pass as `stop` to [`run_etw_sensor`] (so the sessions are stopped
/// and the summary is printed instead of the process being killed).
///
/// # Errors
/// [`EtwError::Win32`] if `SetConsoleCtrlHandler` fails.
pub fn ctrl_c_stop_flag() -> Result<&'static AtomicBool, EtwError> {
    // SAFETY: registers a handler with the required ABI that only stores to a static atomic;
    // it stays valid for the life of the process (never removed).
    let ok = unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(console_ctrl_handler), 1)
    };
    if ok == 0 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(0);
        return Err(EtwError::Win32 {
            call: "SetConsoleCtrlHandler",
            code,
        });
    }
    Ok(&CTRL_C_STOP)
}

/// Runs the ETW sensor until `stop` is set, `cfg.max_duration` has elapsed, the sink returns
/// `false`, or a session is stopped from outside (reported as a `Lost` event and
/// [`EtwStats::session_stopped_externally`]). Every normalized event — including the start-up
/// process snapshot ([`EventSource::Snapshot`]) and `Lost` notices — goes to `sink` in time order.
/// With [`EtwConfig::early_starts`], complete process starts are also delivered ahead of that
/// order as [`EventSource::Early`] events.
///
/// # Errors
/// [`EtwError::NeedsAdministrator`] without elevation; other session set-up failures.
pub fn run_etw_sensor(
    cfg: &EtwConfig,
    sink: &mut dyn FnMut(Event) -> bool,
    stop: &AtomicBool,
) -> Result<EtwStats, EtwError> {
    run_etw_sensor_ticking(cfg, sink, &mut || {}, stop)
}

/// [`run_etw_sensor`] that also calls `tick` about once a second from the pump loop, whether
/// or not events arrive (Phase 9.5 WP 0: time-driven work such as deferred rollbacks and
/// progress counters must not wait for the next event).
///
/// # Errors
/// As [`run_etw_sensor`].
pub fn run_etw_sensor_ticking(
    cfg: &EtwConfig,
    sink: &mut dyn FnMut(Event) -> bool,
    tick: &mut dyn FnMut(),
    stop: &AtomicBool,
) -> Result<EtwStats, EtwError> {
    if cfg.channel_capacity == 0 {
        return Err(EtwError::InvalidConfig(
            "channel_capacity must be > 0".to_owned(),
        ));
    }
    let kernel_name = format!("{}-kernel", cfg.session_name);
    session::wide_name(&kernel_name)?;
    let mut user = Session::start(
        &cfg.session_name,
        session_guid(USER_SESSION_GUID, &cfg.session_name),
        false,
    )?;
    user.enable(&KERNEL_PROCESS, LEVEL_VERBOSE, KW_PROCESS)?;
    user.enable(&KERNEL_FILE, LEVEL_VERBOSE, KW_FILE)?;
    user.enable(&KERNEL_REGISTRY, LEVEL_VERBOSE, KW_REGISTRY)?;
    user.enable(&KERNEL_NETWORK, LEVEL_VERBOSE, KW_NETWORK)?;
    user.enable(&DNS_CLIENT, LEVEL_INFORMATION, KW_DNS)?;
    let mut kernel = Session::start(
        &kernel_name,
        session_guid(KERNEL_SESSION_GUID, &cfg.session_name),
        true,
    )?;

    let (tx, rx) = sync_channel(cfg.channel_capacity);
    let ctx = CallbackCtx::new(tx);
    let mut user_trace = Trace::open(user.name(), &ctx)?;
    let mut kernel_trace = Trace::open(kernel.name(), &ctx)?;
    let ended = AtomicU32::new(0);
    let trace_error = AtomicU32::new(0);
    let started = Instant::now();
    let mut stats = EtwStats::default();
    let norm =
        Normalizer::new(cfg.limits, cfg.reorder_holdback).with_value_reader(registry::read_value);
    let mut c = Consumer {
        norm: if cfg.early_starts {
            norm.with_early_starts()
        } else {
            norm
        },
        out: Vec::new(),
        sink,
        sink_open: true,
        prev: [0; 3],
        loss: [SessionLoss::default(); 2],
    };

    let handles = [user_trace.handle, kernel_trace.handle];
    std::thread::scope(|s| {
        for handle in handles {
            let (ended, trace_error) = (&ended, &trace_error);
            s.spawn(move || {
                let rc = process_trace(handle);
                if rc != 0 {
                    trace_error.store(rc, Ordering::SeqCst);
                }
                ended.fetch_add(1, Ordering::SeqCst);
            });
        }
        // From here on, any unwind stops the sessions so both ProcessTrace threads return.
        let mut shutdown = Shutdown {
            user: &mut user,
            kernel: &mut kernel,
            user_trace: &mut user_trace,
            kernel_trace: &mut kernel_trace,
        };
        if cfg.snapshot {
            match process_snapshot() {
                Ok(list) => {
                    let now = now_filetime();
                    for p in list {
                        let raw = RawEvent {
                            time: if p.create_time == 0 {
                                now
                            } else {
                                p.create_time
                            },
                            pid: p.pid,
                            thread_id: None,
                            source: EventSource::Snapshot,
                            kind: RawKind::Snapshot {
                                parent_pid: p.parent_pid,
                                create_time: p.create_time,
                                image: p.image,
                                session_id: None,
                            },
                        };
                        c.norm.push(raw, &mut c.out);
                    }
                }
                Err(e) => c.lost(0, &format!("process snapshot failed: {e}")),
            }
        }
        let mut last_poll = Instant::now();
        // Early starts are only early if the sessions hand their buffers over at once: without
        // this a start waits up to the 1 s flush timer in each session (D-458). A flush that
        // fails ends the flushing (the timer still delivers); a session that is gone is
        // reported by the loss poll below.
        let mut flushing = cfg.early_starts;
        let mut last_flush = Instant::now();
        loop {
            c.pump(&rx);
            if flushing && last_flush.elapsed() >= EARLY_FLUSH {
                last_flush = Instant::now();
                flushing = shutdown.sessions().iter().all(|s| s.flush().is_ok());
            }
            if last_poll.elapsed() >= Duration::from_secs(1) {
                last_poll = Instant::now();
                if c.poll_losses(&ctx, shutdown.sessions()) {
                    stats.session_stopped_externally = true;
                }
                c.norm.report_losses(now_filetime(), &mut c.out);
                tick();
            }
            if ended.load(Ordering::SeqCst) > 0 {
                stats.session_stopped_externally = true;
            }
            if stats.session_stopped_externally {
                let rc = trace_error.load(Ordering::SeqCst);
                c.lost(
                    0,
                    &format!("ETW session stopped externally (ProcessTrace result {rc})"),
                );
            }
            c.norm.drain(now_filetime(), &mut c.out);
            c.deliver();
            let timed_out = cfg.max_duration.is_some_and(|d| started.elapsed() >= d);
            if stats.session_stopped_externally
                || !c.sink_open
                || timed_out
                || stop.load(Ordering::SeqCst)
            {
                break;
            }
        }
        // Final loss counters before the sessions go away, then stop them so ProcessTrace
        // flushes and returns; the scope joins both threads.
        let _ = c.poll_losses(&ctx, shutdown.sessions());
        shutdown.stop_all();
    });

    for raw in rx.try_iter() {
        c.norm.push(raw, &mut c.out);
    }
    // Losses counted by the callbacks after the last poll.
    let tail = [
        ctx.decode_failures.load(Ordering::Relaxed),
        ctx.queue_full.load(Ordering::Relaxed),
        ctx.panics.load(Ordering::Relaxed),
    ];
    let tail_lost: u64 = tail
        .iter()
        .zip(c.prev.iter())
        .map(|(a, b)| a.saturating_sub(*b))
        .sum();
    if tail_lost > 0 {
        c.lost(tail_lost, "ETW records lost while stopping");
    }
    c.norm.finish(&mut c.out);
    c.norm.report_losses(now_filetime(), &mut c.out);
    c.deliver();

    stats.records = ctx.records.load(Ordering::Relaxed);
    stats.ignored = ctx.ignored.load(Ordering::Relaxed);
    stats.decode_failures = tail.first().copied().unwrap_or(0);
    stats.queue_full = tail.get(1).copied().unwrap_or(0);
    stats.callback_panics = tail.get(2).copied().unwrap_or(0);
    stats.realtime_lost_notices = ctx.rt_lost.load(Ordering::Relaxed);
    stats.etw_events_lost = c.loss.iter().map(|l| u64::from(l.events_lost)).sum();
    stats.realtime_buffers_lost = c
        .loss
        .iter()
        .map(|l| u64::from(l.realtime_buffers_lost))
        .sum();
    stats.normalizer = c.norm.stats();
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D-264: different session names get different control GUIDs (they can run at the same
    /// time); one name always gets the same one; the user and kernel sessions differ.
    #[test]
    fn session_guids_follow_the_name() {
        let id = |g: GUID| (g.data1, g.data2, g.data3, g.data4);
        let a = session_guid(USER_SESSION_GUID, "OpenAV-Service-Guard");
        let b = session_guid(USER_SESSION_GUID, "av-behavior-etw");
        assert_ne!(id(a), id(b));
        assert_eq!(
            id(a),
            id(session_guid(USER_SESSION_GUID, "OpenAV-Service-Guard"))
        );
        let k = session_guid(KERNEL_SESSION_GUID, "OpenAV-Service-Guard");
        assert_ne!(id(a), id(k));
    }
}
