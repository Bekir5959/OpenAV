// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Platform-neutral half of the ETW sensor: configuration, statistics, errors, and the
//! [`Normalizer`] that turns decoded ETW records ([`RawEvent`]) into contract [`Event`]s.
//!
//! The Windows half (`crate::win`, `cfg(windows)`) owns the sessions and TDH and only produces
//! [`RawEvent`]s; everything stateful happens here so it can be unit-tested on any platform:
//!
//! - **Reorder buffer.** Two ETW sessions (the private system logger for process start with
//!   command line, and the manifest-provider session) deliver on their own threads with per-CPU
//!   buffers, so records arrive slightly out of order. Records are held for
//!   [`EtwConfig::reorder_holdback`] and released in timestamp order.
//! - **Process start merge.** The kernel `Process/Start` record carries the command line and
//!   user SID; `Microsoft-Windows-Kernel-Process` event 1 carries the full image path, the exact
//!   creation time and the integrity label. Both parts of one start are merged; a start whose
//!   partner never arrives is released alone and counted.
//! - **Keys.** Every event gets a [`ProcessKey`] (pid + creation time) from a bounded pid map.
//! - **File names.** `Kernel-File` write/rename events name a file object, not a path; a bounded
//!   file-object → path map built from create events resolves them. A rename whose target name
//!   is not in the event is resolved by a later write through the new name (same file key) or
//!   counted as unresolved after a timeout.
//! - **Registry names.** Relative key names are resolved through a bounded key-object map built
//!   from `CreateKey`/`OpenKey` events.
//!
//! Every bound that drops information increments a counter in [`NormalizerStats`] — never silent.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;
use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;

use crate::event::{Event, EventKind, EventSource, Integrity, ProcessKey, Transport};

/// FILETIME ticks per second.
pub const TICKS_PER_SEC: u64 = 10_000_000;

/// Sensor configuration.
#[derive(Debug, Clone)]
pub struct EtwConfig {
    /// Session name prefix. The manifest-provider session uses this name, the system-logger
    /// session this name plus `-kernel`. A stale session with the same name is stopped first.
    pub session_name: String,
    /// Stop after this long (`None`: until the stop flag is set or the sink returns `false`).
    pub max_duration: Option<Duration>,
    /// Capacity of the queue between the ETW callback threads and the consumer; records that do
    /// not fit are dropped and reported as `Lost`.
    pub channel_capacity: usize,
    /// How long records are held for reordering and start merging.
    pub reorder_holdback: Duration,
    /// Also deliver every process start as soon as both of its parts have arrived, as an
    /// extra event with [`EventSource::Early`], ahead of the ordered event (which still follows
    /// after the holdback). For consumers that must act on a process start within the
    /// holdback (D-456); off by default.
    pub early_starts: bool,
    /// Emit a `Snapshot` `ProcessStart` for every process running at start.
    pub snapshot: bool,
    /// Normalizer bounds.
    pub limits: NormalizerLimits,
}

impl Default for EtwConfig {
    fn default() -> Self {
        Self {
            session_name: "av-behavior-etw".to_owned(),
            max_duration: None,
            channel_capacity: 65_536,
            reorder_holdback: Duration::from_secs(3),
            early_starts: false,
            snapshot: true,
            limits: NormalizerLimits::default(),
        }
    }
}

/// Bounds of the normalizer's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizerLimits {
    /// Records held in the reorder buffer before the oldest is released early.
    pub max_buffered: usize,
    /// Entries in the pid → creation-time map.
    pub max_processes: usize,
    /// Entries in the file-object → path map.
    pub max_file_objects: usize,
    /// Entries in the registry key-object → name map.
    pub max_registry_keys: usize,
    /// Renames waiting for their target name.
    pub max_pending_renames: usize,
    /// Seconds a rename may wait for its target name.
    pub rename_timeout_secs: u64,
}

impl Default for NormalizerLimits {
    fn default() -> Self {
        Self {
            max_buffered: 200_000,
            max_processes: 65_536,
            max_file_objects: 131_072,
            max_registry_keys: 65_536,
            max_pending_renames: 4096,
            rename_timeout_secs: 30,
        }
    }
}

/// Normalizer counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct NormalizerStats {
    /// Events emitted.
    pub emitted: u64,
    /// Process starts with both parts (kernel record and `Kernel-Process` event).
    pub starts_merged: u64,
    /// Process starts released with one part only (other part late or lost).
    pub starts_partial: u64,
    /// Process starts without a command line (kernel part missing).
    pub starts_without_command_line: u64,
    /// Start parts that arrived after their start was released (dropped).
    pub start_parts_late: u64,
    /// Starts whose creating process differs from the reported parent (PPID spoofing or
    /// brokered launches such as `runas`/COM; informational).
    pub parent_mismatch: u64,
    /// File events dropped because the file object's name was unknown.
    pub file_name_unknown: u64,
    /// Renames whose target name arrived later than the rename.
    pub renames_resolved_late: u64,
    /// Renames whose target name never arrived (dropped after the timeout or eviction).
    pub renames_unresolved: u64,
    /// Registry events whose key name was relative and unresolved (reported as is).
    pub registry_key_unresolved: u64,
    /// Entries evicted from the bounded maps.
    pub map_evictions: u64,
    /// Records released early because the reorder buffer was full.
    pub reorder_forced: u64,
    /// Processes seeded from the start-up snapshot.
    pub snapshot_processes: u64,
    /// Records that arrived after records with a later timestamp had already been released
    /// (older than the release watermark): emitted out of order. Events of a process released
    /// before its late `ProcessStart` carry an unknown (incomplete) process key.
    pub late_records: u64,
    /// Events whose pid was owned by a process that started *after* the event (pid reuse with a
    /// late start record): emitted with an unknown key (start time 0) instead of the wrong owner.
    pub stale_pid_owner: u64,
    /// Renames emitted with an unknown source name (`from` empty: file object never seen).
    pub renames_from_unknown: u64,
    /// Registry set-value events under a services key whose data the event did not carry and
    /// that were completed by reading the value back ([`Normalizer::with_value_reader`]).
    pub registry_values_read_back: u64,
    /// Such events whose value could not be read back any more (deleted or changed type);
    /// emitted without data.
    pub registry_values_unreadable: u64,
}

/// Number of [`NormalizerStats`] loss counters.
const LOSS_COUNTERS: usize = 10;

impl NormalizerStats {
    /// Counters that mean events are missing or incomplete, with the reason reported in `Lost`
    /// events ([`Normalizer::report_losses`]).
    fn loss_counters(&self) -> [(u64, &'static str); LOSS_COUNTERS] {
        [
            (
                self.reorder_forced,
                "records released early: reorder buffer full",
            ),
            (
                self.late_records,
                "records arrived after the reorder window (out of order)",
            ),
            (
                self.stale_pid_owner,
                "events whose pid owner is not known yet (late start)",
            ),
            (
                self.map_evictions,
                "sensor state evicted (bounded maps full); names may be missing",
            ),
            (
                self.file_name_unknown,
                "file events dropped: file object name unknown",
            ),
            (
                self.renames_unresolved,
                "file renames dropped: new name never seen",
            ),
            (
                self.renames_from_unknown,
                "file renames with an unknown source name",
            ),
            (
                self.registry_key_unresolved,
                "registry events with an unresolved relative key",
            ),
            (
                self.start_parts_late,
                "process start parts arrived too late (dropped)",
            ),
            (
                self.starts_without_command_line,
                "process starts without command line (kernel record missing or late)",
            ),
        ]
    }

    /// Whether any counter means events are missing or incomplete.
    #[must_use]
    pub fn lost_any(&self) -> bool {
        self.loss_counters().iter().any(|(n, _)| *n > 0)
    }
}

/// Sensor statistics returned by `run_etw_sensor`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct EtwStats {
    /// ETW records seen by the callbacks.
    pub records: u64,
    /// Records ignored (providers/events the sensor does not map).
    pub ignored: u64,
    /// Records of a mapped event that could not be decoded (reported as `Lost`).
    pub decode_failures: u64,
    /// Records dropped because the consumer queue was full (reported as `Lost`).
    pub queue_full: u64,
    /// Panics caught in the ETW callback (reported as `Lost`).
    pub callback_panics: u64,
    /// `EventsLost` reported by the sessions.
    pub etw_events_lost: u64,
    /// Real-time buffers lost, as reported by the sessions.
    pub realtime_buffers_lost: u64,
    /// Lost-event notifications delivered in the real-time stream (`RTLostEvent`).
    pub realtime_lost_notices: u64,
    /// A session ended without being asked to (stopped by someone else).
    pub session_stopped_externally: bool,
    /// Normalizer counters.
    pub normalizer: NormalizerStats,
}

impl EtwStats {
    /// Whether any event may be missing (lost, dropped, undecodable, session stopped).
    #[must_use]
    pub fn lost_any(&self) -> bool {
        self.decode_failures > 0
            || self.queue_full > 0
            || self.callback_panics > 0
            || self.etw_events_lost > 0
            || self.realtime_buffers_lost > 0
            || self.realtime_lost_notices > 0
            || self.session_stopped_externally
            || self.normalizer.lost_any()
    }
}

/// Sensor errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwError {
    /// Real-time ETW sessions need an elevated administrator (or Performance Log Users).
    NeedsAdministrator,
    /// The platform has no ETW (non-Windows builds).
    Unsupported,
    /// Invalid configuration.
    InvalidConfig(String),
    /// A Win32/ETW call failed.
    Win32 {
        /// The failing call.
        call: &'static str,
        /// The Win32 error code.
        code: u32,
    },
}

impl std::fmt::Display for EtwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NeedsAdministrator => f.write_str(
                "access denied: the ETW behaviour sensor needs administrator rights (run from an elevated prompt)",
            ),
            Self::Unsupported => f.write_str("the ETW behaviour sensor is available on Windows only"),
            Self::InvalidConfig(m) => write!(f, "invalid ETW sensor configuration: {m}"),
            Self::Win32 { call, code } => write!(f, "{call} failed with Win32 error {code}"),
        }
    }
}

impl std::error::Error for EtwError {}

/// Kernel system-logger `Process/Start` part (command line, SID).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelStart {
    /// Reported parent pid.
    pub parent_pid: u32,
    /// Session id.
    pub session_id: Option<u32>,
    /// Short image name (`EPROCESS.ImageFileName`, at most 15 bytes).
    pub image_file_name: String,
    /// Command line (bounded).
    pub command_line: String,
    /// Whether the command line was cut.
    pub command_line_truncated: bool,
    /// User SID string.
    pub user_sid: Option<String>,
}

/// `Microsoft-Windows-Kernel-Process` event 1 part (full image, creation time, label).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStart {
    /// Reported parent pid.
    pub parent_pid: u32,
    /// Creating process (the event header's process; differs from the parent when spoofed).
    pub creator_pid: u32,
    /// Creation time (FILETIME ticks), 0 if unknown.
    pub create_time: u64,
    /// Session id.
    pub session_id: Option<u32>,
    /// Full image path (NT form).
    pub image: String,
    /// Integrity from the mandatory label, if present.
    pub integrity: Option<Integrity>,
}

/// One decoded ETW record (before keys and names are resolved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawKind {
    /// Kernel `Process/Start` part.
    KernelStart(KernelStart),
    /// `Kernel-Process` start part.
    ProcStart(ProcStart),
    /// A process that was running when the sensor started.
    Snapshot {
        /// Parent pid.
        parent_pid: u32,
        /// Creation time (0 unknown).
        create_time: u64,
        /// Image path or name.
        image: String,
        /// Session id.
        session_id: Option<u32>,
    },
    /// Process exit.
    ProcStop {
        /// Exit code.
        exit_code: Option<u32>,
    },
    /// Image load.
    ImageLoad {
        /// Image path.
        path: String,
    },
    /// File create/open (`Create`, `CreateNewFile`): binds a file object to a path.
    FileCreate {
        /// File object.
        file_object: u64,
        /// Path.
        path: String,
        /// Whether a new file was created (`CreateNewFile`).
        new_file: bool,
        /// Whether the open itself discards the content of an existing file and can never
        /// create one (disposition `FILE_OVERWRITE`, Win32 `TRUNCATE_EXISTING`): reported as a
        /// write, because no write record need follow it.
        truncates: bool,
    },
    /// File write.
    FileWrite {
        /// File object.
        file_object: u64,
        /// File key (stable across renames).
        file_key: u64,
    },
    /// `RenamePath`.
    FileRename {
        /// File object.
        file_object: u64,
        /// File key.
        file_key: u64,
        /// The path in the event.
        path: String,
    },
    /// `DeletePath`.
    FileDelete {
        /// Path.
        path: String,
    },
    /// `CreateKey` / `OpenKey`.
    RegistryOpen {
        /// Key object.
        key_object: u64,
        /// Base key name.
        base: String,
        /// Relative name.
        relative: String,
        /// NTSTATUS.
        status: u32,
        /// `CreateKey` with disposition "created new key".
        created_new: bool,
    },
    /// `SetValueKey`.
    RegistrySetValue {
        /// Key object.
        key_object: u64,
        /// Key name as reported.
        key_name: String,
        /// Value name.
        value: String,
        /// Bounded preview.
        data_preview: Option<String>,
    },
    /// `DeleteKey` / `DeleteValueKey`.
    RegistryDelete {
        /// Key object.
        key_object: u64,
        /// Key name as reported.
        key_name: String,
        /// Value name for `DeleteValueKey`.
        value: Option<String>,
    },
    /// TCP connect attempt.
    NetworkConnect {
        /// Transport.
        transport: Transport,
        /// Local address.
        local: SocketAddr,
        /// Remote address.
        remote: SocketAddr,
    },
    /// DNS query.
    Dns {
        /// Name.
        name: String,
    },
    /// Lost records (session-wide).
    Lost {
        /// Count (0 unknown).
        count: u64,
        /// Reason.
        reason: String,
    },
}

/// A decoded record with header data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    /// Timestamp (FILETIME ticks).
    pub time: u64,
    /// Acting process id (for starts: the new process).
    pub pid: u32,
    /// Thread id.
    pub thread_id: Option<u32>,
    /// Source.
    pub source: EventSource,
    /// Payload.
    pub kind: RawKind,
}

/// Insertion-ordered map with a fixed capacity; the oldest entry is evicted first.
#[derive(Debug)]
struct BoundedMap<K, V> {
    map: HashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    next: u64,
    cap: usize,
}

impl<K: Hash + Eq + Clone, V> BoundedMap<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            next: 0,
            cap: cap.max(1),
        }
    }

    /// Inserts; returns the number of evicted entries.
    fn insert(&mut self, k: K, v: V) -> u64 {
        let generation = self.next;
        self.next = self.next.wrapping_add(1);
        self.map.insert(k.clone(), (v, generation));
        self.order.push_back((k, generation));
        let mut evicted = 0u64;
        while self.map.len() > self.cap {
            let Some((old, g)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|(_, cur)| *cur == g) {
                self.map.remove(&old);
                evicted = evicted.saturating_add(1);
            }
        }
        // Drop stale order entries so the deque stays bounded under repeated updates.
        if self.order.len() > self.cap.saturating_mul(2) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).is_some_and(|(_, cur)| cur == g));
        }
        evicted
    }

    fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k).map(|(v, _)| v)
    }

    fn remove(&mut self, k: &K) -> Option<V> {
        self.map.remove(k).map(|(v, _)| v)
    }

    fn drain_where(&mut self, mut pred: impl FnMut(&V) -> bool) -> u64 {
        let before = self.map.len();
        self.map.retain(|_, (v, _)| !pred(v));
        u64::try_from(before.saturating_sub(self.map.len())).unwrap_or(u64::MAX)
    }
}

#[derive(Debug)]
enum Slot {
    Start {
        pid: u32,
        thread_id: Option<u32>,
        kernel: Option<KernelStart>,
        proc_part: Option<ProcStart>,
    },
    Other(RawEvent),
}

#[derive(Debug)]
struct PendingRename {
    process: ProcessKey,
    thread_id: Option<u32>,
    from: String,
    time: u64,
}

/// Turns [`RawEvent`]s into ordered, keyed contract [`Event`]s (see the module docs).
#[derive(Debug)]
pub struct Normalizer {
    limits: NormalizerLimits,
    holdback: u64,
    buffer: BTreeMap<(u64, u64), Slot>,
    seq: u64,
    open_starts: HashMap<u32, (u64, u64)>,
    /// Recently released starts: pid → (time, had kernel part, had proc part).
    released_starts: BoundedMap<u32, (u64, bool, bool)>,
    pids: BoundedMap<u32, u64>,
    /// With early starts on: pid → start time of the processes announced early, so an early
    /// start can name a parent whose own ordered start is still held back.
    early: Option<BoundedMap<u32, u64>>,
    files: BoundedMap<u64, String>,
    keys: BoundedMap<u64, String>,
    renames: BoundedMap<u64, PendingRename>,
    stats: NormalizerStats,
    /// Time of the newest record released so far; older records arriving later are late.
    watermark: u64,
    /// Loss counters already reported as `Lost` events.
    reported: [u64; LOSS_COUNTERS],
    /// Reads a registry value back when a set-value event carries no data.
    value_reader: Option<ValueReader>,
}

/// Reads the current data of registry value `value` under the full key path `key`
/// (`\REGISTRY\MACHINE\…`) as a bounded preview (the form of
/// [`crate::etw_decode::registry_preview`]); `None` when it cannot be read.
pub type ValueReader = fn(key: &str, value: &str) -> Option<String>;

/// Whether a set-value event on `key` without data is completed by reading the value back: only
/// service keys, the one place the rule pack matches data (B-0008), so the cost stays bounded.
fn reads_back(key: &str) -> bool {
    key.to_ascii_lowercase().contains("\\services\\")
}

/// Two start parts belong together when their timestamps are this close.
const MERGE_WINDOW: u64 = 2 * TICKS_PER_SEC;

impl Normalizer {
    /// A normalizer with the given bounds and reorder holdback.
    #[must_use]
    pub fn new(limits: NormalizerLimits, holdback: Duration) -> Self {
        let holdback = u64::try_from(holdback.as_micros())
            .unwrap_or(u64::MAX)
            .saturating_mul(10);
        Self {
            limits,
            holdback,
            buffer: BTreeMap::new(),
            seq: 0,
            open_starts: HashMap::new(),
            released_starts: BoundedMap::new(4096),
            pids: BoundedMap::new(limits.max_processes),
            early: None,
            files: BoundedMap::new(limits.max_file_objects),
            keys: BoundedMap::new(limits.max_registry_keys),
            renames: BoundedMap::new(limits.max_pending_renames),
            stats: NormalizerStats::default(),
            watermark: 0,
            reported: [0; LOSS_COUNTERS],
            value_reader: None,
        }
    }

    /// Completes registry set-value events under service keys whose record carries no data
    /// (`Microsoft-Windows-Kernel-Registry` captures none for most writes) by reading the
    /// value back with `reader` when the event is released. The data read is the value's state
    /// at that moment (a later write or a deleted value gives other data or none — counted in
    /// [`NormalizerStats::registry_values_unreadable`]).
    #[must_use]
    pub fn with_value_reader(mut self, reader: ValueReader) -> Self {
        self.value_reader = Some(reader);
        self
    }

    /// Also emits every process start as soon as both of its parts have arrived, as an extra
    /// event with [`EventSource::Early`] (see [`EtwConfig::early_starts`]). The ordered stream
    /// is unchanged: the same start is released again, in order, after the holdback. An early
    /// start names no creator, and a start of which only one part arrives has no early copy.
    #[must_use]
    pub fn with_early_starts(mut self) -> Self {
        self.early = Some(BoundedMap::new(self.limits.max_processes));
        self
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> NormalizerStats {
        self.stats
    }

    /// Number of records waiting in the reorder buffer.
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Adds a record. Releases the oldest records early (counted) if the buffer is full. A record
    /// older than the newest released one can no longer be put in order: it is released next,
    /// counted in [`NormalizerStats::late_records`].
    pub fn push(&mut self, raw: RawEvent, out: &mut Vec<Event>) {
        if raw.time < self.watermark {
            self.stats.late_records = self.stats.late_records.saturating_add(1);
        }
        match raw.kind {
            RawKind::KernelStart(k) => {
                self.push_start(raw.time, raw.pid, raw.thread_id, Some(k), None, out);
            }
            RawKind::ProcStart(p) => {
                self.push_start(raw.time, raw.pid, raw.thread_id, None, Some(p), out);
            }
            kind => {
                let key = self.next_key(raw.time);
                self.buffer
                    .insert(key, Slot::Other(RawEvent { kind, ..raw }));
            }
        }
        while self.buffer.len() > self.limits.max_buffered {
            self.stats.reorder_forced = self.stats.reorder_forced.saturating_add(1);
            self.pop_first(out);
        }
    }

    /// Releases every record older than `now - holdback` (FILETIME ticks) and expires renames
    /// that waited too long.
    pub fn drain(&mut self, now: u64, out: &mut Vec<Event>) {
        while let Some(((t, _), _)) = self.buffer.first_key_value() {
            if t.saturating_add(self.holdback) > now {
                break;
            }
            self.pop_first(out);
        }
        let limit = self
            .limits
            .rename_timeout_secs
            .saturating_mul(TICKS_PER_SEC);
        let expired = self
            .renames
            .drain_where(|p| p.time.saturating_add(limit) < now);
        self.stats.renames_unresolved = self.stats.renames_unresolved.saturating_add(expired);
    }

    /// Emits one session-wide `Lost` event per loss counter of [`NormalizerStats`] that grew
    /// since the last report (count = the increase, reason names the counter), so incomplete
    /// views are never silent. The sensor calls this periodically and at the end.
    pub fn report_losses(&mut self, now: u64, out: &mut Vec<Event>) {
        let counters = self.stats.loss_counters();
        for ((cur, reason), prev) in counters.iter().zip(self.reported.iter_mut()) {
            if *cur > *prev {
                let count = cur.saturating_sub(*prev);
                *prev = *cur;
                out.push(Event {
                    time: now,
                    process: ProcessKey::NONE,
                    thread_id: None,
                    kind: EventKind::Lost {
                        count,
                        reason: (*reason).to_owned(),
                    },
                    source: EventSource::Etw,
                });
                self.stats.emitted = self.stats.emitted.saturating_add(1);
            }
        }
    }

    /// Releases everything (end of session).
    pub fn finish(&mut self, out: &mut Vec<Event>) {
        while !self.buffer.is_empty() {
            self.pop_first(out);
        }
        let left = self.renames.drain_where(|_| true);
        self.stats.renames_unresolved = self.stats.renames_unresolved.saturating_add(left);
    }

    fn next_key(&mut self, time: u64) -> (u64, u64) {
        self.seq = self.seq.wrapping_add(1);
        (time, self.seq)
    }

    fn push_start(
        &mut self,
        time: u64,
        pid: u32,
        thread_id: Option<u32>,
        kernel: Option<KernelStart>,
        proc_part: Option<ProcStart>,
        out: &mut Vec<Event>,
    ) {
        // Merge with an open start of the same pid that lacks this part.
        if let Some(key) = self.open_starts.get(&pid).copied()
            && key.0.abs_diff(time) <= MERGE_WINDOW
            && let Some(Slot::Start {
                kernel: k,
                proc_part: p,
                ..
            }) = self.buffer.get_mut(&key)
        {
            if kernel.is_some() && k.is_none() {
                *k = kernel;
                self.open_starts.remove(&pid);
                self.early_start(key, out);
                return;
            }
            if proc_part.is_some() && p.is_none() {
                *p = proc_part;
                self.open_starts.remove(&pid);
                self.early_start(key, out);
                return;
            }
        }
        // A part whose start was already released alone: late, drop it (counted).
        if let Some((t, had_k, had_p)) = self.released_starts.get(&pid).copied()
            && t.abs_diff(time) <= MERGE_WINDOW
            && ((kernel.is_some() && !had_k) || (proc_part.is_some() && !had_p))
        {
            self.released_starts.remove(&pid);
            self.stats.start_parts_late = self.stats.start_parts_late.saturating_add(1);
            return;
        }
        let key = self.next_key(time);
        self.buffer.insert(
            key,
            Slot::Start {
                pid,
                thread_id,
                kernel,
                proc_part,
            },
        );
        self.open_starts.insert(pid, key);
    }

    /// The early copy of the complete start buffered under `key` (see
    /// [`Self::with_early_starts`]). It changes nothing the ordered stream depends on.
    fn early_start(&mut self, key: (u64, u64), out: &mut Vec<Event>) {
        let Some(early) = self.early.as_mut() else {
            return;
        };
        let Some(Slot::Start {
            pid,
            thread_id,
            kernel: Some(k),
            proc_part: Some(p),
        }) = self.buffer.get(&key)
        else {
            return;
        };
        let start_time = if p.create_time == 0 {
            key.0
        } else {
            p.create_time
        };
        // The parent as announced early or released in order, whichever is the newest owner of
        // the pid that started before this process (as `reference_at`).
        let parent_start = [early.get(&k.parent_pid), self.pids.get(&k.parent_pid)]
            .into_iter()
            .flatten()
            .copied()
            .filter(|s| *s <= start_time)
            .max()
            .unwrap_or(0);
        let event = Event {
            time: key.0,
            process: ProcessKey {
                pid: *pid,
                start_time,
            },
            thread_id: *thread_id,
            kind: EventKind::ProcessStart {
                parent: ProcessKey {
                    pid: k.parent_pid,
                    start_time: parent_start,
                },
                image: if p.image.is_empty() {
                    k.image_file_name.clone()
                } else {
                    p.image.clone()
                },
                command_line: k.command_line.clone(),
                command_line_truncated: k.command_line_truncated,
                integrity: p.integrity,
                session_id: k.session_id.or(p.session_id),
                user_sid: k.user_sid.clone(),
                creator: None,
            },
            source: EventSource::Early,
        };
        early.insert(*pid, start_time);
        out.push(event);
    }

    fn pop_first(&mut self, out: &mut Vec<Event>) {
        let Some(((time, seq), slot)) = self.buffer.pop_first() else {
            return;
        };
        self.watermark = self.watermark.max(time);
        match slot {
            Slot::Start {
                pid,
                thread_id,
                kernel,
                proc_part,
            } => {
                if self.open_starts.get(&pid) == Some(&(time, seq)) {
                    self.open_starts.remove(&pid);
                }
                self.emit_start(time, pid, thread_id, kernel, proc_part, out);
            }
            Slot::Other(raw) => self.emit_other(raw, out),
        }
    }

    /// The process that owned `pid` at `time`. A known owner that started after `time` is a
    /// newer process (pid reuse; the event's own start is late or lost) — by more than the
    /// [`MERGE_WINDOW`] clock tolerance (creation times and session timestamps come from
    /// different clocks): the event gets an
    /// unknown key (start time 0, an incomplete placeholder downstream) instead of the wrong
    /// owner, counted in [`NormalizerStats::stale_pid_owner`].
    fn key_at(&mut self, pid: u32, time: u64) -> ProcessKey {
        let start_time = match self.pids.get(&pid).copied() {
            Some(s) if s > time.saturating_add(MERGE_WINDOW) => {
                self.stats.stale_pid_owner = self.stats.stale_pid_owner.saturating_add(1);
                0
            }
            Some(s) => s,
            None => 0,
        };
        ProcessKey { pid, start_time }
    }

    /// Like [`Self::key_at`] for a parent/creator reference; a newer owner means the referenced
    /// process is gone (not a loss), so it is not counted.
    fn reference_at(&self, pid: u32, time: u64) -> ProcessKey {
        let start_time = self
            .pids
            .get(&pid)
            .copied()
            .filter(|s| *s <= time)
            .unwrap_or(0);
        ProcessKey { pid, start_time }
    }

    fn remember_pid(&mut self, pid: u32, start_time: u64) {
        // A late start must not replace a newer owner of the same pid.
        if self
            .pids
            .get(&pid)
            .is_some_and(|s| *s > start_time.saturating_add(MERGE_WINDOW))
        {
            return;
        }
        let ev = self.pids.insert(pid, start_time);
        self.stats.map_evictions = self.stats.map_evictions.saturating_add(ev);
    }

    fn emit(&mut self, out: &mut Vec<Event>, event: Event) {
        self.stats.emitted = self.stats.emitted.saturating_add(1);
        out.push(event);
    }

    fn emit_start(
        &mut self,
        time: u64,
        pid: u32,
        thread_id: Option<u32>,
        kernel: Option<KernelStart>,
        proc_part: Option<ProcStart>,
        out: &mut Vec<Event>,
    ) {
        let had = (kernel.is_some(), proc_part.is_some());
        if had.0 && had.1 {
            self.stats.starts_merged = self.stats.starts_merged.saturating_add(1);
        } else {
            self.stats.starts_partial = self.stats.starts_partial.saturating_add(1);
            let ev = self.released_starts.insert(pid, (time, had.0, had.1));
            self.stats.map_evictions = self.stats.map_evictions.saturating_add(ev);
        }
        let start_time = proc_part
            .as_ref()
            .map(|p| p.create_time)
            .filter(|t| *t != 0)
            .unwrap_or(time);
        let parent_pid = kernel
            .as_ref()
            .map(|k| k.parent_pid)
            .or(proc_part.as_ref().map(|p| p.parent_pid))
            .unwrap_or(0);
        let mut creator = None;
        if let Some(p) = &proc_part
            && p.creator_pid != 0
            && p.creator_pid != parent_pid
            && p.creator_pid != pid
        {
            self.stats.parent_mismatch = self.stats.parent_mismatch.saturating_add(1);
            // The creator is alive while it creates the child, so its current owner is right;
            // an unknown creator (start not seen) is left out rather than guessed.
            let c = self.reference_at(p.creator_pid, start_time);
            if self.pids.get(&c.pid) == Some(&c.start_time) {
                creator = Some(c);
            }
        }
        // A newer owner of the parent pid means the real parent is gone (start time 0).
        let parent = self.reference_at(parent_pid, start_time);
        let image = match (&proc_part, &kernel) {
            (Some(p), _) if !p.image.is_empty() => p.image.clone(),
            (_, Some(k)) => k.image_file_name.clone(),
            _ => String::new(),
        };
        let (command_line, command_line_truncated, user_sid) = match &kernel {
            Some(k) => (
                k.command_line.clone(),
                k.command_line_truncated,
                k.user_sid.clone(),
            ),
            None => {
                self.stats.starts_without_command_line =
                    self.stats.starts_without_command_line.saturating_add(1);
                (String::new(), false, None)
            }
        };
        let session_id = kernel
            .as_ref()
            .and_then(|k| k.session_id)
            .or(proc_part.as_ref().and_then(|p| p.session_id));
        let integrity = proc_part.as_ref().and_then(|p| p.integrity);
        self.remember_pid(pid, start_time);
        let event = Event {
            time,
            process: ProcessKey { pid, start_time },
            thread_id,
            kind: EventKind::ProcessStart {
                parent,
                image,
                command_line,
                command_line_truncated,
                integrity,
                session_id,
                user_sid,
                creator,
            },
            source: EventSource::Etw,
        };
        self.emit(out, event);
    }

    fn resolve_key(&mut self, key_object: u64, key_name: String) -> String {
        if key_name.starts_with('\\') {
            return key_name;
        }
        if let Some(full) = self.keys.get(&key_object) {
            return full.clone();
        }
        self.stats.registry_key_unresolved = self.stats.registry_key_unresolved.saturating_add(1);
        key_name
    }

    #[allow(clippy::too_many_lines)]
    fn emit_other(&mut self, raw: RawEvent, out: &mut Vec<Event>) {
        let RawEvent {
            time,
            pid,
            thread_id,
            source,
            kind,
        } = raw;
        let process = match &kind {
            // Session-wide or self-keyed records do not look up an acting process.
            RawKind::Lost { .. } | RawKind::Snapshot { .. } => ProcessKey::NONE,
            _ => self.key_at(pid, time),
        };
        let kind = match kind {
            RawKind::KernelStart(_) | RawKind::ProcStart(_) => return,
            RawKind::Snapshot {
                parent_pid,
                create_time,
                image,
                session_id,
            } => {
                self.stats.snapshot_processes = self.stats.snapshot_processes.saturating_add(1);
                let parent = self.reference_at(parent_pid, create_time);
                self.remember_pid(pid, create_time);
                let event = Event {
                    time,
                    process: ProcessKey {
                        pid,
                        start_time: create_time,
                    },
                    thread_id,
                    kind: EventKind::ProcessStart {
                        parent,
                        image,
                        command_line: String::new(),
                        command_line_truncated: false,
                        integrity: None,
                        session_id,
                        user_sid: None,
                        creator: None,
                    },
                    source,
                };
                self.emit(out, event);
                return;
            }
            RawKind::ProcStop { exit_code } => {
                // Forget the owner only if this stop belongs to it (not to an older process).
                if process.start_time != 0 {
                    self.pids.remove(&pid);
                }
                EventKind::ProcessStop { exit_code }
            }
            RawKind::ImageLoad { path } => EventKind::ImageLoad { path },
            RawKind::FileCreate {
                file_object,
                path,
                new_file,
                truncates,
            } => {
                let ev = self.files.insert(file_object, path.clone());
                self.stats.map_evictions = self.stats.map_evictions.saturating_add(ev);
                if new_file {
                    EventKind::FileCreate { path }
                } else if truncates {
                    // The open empties the file before any write record: a process stopped
                    // right after it has destroyed the content without ever writing.
                    EventKind::FileWrite { path }
                } else {
                    return;
                }
            }
            RawKind::FileWrite {
                file_object,
                file_key,
            } => {
                let Some(path) = self.files.get(&file_object).cloned() else {
                    self.stats.file_name_unknown = self.stats.file_name_unknown.saturating_add(1);
                    return;
                };
                let resolves = self
                    .renames
                    .get(&file_key)
                    .is_some_and(|p| !p.from.eq_ignore_ascii_case(&path));
                if resolves && let Some(p) = self.renames.remove(&file_key) {
                    self.stats.renames_resolved_late =
                        self.stats.renames_resolved_late.saturating_add(1);
                    let event = Event {
                        time,
                        process: p.process,
                        thread_id: p.thread_id,
                        kind: EventKind::FileRename {
                            from: p.from,
                            to: path.clone(),
                        },
                        source,
                    };
                    self.emit(out, event);
                }
                EventKind::FileWrite { path }
            }
            RawKind::FileRename {
                file_object,
                file_key,
                path,
            } => {
                match self.files.get(&file_object).cloned() {
                    Some(from) if !from.eq_ignore_ascii_case(&path) => {
                        // The event names the new path; the file object now has that name.
                        let ev = self.files.insert(file_object, path.clone());
                        self.stats.map_evictions = self.stats.map_evictions.saturating_add(ev);
                        EventKind::FileRename { from, to: path }
                    }
                    None => {
                        // Unknown file object (opened before the sensor started, or evicted):
                        // `RenamePath`'s FilePath is the new name; the old one is unknown.
                        self.stats.renames_from_unknown =
                            self.stats.renames_from_unknown.saturating_add(1);
                        EventKind::FileRename {
                            from: String::new(),
                            to: path,
                        }
                    }
                    Some(_) => {
                        // The event names the known (old) path: wait for the new one (same file
                        // key).
                        let ev = self.renames.insert(
                            file_key,
                            PendingRename {
                                process,
                                thread_id,
                                from: path,
                                time,
                            },
                        );
                        self.stats.renames_unresolved =
                            self.stats.renames_unresolved.saturating_add(ev);
                        return;
                    }
                }
            }
            RawKind::FileDelete { path } => EventKind::FileDelete { path },
            RawKind::RegistryOpen {
                key_object,
                base,
                relative,
                status,
                created_new,
            } => {
                if status != 0 {
                    return;
                }
                let key = crate::etw_decode::join_registry_key(&base, &relative);
                if key_object != 0 {
                    let ev = self.keys.insert(key_object, key.clone());
                    self.stats.map_evictions = self.stats.map_evictions.saturating_add(ev);
                }
                if !created_new {
                    return;
                }
                EventKind::RegistryCreateKey { key }
            }
            RawKind::RegistrySetValue {
                key_object,
                key_name,
                value,
                data_preview,
            } => {
                let key = self.resolve_key(key_object, key_name);
                let data_preview = match (data_preview, self.value_reader) {
                    (Some(p), _) if !p.is_empty() => Some(p),
                    (none, Some(read)) if reads_back(&key) => match read(&key, &value) {
                        Some(p) => {
                            self.stats.registry_values_read_back =
                                self.stats.registry_values_read_back.saturating_add(1);
                            Some(p)
                        }
                        None => {
                            self.stats.registry_values_unreadable =
                                self.stats.registry_values_unreadable.saturating_add(1);
                            none
                        }
                    },
                    (other, _) => other,
                };
                EventKind::RegistrySetValue {
                    key,
                    value,
                    data_preview,
                }
            }
            RawKind::RegistryDelete {
                key_object,
                key_name,
                value,
            } => EventKind::RegistryDelete {
                key: self.resolve_key(key_object, key_name),
                value,
            },
            RawKind::NetworkConnect {
                transport,
                local,
                remote,
            } => EventKind::NetworkConnect {
                transport,
                local,
                remote,
            },
            RawKind::Dns { name } => EventKind::DnsQuery { name },
            RawKind::Lost { count, reason } => {
                let event = Event {
                    time,
                    process: ProcessKey::NONE,
                    thread_id: None,
                    kind: EventKind::Lost { count, reason },
                    source,
                };
                self.emit(out, event);
                return;
            }
        };
        let event = Event {
            time,
            process,
            thread_id,
            kind,
            source,
        };
        self.emit(out, event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = TICKS_PER_SEC;

    fn raw(time: u64, pid: u32, kind: RawKind) -> RawEvent {
        RawEvent {
            time,
            pid,
            thread_id: Some(1),
            source: EventSource::Etw,
            kind,
        }
    }

    fn kstart(ppid: u32, name: &str, cl: &str) -> RawKind {
        RawKind::KernelStart(KernelStart {
            parent_pid: ppid,
            session_id: Some(1),
            image_file_name: name.to_owned(),
            command_line: cl.to_owned(),
            command_line_truncated: false,
            user_sid: Some("S-1-5-18".to_owned()),
        })
    }

    fn pstart(ppid: u32, creator: u32, create_time: u64, image: &str) -> RawKind {
        RawKind::ProcStart(ProcStart {
            parent_pid: ppid,
            creator_pid: creator,
            create_time,
            session_id: Some(1),
            image: image.to_owned(),
            integrity: Some(Integrity::Medium),
        })
    }

    fn norm() -> Normalizer {
        Normalizer::new(NormalizerLimits::default(), Duration::from_secs(3))
    }

    fn run(n: &mut Normalizer, raws: Vec<RawEvent>) -> Vec<Event> {
        let mut out = Vec::new();
        for r in raws {
            n.push(r, &mut out);
        }
        n.finish(&mut out);
        out
    }

    /// D-456: with early starts on, a complete start is delivered at once with its parent
    /// (itself still held back) and again, unchanged, in the ordered stream; off, never.
    #[test]
    fn complete_starts_are_also_delivered_early_when_asked() {
        let records = || {
            vec![
                raw(100 * S + 1, 20, kstart(10, "av-sim.exe", "av-sim x")),
                raw(
                    100 * S + 2,
                    20,
                    pstart(10, 10, 100 * S, r"\Device\X\av-sim.exe"),
                ),
                raw(
                    100 * S + 9,
                    30,
                    pstart(20, 20, 100 * S + 8, r"\Device\X\vssadmin.exe"),
                ),
                raw(
                    100 * S + 9,
                    30,
                    kstart(20, "vssadmin.exe", "vssadmin delete shadows"),
                ),
                // One part only: no early copy.
                raw(100 * S + 9, 40, kstart(20, "cmd.exe", "cmd")),
            ]
        };
        let mut n = norm().with_early_starts();
        let mut early = Vec::new();
        for r in records() {
            n.push(r, &mut early);
        }
        assert_eq!(early.len(), 2, "{early:#?}");
        assert!(early.iter().all(|e| e.source == EventSource::Early));
        assert_eq!(n.buffered(), 3);
        let mut ordered = Vec::new();
        n.drain(u64::MAX, &mut ordered);
        assert_eq!(ordered.len(), 3, "{ordered:#?}");
        for (e, o) in early.iter().zip(&ordered) {
            assert_eq!(o.source, EventSource::Etw);
            assert_eq!(
                Event {
                    source: EventSource::Etw,
                    ..e.clone()
                },
                *o
            );
        }
        let EventKind::ProcessStart {
            parent,
            command_line,
            integrity,
            ..
        } = &early[1].kind
        else {
            panic!("{early:?}")
        };
        assert_eq!(
            *parent,
            ProcessKey {
                pid: 20,
                start_time: 100 * S
            }
        );
        assert_eq!(command_line, "vssadmin delete shadows");
        assert_eq!(*integrity, Some(Integrity::Medium));

        let mut n = norm();
        let mut out = Vec::new();
        for r in records() {
            n.push(r, &mut out);
        }
        assert!(out.is_empty(), "{out:#?}");
    }

    #[test]
    fn start_parts_merge_in_either_order_and_events_are_reordered() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                raw(
                    100 * S + 5,
                    20,
                    pstart(10, 10, 100 * S, r"\Device\HarddiskVolume3\x\WINWORD.EXE"),
                ),
                raw(
                    101 * S,
                    20,
                    RawKind::ImageLoad {
                        path: "a.dll".to_owned(),
                    },
                ),
                raw(100 * S + 7, 20, kstart(10, "WINWORD.EXE", "winword /x")),
                raw(102 * S, 30, kstart(20, "cmd.exe", "cmd /c echo av-sim")),
                raw(
                    102 * S + 1,
                    30,
                    pstart(
                        20,
                        20,
                        102 * S,
                        r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
                    ),
                ),
            ],
        );
        assert_eq!(out.len(), 3, "{out:#?}");
        let EventKind::ProcessStart {
            image,
            command_line,
            integrity,
            parent,
            user_sid,
            ..
        } = &out[0].kind
        else {
            panic!("{out:?}")
        };
        assert!(image.ends_with("WINWORD.EXE"));
        assert_eq!(command_line, "winword /x");
        assert_eq!(*integrity, Some(Integrity::Medium));
        assert_eq!(user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(parent.pid, 10);
        assert_eq!(
            out[0].process,
            ProcessKey {
                pid: 20,
                start_time: 100 * S
            }
        );
        assert_eq!(out[1].kind.name(), "image_load");
        assert_eq!(
            out[1].process,
            ProcessKey {
                pid: 20,
                start_time: 100 * S
            }
        );
        let EventKind::ProcessStart {
            parent,
            command_line,
            ..
        } = &out[2].kind
        else {
            panic!()
        };
        assert_eq!(
            *parent,
            ProcessKey {
                pid: 20,
                start_time: 100 * S
            }
        );
        assert_eq!(command_line, "cmd /c echo av-sim");
        let s = n.stats();
        assert_eq!(
            (s.starts_merged, s.starts_partial, s.parent_mismatch),
            (2, 0, 0)
        );
    }

    #[test]
    fn lone_parts_are_released_and_late_partners_dropped() {
        let mut n = norm();
        let mut out = Vec::new();
        n.push(raw(10 * S, 5, pstart(4, 99, 10 * S, "a.exe")), &mut out);
        n.drain(20 * S, &mut out);
        assert_eq!(out.len(), 1);
        n.push(raw(10 * S + 3, 5, kstart(4, "a.exe", "a")), &mut out);
        n.finish(&mut out);
        assert_eq!(out.len(), 1, "late part dropped");
        let s = n.stats();
        assert_eq!(
            (
                s.starts_partial,
                s.start_parts_late,
                s.starts_without_command_line,
                s.parent_mismatch
            ),
            (1, 1, 1, 1)
        );
    }

    #[test]
    fn holdback_keeps_recent_records() {
        let mut n = norm();
        let mut out = Vec::new();
        n.push(
            raw(
                10 * S,
                5,
                RawKind::Dns {
                    name: "x".to_owned(),
                },
            ),
            &mut out,
        );
        n.drain(12 * S, &mut out);
        assert!(out.is_empty());
        n.drain(13 * S, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(n.buffered(), 0);
    }

    #[test]
    fn full_buffer_releases_early_and_counts() {
        let limits = NormalizerLimits {
            max_buffered: 2,
            ..NormalizerLimits::default()
        };
        let mut n = Normalizer::new(limits, Duration::from_secs(3));
        let mut out = Vec::new();
        for i in 0..5 {
            n.push(
                raw(
                    i,
                    1,
                    RawKind::Dns {
                        name: "x".to_owned(),
                    },
                ),
                &mut out,
            );
        }
        assert_eq!(out.len(), 3);
        assert_eq!(n.stats().reorder_forced, 3);
    }

    fn create(fo: u64, path: &str, new_file: bool) -> RawKind {
        RawKind::FileCreate {
            file_object: fo,
            path: path.to_owned(),
            new_file,
            truncates: false,
        }
    }

    /// An open that empties an existing file is a write by the opening process even when no
    /// write record follows (the process was stopped right after it); a plain open is not.
    #[test]
    fn an_overwriting_open_is_reported_as_a_write() {
        let mut n = norm();
        let open = |fo: u64, path: &str, truncates: bool| RawKind::FileCreate {
            file_object: fo,
            path: path.to_owned(),
            new_file: false,
            truncates,
        };
        let out = run(
            &mut n,
            vec![
                raw(1, 7, open(1, r"C:\d\read.txt", false)),
                raw(2, 7, open(2, r"C:\d\emptied.txt", true)),
                raw(3, 8, open(3, r"C:\d\rewritten.txt", true)),
                raw(
                    4,
                    8,
                    RawKind::FileWrite {
                        file_object: 3,
                        file_key: 9,
                    },
                ),
            ],
        );
        let seen: Vec<(u64, u32, &EventKind)> = out
            .iter()
            .map(|e| (e.time, e.process.pid, &e.kind))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    2,
                    7,
                    &EventKind::FileWrite {
                        path: r"C:\d\emptied.txt".to_owned()
                    }
                ),
                (
                    3,
                    8,
                    &EventKind::FileWrite {
                        path: r"C:\d\rewritten.txt".to_owned()
                    }
                ),
                (
                    4,
                    8,
                    &EventKind::FileWrite {
                        path: r"C:\d\rewritten.txt".to_owned()
                    }
                ),
            ]
        );
        assert_eq!(n.stats().file_name_unknown, 0);
    }

    #[test]
    fn rename_with_new_path_in_event() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                raw(1, 7, create(0xA, r"\Device\HarddiskVolume3\t\f.txt", false)),
                raw(
                    2,
                    7,
                    RawKind::FileRename {
                        file_object: 0xA,
                        file_key: 0xF,
                        path: r"\Device\HarddiskVolume3\t\f.txt.locked".to_owned(),
                    },
                ),
                raw(
                    3,
                    7,
                    RawKind::FileWrite {
                        file_object: 0xA,
                        file_key: 0xF,
                    },
                ),
            ],
        );
        assert_eq!(
            out[0].kind,
            EventKind::FileRename {
                from: r"\Device\HarddiskVolume3\t\f.txt".to_owned(),
                to: r"\Device\HarddiskVolume3\t\f.txt.locked".to_owned()
            }
        );
        assert_eq!(
            out[1].kind,
            EventKind::FileWrite {
                path: r"\Device\HarddiskVolume3\t\f.txt.locked".to_owned()
            }
        );
        assert_eq!(out.len(), 2, "plain create emits nothing");
    }

    #[test]
    fn rename_with_old_path_resolves_through_later_write() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                raw(1, 7, create(0xA, r"C:\t\f.txt", false)),
                raw(
                    2,
                    7,
                    RawKind::FileRename {
                        file_object: 0xA,
                        file_key: 0xF,
                        path: r"C:\t\f.txt".to_owned(),
                    },
                ),
                raw(3, 7, create(0xB, r"C:\t\f.txt.locked", false)),
                raw(
                    4,
                    7,
                    RawKind::FileWrite {
                        file_object: 0xB,
                        file_key: 0xF,
                    },
                ),
                raw(
                    5,
                    7,
                    RawKind::FileRename {
                        file_object: 0xC,
                        file_key: 0xE,
                        path: r"C:\t\g.txt".to_owned(),
                    },
                ),
            ],
        );
        assert_eq!(out.len(), 3, "{out:#?}");
        assert_eq!(
            out[0].kind,
            EventKind::FileRename {
                from: r"C:\t\f.txt".to_owned(),
                to: r"C:\t\f.txt.locked".to_owned()
            }
        );
        assert_eq!(out[1].kind.name(), "file_write");
        // Unknown file object: `RenamePath`'s FilePath is the new name, the old one unknown.
        assert_eq!(
            out[2].kind,
            EventKind::FileRename {
                from: String::new(),
                to: r"C:\t\g.txt".to_owned()
            }
        );
        let s = n.stats();
        assert_eq!(
            (
                s.renames_resolved_late,
                s.renames_unresolved,
                s.renames_from_unknown
            ),
            (1, 0, 1)
        );
    }

    #[test]
    fn unknown_file_objects_are_counted_and_new_files_reported() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                raw(
                    1,
                    7,
                    RawKind::FileWrite {
                        file_object: 1,
                        file_key: 2,
                    },
                ),
                raw(2, 7, create(3, r"C:\n.txt", true)),
                raw(
                    3,
                    7,
                    RawKind::FileDelete {
                        path: r"C:\n.txt".to_owned(),
                    },
                ),
            ],
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind.name(), "file_create");
        assert_eq!(out[1].kind.name(), "file_delete");
        assert_eq!(n.stats().file_name_unknown, 1);
    }

    /// A stand-in for the Windows registry: one service with `Type` and `ImagePath`.
    fn fake_registry(key: &str, value: &str) -> Option<String> {
        if !key.eq_ignore_ascii_case(r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Svc") {
            return None;
        }
        match value {
            "Type" => Some("1".to_owned()),
            "ImagePath" => Some(r"\??\C:\Users\u\x.sys".to_owned()),
            _ => None,
        }
    }

    /// Kernel-Registry set-value records carry no data for most writes: under service keys the
    /// value is read back when the event is released; captured data wins; other keys are never
    /// read; a vanished value is counted and emitted without data.
    #[test]
    fn service_values_without_data_are_read_back() {
        let mut n = norm().with_value_reader(fake_registry);
        let svc = r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Svc";
        let set = |t: u64, key: &str, value: &str, data: Option<&str>| {
            raw(
                t,
                7,
                RawKind::RegistrySetValue {
                    key_object: 0,
                    key_name: key.to_owned(),
                    value: value.to_owned(),
                    data_preview: data.map(str::to_owned),
                },
            )
        };
        let out = run(
            &mut n,
            vec![
                set(1, svc, "Type", None),
                set(2, svc, "ImagePath", Some("")),
                set(3, svc, "Start", None),
                set(4, svc, "Type", Some("16")),
                set(5, r"\REGISTRY\MACHINE\SOFTWARE\App", "Type", None),
            ],
        );
        let data: Vec<Option<String>> = out
            .iter()
            .map(|e| match &e.kind {
                EventKind::RegistrySetValue { data_preview, .. } => data_preview.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            data,
            vec![
                Some("1".to_owned()),
                Some(r"\??\C:\Users\u\x.sys".to_owned()),
                None,
                Some("16".to_owned()),
                None
            ]
        );
        assert_eq!(n.stats().registry_values_read_back, 2);
        assert_eq!(n.stats().registry_values_unreadable, 1);
        // Without a reader nothing is read.
        let mut plain = norm();
        let out = run(&mut plain, vec![set(1, svc, "Type", None)]);
        assert!(matches!(
            &out[0].kind,
            EventKind::RegistrySetValue {
                data_preview: None,
                ..
            }
        ));
        assert_eq!(plain.stats().registry_values_read_back, 0);
    }

    #[test]
    fn registry_relative_names_resolve_through_key_objects() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                raw(
                    1,
                    7,
                    RawKind::RegistryOpen {
                        key_object: 9,
                        base: r"\REGISTRY\USER\S-1".to_owned(),
                        relative: r"Software\Microsoft\Windows\CurrentVersion\Run".to_owned(),
                        status: 0,
                        created_new: false,
                    },
                ),
                raw(
                    2,
                    7,
                    RawKind::RegistrySetValue {
                        key_object: 9,
                        key_name: String::new(),
                        value: "AvSimTest".to_owned(),
                        data_preview: None,
                    },
                ),
                raw(
                    3,
                    7,
                    RawKind::RegistrySetValue {
                        key_object: 8,
                        key_name: r"\REGISTRY\MACHINE\X".to_owned(),
                        value: "v".to_owned(),
                        data_preview: None,
                    },
                ),
                raw(
                    4,
                    7,
                    RawKind::RegistryDelete {
                        key_object: 77,
                        key_name: "rel".to_owned(),
                        value: None,
                    },
                ),
                raw(
                    5,
                    7,
                    RawKind::RegistryOpen {
                        key_object: 10,
                        base: String::new(),
                        relative: r"\REGISTRY\MACHINE\New".to_owned(),
                        status: 0,
                        created_new: true,
                    },
                ),
                raw(
                    6,
                    7,
                    RawKind::RegistryOpen {
                        key_object: 11,
                        base: String::new(),
                        relative: r"\REGISTRY\MACHINE\Fail".to_owned(),
                        status: 0xC000_0022,
                        created_new: true,
                    },
                ),
            ],
        );
        assert_eq!(out.len(), 4, "{out:#?}");
        let EventKind::RegistrySetValue { key, value, .. } = &out[0].kind else {
            panic!()
        };
        assert_eq!(
            key,
            r"\REGISTRY\USER\S-1\Software\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(value, "AvSimTest");
        let EventKind::RegistrySetValue { key, .. } = &out[1].kind else {
            panic!()
        };
        assert_eq!(key, r"\REGISTRY\MACHINE\X");
        assert_eq!(
            out[2].kind,
            EventKind::RegistryDelete {
                key: "rel".to_owned(),
                value: None
            }
        );
        assert_eq!(
            out[3].kind,
            EventKind::RegistryCreateKey {
                key: r"\REGISTRY\MACHINE\New".to_owned()
            }
        );
        assert_eq!(n.stats().registry_key_unresolved, 1);
    }

    #[test]
    fn snapshot_seeds_keys_stop_forgets_and_lost_is_session_wide() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                RawEvent {
                    time: 5,
                    pid: 40,
                    thread_id: None,
                    source: EventSource::Snapshot,
                    kind: RawKind::Snapshot {
                        parent_pid: 4,
                        create_time: 5,
                        image: "svc.exe".to_owned(),
                        session_id: Some(0),
                    },
                },
                raw(
                    10,
                    40,
                    RawKind::Dns {
                        name: "example.org".to_owned(),
                    },
                ),
                raw(11, 40, RawKind::ProcStop { exit_code: Some(0) }),
                raw(
                    12,
                    40,
                    RawKind::Dns {
                        name: "after".to_owned(),
                    },
                ),
                raw(
                    13,
                    0,
                    RawKind::Lost {
                        count: 3,
                        reason: "test".to_owned(),
                    },
                ),
            ],
        );
        assert_eq!(out[0].source, EventSource::Snapshot);
        assert_eq!(
            out[1].process,
            ProcessKey {
                pid: 40,
                start_time: 5
            }
        );
        assert_eq!(
            out[2].process,
            ProcessKey {
                pid: 40,
                start_time: 5
            }
        );
        assert_eq!(
            out[3].process,
            ProcessKey {
                pid: 40,
                start_time: 0
            }
        );
        assert_eq!(out[4].process, ProcessKey::NONE);
        assert_eq!(n.stats().snapshot_processes, 1);
    }

    #[test]
    fn bounded_map_evicts_oldest_and_stays_bounded() {
        let mut m = BoundedMap::new(2);
        assert_eq!(m.insert(1, "a"), 0);
        assert_eq!(m.insert(2, "b"), 0);
        assert_eq!(m.insert(1, "a2"), 0);
        assert_eq!(m.insert(3, "c"), 1, "2 is the oldest live entry");
        assert_eq!(m.get(&2), None);
        assert_eq!(m.get(&1), Some(&"a2"));
        for i in 0..100 {
            m.insert(1, "x");
            m.insert(i, "y");
        }
        assert!(m.order.len() <= 4 + 2);
    }

    #[test]
    fn stats_report_losses() {
        let mut s = EtwStats::default();
        assert!(!s.lost_any());
        s.queue_full = 1;
        assert!(s.lost_any());
        assert!(
            EtwError::NeedsAdministrator
                .to_string()
                .contains("administrator")
        );
        // Every normalizer incompleteness counter alone makes the run lossy (exit 3).
        for i in 0..LOSS_COUNTERS {
            let mut n = NormalizerStats::default();
            let field = match i {
                0 => &mut n.reorder_forced,
                1 => &mut n.late_records,
                2 => &mut n.stale_pid_owner,
                3 => &mut n.map_evictions,
                4 => &mut n.file_name_unknown,
                5 => &mut n.renames_unresolved,
                6 => &mut n.renames_from_unknown,
                7 => &mut n.registry_key_unresolved,
                8 => &mut n.start_parts_late,
                _ => &mut n.starts_without_command_line,
            };
            *field = 1;
            let s = EtwStats {
                normalizer: n,
                ..EtwStats::default()
            };
            assert!(s.lost_any(), "counter {i}: {n:?}");
        }
    }

    #[test]
    fn loss_counters_are_reported_once_as_lost_events() {
        let mut n = norm();
        let mut out = Vec::new();
        // A start without its kernel part (no command line) and a write to an unknown object.
        n.push(raw(S, 9, pstart(4, 4, S, r"C:\w\a.exe")), &mut out);
        n.push(
            raw(
                2 * S,
                9,
                RawKind::FileWrite {
                    file_object: 1,
                    file_key: 1,
                },
            ),
            &mut out,
        );
        n.finish(&mut out);
        let before = out.len();
        n.report_losses(10 * S, &mut out);
        let lost: Vec<(u64, String)> = out
            .iter()
            .skip(before)
            .map(|e| match &e.kind {
                EventKind::Lost { count, reason } => {
                    assert_eq!(e.process, ProcessKey::NONE);
                    (*count, reason.clone())
                }
                k => panic!("unexpected {k:?}"),
            })
            .collect();
        assert_eq!(lost.len(), 2, "{lost:?}");
        assert!(lost.iter().all(|(c, _)| *c == 1), "{lost:?}");
        assert!(
            lost.iter()
                .any(|(_, r)| r.contains("file object name unknown"))
        );
        assert!(lost.iter().any(|(_, r)| r.contains("without command line")));
        // Nothing new: nothing reported again.
        let len = out.len();
        n.report_losses(11 * S, &mut out);
        assert_eq!(out.len(), len);
    }

    #[test]
    fn late_records_are_counted_and_never_get_a_stale_pid_owner() {
        let mut n = norm();
        let mut out = Vec::new();
        // pid 50 belongs to an old process; it exits (stop lost) and pid 50 is reused at 20 s.
        n.push(raw(S, 50, pstart(4, 4, S, r"C:\w\old.exe")), &mut out);
        n.push(
            raw(20 * S, 50, pstart(4, 4, 20 * S, r"C:\w\new.exe")),
            &mut out,
        );
        n.drain(30 * S, &mut out);
        assert_eq!(out.len(), 2);
        // A record of the old process at 10 s arrives after 20 s was released: late, and its pid
        // owner (started at 20 s) is newer than the event, so the key is unknown, not `new.exe`.
        n.push(
            raw(10 * S, 50, RawKind::FileDelete { path: "x".into() }),
            &mut out,
        );
        n.finish(&mut out);
        let e = out.last().unwrap();
        assert_eq!(e.kind.name(), "file_delete");
        assert_eq!(
            e.process,
            ProcessKey {
                pid: 50,
                start_time: 0
            }
        );
        let s = n.stats();
        assert_eq!((s.late_records, s.stale_pid_owner), (1, 1));
        // A late start of the old owner does not replace the newer owner of the pid.
        n.push(raw(2 * S, 51, pstart(4, 4, 2 * S, r"C:\w\x.exe")), &mut out);
        n.push(raw(21 * S, 50, RawKind::Dns { name: "a".into() }), &mut out);
        n.finish(&mut out);
        assert_eq!(
            out.last().unwrap().process,
            ProcessKey {
                pid: 50,
                start_time: 20 * S
            }
        );
    }

    #[test]
    fn creator_is_reported_when_it_differs_from_the_spoofed_parent() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![
                raw(S, 10, pstart(4, 4, S, r"C:\Windows\explorer.exe")),
                raw(2 * S, 20, pstart(10, 10, 2 * S, r"C:\o\WINWORD.EXE")),
                // cmd.exe reports explorer (10) as parent but was created by winword (20).
                raw(
                    3 * S,
                    30,
                    pstart(10, 20, 3 * S, r"C:\Windows\System32\cmd.exe"),
                ),
                // Creator unknown to the sensor: left out, never guessed.
                raw(
                    4 * S,
                    31,
                    pstart(10, 99, 4 * S, r"C:\Windows\System32\cmd.exe"),
                ),
                // Creator equal to the parent: no creator.
                raw(
                    5 * S,
                    32,
                    pstart(10, 10, 5 * S, r"C:\Windows\System32\cmd.exe"),
                ),
            ],
        );
        let creators: Vec<Option<ProcessKey>> = out
            .iter()
            .skip(2)
            .map(|e| match &e.kind {
                EventKind::ProcessStart {
                    creator, parent, ..
                } => {
                    assert_eq!(parent.pid, 10);
                    *creator
                }
                k => panic!("unexpected {k:?}"),
            })
            .collect();
        assert_eq!(
            creators,
            vec![
                Some(ProcessKey {
                    pid: 20,
                    start_time: 2 * S
                }),
                None,
                None
            ]
        );
        assert_eq!(n.stats().parent_mismatch, 2);
    }

    #[test]
    fn registry_key_with_trailing_separator_is_trimmed() {
        let mut n = norm();
        let out = run(
            &mut n,
            vec![raw(
                S,
                7,
                RawKind::RegistryOpen {
                    key_object: 0x10,
                    base: r"\REGISTRY\MACHINE".into(),
                    relative: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run\".into(),
                    status: 0,
                    created_new: true,
                },
            )],
        );
        assert_eq!(
            out[0].kind,
            EventKind::RegistryCreateKey {
                key: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into()
            }
        );
    }
}
