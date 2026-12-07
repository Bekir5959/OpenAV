// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Real-time pipeline (Phase 3, `docs/PHASE3_PLAN.md`): turns file-system change events into
//! scan jobs. Platform-neutral and independent of the scan engine.
//!
//! ```text
//! Sensor(s) ──ChangeEvent──► debounce (per file) ──► bounded priority queue ──► workers
//!     │                          ▲                         ▲    │                 │
//!     │ Overflow / VolumeArrived │ forced promotion        │    │ drop (counted)  ▼
//!     └──────────► walk table ───┴──── walker (bounded, back-pressured) ◄──┘   verdict cache
//!                  (deduplicated)                                              ScanTarget::scan
//! ```
//!
//! * **Sensors** ([`Sensor`]) push [`av_core::ChangeEvent`]s through an [`EventSender`]. The
//!   Linux [`InotifySensor`] and the scripted [`SyntheticSensor`] live here; the Windows
//!   sensors live in `av-device`.
//! * **Debounce**: events are grouped per file ([`av_core::FileRef`] if the sensor provides
//!   one, else the lexically normalized path). A file is scanned `close_settle` after
//!   `Closed`/`Renamed`, or once it has been quiet for `quiet_period`, and at the latest
//!   `max_debounce` after its first pending event. There is no "deleted" reason in the event
//!   contract; a file that is gone when its turn comes is counted as `vanished`.
//! * **Priority queue**: bounded, one slot per file. Priority ([`Priority::compute`]) favours
//!   removable/virtual volumes, Mark-of-the-Web ([`OriginProbe`]), executable/script/archive
//!   extensions and live changes over bulk walks; every n-th job is the oldest one so a flood
//!   cannot starve a file forever.
//! * **Never silent**: a full debounce table promotes its most overdue entry early; a full
//!   queue drops its lowest-priority job (the incoming one unless it outranks a queued one),
//!   counts it and schedules a deduplicated rescan of its directory; a
//!   full rescan table falls back to rescanning all configured roots (or records the loss).
//!   `Overflow` schedules a recursive rescan, `VolumeArrived` a bounded walk of the volume.
//! * **Verdict cache**: (file key, size, mtime — plus device, inode and ctime on Unix — and the
//!   target's definitions identity, [`ScanTarget::definitions`], D-86) → last outcome, with a
//!   TTL; an entry made under other rules or lists is never served. Only walk/rescan jobs are
//!   answered from it; change events remove the entry; `Overflow`/`VolumeArrived` remove
//!   everything below their path; a scan that was running when its file (or everything) was
//!   invalidated is not cached. THREAT_MODEL T-38: when the USN journal id changes call
//!   [`Pipeline::invalidate_all`] / [`EventSender::invalidate_all`] (rule, list and policy
//!   changes are covered by the definitions identity; `invalidate_all` remains available).
//! * **Workers** call the embedder's [`ScanTarget`]; at most `workers` scans run at once and a
//!   global token bucket caps scans per second (THREAT_MODEL T-37).
//! * **Passive**: the pipeline never opens, modifies, moves or deletes a file. It only stats
//!   (without following links) and enumerates directories. Paths are hints; the scan target
//!   re-opens safely (`av_fs::open_file_no_follow`).
//! * **Shutdown** ([`Pipeline::shutdown`], [`DrainPolicy`]): sensors stop first; then the
//!   backlog is either drained within a deadline or abandoned — and counted either way.

mod cache;
mod config;
mod core;
#[cfg(target_os = "linux")]
mod inotify;
mod limiter;
mod pipeline;
mod queue;
mod sensor;
mod types;
mod walk;

pub use config::{Metrics, PipelineConfig};
#[cfg(target_os = "linux")]
pub use inotify::{InotifyConfig, InotifySensor};
pub use pipeline::{DrainPolicy, Pipeline, PipelineBuilder, PipelineError, Readiness};
pub use sensor::{
    EventSender, FnSensor, PipelineStopped, Sensor, SensorError, StopToken, SyntheticSensor,
};
pub use types::{
    FileKey, JobOutcome, JobReason, NoObserver, NoOriginProbe, Notice, Observer, Origin,
    OriginProbe, Priority, RescanCause, ScanJob, ScanResult, ScanTarget, normalize_path,
};
