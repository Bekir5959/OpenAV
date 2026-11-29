// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Real-time sensors for Windows (Phase 3, `docs/PHASE3_PLAN.md`): USN change journal,
//! `ReadDirectoryChangesW`, Mark-of-the-Web and device arrival.
//!
//! # Layout
//!
//! Everything that *parses* or *decides* is platform-neutral, bounds-checked, unit-tested on
//! every platform and fuzzed (`fuzz/fuzz_targets/{motw_parse,usn_parse,dirwatch_parse}.rs`):
//!
//! | Module | Content |
//! |---|---|
//! | [`motw`] | `Zone.Identifier` parser ([`parse_motw`]) and reader ([`read_motw`]) |
//! | [`usn`] | USN record parser ([`usn::parse_read_output`]), reason mapping, [`UsnCursor`] |
//! | [`notify`] | `FILE_NOTIFY_INFORMATION` parser, action mapping, relative-name validation |
//! | [`volume`] | storage descriptor / device-notification parsers, [`classify_volume`] |
//! | [`usbtrick`] | `autorun.inf` and hidden-folder-decoy heuristics ([`usb_root_findings`]) |
//! | [`sink`] | [`EventSink`], [`SensorError`] |
//!
//! The sensors themselves (`cfg(windows)`, module `win`) are thin FFI layers over those parsers.
//!
//! # Consuming the sensors (pipeline contract)
//!
//! Each sensor is one blocking function with the same shape:
//!
//! ```text
//! run_usn_sensor   (&UsnConfig,      &mut dyn EventSink, &AtomicBool) -> Result<UsnSummary,    SensorError>
//! run_dir_watch    (&DirWatchConfig, &mut dyn EventSink, &AtomicBool) -> Result<DirWatchStats, SensorError>
//! run_device_arrival(&ArrivalConfig, &mut dyn EventSink, &AtomicBool) -> Result<ArrivalStats,  SensorError>
//! ```
//!
//! * Run each on its own thread. Pass a clone of an `mpsc::Sender<ChangeEvent>` or, better, a
//!   bounded `mpsc::SyncSender<ChangeEvent>` as the sink (see [`EventSink`] for back-pressure).
//! * To stop a sensor, set the `AtomicBool`; it returns within roughly one `poll` interval. A
//!   sensor also returns (with `Ok`) as soon as the receiver is dropped.
//! * Per volume: try the USN sensor first; on [`SensorError::Unsupported`] or
//!   [`SensorError::AccessDenied`] fall back to the directory watcher on the volume root (or on
//!   the directories to protect). On [`SensorError::JournalGone`] restart or fall back.
//! * `ChangeReason::Overflow` means events were lost for `ChangeEvent::path` (a volume root or a
//!   watched directory; an empty path from the arrival sensor means "re-enumerate volumes"):
//!   rescan it. For the USN sensor it also means the journal may have been replaced — drop the
//!   verdict cache for that volume (`docs/THREAT_MODEL.md` T-38). Persist the returned
//!   [`UsnCursor`] and pass it back as `UsnConfig::resume` to continue without a gap.
//! * `ChangeEvent::path` is a hint. USN events carry `file`; open the object with
//!   `Volume::open_by_id` and scan that handle. Directory-watch events have no id; open the path
//!   with the `av_fs` no-follow primitives.
//! * On `VolumeArrived`, call `classify_volume_root` / use the event's `VolumeKind`, list the
//!   root with `list_volume_root` and feed it to [`usb_root_findings`], start a sensor for the
//!   new volume and schedule a scan.
//! * [`read_motw_of`] / [`read_motw`] give the origin signal and scan priority for a file;
//!   `StreamChanged` events are the moment to re-read it.

#![deny(clippy::indexing_slicing)]

mod bytes;
pub mod motw;
pub mod notify;
pub mod sink;
pub mod usbtrick;
pub mod usn;
pub mod volume;
#[cfg(windows)]
pub mod win;

pub use motw::{Motw, parse_motw, read_motw, read_motw_of};
pub use sink::{EventSink, FnSink, SensorError};
pub use usbtrick::{ListingEntry, UsbFinding, usb_root_findings};
pub use usn::UsnCursor;
pub use volume::{StorageDescriptor, classify_volume};

#[cfg(windows)]
pub use usbtrick::list_volume_root;
#[cfg(windows)]
pub use win::arrival::{
    ArrivalConfig, ArrivalStats, VolumeInfo, classify_volume_root, run_device_arrival,
};
#[cfg(windows)]
pub use win::dirwatch::{DirWatchConfig, DirWatchStats, run_dir_watch};
#[cfg(windows)]
pub use win::usn_sensor::{UsnConfig, UsnStats, UsnSummary, Volume, run_usn_sensor};
