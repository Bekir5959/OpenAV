// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! File-system change events produced by real-time sensors (Phase 3) and consumed by the
//! real-time pipeline. Platform-neutral contract shared by `av-device`/`av-fs` sensors and `av-rt`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Stable identity of a file on a volume (Unix: device + inode; Windows: volume serial +
/// 128-bit file id / USN file reference number).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileRef {
    /// Volume / device identifier.
    pub volume: u64,
    /// File index / inode / file reference number.
    pub index: u128,
}

/// What happened to the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeReason {
    /// A new file appeared.
    Created,
    /// Content was written (may repeat while the writer is active).
    Modified,
    /// The last writer closed the file — the preferred moment to scan.
    Closed,
    /// The file was renamed or moved to `path`.
    Renamed,
    /// An alternate data stream (e.g. `Zone.Identifier`) changed.
    StreamChanged,
    /// The sensor lost events (buffer overflow, USN journal wrap): the directory/volume in
    /// `path` must be rescanned. Never dropped silently.
    Overflow,
    /// A volume was mounted (removable drive, ISO/VHD): scan it.
    VolumeArrived,
}

/// Which sensor produced the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensor {
    /// NTFS/ReFS USN change journal.
    UsnJournal,
    /// `ReadDirectoryChangesW` (FAT/exFAT, network shares, fallback).
    DirectoryWatch,
    /// Linux inotify (development / tests).
    Inotify,
    /// Device arrival notification.
    DeviceArrival,
    /// Synthetic (tests, manual rescan).
    Synthetic,
}

/// Properties of the volume the file lives on, when known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VolumeKind {
    /// Removable media (USB stick, SD card).
    pub removable: bool,
    /// Virtual disk (mounted ISO/VHD/VHDX).
    pub virtual_disk: bool,
    /// Network share.
    pub network: bool,
}

/// One change notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeEvent {
    /// Best-known path (a hint: the pipeline re-opens by `file` id where possible and never
    /// trusts the path for destructive actions).
    pub path: PathBuf,
    /// File identity, if the sensor provides it.
    pub file: Option<FileRef>,
    /// What happened.
    pub reason: ChangeReason,
    /// Producing sensor.
    pub sensor: Sensor,
    /// Volume properties, if known.
    pub volume: VolumeKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_snake_case() {
        let e = ChangeEvent {
            path: PathBuf::from("/tmp/x"),
            file: Some(FileRef {
                volume: 1,
                index: 2,
            }),
            reason: ChangeReason::VolumeArrived,
            sensor: Sensor::DeviceArrival,
            volume: VolumeKind {
                removable: true,
                ..VolumeKind::default()
            },
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"volume_arrived\"") && json.contains("\"device_arrival\""));
        assert_eq!(serde_json::from_str::<ChangeEvent>(&json).unwrap(), e);
    }
}
