// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Volume-root heuristics for `av-cli watch --devices` (ATT&CK T1091, replication through
//! removable media).
//!
//! When a volume arrives, its root directory is listed once (names and attributes only) and
//! [`av_device::usb_root_findings`] looks for the classic USB-worm layouts: an `autorun.inf`,
//! and a hidden folder with a visible, runnable file of the same name next to it. Every finding
//! becomes a [`VolumeFindingRecord`] in the watch output, is counted in the watch summary and
//! makes the run exit 1 (suspicious), like a suspicious file.
//!
//! Passive: the volume is only listed. Nothing on it is opened for writing, changed, moved or
//! deleted, and no file content is read here (the pipeline scans the files separately).
//!
//! Everything in this module is platform-neutral; the directory listing is injected
//! ([`VolumeInspector::new`]). Only Windows has a device-arrival sensor that feeds it.

use std::io;
use std::path::Path;
use std::sync::mpsc;

use av_core::{ChangeEvent, ChangeReason, Verdict};
use av_device::{ListingEntry, UsbFinding, usb_root_findings};
use serde::Serialize;

/// Finding ID: an `autorun.inf` in the root of an arrived volume.
pub const USB_AUTORUN_INF_ID: &str = "USB-AUTORUN-INF";
/// Finding ID: a hidden folder with a visible, runnable file of the same name next to it.
pub const USB_HIDDEN_FOLDER_DECOY_ID: &str = "USB-HIDDEN-FOLDER-DECOY";
/// ATT&CK technique of both findings.
pub const USB_ATTACK: &str = "T1091";

/// One suspicious pattern in the root directory of an arrived volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeFindingRecord {
    /// Record type for JSON Lines output (`"volume_finding"`).
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Stable finding ID ([`USB_AUTORUN_INF_ID`], [`USB_HIDDEN_FOLDER_DECOY_ID`]).
    pub id: &'static str,
    /// Always `suspicious`: a directory layout shows intent, it is not proof.
    pub verdict: Verdict,
    /// Related MITRE ATT&CK technique IDs.
    pub attack: Vec<&'static str>,
    /// Display path of the volume root (`E:\`).
    pub volume: String,
    /// Human-readable description, with the entry names as listed.
    pub detail: String,
    /// The finding itself (entry names as listed, case preserved).
    pub finding: UsbFinding,
}

impl VolumeFindingRecord {
    /// The record as one line of human output (`SUSPICIOUS E:\ [USB-AUTORUN-INF] …`), with
    /// names escaped for the terminal ([`crate::display_safe`]).
    #[must_use]
    pub fn human_line(&self) -> String {
        format!(
            "SUSPICIOUS {} [{}] {}",
            crate::display_safe(&self.volume),
            self.id,
            crate::display_safe(&self.detail)
        )
    }
}

/// Turns the findings of one volume root into records, in the order of the findings.
#[must_use]
pub fn volume_finding_records(volume: &Path, findings: &[UsbFinding]) -> Vec<VolumeFindingRecord> {
    let shown = av_fs::display_path(volume);
    findings
        .iter()
        .map(|finding| {
            let (id, detail) = match finding {
                UsbFinding::AutorunInf { name } => {
                    (USB_AUTORUN_INF_ID, format!("{name} in the volume root"))
                }
                UsbFinding::HiddenFolderDecoy { folder, decoy } => (
                    USB_HIDDEN_FOLDER_DECOY_ID,
                    format!("{decoy} poses as the hidden folder {folder}"),
                ),
            };
            VolumeFindingRecord {
                kind: "volume_finding",
                id,
                verdict: Verdict::Suspicious,
                attack: vec![USB_ATTACK],
                volume: shown.clone(),
                detail,
                finding: finding.clone(),
            }
        })
        .collect()
}

/// What the inspector tells the consumer of the watch records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeNote {
    /// The root of an arrived volume was listed and checked.
    Inspected,
    /// A suspicious pattern was found.
    Finding(VolumeFindingRecord),
    /// The root could not be listed: the heuristics did not run for this volume (a blind spot,
    /// never reported as "nothing found").
    ListError {
        /// Display path of the volume root.
        volume: String,
        /// The listing error.
        error: String,
    },
}

/// Listing function of a [`VolumeInspector`]: the root directory entries of a volume.
pub type ListRoot = dyn Fn(&Path) -> io::Result<Vec<ListingEntry>> + Send + Sync;

/// Checks the root of every arrived volume. Sits next to the device-arrival sensor: it sees the
/// sensor's events ([`VolumeInspector::observe`]) and reports to the consumer through a channel.
pub struct VolumeInspector {
    list: Box<ListRoot>,
    out: mpsc::Sender<VolumeNote>,
}

impl std::fmt::Debug for VolumeInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeInspector").finish_non_exhaustive()
    }
}

impl VolumeInspector {
    /// `list` returns the root directory entries of a volume (Windows:
    /// `av_device::list_volume_root`); it must only read.
    #[must_use]
    pub fn new(
        list: impl Fn(&Path) -> io::Result<Vec<ListingEntry>> + Send + Sync + 'static,
        out: mpsc::Sender<VolumeNote>,
    ) -> Self {
        Self {
            list: Box::new(list),
            out,
        }
    }

    /// Looks at one sensor event. Only `VolumeArrived` with a known mount point is inspected;
    /// everything else (file changes, `Overflow`, an arrival without a path) is ignored.
    pub fn observe(&self, event: &ChangeEvent) {
        if event.reason != ChangeReason::VolumeArrived || event.path.as_os_str().is_empty() {
            return;
        }
        // A closed receiver means the watch is shutting down; nothing left to report to.
        match (self.list)(&event.path) {
            Ok(entries) => {
                let _ = self.out.send(VolumeNote::Inspected);
                for record in volume_finding_records(&event.path, &usb_root_findings(&entries)) {
                    let _ = self.out.send(VolumeNote::Finding(record));
                }
            }
            Err(e) => {
                let _ = self.out.send(VolumeNote::ListError {
                    volume: av_fs::display_path(&event.path),
                    error: e.to_string(),
                });
            }
        }
    }
}

/// Volume-heuristic counters of a watch run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct VolumeCounts {
    /// Arrived volumes whose root was listed and checked.
    pub inspected: u64,
    /// Suspicious patterns found ([`VolumeFindingRecord`]s).
    pub findings: u64,
    /// Arrived volumes whose root could not be listed (heuristics did not run).
    pub list_errors: u64,
}

impl VolumeCounts {
    /// Counts one note and returns the record to print, if the note carries one.
    pub fn add(&mut self, note: VolumeNote) -> Option<VolumeFindingRecord> {
        match note {
            VolumeNote::Inspected => {
                self.inspected = self.inspected.saturating_add(1);
                None
            }
            VolumeNote::Finding(record) => {
                self.findings = self.findings.saturating_add(1);
                Some(record)
            }
            VolumeNote::ListError { volume, error } => {
                self.list_errors = self.list_errors.saturating_add(1);
                eprintln!(
                    "warning: cannot list the root of {}: {}; USB heuristics skipped",
                    crate::display_safe(&volume),
                    crate::display_safe(&error)
                );
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use av_core::{Sensor, VolumeKind};

    use super::*;

    fn entry(name: &str, is_dir: bool, hidden: bool) -> ListingEntry {
        ListingEntry {
            name: name.to_string(),
            is_dir,
            hidden,
        }
    }

    /// A worm-style stick: autorun.inf, and `Photos` hidden behind `Photos.lnk`.
    fn infected_root() -> Vec<ListingEntry> {
        vec![
            entry("AUTORUN.INF", false, true),
            entry("Photos", true, true),
            entry("Photos.lnk", false, false),
            entry("notes.txt", false, false),
        ]
    }

    fn event(path: &str, reason: ChangeReason) -> ChangeEvent {
        ChangeEvent {
            path: PathBuf::from(path),
            file: None,
            reason,
            sensor: Sensor::Synthetic,
            volume: VolumeKind::default(),
        }
    }

    #[test]
    fn findings_become_records_with_stable_ids() {
        let findings = usb_root_findings(&infected_root());
        let records = volume_finding_records(Path::new("/media/usb"), &findings);
        assert_eq!(
            records,
            vec![
                VolumeFindingRecord {
                    kind: "volume_finding",
                    id: "USB-AUTORUN-INF",
                    verdict: Verdict::Suspicious,
                    attack: vec!["T1091"],
                    volume: "/media/usb".to_string(),
                    detail: "AUTORUN.INF in the volume root".to_string(),
                    finding: UsbFinding::AutorunInf {
                        name: "AUTORUN.INF".to_string()
                    },
                },
                VolumeFindingRecord {
                    kind: "volume_finding",
                    id: "USB-HIDDEN-FOLDER-DECOY",
                    verdict: Verdict::Suspicious,
                    attack: vec!["T1091"],
                    volume: "/media/usb".to_string(),
                    detail: "Photos.lnk poses as the hidden folder Photos".to_string(),
                    finding: UsbFinding::HiddenFolderDecoy {
                        folder: "Photos".to_string(),
                        decoy: "Photos.lnk".to_string()
                    },
                },
            ]
        );
        assert!(volume_finding_records(Path::new("/media/usb"), &[]).is_empty());
    }

    #[test]
    fn human_line_names_the_id_and_escapes_names() {
        let findings = [UsbFinding::AutorunInf {
            name: "autorun\u{202E}fni.inf".to_string(),
        }];
        let records = volume_finding_records(Path::new("/media/usb"), &findings);
        assert_eq!(
            records[0].human_line(),
            "SUSPICIOUS /media/usb [USB-AUTORUN-INF] autorun\\u{202E}fni.inf in the volume root"
        );
    }

    #[test]
    fn record_json_shape() {
        let findings = usb_root_findings(&infected_root());
        let records = volume_finding_records(Path::new("/media/usb"), &findings);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&records[1]).unwrap()).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "type": "volume_finding",
                "id": "USB-HIDDEN-FOLDER-DECOY",
                "verdict": "suspicious",
                "attack": ["T1091"],
                "volume": "/media/usb",
                "detail": "Photos.lnk poses as the hidden folder Photos",
                "finding": {
                    "kind": "hidden_folder_decoy",
                    "folder": "Photos",
                    "decoy": "Photos.lnk"
                }
            })
        );
    }

    #[test]
    fn inspector_lists_arrived_volumes_only() {
        let listed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();
        let inspector = {
            let listed = std::sync::Arc::clone(&listed);
            VolumeInspector::new(
                move |root| {
                    listed.lock().unwrap().push(root.to_path_buf());
                    match root.to_str() {
                        Some("/media/infected") => Ok(infected_root()),
                        Some("/media/clean") => Ok(vec![entry("notes.txt", false, false)]),
                        _ => Err(io::Error::new(io::ErrorKind::NotFound, "device is gone")),
                    }
                },
                tx,
            )
        };
        // Not arrivals, or an arrival without a mount point: nothing is listed.
        inspector.observe(&event("/media/infected", ChangeReason::Created));
        inspector.observe(&event("/media/infected", ChangeReason::Overflow));
        inspector.observe(&event("", ChangeReason::VolumeArrived));
        assert!(listed.lock().unwrap().is_empty());
        assert!(rx.try_recv().is_err());

        inspector.observe(&event("/media/clean", ChangeReason::VolumeArrived));
        inspector.observe(&event("/media/infected", ChangeReason::VolumeArrived));
        inspector.observe(&event("/media/pulled", ChangeReason::VolumeArrived));
        assert_eq!(
            *listed.lock().unwrap(),
            ["/media/clean", "/media/infected", "/media/pulled"].map(PathBuf::from)
        );
        drop(inspector);

        let mut counts = VolumeCounts::default();
        let records: Vec<VolumeFindingRecord> =
            rx.iter().filter_map(|note| counts.add(note)).collect();
        assert_eq!(
            counts,
            VolumeCounts {
                inspected: 2,
                findings: 2,
                list_errors: 1,
            }
        );
        assert_eq!(
            records.iter().map(|r| r.id).collect::<Vec<_>>(),
            ["USB-AUTORUN-INF", "USB-HIDDEN-FOLDER-DECOY"]
        );
        assert!(records.iter().all(|r| r.volume == "/media/infected"));
    }

    #[test]
    fn a_closed_consumer_does_not_stop_the_inspector() {
        let (tx, rx) = mpsc::channel();
        drop(rx);
        let inspector = VolumeInspector::new(|_| Ok(infected_root()), tx);
        inspector.observe(&event("/media/infected", ChangeReason::VolumeArrived));
    }
}
