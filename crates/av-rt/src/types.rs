// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Job, outcome and priority types shared by the pipeline and its embedder.

use std::path::{Path, PathBuf};

use av_core::{ChangeReason, FileRef, Reputation, ScanStatus, Verdict, VolumeKind};
use serde::{Deserialize, Serialize};

/// Identity used for debouncing, queue deduplication and the verdict cache: the sensor-provided
/// [`FileRef`] when there is one, otherwise the lexically normalized path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileKey {
    /// Stable file identity from the sensor.
    Ref(FileRef),
    /// Lexically normalized path (see [`normalize_path`]).
    Path(PathBuf),
}

impl FileKey {
    /// Builds the key for a file: `file` wins over `path`.
    #[must_use]
    pub fn new(file: Option<FileRef>, path: &Path) -> Self {
        match file {
            Some(r) => Self::Ref(r),
            None => Self::Path(normalize_path(path)),
        }
    }
}

/// Lexical normalization: drops `.` components and redundant separators. The file system is
/// deliberately **not** consulted (no symlink resolution): the path is only a hint and a
/// debounce key, never the basis of a destructive action.
///
/// On Windows an absolute path is additionally converted to its verbatim `\\?\` form
/// (`av_fs::verbatim_exact`), **without** Win32 normalisation: every component is taken as the
/// exact on-disk name, so a file called `evil.exe.` or `name ` (reachable only through a
/// verbatim path) is the file that is stat'ed, walked and handed to the scan target, and the
/// verbatim and the ordinary spelling of one file share a key (THREAT_MODEL T-68). Every event
/// path and walk root passes through here, so all job paths below an absolute root are
/// verbatim; show them with `av_fs::display_path`. Relative paths and paths with `..` are left
/// as they are. Sensors must therefore report names exactly as the file system does and must
/// not pass them through `GetFullPathNameW` (`std::path::absolute`).
#[must_use]
pub fn normalize_path(path: &Path) -> PathBuf {
    let lexical: PathBuf = path.components().collect();
    av_fs::verbatim_exact(&lexical)
}

/// Provenance of a file as reported by an [`OriginProbe`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Origin {
    /// The file carries a Mark-of-the-Web (or an equivalent "came from outside" taint).
    pub mark_of_the_web: bool,
}

/// Pluggable provenance lookup (the Windows `Zone.Identifier` reader lives in `av-device`).
///
/// Called on the pipeline's own threads, once per job, outside any pipeline lock. It must be
/// cheap, must not block for long and must not modify anything.
pub trait OriginProbe: Send + Sync {
    /// Returns what is known about where `path` came from.
    fn origin(&self, path: &Path, file: Option<FileRef>) -> Origin;
}

/// An [`OriginProbe`] that knows nothing (the default).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoOriginProbe;

impl OriginProbe for NoOriginProbe {
    fn origin(&self, _path: &Path, _file: Option<FileRef>) -> Origin {
        Origin::default()
    }
}

/// Scan priority; higher values are scanned first.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Priority(pub u8);

/// Coarse file class derived from the extension only (a scheduling hint, not a verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtClass {
    Executable,
    Script,
    Container,
    Other,
}

const EXECUTABLE_EXT: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "msi", "msix", "appx", "ocx", "drv", "efi", "pif",
    "elf", "so", "jar", "apk",
];
const SCRIPT_EXT: &[&str] = &[
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "sh", "py",
    "pl", "rb", "php", "scf", "inf", "reg", "url",
];
const CONTAINER_EXT: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "img", "vhd", "vhdx", "doc",
    "docm", "xls", "xlsm", "ppt", "pptm", "rtf", "pdf", "one",
];

pub(crate) fn ext_class(path: &Path) -> ExtClass {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return ExtClass::Other;
    };
    let ext = ext.to_ascii_lowercase();
    let ext = ext.as_str();
    if EXECUTABLE_EXT.contains(&ext) {
        ExtClass::Executable
    } else if SCRIPT_EXT.contains(&ext) {
        ExtClass::Script
    } else if CONTAINER_EXT.contains(&ext) {
        ExtClass::Container
    } else {
        ExtClass::Other
    }
}

impl Priority {
    /// Bonus for removable media and mounted virtual disks.
    pub const VOLUME_BONUS: u8 = 40;
    /// Bonus for a Mark-of-the-Web / tainted origin.
    pub const MOTW_BONUS: u8 = 30;
    /// Bonus for executable extensions.
    pub const EXECUTABLE_BONUS: u8 = 30;
    /// Bonus for script and shortcut extensions.
    pub const SCRIPT_BONUS: u8 = 25;
    /// Bonus for archives, disk images and macro-capable documents.
    pub const CONTAINER_BONUS: u8 = 15;
    /// Bonus for jobs caused by a live change event (over bulk walks and rescans).
    pub const FRESH_BONUS: u8 = 20;

    /// Computes the priority of a job. `fresh` is true for jobs caused by a change event and
    /// false for walk/rescan jobs.
    #[must_use]
    pub fn compute(path: &Path, volume: VolumeKind, origin: Origin, fresh: bool) -> Self {
        let mut p = 0u8;
        if volume.removable || volume.virtual_disk {
            p = p.saturating_add(Self::VOLUME_BONUS);
        }
        if origin.mark_of_the_web {
            p = p.saturating_add(Self::MOTW_BONUS);
        }
        p = p.saturating_add(match ext_class(path) {
            ExtClass::Executable => Self::EXECUTABLE_BONUS,
            ExtClass::Script => Self::SCRIPT_BONUS,
            ExtClass::Container => Self::CONTAINER_BONUS,
            ExtClass::Other => 0,
        });
        if fresh {
            p = p.saturating_add(Self::FRESH_BONUS);
        }
        Self(p)
    }
}

/// Why a job exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobReason {
    /// A sensor reported a change (the last coalesced reason). Never answered from the cache.
    Change(ChangeReason),
    /// Found by a directory rescan after lost events or a full queue.
    Rescan,
    /// Found by the walk of a newly arrived volume.
    VolumeWalk,
    /// Found by a walk requested by the embedder (`Pipeline::request_walk`).
    Requested,
}

impl JobReason {
    /// Whether the job was caused by a live change event.
    #[must_use]
    pub fn is_change(self) -> bool {
        matches!(self, Self::Change(_))
    }
}

/// One file to scan, handed to [`ScanTarget::scan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanJob {
    /// Best-known path — a hint. Open it with `av_fs::open_file_no_follow` and never trust it
    /// for destructive actions.
    pub path: PathBuf,
    /// File identity, if the sensor provided one.
    pub file: Option<FileRef>,
    /// Why the job exists.
    pub reason: JobReason,
    /// Volume properties, if known.
    pub volume: VolumeKind,
    /// Scheduling priority the job was queued with.
    pub priority: Priority,
    /// Provenance reported by the [`OriginProbe`].
    pub origin: Origin,
}

impl ScanJob {
    pub(crate) fn key(&self) -> FileKey {
        FileKey::new(self.file, &self.path)
    }
}

/// Result of scanning one job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobOutcome {
    /// Combined verdict.
    pub verdict: Verdict,
    /// Scan completeness. Only `Complete` outcomes are cached.
    pub status: ScanStatus,
    /// Free-form, embedder-defined summary (signal ids, report reference, ...).
    pub detail: Option<String>,
    /// Whether the file is known (H-2, D-64), if the embedder determined it. Stored in the
    /// verdict cache with the rest of the outcome and passed back to the embedder; it does not
    /// affect scheduling yet (it is known only after a scan). Later uses: selecting `Unknown`
    /// executables for emulation/ML, rescan order after rule or list updates, shorter cache
    /// lifetimes for `Unknown`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation: Option<Reputation>,
}

/// The scan engine as seen by the pipeline. Implemented by the embedder (`av-cli`).
///
/// `scan` is called concurrently from up to `PipelineConfig::workers` threads. The pipeline
/// itself never opens, modifies, moves or deletes the file; any action is the implementation's
/// decision. A panic inside `scan` is caught, counted and reported; it does not kill the worker.
pub trait ScanTarget: Send + Sync {
    /// Scans one file.
    fn scan(&self, job: &ScanJob) -> JobOutcome;

    /// Identity of everything besides the file that an outcome depends on: rule pack, hash
    /// databases (malicious and clean), signer list, fuzzy family list, icon reference set,
    /// policy (D-86; `av_scan::engine::Engine::definitions_fingerprint` for the engine). It is
    /// part of the verdict cache's comparison: an entry stored under one value is never served
    /// under another, so an outcome made before a list or rule update — possibly with stages
    /// skipped by the allow-only early exit (H-1) that the new lists would run — is rescanned
    /// after it; an outcome whose scan ran across an update is not cached at all. Called from
    /// the worker threads before every cache lookup and after every scan, so it must be cheap
    /// (a stored value). A panic here is caught and the job is handled without the cache.
    ///
    /// The default (all zero) suits a target whose definitions never change.
    fn definitions(&self) -> [u8; 32] {
        [0; 32]
    }
}

/// A finished job as delivered to [`Observer::on_result`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    /// The job.
    pub job: ScanJob,
    /// Its outcome.
    pub outcome: JobOutcome,
    /// True when the outcome came from the verdict cache (no scan was performed).
    pub cached: bool,
}

/// Why a rescan was scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RescanCause {
    /// A sensor reported lost events (`ChangeReason::Overflow`).
    SensorOverflow,
    /// The job queue was full and a job had to be dropped.
    QueueFull,
    /// A volume arrived.
    VolumeArrived,
    /// The embedder asked for it.
    Requested,
}

/// Operational notices: everything the pipeline could not do the normal way. None of these is
/// ever silent; each also has a counter in [`Metrics`](crate::Metrics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Notice {
    /// A directory (or volume) walk was scheduled.
    RescanScheduled {
        /// Root of the walk.
        path: PathBuf,
        /// Whether sub-directories are included.
        recursive: bool,
        /// Why.
        cause: RescanCause,
    },
    /// The rescan table was full: all configured roots will be rescanned instead.
    FullRescanScheduled {
        /// Why the original rescan was needed.
        cause: RescanCause,
    },
    /// A rescan could not be scheduled at all (table full and no roots configured). The path
    /// is unscanned.
    RescanLost {
        /// The directory that should have been rescanned.
        path: PathBuf,
        /// Why the rescan was needed.
        cause: RescanCause,
    },
    /// A walk stopped early (entry or depth limit).
    WalkTruncated {
        /// Root of the walk.
        root: PathBuf,
        /// Which limit was hit.
        reason: String,
    },
    /// A sensor returned an error or panicked; its events have stopped.
    SensorFailed {
        /// Error text.
        message: String,
    },
    /// `ScanTarget::scan` panicked for this file; it is unscanned.
    ScanPanicked {
        /// The job's path.
        path: PathBuf,
    },
}

/// Receives results and notices. All methods are called outside pipeline locks, from pipeline
/// threads (and from the sensor thread for notices caused by an event).
pub trait Observer: Send + Sync {
    /// A job finished (scanned or answered from the cache).
    fn on_result(&self, _result: &ScanResult) {}
    /// Something needs the operator's attention.
    fn on_notice(&self, _notice: &Notice) {}
}

/// An [`Observer`] that ignores everything (the default).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoObserver;

impl Observer for NoObserver {}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(removable: bool) -> VolumeKind {
        VolumeKind {
            removable,
            ..VolumeKind::default()
        }
    }

    #[test]
    fn priority_ordering() {
        let p = |path: &str, removable, motw, fresh| {
            Priority::compute(
                Path::new(path),
                vol(removable),
                Origin {
                    mark_of_the_web: motw,
                },
                fresh,
            )
        };
        assert!(p("a.exe", false, false, true) > p("a.txt", false, false, true));
        assert!(p("a.PS1", false, false, true) > p("a.zip", false, false, true));
        assert!(p("a.zip", false, false, true) > p("a.txt", false, false, true));
        assert!(p("a.txt", true, false, true) > p("a.exe", false, false, true));
        assert!(p("a.txt", false, true, true) > p("a.txt", false, false, true));
        assert!(p("a.exe", false, false, true) > p("a.exe", false, false, false));
        assert_eq!(p("noext", false, false, false), Priority(0));
    }

    #[test]
    fn key_prefers_file_ref_and_normalizes() {
        let r = FileRef {
            volume: 1,
            index: 2,
        };
        assert_eq!(FileKey::new(Some(r), Path::new("x")), FileKey::Ref(r));
        assert_eq!(
            FileKey::new(None, Path::new("/a/./b//c")),
            FileKey::Path(PathBuf::from("/a/b/c"))
        );
    }

    /// T-68: absolute Windows paths become verbatim without losing trailing dots or spaces.
    #[cfg(windows)]
    #[test]
    fn windows_paths_become_verbatim_and_keep_their_exact_names() {
        for (input, expected) in [
            (r"C:\w\evil.exe.", r"\\?\C:\w\evil.exe."),
            (r"C:\w\.\name ", r"\\?\C:\w\name "),
            (r"C:/w/dir. /a.txt", r"\\?\C:\w\dir. \a.txt"),
            (r"E:\", r"\\?\E:\"),
            (r"\\srv\share\x.", r"\\?\UNC\srv\share\x."),
            (r"\\?\C:\w\evil.exe.", r"\\?\C:\w\evil.exe."),
            // Not absolute, or not expressible without resolving `..`: unchanged.
            (r"w\evil.exe.", r"w\evil.exe."),
            (r"C:\w\..\x", r"C:\w\..\x"),
            ("", ""),
        ] {
            assert_eq!(
                normalize_path(Path::new(input)).as_os_str(),
                std::ffi::OsStr::new(expected),
                "{input}"
            );
        }
        // Both spellings of one file are one key; a trailing dot is another file.
        assert_eq!(
            FileKey::new(None, Path::new(r"C:\w\a.exe")),
            FileKey::new(None, Path::new(r"\\?\C:\w\a.exe"))
        );
        assert_ne!(
            FileKey::new(None, Path::new(r"C:\w\a.exe.")),
            FileKey::new(None, Path::new(r"C:\w\a.exe"))
        );
    }

    #[test]
    fn job_serializes() {
        let job = ScanJob {
            path: PathBuf::from("/x/a.exe"),
            file: None,
            reason: JobReason::Change(ChangeReason::Closed),
            volume: VolumeKind::default(),
            priority: Priority(50),
            origin: Origin::default(),
        };
        let json = serde_json::to_string(&job).unwrap();
        assert!(json.contains("\"change\":\"closed\"") && json.contains("\"priority\":50"));
        assert_eq!(serde_json::from_str::<ScanJob>(&json).unwrap(), job);
    }
}
