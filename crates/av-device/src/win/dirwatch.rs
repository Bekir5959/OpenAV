// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `ReadDirectoryChangesW` sensor for volumes without a USN journal (FAT/exFAT USB sticks,
//! network shares) and for unprivileged use.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use av_core::{ChangeEvent, ChangeReason, Sensor, VolumeKind};
use windows_sys::Win32::Foundation::ERROR_NOTIFY_ENUM_DIR;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
};

use crate::notify::{is_safe_relative, map_action, parse_notify_buffer};
use crate::sink::{EventSink, SensorError};
use crate::win::io::{
    Completion, OverlappedIo, SHARE_ALL, copy_bytes_u32, is_os_error, sleep_unless_stopped,
};

/// Largest notification buffer: `ReadDirectoryChangesW` fails with `ERROR_INVALID_PARAMETER`
/// above 64 KiB on network shares.
const MAX_BUFFER_BYTES: usize = 64 * 1024;

/// Configuration of [`run_dir_watch`].
#[derive(Debug, Clone)]
pub struct DirWatchConfig {
    /// Directory to watch (a volume root to watch a whole stick or share).
    pub dir: PathBuf,
    /// Watch the whole subtree.
    pub recursive: bool,
    /// Volume properties copied into every event (see `classify_volume_root`).
    pub volume_kind: VolumeKind,
    /// How often the stop flag is checked while waiting for changes.
    pub poll: Duration,
    /// Notification buffer size in bytes (clamped to 4 KiB ..= 64 KiB).
    pub buffer_bytes: usize,
}

impl DirWatchConfig {
    /// Defaults: recursive, 250 ms stop poll, 64 KiB buffer.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            recursive: true,
            volume_kind: VolumeKind::default(),
            poll: Duration::from_millis(250),
            buffer_bytes: MAX_BUFFER_BYTES,
        }
    }
}

/// Counters of one watcher run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirWatchStats {
    /// Notification entries read.
    pub records: u64,
    /// Events delivered to the sink (including `Overflow`).
    pub emitted: u64,
    /// `Overflow` events: kernel buffer overflow, malformed buffer, unsafe name.
    pub overflows: u64,
    /// Directories that appeared (created, or moved/renamed in): reported as `Overflow` for
    /// that directory so its existing content is rescanned (a moved-in directory produces no
    /// events for the files inside it).
    pub directory_rescans: u64,
}

/// Runs the directory watcher on the calling thread until `stop` is raised or the sink reports
/// that the consumer is gone. Works unprivileged on any directory the caller may list.
///
/// Emits `Created` / `Modified` / `Renamed` events with `path = dir joined with the reported
/// relative name` and `file = None` (the pipeline opens the path with `av_fs` no-follow
/// primitives and takes the file id from the handle). There is no close notification on this
/// path; the pipeline debounces `Modified`. Lost notifications — a zero-length completion,
/// `ERROR_NOTIFY_ENUM_DIR`, a malformed buffer or a name that is not a plain relative path — are
/// reported as `ChangeReason::Overflow` with `path = dir`: rescan the directory. A directory that
/// appears below `dir` (created, or moved/renamed in) is reported as `Overflow` with the path of
/// that directory, because the files it brings along produce no events of their own.
///
/// Every event path is **verbatim** (`\\?\…`): `dir` is resolved once
/// (`av_fs::verbatim_path`) and the reported names are joined to that, so a name that only a
/// verbatim path can express (`evil.exe.`, `name ` — THREAT_MODEL T-68) names exactly the file
/// that changed, not its dot-less neighbour. Use `av_fs::display_path` to show such a path.
///
/// # Errors
/// [`SensorError::Io`] when the directory cannot be opened or watched (for example the stick was
/// pulled out: the handle becomes invalid and the watcher ends with the OS error).
pub fn run_dir_watch(
    cfg: &DirWatchConfig,
    sink: &mut dyn EventSink,
    stop: &AtomicBool,
) -> Result<DirWatchStats, SensorError> {
    // The configured directory is a path as typed (Win32 semantics, resolved once here); the
    // names the kernel reports are exact and must never be normalised again (T-68).
    let base = av_fs::verbatim_path(&cfg.dir);
    let dir = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
        .open(&base)?;
    let mut io = OverlappedIo::new()?;
    let words = cfg.buffer_bytes.clamp(4096, MAX_BUFFER_BYTES) / 4; // u32 words
    let mut buffer = vec![0u32; words];
    let mut bytes = Vec::new();
    let mut stats = DirWatchStats::default();
    let filter = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_DIR_NAME
        | FILE_NOTIFY_CHANGE_SIZE
        | FILE_NOTIFY_CHANGE_LAST_WRITE
        | FILE_NOTIFY_CHANGE_CREATION;

    let event = |path: PathBuf, reason: ChangeReason| ChangeEvent {
        path,
        file: None,
        reason,
        sensor: Sensor::DirectoryWatch,
        volume: cfg.volume_kind,
    };

    let mut lost_in_a_row = false;
    let mut armed = false;
    while !stop.load(Ordering::Relaxed) {
        let read = io.read_dir_changes(
            &dir,
            &mut buffer,
            cfg.recursive,
            filter,
            stop,
            cfg.poll,
            &mut || {
                if !armed {
                    armed = true;
                    sink.armed();
                }
            },
        );
        // Changes that happen between two calls are queued by the kernel on the open handle.
        let mut lost = false;
        match read {
            Ok(Completion::Stopped) => break,
            // Zero bytes: the kernel-side buffer overflowed and everything in it was dropped.
            Ok(Completion::Done(0)) => lost = true,
            Ok(Completion::Done(n)) => copy_bytes_u32(&buffer, n, &mut bytes),
            Err(e) if is_os_error(&e, ERROR_NOTIFY_ENUM_DIR) => lost = true,
            Err(e) => return Err(SensorError::Io(e)),
        }
        if !lost {
            for item in parse_notify_buffer(&bytes) {
                let Ok(record) = item else {
                    lost = true;
                    break;
                };
                stats.records = stats.records.saturating_add(1);
                let Some(reason) = map_action(record.action) else {
                    continue;
                };
                if !is_safe_relative(&record.name) {
                    // Not something a sane file system reports (a hostile share?): do not build
                    // a path from it, rescan instead.
                    lost = true;
                    continue;
                }
                let path = base.join(OsString::from_wide(&record.name));
                // Directories are not scan targets; changes inside them are reported on the
                // files themselves — except for a directory that *appears* (created, or moved or
                // renamed in with its content): no event is reported for the files it already
                // contains, so ask for a recursive rescan of it (`Overflow` on that path).
                // A failed lookup (already gone, access denied) is not a reason to hide the
                // event. Directory links are reparse points, never `is_dir()` here.
                let reason = if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                    if !matches!(reason, ChangeReason::Created | ChangeReason::Renamed) {
                        continue;
                    }
                    stats.directory_rescans = stats.directory_rescans.saturating_add(1);
                    ChangeReason::Overflow
                } else {
                    reason
                };
                if !sink.emit(event(path, reason)) {
                    return Ok(stats);
                }
                stats.emitted = stats.emitted.saturating_add(1);
            }
        }
        if lost {
            stats.overflows = stats.overflows.saturating_add(1);
            if !sink.emit(event(base.clone(), ChangeReason::Overflow)) {
                return Ok(stats);
            }
            stats.emitted = stats.emitted.saturating_add(1);
            // A second loss in a row (a write flood, or a redirector that keeps completing
            // with nothing): the rescan is already requested, so pause instead of turning the
            // losses into an event flood of our own (`docs/PHASE3_PLAN.md` §2, rate limiting).
            if lost_in_a_row && sleep_unless_stopped(stop, cfg.poll) {
                break;
            }
        }
        lost_in_a_row = lost;
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn reports_new_files_and_stops() {
        let dir = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (stop2, cfg) = (Arc::clone(&stop), DirWatchConfig::new(dir.path()));
        let sensor = std::thread::spawn(move || {
            let mut tx = tx;
            run_dir_watch(&cfg, &mut tx, &stop2)
        });
        std::thread::sleep(Duration::from_millis(300));
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        // Event paths are the verbatim form of the watched directory joined with the reported
        // name (T-68).
        let base = av_fs::verbatim_path(dir.path());
        assert!(base.as_os_str().to_string_lossy().starts_with(r"\\?\"));
        let path = base.join("sub").join("new.bin");
        std::fs::write(&path, b"hello").unwrap();

        // The new directory is reported as `Overflow` for itself (rescan its content, review
        // finding H-1); the file inside it gets its own event.
        let (mut seen_file, mut seen_dir_rescan) = (false, false);
        while let Ok(event) = rx.recv_timeout(Duration::from_secs(5)) {
            assert_eq!(event.sensor, Sensor::DirectoryWatch);
            if event.path == base.join("sub") {
                assert_eq!(
                    event.reason,
                    ChangeReason::Overflow,
                    "a directory is never a scan target"
                );
                seen_dir_rescan = true;
            }
            if event.path == path {
                seen_file = true;
            }
            if seen_file && seen_dir_rescan {
                break;
            }
        }
        assert!(seen_file, "no event for the new file");
        assert!(seen_dir_rescan, "no rescan request for the new directory");
        stop.store(true, Ordering::Relaxed);
        let stats = sensor.join().unwrap().unwrap();
        assert!(stats.emitted >= 2 && stats.overflows == 0 && stats.directory_rescans >= 1);
    }

    /// T-68: names that only a verbatim path can express are reported with a path that opens
    /// exactly that file — also inside a directory with such a name — and never its dot-less
    /// neighbour.
    #[test]
    fn names_ending_in_a_dot_or_space_are_reported_with_a_path_that_opens_them() {
        let dir = tempfile::tempdir().unwrap();
        let base = av_fs::verbatim_path(dir.path());
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        // The watcher is configured with the ordinary spelling of the directory.
        let (stop2, cfg) = (Arc::clone(&stop), DirWatchConfig::new(dir.path()));
        let sensor = std::thread::spawn(move || {
            let mut tx = tx;
            run_dir_watch(&cfg, &mut tx, &stop2)
        });
        std::thread::sleep(Duration::from_millis(300));
        std::fs::create_dir(base.join("dir. ")).unwrap();
        let expected = [
            (base.join("evil.exe"), "plain"),
            (base.join("evil.exe."), "dot"),
            (base.join("name "), "space"),
            (base.join("dir. ").join("inner.exe."), "inner"),
        ];
        for (path, content) in &expected {
            std::fs::write(path, content).unwrap();
        }

        let mut reported = std::collections::BTreeSet::new();
        while let Ok(event) = rx.recv_timeout(Duration::from_secs(5)) {
            reported.insert(event.path.into_os_string());
            if expected
                .iter()
                .all(|(path, _)| reported.contains(path.as_os_str()))
            {
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        sensor.join().unwrap().unwrap();
        for (path, content) in &expected {
            // Exact spelling (an `OsString` comparison, not a component-wise one).
            assert!(reported.contains(path.as_os_str()), "no event for {path:?}");
            let event_path = PathBuf::from(reported.get(path.as_os_str()).unwrap());
            assert_eq!(
                std::fs::read_to_string(&event_path).unwrap(),
                *content,
                "{event_path:?} does not open the file that changed"
            );
        }
        // The ordinary spelling would have reached the neighbour (or nothing).
        assert_eq!(
            std::fs::read_to_string(dir.path().join("evil.exe.")).unwrap(),
            "plain"
        );
    }

    #[test]
    fn missing_directory_is_an_error() {
        let stop = AtomicBool::new(false);
        let (mut tx, _rx) = mpsc::channel();
        let cfg = DirWatchConfig::new(r"C:\this\directory\does\not\exist");
        assert!(matches!(
            run_dir_watch(&cfg, &mut tx, &stop),
            Err(SensorError::Io(_))
        ));
    }

    #[test]
    fn stops_when_the_consumer_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        drop(rx);
        let cfg = DirWatchConfig::new(dir.path());
        let stop2 = Arc::clone(&stop);
        let sensor = std::thread::spawn(move || {
            let mut tx = tx;
            run_dir_watch(&cfg, &mut tx, &stop2)
        });
        std::thread::sleep(Duration::from_millis(300));
        std::fs::write(dir.path().join("x.bin"), b"x").unwrap();
        // The first event cannot be delivered, so the watcher returns on its own.
        assert!(sensor.join().unwrap().is_ok());
    }
}
