// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! USN change journal sensor (NTFS/ReFS; needs an elevated administrator or SYSTEM).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use av_core::{ChangeEvent, ChangeReason, FileRef, Sensor, VolumeKind};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_JOURNAL_DELETE_IN_PROGRESS, ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE,
    ERROR_NOT_SUPPORTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    ExtendedFileIdType, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_READ_ATTRIBUTES,
    FileIdType, OpenFileById,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V1,
};

use crate::sink::{EventSink, SensorError};
use crate::usn::{
    INTERESTING_REASONS, JournalData, UsnCursor, UsnItem, UsnRecord, map_reason,
    parse_journal_data, parse_read_output,
};
use crate::volume::volume_device_path;
use crate::win::io::{
    Completion, OverlappedIo, SHARE_ALL, copy_bytes_u64, is_os_error, sleep_unless_stopped,
};

/// A mounted volume, held open through its root directory, for opening files **by id**.
///
/// The pipeline uses this to scan the object a `ChangeEvent::file` names, whatever its path is
/// by now (`docs/PHASE3_PLAN.md` §2: no path re-resolution). The handle is opened with all
/// sharing modes and never blocks other programs.
#[derive(Debug)]
pub struct Volume {
    root_path: PathBuf,
    root: File,
    serial: u64,
}

impl Volume {
    /// Opens the root directory of a volume (`C:\`, `\\?\Volume{guid}\`). Needs no privileges
    /// beyond traversing the root.
    ///
    /// # Errors
    /// The OS error of the open or of the volume-serial query.
    pub fn open(root: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(root)?;
        let serial = av_fs::file_id(&handle)?.volume;
        Ok(Self {
            root_path: root.to_path_buf(),
            root: handle,
            serial,
        })
    }

    /// The root path this volume was opened with.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root_path
    }

    /// Volume serial number, the `volume` part of [`FileRef`] (same value as `av_fs::FileId`).
    #[must_use]
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// The [`FileRef`] of a file reference number on this volume.
    #[must_use]
    pub fn file_ref(&self, index: u128) -> FileRef {
        FileRef {
            volume: self.serial,
            index,
        }
    }

    /// Opens a file by its file reference number (`OpenFileById`), never by name.
    ///
    /// With `read` the handle has `FILE_GENERIC_READ`, otherwise only `FILE_READ_ATTRIBUTES`
    /// (enough for `av_fs::final_path`). A reparse point is opened itself, not its target. File
    /// ids are reused after deletion: callers that act on the content must tie the action to
    /// this handle (hash what was read from it), not to the id.
    ///
    /// # Errors
    /// The OS error; a stale id fails with `ERROR_INVALID_PARAMETER` or "not found".
    pub fn open_by_id(&self, index: u128, read: bool) -> io::Result<File> {
        let mut descriptor = FILE_ID_DESCRIPTOR {
            dwSize: u32::try_from(size_of::<FILE_ID_DESCRIPTOR>()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        if let Ok(short) = u64::try_from(index) {
            // Classic 64-bit NTFS file reference number.
            descriptor.Type = FileIdType;
            descriptor.Anonymous.FileId = i64::from_ne_bytes(short.to_ne_bytes());
        } else {
            descriptor.Type = ExtendedFileIdType;
            descriptor.Anonymous.ExtendedFileId = FILE_ID_128 {
                Identifier: index.to_le_bytes(),
            };
        }
        let access = if read {
            FILE_GENERIC_READ
        } else {
            FILE_READ_ATTRIBUTES
        };
        // SAFETY: `self.root` is a live handle on the volume (the "volume hint"); `descriptor`
        // is a fully initialised FILE_ID_DESCRIPTOR with its size set and outlives the call;
        // the security attributes pointer may be null.
        let handle = unsafe {
            OpenFileById(
                self.root.as_raw_handle(),
                &raw const descriptor,
                access,
                SHARE_ALL,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is a valid file handle we exclusively own (just returned by
        // OpenFileById and checked); `File` closes it exactly once.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Current path of the file with this reference number (`\\?\` form), resolved through a
    /// handle (`av_fs::final_path`).
    ///
    /// # Errors
    /// The OS error of the open or of the path query.
    pub fn resolve(&self, index: u128) -> io::Result<PathBuf> {
        av_fs::final_path(&self.open_by_id(index, false)?)
    }
}

/// Configuration of [`run_usn_sensor`].
#[derive(Debug, Clone)]
pub struct UsnConfig {
    /// Volume root: `C:\` or `\\?\Volume{guid}\`.
    pub root: PathBuf,
    /// Where to continue from (the cursor a previous run returned). `None` starts at the current
    /// end of the journal. A cursor that no longer matches the journal (different journal id,
    /// or its position was already overwritten) produces an `Overflow` event first.
    pub resume: Option<UsnCursor>,
    /// Volume properties copied into every event (see `classify_volume_root`).
    pub volume_kind: VolumeKind,
    /// Ask the journal only for records with `USN_REASON_CLOSE` (one summary record per
    /// open/close cycle instead of one per change). Fewer events and path lookups, but a file
    /// that a writer keeps open is not reported until it is closed.
    pub close_only: bool,
    /// How often the stop flag is checked while waiting for new records.
    pub poll: Duration,
    /// Size of the read buffer in bytes (clamped to 4 KiB ..= 1 MiB).
    pub buffer_bytes: usize,
}

impl UsnConfig {
    /// Defaults: start at the end of the journal, all record kinds, 250 ms stop poll, 64 KiB
    /// buffer.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            resume: None,
            volume_kind: VolumeKind::default(),
            close_only: false,
            poll: Duration::from_millis(250),
            buffer_bytes: 64 * 1024,
        }
    }
}

/// Counters of one sensor run. Nothing is dropped without being counted here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsnStats {
    /// V2/V3 records read.
    pub records: u64,
    /// Records of other versions that were stepped over.
    pub skipped_versions: u64,
    /// Events delivered to the sink (including delivered `Overflow` events).
    pub emitted: u64,
    /// Records whose file no longer existed when its path was resolved.
    pub vanished: u64,
    /// Records whose path could not be resolved for another reason (the event was still
    /// emitted, with the volume root as path).
    pub unresolved: u64,
    /// `Overflow` events: journal wrap, journal replaced, malformed buffer.
    pub overflows: u64,
}

/// Result of a sensor run that ended normally (stop flag or consumer gone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsnSummary {
    /// Pass this as [`UsnConfig::resume`] to continue without a gap.
    pub cursor: UsnCursor,
    /// Counters.
    pub stats: UsnStats,
}

/// The open journal: volume device handle (overlapped) plus the by-id resolver.
struct Reader {
    device: File,
    volume: Volume,
    io: OverlappedIo,
    words: Vec<u64>,
    bytes: Vec<u8>,
    poll: Duration,
    close_only: bool,
}

impl Reader {
    fn open(cfg: &UsnConfig) -> Result<Self, SensorError> {
        let device_path = cfg
            .root
            .to_str()
            .and_then(volume_device_path)
            .ok_or_else(|| {
                SensorError::InvalidConfig(format!(
                    "{} is not a volume root (expected `C:\\` or `\\\\?\\Volume{{guid}}\\`)",
                    cfg.root.display()
                ))
            })?;
        let device = OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&device_path)
            .map_err(|e| {
                if is_os_error(&e, ERROR_ACCESS_DENIED) {
                    SensorError::AccessDenied(format!(
                        "opening the volume {device_path} to read its USN change journal"
                    ))
                } else {
                    SensorError::Io(e)
                }
            })?;
        let volume = Volume::open(&cfg.root)?;
        let words = cfg.buffer_bytes.clamp(4096, 1024 * 1024) / 8; // u64 words
        Ok(Self {
            device,
            volume,
            io: OverlappedIo::new()?,
            words: vec![0; words],
            bytes: Vec::new(),
            poll: cfg.poll,
            close_only: cfg.close_only,
        })
    }

    /// `FSCTL_QUERY_USN_JOURNAL`. Returns immediately, so it is not interruptible.
    fn query(&mut self) -> Result<JournalData, SensorError> {
        let never = AtomicBool::new(false);
        let mut out = [0u64; 16];
        let done = self
            .io
            .ioctl::<u8>(
                &self.device,
                FSCTL_QUERY_USN_JOURNAL,
                None,
                &mut out,
                &never,
                self.poll,
            )
            .map_err(|e| {
                let no_journal = [
                    ERROR_JOURNAL_NOT_ACTIVE,
                    ERROR_JOURNAL_DELETE_IN_PROGRESS,
                    ERROR_INVALID_FUNCTION,
                    ERROR_NOT_SUPPORTED,
                ];
                if no_journal.iter().any(|&code| is_os_error(&e, code)) {
                    SensorError::Unsupported(format!(
                        "{} has no active USN change journal ({e})",
                        self.volume.root().display()
                    ))
                } else if is_os_error(&e, ERROR_ACCESS_DENIED) {
                    SensorError::AccessDenied("querying the USN change journal".into())
                } else {
                    SensorError::Io(e)
                }
            })?;
        let Completion::Done(n) = done else {
            return Err(SensorError::Io(io::Error::other(
                "journal query was cancelled",
            )));
        };
        copy_bytes_u64(&out, n, &mut self.bytes);
        parse_journal_data(&self.bytes).ok_or_else(|| {
            SensorError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "short FSCTL_QUERY_USN_JOURNAL output",
            ))
        })
    }

    /// Blocking `FSCTL_READ_USN_JOURNAL` from `cursor`: returns once at least one byte was
    /// appended to the journal, or when `stop` is raised. On `Done`, `self.bytes` holds the
    /// output.
    fn read(&mut self, cursor: UsnCursor, stop: &AtomicBool) -> io::Result<Completion> {
        let request = READ_USN_JOURNAL_DATA_V1 {
            StartUsn: cursor.next_usn,
            ReasonMask: INTERESTING_REASONS,
            ReturnOnlyOnClose: u32::from(self.close_only),
            // No timeout: wait until data arrives; the wait is ended by CancelIoEx on stop.
            Timeout: 0,
            BytesToWaitFor: 1,
            UsnJournalID: cursor.journal_id,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        let done = self.io.ioctl(
            &self.device,
            FSCTL_READ_USN_JOURNAL,
            Some(&request),
            &mut self.words,
            stop,
            self.poll,
        )?;
        if let Completion::Done(n) = done {
            copy_bytes_u64(&self.words, n, &mut self.bytes);
        }
        Ok(done)
    }

    /// Builds the event for one record, resolving the path from the file reference number (the
    /// record's own name is never used). `None` for uninteresting records and vanished files.
    fn event_for(
        &self,
        record: &UsnRecord,
        cfg: &UsnConfig,
        stats: &mut UsnStats,
    ) -> Option<ChangeEvent> {
        if record.is_directory() {
            return None;
        }
        let reason = map_reason(record.reason)?;
        let path = match self.volume.resolve(record.file) {
            Ok(path) => path,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || is_os_error(&e, ERROR_INVALID_PARAMETER) =>
            {
                // Deleted (or its id recycled) before we got here: nothing left to scan.
                stats.vanished = stats.vanished.saturating_add(1);
                return None;
            }
            Err(_) => {
                // Still report it: the pipeline opens by id and records its own failure.
                stats.unresolved = stats.unresolved.saturating_add(1);
                cfg.root.clone()
            }
        };
        Some(ChangeEvent {
            path,
            file: Some(self.volume.file_ref(record.file)),
            reason,
            sensor: Sensor::UsnJournal,
            volume: cfg.volume_kind,
        })
    }
}

/// "Events were lost on this volume: rescan it."
fn overflow_event(cfg: &UsnConfig) -> ChangeEvent {
    ChangeEvent {
        path: cfg.root.clone(),
        file: None,
        reason: ChangeReason::Overflow,
        sensor: Sensor::UsnJournal,
        volume: cfg.volume_kind,
    }
}

/// Runs the USN journal sensor on the calling thread until `stop` is raised or the sink reports
/// that the consumer is gone.
///
/// Emits one [`ChangeEvent`] per interesting record of a regular file, with
/// `file = Some(FileRef { volume serial, file reference number })` and a path resolved through
/// `OpenFileById` + `av_fs::final_path`. Journal wrap (`ERROR_JOURNAL_ENTRY_DELETED`), a changed
/// `UsnJournalID` (journal deleted and recreated — the pipeline must also drop its verdict
/// cache, `docs/THREAT_MODEL.md` T-38) and malformed buffers are reported as
/// `ChangeReason::Overflow` with the volume root as path.
///
/// # Errors
/// * [`SensorError::AccessDenied`] — not elevated.
/// * [`SensorError::Unsupported`] — the volume has no USN journal (FAT/exFAT, network): use
///   `run_dir_watch`.
/// * [`SensorError::JournalGone`] — the journal was deleted while reading (after an `Overflow`
///   event).
/// * [`SensorError::InvalidConfig`], [`SensorError::Io`].
pub fn run_usn_sensor(
    cfg: &UsnConfig,
    sink: &mut dyn EventSink,
    stop: &AtomicBool,
) -> Result<UsnSummary, SensorError> {
    let mut reader = Reader::open(cfg)?;
    let journal = reader.query()?;
    let mut stats = UsnStats::default();
    let fresh = |j: JournalData| UsnCursor {
        journal_id: j.journal_id,
        next_usn: j.next_usn,
    };

    let mut cursor = match cfg.resume {
        None => fresh(journal),
        Some(c)
            if c.journal_id == journal.journal_id
                && (journal.first_usn..=journal.next_usn).contains(&c.next_usn) =>
        {
            c
        }
        Some(_) => {
            // The journal was replaced or wrapped while we were not running.
            stats.overflows = stats.overflows.saturating_add(1);
            if !sink.emit(overflow_event(cfg)) {
                return Ok(UsnSummary {
                    cursor: fresh(journal),
                    stats,
                });
            }
            stats.emitted = stats.emitted.saturating_add(1);
            fresh(journal)
        }
    };

    while !stop.load(Ordering::Relaxed) {
        match reader.read(cursor, stop) {
            Ok(Completion::Stopped) => break,
            Ok(Completion::Done(_)) => {}
            Err(e) => {
                let gone = is_os_error(&e, ERROR_JOURNAL_NOT_ACTIVE)
                    || is_os_error(&e, ERROR_JOURNAL_DELETE_IN_PROGRESS);
                let lost = is_os_error(&e, ERROR_JOURNAL_ENTRY_DELETED)
                    || is_os_error(&e, ERROR_INVALID_PARAMETER);
                if !gone && !lost {
                    return Err(SensorError::Io(e));
                }
                // Wrapped, or deleted (and maybe recreated): find out where the journal is now.
                let now = if gone { None } else { reader.query().ok() };
                if let Some(now) = now
                    && now.journal_id == cursor.journal_id
                    && (now.first_usn..=now.next_usn).contains(&cursor.next_usn)
                {
                    // The journal is exactly where we thought: the error has another cause.
                    return Err(SensorError::Io(e));
                }
                stats.overflows = stats.overflows.saturating_add(1);
                let delivered = sink.emit(overflow_event(cfg));
                stats.emitted = stats.emitted.saturating_add(u64::from(delivered));
                let Some(now) = now else {
                    return Err(SensorError::JournalGone);
                };
                cursor = fresh(now);
                if !delivered {
                    break;
                }
                continue;
            }
        }

        let Some((next, records)) = parse_read_output(&reader.bytes) else {
            return Err(SensorError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "short FSCTL_READ_USN_JOURNAL output",
            )));
        };
        for item in records {
            match item {
                Ok(UsnItem::Skipped { .. }) => {
                    stats.skipped_versions = stats.skipped_versions.saturating_add(1);
                }
                Ok(UsnItem::Record(record)) => {
                    stats.records = stats.records.saturating_add(1);
                    if let Some(event) = reader.event_for(&record, cfg, &mut stats) {
                        if !sink.emit(event) {
                            // Consumer gone: resume at this record next time (at-least-once).
                            cursor.next_usn = record.usn;
                            return Ok(UsnSummary { cursor, stats });
                        }
                        stats.emitted = stats.emitted.saturating_add(1);
                    }
                }
                Err(_) => {
                    // The rest of this buffer cannot be trusted: report the loss and continue
                    // after it.
                    stats.overflows = stats.overflows.saturating_add(1);
                    if !sink.emit(overflow_event(cfg)) {
                        cursor.next_usn = cursor.next_usn.max(next);
                        return Ok(UsnSummary { cursor, stats });
                    }
                    stats.emitted = stats.emitted.saturating_add(1);
                    break;
                }
            }
        }
        match next.cmp(&cursor.next_usn) {
            std::cmp::Ordering::Greater => cursor.next_usn = next,
            // No progress (should not happen with BytesToWaitFor > 0): do not spin.
            std::cmp::Ordering::Equal => {
                if sleep_unless_stopped(stop, cfg.poll) {
                    break;
                }
            }
            std::cmp::Ordering::Less => {
                return Err(SensorError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the USN journal position went backwards",
                )));
            }
        }
    }
    Ok(UsnSummary { cursor, stats })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn rejects_non_volume_roots() {
        let stop = AtomicBool::new(true);
        let (mut tx, _rx) = mpsc::channel();
        let cfg = UsnConfig::new(r"C:\Windows");
        assert!(matches!(
            run_usn_sensor(&cfg, &mut tx, &stop),
            Err(SensorError::InvalidConfig(_))
        ));
    }

    #[test]
    fn volume_resolves_files_by_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("by-id.bin");
        std::fs::write(&path, b"content").unwrap();
        let id = av_fs::file_id(&File::open(&path).unwrap()).unwrap();

        let root: PathBuf = dir.path().ancestors().last().unwrap().to_path_buf();
        let volume = Volume::open(&root).unwrap();
        assert_eq!(volume.serial(), id.volume);
        let resolved = volume.resolve(id.index).unwrap();
        assert_eq!(resolved.file_name(), path.file_name());
        let mut content = String::new();
        io::Read::read_to_string(
            &mut volume.open_by_id(id.index, true).unwrap(),
            &mut content,
        )
        .unwrap();
        assert_eq!(content, "content");
    }

    /// Needs elevation and an NTFS system drive; reports why it did nothing otherwise.
    #[test]
    fn sees_a_new_file_when_elevated() {
        let dir = tempfile::tempdir().unwrap();
        let root: PathBuf = dir.path().ancestors().last().unwrap().to_path_buf();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (stop2, cfg) = (Arc::clone(&stop), UsnConfig::new(root));
        let sensor = std::thread::spawn(move || {
            let mut tx = tx;
            run_usn_sensor(&cfg, &mut tx, &stop2)
        });
        // Give the sensor time to open the journal, then create a file.
        std::thread::sleep(Duration::from_millis(500));
        let path = dir.path().join("usn-sensor-test.bin");
        std::fs::write(&path, b"hello").unwrap();

        let mut closed = false;
        while let Ok(event) = rx.recv_timeout(Duration::from_secs(5)) {
            if event.path.file_name() == path.file_name() && event.reason == ChangeReason::Closed {
                assert!(event.file.is_some());
                assert_eq!(event.sensor, Sensor::UsnJournal);
                closed = true;
                break;
            }
        }
        stop.store(true, Ordering::Relaxed);
        match sensor.join().unwrap() {
            Ok(summary) => {
                assert!(closed, "no Closed event for the new file");
                assert!(summary.stats.records > 0);
            }
            Err(SensorError::AccessDenied(_) | SensorError::Unsupported(_)) => {
                eprintln!("skipped: not elevated or no USN journal on the temp volume");
            }
            Err(e) => panic!("unexpected sensor error: {e}"),
        }
    }
}
