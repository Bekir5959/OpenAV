// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Linux inotify sensor (development and tests; the product sensors are the Windows USN and
//! `ReadDirectoryChangesW` readers in `av-device`).
//!
//! * Recursive: every directory below the roots gets its own watch; directories created or
//!   moved in later are watched as soon as their `IN_CREATE`/`IN_MOVED_TO` arrives, and the
//!   files already inside them are reported (they could have been written before the watch
//!   existed).
//! * Symbolic links are never followed (`IN_DONT_FOLLOW | IN_ONLYDIR`).
//! * `IN_Q_OVERFLOW` becomes one `Overflow` event per root.
//! * A directory that cannot be watched (watch limit, depth limit, `ENOSPC`, permissions)
//!   becomes an `Overflow` event for that directory — it is scanned once by the pipeline's
//!   rescan — and is counted in [`InotifySensor::unwatched`], because later changes inside it
//!   are invisible.
//! * Deletions are ignored (nothing to scan).
//!
//! No first-party `unsafe`: all system calls go through `rustix`.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use av_core::{ChangeEvent, ChangeReason, VolumeKind};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags};
use rustix::io::Errno;

use crate::sensor::{EventSender, Sensor, SensorError, StopToken};

/// Limits of the inotify sensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InotifyConfig {
    /// Maximum number of watched directories.
    pub max_watches: usize,
    /// Maximum directory depth below a root.
    pub max_depth: usize,
    /// How often the stop token is checked while no events arrive.
    pub poll_interval: Duration,
    /// Volume properties stamped on every event.
    pub volume: VolumeKind,
}

impl Default for InotifyConfig {
    fn default() -> Self {
        Self {
            max_watches: 65_536,
            max_depth: 64,
            poll_interval: Duration::from_millis(100),
            volume: VolumeKind::default(),
        }
    }
}

/// One decoded inotify record.
#[derive(Debug)]
struct RawEvent {
    wd: i32,
    flags: ReadFlags,
    name: Option<OsString>,
}

#[derive(Debug)]
struct State {
    cfg: InotifyConfig,
    roots: Vec<PathBuf>,
    watches: HashMap<i32, PathBuf>,
    unwatched: Arc<AtomicU64>,
}

/// Recursive inotify watcher. Watches are established by [`InotifySensor::new`], so events are
/// queued by the kernel from that moment on, before the sensor thread starts reading.
#[derive(Debug)]
pub struct InotifySensor {
    fd: OwnedFd,
    state: State,
    /// Some directory below a root could not be watched during start-up.
    startup_incomplete: bool,
}

fn watch_mask() -> WatchFlags {
    WatchFlags::CREATE
        | WatchFlags::MODIFY
        | WatchFlags::CLOSE_WRITE
        | WatchFlags::MOVED_TO
        | WatchFlags::MOVED_FROM
        | WatchFlags::ONLYDIR
        | WatchFlags::DONT_FOLLOW
        | WatchFlags::EXCL_UNLINK
}

impl State {
    fn event(&self, path: PathBuf, reason: ChangeReason) -> ChangeEvent {
        ChangeEvent {
            path,
            file: None,
            reason,
            sensor: av_core::Sensor::Inotify,
            volume: self.cfg.volume,
        }
    }

    /// The directory stays unwatched: account for it and have it scanned once.
    fn lost(&self, dir: PathBuf, emit: &mut dyn FnMut(ChangeEvent) -> bool) -> bool {
        self.unwatched.fetch_add(1, Ordering::Relaxed);
        emit(self.event(dir, ChangeReason::Overflow))
    }

    /// Watches `root` and everything below it. With `report_files`, regular files found on the
    /// way are emitted as `Closed`. Returns false when `emit` asked to stop; an error only if
    /// `root` itself cannot be watched and `strict` is set.
    fn watch_tree(
        &mut self,
        fd: BorrowedFd<'_>,
        root: PathBuf,
        report_files: bool,
        strict: bool,
        emit: &mut dyn FnMut(ChangeEvent) -> bool,
    ) -> Result<bool, SensorError> {
        let mut stack = vec![(root, 0usize)];
        let mut first = true;
        while let Some((dir, depth)) = stack.pop() {
            let is_root = std::mem::take(&mut first);
            if depth > self.cfg.max_depth || self.watches.len() >= self.cfg.max_watches {
                if is_root && strict {
                    return Err(SensorError::new(format!(
                        "inotify watch limit reached at {}",
                        dir.display()
                    )));
                }
                if !self.lost(dir, emit) {
                    return Ok(false);
                }
                continue;
            }
            match inotify::add_watch(fd, &dir, watch_mask()) {
                Ok(wd) => {
                    self.watches.insert(wd, dir.clone());
                }
                Err(e) if is_root && strict => {
                    return Err(SensorError::io(
                        format!("cannot watch {}", dir.display()),
                        e.into(),
                    ));
                }
                // Gone again, or replaced by a link / non-directory: nothing to watch.
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
                Err(_) => {
                    if !self.lost(dir, emit) {
                        return Ok(false);
                    }
                    continue;
                }
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                if !self.lost(dir, emit) {
                    return Ok(false);
                }
                continue;
            };
            for entry in entries.flatten() {
                // `file_type` does not follow links.
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                if file_type.is_dir() {
                    if stack.len() >= self.cfg.max_watches {
                        if !self.lost(entry.path(), emit) {
                            return Ok(false);
                        }
                    } else {
                        stack.push((entry.path(), depth.saturating_add(1)));
                    }
                } else if file_type.is_file()
                    && report_files
                    && !emit(self.event(entry.path(), ChangeReason::Closed))
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn forget_tree(&mut self, fd: BorrowedFd<'_>, moved: &Path) {
        let gone: Vec<i32> = self
            .watches
            .iter()
            .filter(|(_, p)| p.starts_with(moved))
            .map(|(wd, _)| *wd)
            .collect();
        for wd in gone {
            // The kernel may already have dropped the watch; nothing to do about a failure.
            let _ = inotify::remove_watch(fd, wd);
            self.watches.remove(&wd);
        }
    }

    /// Translates one inotify record. Returns false when `emit` asked to stop.
    fn handle(
        &mut self,
        fd: BorrowedFd<'_>,
        raw: RawEvent,
        emit: &mut dyn FnMut(ChangeEvent) -> bool,
    ) -> bool {
        if raw.flags.contains(ReadFlags::QUEUE_OVERFLOW) {
            // The kernel dropped events for unknown directories: rescan every root.
            return self
                .roots
                .iter()
                .all(|root| emit(self.event(root.clone(), ChangeReason::Overflow)));
        }
        if raw.flags.contains(ReadFlags::IGNORED) {
            self.watches.remove(&raw.wd);
            return true;
        }
        let (Some(dir), Some(name)) = (self.watches.get(&raw.wd), raw.name) else {
            return true;
        };
        let path = dir.join(name);
        if raw.flags.contains(ReadFlags::ISDIR) {
            if raw.flags.contains(ReadFlags::MOVED_FROM) {
                self.forget_tree(fd, &path);
            }
            if raw
                .flags
                .intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO)
            {
                // Not strict: cannot fail.
                return self.watch_tree(fd, path, true, false, emit).unwrap_or(true);
            }
            return true;
        }
        let reason = if raw.flags.contains(ReadFlags::CLOSE_WRITE) {
            ChangeReason::Closed
        } else if raw.flags.contains(ReadFlags::MOVED_TO) {
            ChangeReason::Renamed
        } else if raw.flags.contains(ReadFlags::CREATE) {
            ChangeReason::Created
        } else if raw.flags.contains(ReadFlags::MODIFY) {
            ChangeReason::Modified
        } else {
            // IN_MOVED_FROM and friends: the file left; nothing to scan.
            return true;
        };
        emit(self.event(path, reason))
    }
}

impl InotifySensor {
    /// Creates the inotify instance and watches every directory below `roots`.
    ///
    /// Fails if a root cannot be watched. Sub-directories that cannot be watched are reported
    /// through `Overflow` events once the sensor runs and counted in
    /// [`InotifySensor::unwatched`].
    pub fn new(
        roots: impl IntoIterator<Item = PathBuf>,
        cfg: InotifyConfig,
    ) -> Result<Self, SensorError> {
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(|e| SensorError::io("inotify_init1", e.into()))?;
        let mut state = State {
            cfg,
            roots: roots.into_iter().collect(),
            watches: HashMap::new(),
            unwatched: Arc::new(AtomicU64::new(0)),
        };
        let mut startup_incomplete = false;
        for root in state.roots.clone() {
            state.watch_tree(fd.as_fd(), root, false, true, &mut |_| {
                startup_incomplete = true;
                true
            })?;
        }
        Ok(Self {
            fd,
            state,
            startup_incomplete,
        })
    }

    /// Counter of directories that could not be watched (a blind spot the embedder should
    /// report). Shared with the running sensor.
    #[must_use]
    pub fn unwatched(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.state.unwatched)
    }

    /// Number of directories currently watched.
    #[must_use]
    pub fn watch_count(&self) -> usize {
        self.state.watches.len()
    }
}

impl Sensor for InotifySensor {
    fn run(self: Box<Self>, tx: EventSender, stop: StopToken) -> Result<(), SensorError> {
        let Self {
            fd,
            mut state,
            startup_incomplete,
        } = *self;
        // The watches were set when the sensor was created.
        tx.armed();
        let mut emit = |event: ChangeEvent| tx.send(event).is_ok();
        if startup_incomplete {
            for root in state.roots.clone() {
                if !emit(state.event(root, ChangeReason::Overflow)) {
                    return Ok(());
                }
            }
        }
        let timeout = Timespec::try_from(state.cfg.poll_interval).unwrap_or(Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        });
        let mut buf = vec![MaybeUninit::<u8>::uninit(); 64 * 1024];
        let mut reader = Reader::new(&fd, &mut buf);
        loop {
            if stop.is_stopped() {
                return Ok(());
            }
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(SensorError::io("poll on inotify", e.into())),
            }
            loop {
                let raw = match reader.next() {
                    Ok(event) => RawEvent {
                        wd: event.wd(),
                        flags: event.events(),
                        name: event
                            .file_name()
                            .map(|n| OsStr::from_bytes(n.to_bytes()).to_os_string()),
                    },
                    Err(Errno::AGAIN) => break,
                    Err(Errno::INTR) => continue,
                    Err(e) => return Err(SensorError::io("read on inotify", e.into())),
                };
                if !state.handle(fd.as_fd(), raw, &mut emit) || stop.is_stopped() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sensor(root: &Path, cfg: InotifyConfig) -> InotifySensor {
        InotifySensor::new([root.to_path_buf()], cfg).unwrap()
    }

    fn feed(
        s: &mut InotifySensor,
        wd: i32,
        flags: ReadFlags,
        name: Option<&str>,
    ) -> Vec<ChangeEvent> {
        let mut out = Vec::new();
        let raw = RawEvent {
            wd,
            flags,
            name: name.map(OsString::from),
        };
        assert!(s.state.handle(s.fd.as_fd(), raw, &mut |e| {
            out.push(e);
            true
        }));
        out
    }

    fn wd_of(s: &InotifySensor, dir: &Path) -> i32 {
        *s.state.watches.iter().find(|(_, p)| *p == dir).unwrap().0
    }

    #[test]
    fn queue_overflow_becomes_overflow_for_every_root() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let mut s = InotifySensor::new(
            [a.path().to_path_buf(), b.path().to_path_buf()],
            InotifyConfig::default(),
        )
        .unwrap();
        // The kernel reports IN_Q_OVERFLOW with wd = -1 and no name.
        let events = feed(&mut s, -1, ReadFlags::QUEUE_OVERFLOW, None);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.reason == ChangeReason::Overflow
            && e.sensor == av_core::Sensor::Inotify));
        assert_eq!(events[0].path, a.path());
        assert_eq!(events[1].path, b.path());
    }

    #[test]
    fn file_events_are_translated() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = sensor(tmp.path(), InotifyConfig::default());
        let wd = wd_of(&s, tmp.path());
        let reason =
            |s: &mut InotifySensor, flags| feed(s, wd, flags, Some("f")).first().map(|e| e.reason);
        assert_eq!(
            reason(&mut s, ReadFlags::CREATE),
            Some(ChangeReason::Created)
        );
        assert_eq!(
            reason(&mut s, ReadFlags::MODIFY),
            Some(ChangeReason::Modified)
        );
        assert_eq!(
            reason(&mut s, ReadFlags::CLOSE_WRITE),
            Some(ChangeReason::Closed)
        );
        assert_eq!(
            reason(&mut s, ReadFlags::MOVED_TO),
            Some(ChangeReason::Renamed)
        );
        assert_eq!(reason(&mut s, ReadFlags::MOVED_FROM), None);
        assert_eq!(reason(&mut s, ReadFlags::DELETE), None);
        // Unknown watch descriptor: ignored.
        assert!(feed(&mut s, 9_999, ReadFlags::CLOSE_WRITE, Some("f")).is_empty());
        // IN_IGNORED forgets the watch.
        feed(&mut s, wd, ReadFlags::IGNORED, None);
        assert_eq!(s.watch_count(), 0);
    }

    #[test]
    fn existing_tree_is_watched_and_links_are_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("a/b")).unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("link")).unwrap();
        let s = sensor(tmp.path(), InotifyConfig::default());
        assert_eq!(s.watch_count(), 3);
        assert!(!s.startup_incomplete);
        assert!(
            InotifySensor::new([tmp.path().join("missing")], InotifyConfig::default()).is_err()
        );
        // A symlinked root is refused rather than followed.
        assert!(InotifySensor::new([tmp.path().join("link")], InotifyConfig::default()).is_err());
    }

    #[test]
    fn new_directory_is_watched_and_its_files_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = sensor(tmp.path(), InotifyConfig::default());
        let wd = wd_of(&s, tmp.path());
        // The directory and a file inside it exist before the event is processed (the race
        // the listing closes).
        fs::create_dir_all(tmp.path().join("new/deep")).unwrap();
        fs::write(tmp.path().join("new/early.bin"), b"x").unwrap();
        fs::write(tmp.path().join("new/deep/early2.bin"), b"x").unwrap();
        let events = feed(
            &mut s,
            wd,
            ReadFlags::CREATE | ReadFlags::ISDIR,
            Some("new"),
        );
        assert_eq!(s.watch_count(), 3);
        let mut paths: Vec<_> = events.iter().map(|e| e.path.clone()).collect();
        paths.sort();
        assert_eq!(
            paths,
            [
                tmp.path().join("new/deep/early2.bin"),
                tmp.path().join("new/early.bin")
            ]
        );
        assert!(events.iter().all(|e| e.reason == ChangeReason::Closed));
        // Moving the directory away drops its watches.
        let events = feed(
            &mut s,
            wd,
            ReadFlags::MOVED_FROM | ReadFlags::ISDIR,
            Some("new"),
        );
        assert!(events.is_empty());
        assert_eq!(s.watch_count(), 1);
    }

    #[test]
    fn watch_limit_is_reported_as_overflow_and_counted() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("a")).unwrap();
        fs::create_dir_all(tmp.path().join("b")).unwrap();
        let cfg = InotifyConfig {
            max_watches: 2,
            ..InotifyConfig::default()
        };
        let mut s = sensor(tmp.path(), cfg);
        assert_eq!(s.watch_count(), 2);
        assert!(s.startup_incomplete);
        assert_eq!(s.unwatched().load(Ordering::Relaxed), 1);
        // A directory created later cannot be watched either: Overflow for it, never silence.
        let wd = wd_of(&s, tmp.path());
        fs::create_dir(tmp.path().join("c")).unwrap();
        let events = feed(&mut s, wd, ReadFlags::CREATE | ReadFlags::ISDIR, Some("c"));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason, ChangeReason::Overflow);
        assert_eq!(events[0].path, tmp.path().join("c"));
        assert_eq!(s.unwatched().load(Ordering::Relaxed), 2);
    }
}
