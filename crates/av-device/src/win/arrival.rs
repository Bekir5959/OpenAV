// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Device-arrival sensor: `CM_Register_Notification` for volume interfaces, plus volume
//! classification (`IOCTL_STORAGE_QUERY_PROPERTY`, `GetDriveTypeW`).

use std::ffi::{OsStr, OsString, c_void};
use std::fs::OpenOptions;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use av_core::{ChangeEvent, ChangeReason, Sensor, VolumeKind};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL, CM_NOTIFY_EVENT_DATA,
    CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CM_Register_Notification,
    CM_Unregister_Notification, CR_SUCCESS, HCMNOTIFICATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetVolumeNameForVolumeMountPointW, GetVolumePathNamesForVolumeNameW,
};
use windows_sys::Win32::System::Ioctl::{
    GUID_DEVINTERFACE_VOLUME, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
};

use crate::sink::{EventSink, SensorError};
use crate::volume::{
    MAX_INTERFACE_PATH, StorageDescriptor, classify_volume, parse_interface_event,
    parse_storage_descriptor, volume_device_path,
};
use crate::win::io::{SHARE_ALL, copy_bytes_u64, ioctl_sync, sleep_unless_stopped, to_wide_nul};

/// Arrivals queued between the notification callback and the sensor thread. When the queue is
/// full the callback sets a flag instead of blocking, and the sensor emits `Overflow`.
const QUEUE_DEPTH: usize = 64;

/// Largest event blob the callback copies: header + class GUID + path + terminator.
const MAX_EVENT_BYTES: usize = 24 + (MAX_INTERFACE_PATH + 1) * 2;

/// What is known about a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeInfo {
    /// The classification the pipeline uses for prioritisation.
    pub kind: VolumeKind,
    /// Storage bus and removable-media flag, when the volume device could be queried.
    pub descriptor: Option<StorageDescriptor>,
    /// `GetDriveTypeW` result (`DRIVE_*`; 0 = unknown, 1 = no root directory).
    pub drive_type: u32,
}

/// `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)` on a volume device. The device is
/// opened with no access rights (enough for this query, needs no privileges).
fn query_descriptor(device: &OsStr) -> io::Result<Option<StorageDescriptor>> {
    let handle = OpenOptions::new()
        .access_mode(0)
        .share_mode(SHARE_ALL)
        .open(device)?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = [0u64; 128];
    let n = ioctl_sync(
        &handle,
        IOCTL_STORAGE_QUERY_PROPERTY,
        Some(&query),
        &mut out,
    )?;
    let mut bytes = Vec::new();
    copy_bytes_u64(&out, n, &mut bytes);
    Ok(parse_storage_descriptor(&bytes))
}

/// `GetDriveTypeW` for a root path (a trailing backslash is added when missing). 0 (unknown)
/// when the path cannot be passed to the API.
fn drive_type(root: &Path) -> u32 {
    let mut root = root.as_os_str().to_os_string();
    if !root.to_string_lossy().ends_with('\\') {
        root.push("\\");
    }
    let Ok(wide) = to_wide_nul(&root) else {
        return 0;
    };
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

/// Classifies a mounted volume by its root path (`E:\`, `\\?\Volume{guid}\`, `\\server\share\`).
///
/// Never fails: when the volume device cannot be opened or queried (network shares, a device
/// that is already gone) the classification falls back to `GetDriveTypeW` alone. Use it to fill
/// `volume_kind` in the sensor configurations and to decide between the USN sensor and the
/// directory watcher.
#[must_use]
pub fn classify_volume_root(root: &Path) -> VolumeInfo {
    let descriptor = root
        .to_str()
        .and_then(volume_device_path)
        .and_then(|device| query_descriptor(OsStr::new(&device)).ok().flatten());
    let drive_type = drive_type(root);
    VolumeInfo {
        kind: classify_volume(descriptor, drive_type),
        descriptor,
        drive_type,
    }
}

/// Where a volume interface is mounted.
enum Mount {
    /// A drive letter or folder mount point (`E:\`).
    Path(PathBuf),
    /// No mount point (yet); the volume GUID root (`\\?\Volume{guid}\`) is usable as a path.
    GuidOnly(PathBuf),
    /// The mount manager does not know the volume (yet).
    Unknown,
}

/// Resolves a volume interface path to its mount point.
fn mount_of(link: &[u16]) -> Mount {
    // "\\?\Volume{GUID}\" is 49 characters; 64 leaves room for the terminator.
    let mut name = [0u16; 64];
    let mut mount_point = link.to_vec();
    mount_point.extend_from_slice(&[u16::from(b'\\'), 0]);
    // SAFETY: `mount_point` is NUL-terminated (the link itself has no interior NUL, see
    // `parse_interface_event`) and outlives the call; `name` is writable for the 64 UTF-16
    // units whose count is passed.
    let ok =
        unsafe { GetVolumeNameForVolumeMountPointW(mount_point.as_ptr(), name.as_mut_ptr(), 64) };
    // Do not rely on the API for termination: require a NUL inside the buffer.
    let Some(name_len) = name.iter().position(|&u| u == 0) else {
        return Mount::Unknown;
    };
    if ok == 0 || name_len == 0 {
        return Mount::Unknown;
    }
    let guid_root = PathBuf::from(OsString::from_wide(
        name.get(..name_len).unwrap_or_default(),
    ));

    let mut paths = [0u16; 1024];
    let mut returned = 0u32;
    // SAFETY: `name` is NUL-terminated (checked above) and outlives the call; `paths` is
    // writable for the 1024 UTF-16 units whose count is passed; `returned` is a valid
    // out-pointer.
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(name.as_ptr(), paths.as_mut_ptr(), 1024, &raw mut returned)
    };
    if ok == 0 {
        return Mount::GuidOnly(guid_root);
    }
    // A multi-string: the first entry ends at the first NUL; an empty one means "no paths".
    let first = paths.split(|&u| u == 0).next().unwrap_or_default();
    if first.is_empty() {
        Mount::GuidOnly(guid_root)
    } else {
        Mount::Path(PathBuf::from(OsString::from_wide(first)))
    }
}

/// State shared with the notification callback.
struct CallbackCtx {
    queue: SyncSender<Vec<u16>>,
    /// Set when an arrival could not be queued or decoded.
    lost: AtomicBool,
}

/// `CM_Register_Notification` callback. Runs on a system thread-pool thread, possibly
/// concurrently with itself: it only copies the interface path and enqueues it. Panics never
/// leave the function.
///
/// # Safety
/// Called by the configuration manager with the `context` passed at registration and an
/// `event_data` pointer valid for `event_data_size` bytes for the duration of the call.
unsafe extern "system" fn on_notification(
    _notify: HCMNOTIFICATION,
    context: *const c_void,
    action: CM_NOTIFY_ACTION,
    event_data: *const CM_NOTIFY_EVENT_DATA,
    event_data_size: u32,
) -> u32 {
    /// `ERROR_SUCCESS`: the only value a non-query notification may return.
    const ERROR_SUCCESS: u32 = 0;

    let _ = catch_unwind(AssertUnwindSafe(|| {
        if action != CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL
            || context.is_null()
            || event_data.is_null()
        {
            return;
        }
        // SAFETY: `context` is the `CallbackCtx` pointer given to CM_Register_Notification
        // (checked non-null). `Registration` keeps the allocation alive until
        // CM_Unregister_Notification has returned, which waits for running callbacks. Only
        // shared access happens through it (`SyncSender` and `AtomicBool` are `Sync`).
        let ctx = unsafe { &*context.cast::<CallbackCtx>() };
        let size = usize::try_from(event_data_size).unwrap_or(usize::MAX);
        let clamped = size.min(MAX_EVENT_BYTES);
        // SAFETY: the configuration manager guarantees `event_data` (checked non-null) is
        // readable for `event_data_size` bytes during the callback; we read at most that many,
        // as `u8` (no alignment or validity requirements), and copy what we need before
        // returning.
        let bytes = unsafe { std::slice::from_raw_parts(event_data.cast::<u8>(), clamped) };
        match parse_interface_event(bytes) {
            Some(link) => match ctx.queue.try_send(link) {
                Ok(()) | Err(TrySendError::Disconnected(_)) => {}
                Err(TrySendError::Full(_)) => ctx.lost.store(true, Ordering::Relaxed),
            },
            // An arrival we could not decode because it was cut off is a lost arrival.
            None if clamped < size => ctx.lost.store(true, Ordering::Relaxed),
            None => {}
        }
    }));
    ERROR_SUCCESS
}

/// An active notification registration; unregisters and frees the callback context on drop.
struct Registration {
    handle: HCMNOTIFICATION,
    /// Owned allocation (from `Box::into_raw`) the callback reads through a shared reference.
    ctx: *mut CallbackCtx,
}

impl Registration {
    fn new(queue: SyncSender<Vec<u16>>) -> Result<Self, SensorError> {
        let ctx = Box::into_raw(Box::new(CallbackCtx {
            queue,
            lost: AtomicBool::new(false),
        }));
        let mut filter = CM_NOTIFY_FILTER {
            cbSize: u32::try_from(size_of::<CM_NOTIFY_FILTER>()).unwrap_or(u32::MAX),
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            ..Default::default()
        };
        filter.u.DeviceInterface.ClassGuid = GUID_DEVINTERFACE_VOLUME;
        let mut handle: HCMNOTIFICATION = std::ptr::null_mut();
        // SAFETY: `filter` is fully initialised (zeroed, then size/type/class set) and only
        // read during the call; `ctx` points to a live heap allocation that is freed only after
        // unregistration (or right below if registration fails, in which case no callback can
        // run); `on_notification` matches PCM_NOTIFY_CALLBACK and never unwinds; `handle` is a
        // valid out-pointer.
        let result = unsafe {
            CM_Register_Notification(
                &raw const filter,
                ctx.cast::<c_void>().cast_const(),
                Some(on_notification),
                &raw mut handle,
            )
        };
        if result != CR_SUCCESS || handle.is_null() {
            // SAFETY: registration failed, so the pointer was never handed to a callback; it
            // came from Box::into_raw above and is reclaimed exactly once.
            drop(unsafe { Box::from_raw(ctx) });
            return Err(SensorError::Io(io::Error::other(format!(
                "CM_Register_Notification failed (CONFIGRET {result:#x})"
            ))));
        }
        Ok(Self { handle, ctx })
    }

    /// Returns and clears the "an arrival was lost" flag.
    fn take_lost(&self) -> bool {
        // SAFETY: `self.ctx` is the live allocation owned by this registration; only shared
        // access is performed, concurrently with the callback's shared access.
        unsafe { &*self.ctx }.lost.swap(false, Ordering::Relaxed)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: `self.handle` came from a successful CM_Register_Notification and is
        // unregistered exactly once; we are not inside the notification callback (it never
        // owns a Registration), so the call cannot deadlock.
        let result = unsafe { CM_Unregister_Notification(self.handle) };
        if result == CR_SUCCESS {
            // SAFETY: unregistration succeeded and has waited for running callbacks, so nothing
            // references the context any more; it came from Box::into_raw and is reclaimed
            // exactly once.
            drop(unsafe { Box::from_raw(self.ctx) });
        }
        // Otherwise callbacks may still fire: leak the context rather than free memory they
        // would read.
    }
}

/// Configuration of [`run_device_arrival`].
#[derive(Debug, Clone)]
pub struct ArrivalConfig {
    /// How often the stop flag is checked.
    pub poll: Duration,
    /// How long to wait for the mount manager to assign a drive letter to a new volume before
    /// reporting it by its volume GUID path.
    pub mount_wait: Duration,
}

impl Default for ArrivalConfig {
    fn default() -> Self {
        Self {
            poll: Duration::from_millis(250),
            mount_wait: Duration::from_secs(3),
        }
    }
}

/// Counters of one arrival-sensor run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArrivalStats {
    /// Volume arrivals received from the configuration manager.
    pub arrivals: u64,
    /// Events delivered to the sink (including `Overflow`).
    pub emitted: u64,
    /// Arrivals the mount manager never resolved to a volume (not reported as an event).
    pub unresolved: u64,
    /// `Overflow` events: arrivals lost between the callback and the sensor thread.
    pub overflows: u64,
}

/// Runs the device-arrival sensor on the calling thread until `stop` is raised or the sink
/// reports that the consumer is gone. Needs no special privileges.
///
/// For every volume that appears (USB stick, SD card, mounted ISO/VHD, new partition) it emits
/// `ChangeReason::VolumeArrived` with `path` = the mount point (`E:\`, or `\\?\Volume{guid}\`
/// when no letter was assigned within [`ArrivalConfig::mount_wait`]) and the [`VolumeKind`]
/// from [`classify_volume`]. Fixed internal volumes are reported too (with a default kind); the
/// pipeline decides what to scan. If arrivals were lost, one `ChangeReason::Overflow` event with
/// an **empty path** is emitted: re-enumerate the mounted volumes.
///
/// Volumes that are already present when the sensor starts are not reported.
///
/// # Errors
/// [`SensorError::Io`] when the notification cannot be registered.
pub fn run_device_arrival(
    cfg: &ArrivalConfig,
    sink: &mut dyn EventSink,
    stop: &AtomicBool,
) -> Result<ArrivalStats, SensorError> {
    let (queue, arrivals) = mpsc::sync_channel::<Vec<u16>>(QUEUE_DEPTH);
    let registration = Registration::new(queue)?;
    // Arrivals are queued from here on.
    sink.armed();
    let mut stats = ArrivalStats::default();
    let event = |path: PathBuf, reason: ChangeReason, volume: VolumeKind| ChangeEvent {
        path,
        file: None,
        reason,
        sensor: Sensor::DeviceArrival,
        volume,
    };

    while !stop.load(Ordering::Relaxed) {
        if registration.take_lost() {
            stats.overflows = stats.overflows.saturating_add(1);
            let lost = event(
                PathBuf::new(),
                ChangeReason::Overflow,
                VolumeKind::default(),
            );
            if !sink.emit(lost) {
                break;
            }
            stats.emitted = stats.emitted.saturating_add(1);
        }
        let link = match arrivals.recv_timeout(cfg.poll) {
            Ok(link) => link,
            Err(RecvTimeoutError::Timeout) => continue,
            // Cannot happen while `registration` holds the sender; treat it as a stop.
            Err(RecvTimeoutError::Disconnected) => break,
        };
        stats.arrivals = stats.arrivals.saturating_add(1);

        // The interface arrives before the mount manager has assigned a drive letter.
        let deadline = Instant::now().checked_add(cfg.mount_wait);
        let root = loop {
            let mount = mount_of(&link);
            if let Mount::Path(path) = mount {
                break Some(path);
            }
            let expired = deadline.is_none_or(|d| Instant::now() >= d);
            if expired || sleep_unless_stopped(stop, Duration::from_millis(200)) {
                break match mount {
                    Mount::GuidOnly(path) => Some(path),
                    _ => None,
                };
            }
        };
        let Some(root) = root else {
            stats.unresolved = stats.unresolved.saturating_add(1);
            continue;
        };
        // Query the device through the interface path itself: it names the volume device
        // whatever happens to the drive letter in the meantime.
        let descriptor = query_descriptor(&OsString::from_wide(&link)).ok().flatten();
        let kind = classify_volume(descriptor, drive_type(&root));
        if !sink.emit(event(root, ChangeReason::VolumeArrived, kind)) {
            break;
        }
        stats.emitted = stats.emitted.saturating_add(1);
    }
    drop(registration);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_and_stops() {
        // No device arrives during the test; this checks registration, the stop path and
        // unregistration (including freeing the callback context).
        let stop = AtomicBool::new(false);
        let (mut tx, rx) = mpsc::channel();
        let cfg = ArrivalConfig {
            poll: Duration::from_millis(20),
            ..ArrivalConfig::default()
        };
        std::thread::scope(|s| {
            let sensor = s.spawn(|| run_device_arrival(&cfg, &mut tx, &stop));
            std::thread::sleep(Duration::from_millis(200));
            stop.store(true, Ordering::Relaxed);
            let stats = sensor.join().unwrap().unwrap();
            assert_eq!(stats.overflows, 0);
        });
        drop(rx);
    }

    #[test]
    fn callback_ignores_bad_arguments() {
        // Null context / null data and foreign actions must be ignored without touching memory.
        // SAFETY: the callback checks both pointers for null before dereferencing them.
        let r = unsafe {
            on_notification(
                std::ptr::null_mut(),
                std::ptr::null(),
                CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL,
                std::ptr::null(),
                0,
            )
        };
        assert_eq!(r, 0);
    }

    #[test]
    fn classifies_the_system_drive() {
        let system = std::env::var_os("SystemDrive").map_or_else(
            || PathBuf::from(r"C:\"),
            |d| PathBuf::from(format!(r"{}\", d.to_string_lossy())),
        );
        let info = classify_volume_root(&system);
        assert_eq!(info.drive_type, 3, "DRIVE_FIXED");
        assert!(!info.kind.network);
        // A path that is not a volume still yields an answer.
        let none = classify_volume_root(Path::new(r"Q:\definitely\missing"));
        assert!(none.descriptor.is_none());
    }
}
