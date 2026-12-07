// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Behaviour rule pack 2 simulators (Phase 8 WP 0, P-VK-12, D-71): one harmless trace per rule
//! B-0007 … B-0012.
//!
//! These simulators change system state for a few seconds (a scratch virtual disk, a throw-away
//! service key, a hidden share), so they run **only on the CI runner or in a disposable VM**
//! behind `--i-am-in-a-vm`, keep everything inside the test directory and undo their change at
//! the end of the run (`--undo` repeats the clean-up after an interrupted run):
//!
//! | Subcommand | Trace | Rule |
//! |---|---|---|
//! | `raw-disk` | creates `<dir>\avsim-scratch.vhd` (16 MiB, fixed), attaches it without a drive letter, writes one sector of **that** disk through its `\\.\PhysicalDriveN` path (the path the virtual-disk API returns for our own handle), detaches it (closing the handle detaches) and deletes the file | B-0007 |
//! | `driver-service` | writes `Type` = 1 and `ImagePath` = `\??\<dir>\avsim-not-a-driver.sys` (no such file exists; `Start` is never set) under `HKLM\SYSTEM\CurrentControlSet\Services\AvSimDriverTest`; the key stays until `--undo` (only a key carrying the av-sim marker value is deleted), so the sensor can read the values back (D-134) | B-0008 |
//! | `usb-autorun` | `diskpart` (all commands select the scratch disk by its file, never by number): creates and attaches `<dir>\avsim-usb.vhd`, formats it FAT, mounts it at `<dir>\avsim-mnt` (no drive letter), writes `autorun.inf` at its root; the clean-up dismounts the volume through its mount folder, removes the mount point, detaches the disk and deletes it once every handle is released | B-0009 |
//! | `smb-fanout` | TCP connects to `127.0.0.1` … `127.0.0.12` on port 135 (the local RPC endpoint mapper) and closes each connection at once | B-0010 |
//! | `remote-service-dryrun` | `sc.exe \\avsim.invalid create …` — the `.invalid` name never resolves (RFC 2606), so nothing is created anywhere | B-0011 |
//! | `hidden-share-write` | shares `<dir>\avsim-share` as `AVSIMTEST$`, writes a marked text file named `avsim-tool.exe` through `\\127.0.0.1\AVSIMTEST$\`, deletes it, closes the loopback connection and session and removes the share and its folder | B-0012 |
//!
//! Handles that another process is still closing (the SMB server after a loopback session, the
//! virtual-disk service after a detach, a scanner) make a delete fail with a sharing violation;
//! the clean-up waits for their release — retrying only that error, up to [`RELEASE_WAIT`] — and
//! reports what is left otherwise.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// Longest wait for another process to release a handle on a file the clean-up deletes.
pub const RELEASE_WAIT: Duration = Duration::from_secs(30);

/// Scratch virtual disk of `raw-disk`.
pub const RAW_VHD: &str = "avsim-scratch.vhd";
/// Scratch virtual disk of `usb-autorun`.
pub const USB_VHD: &str = "avsim-usb.vhd";
/// Mount folder of the `usb-autorun` volume (inside the test directory).
pub const USB_MOUNT: &str = "avsim-mnt";
/// Size of both scratch disks.
pub const VHD_SIZE_MB: u64 = 16;
/// Throw-away service key name (`driver-service`).
pub const DRIVER_SERVICE: &str = "AvSimDriverTest";
/// File name in the `ImagePath` of the throw-away service; never created.
pub const DRIVER_IMAGE: &str = "avsim-not-a-driver.sys";
/// Marker value written next to the service values; undo deletes only a key carrying it.
pub const DRIVER_MARKER_VALUE: &str = "AvSimMarker";
/// Data of [`DRIVER_MARKER_VALUE`].
pub const DRIVER_MARKER_DATA: &str = "av-sim harmless test key";
/// Hidden share created by `hidden-share-write`.
pub const SHARE_NAME: &str = "AVSIMTEST$";
/// Folder shared by `hidden-share-write` (inside the test directory).
pub const SHARE_DIR: &str = "avsim-share";
/// File written through the share (a marked text file with an executable's extension).
pub const SHARE_FILE: &str = "avsim-tool.exe";
/// Host name used by `remote-service-dryrun` (`.invalid` never resolves, RFC 2606).
pub const REMOTE_HOST: &str = "avsim.invalid";
/// Loopback hosts contacted by `smb-fanout`.
pub const FANOUT_HOSTS: u8 = 12;
/// Port contacted by `smb-fanout` (the RPC endpoint mapper, listening on every Windows host).
pub const FANOUT_PORT: u16 = 135;
/// Connections `smb-fanout` must complete (B-0010 needs 10 distinct hosts).
pub const FANOUT_REQUIRED: usize = 10;

/// The `diskpart` script that creates, attaches, formats and mounts the `usb-autorun` disk.
/// Every command selects the disk through its backing file in the test directory.
#[must_use]
pub fn usb_create_script(dir: &Path) -> String {
    let vhd = dir.join(USB_VHD);
    let mnt = dir.join(USB_MOUNT);
    format!(
        "create vdisk file=\"{vhd}\" maximum={VHD_SIZE_MB} type=fixed\n\
         select vdisk file=\"{vhd}\"\n\
         attach vdisk\n\
         convert mbr\n\
         create partition primary\n\
         format fs=fat quick label=AVSIM\n\
         remove all noerr\n\
         assign mount=\"{mnt}\"\n",
        vhd = vhd.display(),
        mnt = mnt.display(),
    )
}

/// The `diskpart` script that detaches the `usb-autorun` disk (again by its file): the fallback
/// when the virtual-disk API refuses the detach. No `noerr`: a failed detach fails the script.
#[must_use]
pub fn usb_detach_script(dir: &Path) -> String {
    let vhd = dir.join(USB_VHD);
    format!(
        "select vdisk file=\"{vhd}\"\ndetach vdisk\n",
        vhd = vhd.display()
    )
}

/// `sc.exe` arguments of `remote-service-dryrun`.
#[must_use]
pub fn remote_service_args() -> Vec<String> {
    vec![
        format!(r"\\{REMOTE_HOST}"),
        "create".to_owned(),
        "AvSimRemoteTest".to_owned(),
        "binPath=".to_owned(),
        r"C:\Windows\System32\cmd.exe /c echo av-sim".to_owned(),
    ]
}

/// The service `ImagePath` written by `driver-service`.
#[must_use]
pub fn driver_image_path(dir: &Path) -> String {
    format!(r"\??\{}", dir.join(DRIVER_IMAGE).display())
}

/// `smb-fanout`: connects to [`FANOUT_HOSTS`] loopback addresses on [`FANOUT_PORT`] and closes
/// every connection immediately. Returns the number of completed connections.
///
/// # Errors
/// A message if fewer than [`FANOUT_REQUIRED`] connections completed.
pub fn smb_fanout() -> Result<usize, String> {
    let mut ok: usize = 0;
    for host in 1..=FANOUT_HOSTS {
        let addr = std::net::SocketAddr::from(([127, 0, 0, host], FANOUT_PORT));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
            ok = ok.saturating_add(1);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if ok < FANOUT_REQUIRED {
        return Err(format!(
            "smb-fanout: only {ok} of {FANOUT_HOSTS} loopback connections to port {FANOUT_PORT} \
             completed (is the RPC endpoint mapper listening?)"
        ));
    }
    Ok(ok)
}

/// Paths `usb-autorun` and `raw-disk` create inside the test directory.
#[must_use]
pub fn scratch_paths(dir: &Path) -> [PathBuf; 4] {
    [
        dir.join(RAW_VHD),
        dir.join(USB_VHD),
        dir.join(USB_MOUNT),
        dir.join(SHARE_DIR),
    ]
}

#[cfg(windows)]
pub(crate) use win::{
    driver_service, driver_service_undo, hidden_share_undo, hidden_share_write, raw_disk,
    raw_disk_undo, remote_service_dryrun, usb_autorun, usb_autorun_undo,
};

#[cfg(not(windows))]
mod not_windows {
    use std::path::Path;

    fn windows_only(name: &str) -> Result<String, String> {
        Err(format!(
            "{name}: this simulator changes Windows state and runs on Windows only"
        ))
    }

    pub(crate) fn raw_disk(_dir: &Path) -> Result<String, String> {
        windows_only("raw-disk")
    }
    pub(crate) fn raw_disk_undo(_dir: &Path) -> Result<String, String> {
        windows_only("raw-disk --undo")
    }
    pub(crate) fn driver_service(_dir: &Path) -> Result<String, String> {
        windows_only("driver-service")
    }
    pub(crate) fn driver_service_undo(_dir: &Path) -> Result<String, String> {
        windows_only("driver-service --undo")
    }
    pub(crate) fn usb_autorun(_dir: &Path) -> Result<String, String> {
        windows_only("usb-autorun")
    }
    pub(crate) fn usb_autorun_undo(_dir: &Path) -> Result<String, String> {
        windows_only("usb-autorun --undo")
    }
    pub(crate) fn remote_service_dryrun(_dir: &Path) -> Result<String, String> {
        windows_only("remote-service-dryrun")
    }
    pub(crate) fn hidden_share_write(_dir: &Path) -> Result<String, String> {
        windows_only("hidden-share-write")
    }
    pub(crate) fn hidden_share_undo(_dir: &Path) -> Result<String, String> {
        windows_only("hidden-share-write --undo")
    }
}

#[cfg(not(windows))]
pub(crate) use not_windows::{
    driver_service, driver_service_undo, hidden_share_undo, hidden_share_write, raw_disk,
    raw_disk_undo, remote_service_dryrun, usb_autorun, usb_autorun_undo,
};

#[cfg(windows)]
mod win {
    use std::fs;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
        HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LUID, LocalFree,
    };
    use windows_sys::Win32::NetworkManagement::WNet::WNetCancelConnection2W;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, PSECURITY_DESCRIPTOR,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ACCESS_ALL, CreateFileW, DeleteVolumeMountPointW, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetVolumeNameForVolumeMountPointW, NetSessionDel, NetShareAdd,
        NetShareDel, OPEN_EXISTING, ReadFile, SHARE_INFO_502, STYPE_DISKTREE, WriteFile,
    };
    use windows_sys::Win32::Storage::Vhd::{
        ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, ATTACH_VIRTUAL_DISK_PARAMETERS,
        ATTACH_VIRTUAL_DISK_VERSION_1, AttachVirtualDisk,
        CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION, CREATE_VIRTUAL_DISK_PARAMETERS,
        CREATE_VIRTUAL_DISK_VERSION_1, CreateVirtualDisk, DETACH_VIRTUAL_DISK_FLAG_NONE,
        DetachVirtualDisk, GetVirtualDiskPhysicalPath, OPEN_VIRTUAL_DISK_FLAG_NONE,
        OPEN_VIRTUAL_DISK_PARAMETERS, OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT,
        OPEN_VIRTUAL_DISK_VERSION_1, OpenVirtualDisk, VIRTUAL_DISK_ACCESS_ALL,
        VIRTUAL_DISK_ACCESS_DETACH, VIRTUAL_DISK_ACCESS_GET_INFO, VIRTUAL_STORAGE_TYPE,
        VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN, VIRTUAL_STORAGE_TYPE_DEVICE_VHD,
        VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT, VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN,
    };
    use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
    use windows_sys::Win32::System::Ioctl::{FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegDeleteTreeW, RegGetValueW, RegSetValueExW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{
        DRIVER_MARKER_DATA, DRIVER_MARKER_VALUE, DRIVER_SERVICE, RAW_VHD, RELEASE_WAIT, SHARE_DIR,
        SHARE_FILE, SHARE_NAME, USB_MOUNT, USB_VHD, VHD_SIZE_MB, driver_image_path,
        remote_service_args, usb_create_script, usb_detach_script,
    };
    use crate::{MARKER, is_marked, write_marked};

    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// An owned handle closed on drop (for a virtual disk: closing detaches it, because it is
    /// never attached with a permanent lifetime).
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: the handle was returned by a successful open/create call and is
                // closed exactly once here.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// Runs `op` until it succeeds, retrying only while it fails because another process still
    /// holds a handle (sharing violation, 32; a directory whose entries are still being deleted,
    /// 145), for at most [`RELEASE_WAIT`].
    fn when_released(
        what: &Path,
        mut op: impl FnMut() -> std::io::Result<()>,
    ) -> Result<(), String> {
        let start = Instant::now();
        loop {
            match op() {
                Ok(()) => return Ok(()),
                Err(e)
                    if matches!(e.raw_os_error(), Some(32 | 145))
                        && start.elapsed() < RELEASE_WAIT =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) => {
                    return Err(format!(
                        "{}: {e} (after waiting {:.1} s for other processes to release it)",
                        what.display(),
                        start.elapsed().as_secs_f64()
                    ));
                }
            }
        }
    }

    /// Enables `name` (e.g. `SeManageVolumePrivilege`) in this process's token when the token
    /// holds it; the virtual-disk attach needs it and an elevated token has it disabled.
    fn enable_privilege(name: &str) -> Result<(), String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: pseudo handle of this process; out pointer to a local.
        let ok = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &raw mut token,
            )
        };
        if ok == 0 {
            return Err(format!(
                "OpenProcessToken: {}",
                std::io::Error::last_os_error()
            ));
        }
        let token = Owned(token);
        let wname = wide(name);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: NUL-terminated privilege name; out pointer to a local.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), wname.as_ptr(), &raw mut luid) } == 0 {
            return Err(format!(
                "LookupPrivilegeValue({name}): {}",
                std::io::Error::last_os_error()
            ));
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: open token with adjust rights; one initialised entry; no previous state.
        let ok = unsafe {
            AdjustTokenPrivileges(
                token.0,
                0,
                &raw const tp,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        // AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED (1300) when the token
        // lacks the privilege.
        let last = std::io::Error::last_os_error();
        if ok == 0 || last.raw_os_error() == Some(1300) {
            return Err(format!("cannot enable {name}: {last}"));
        }
        Ok(())
    }

    // ---- raw-disk ------------------------------------------------------------------------

    /// Creates a fixed VHD at `path`, attaches it without a drive letter and returns the handle
    /// (detached again when it is closed) and the physical path of the disk.
    fn create_and_attach(path: &Path, size_mb: u64) -> Result<(Owned, String), String> {
        let storage = VIRTUAL_STORAGE_TYPE {
            DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHD,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        };
        let mut params = CREATE_VIRTUAL_DISK_PARAMETERS {
            Version: CREATE_VIRTUAL_DISK_VERSION_1,
            ..CREATE_VIRTUAL_DISK_PARAMETERS::default()
        };
        params.Anonymous.Version1.MaximumSize = size_mb.saturating_mul(1024 * 1024);
        params.Anonymous.Version1.BlockSizeInBytes = 0;
        params.Anonymous.Version1.SectorSizeInBytes = 512;
        let wpath = wide_path(path);
        let mut handle: HANDLE = std::ptr::null_mut();
        // Version 1 parameters need the access rights the handle is used with (create, attach,
        // physical path): VIRTUAL_DISK_ACCESS_NONE is only valid with version 2 and gives
        // ERROR_ACCESS_DENIED here.
        // SAFETY: all pointers refer to live, initialised locals; `wpath` is NUL-terminated;
        // the call writes the new handle into `handle`.
        let rc = unsafe {
            CreateVirtualDisk(
                &raw const storage,
                wpath.as_ptr(),
                VIRTUAL_DISK_ACCESS_ALL,
                std::ptr::null_mut(),
                CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION,
                0,
                &raw const params,
                std::ptr::null(),
                &raw mut handle,
            )
        };
        if rc != 0 {
            return Err(format!("CreateVirtualDisk failed (error {rc})"));
        }
        let disk = Owned(handle);
        enable_privilege("SeManageVolumePrivilege")?;
        let attach = ATTACH_VIRTUAL_DISK_PARAMETERS {
            Version: ATTACH_VIRTUAL_DISK_VERSION_1,
            ..ATTACH_VIRTUAL_DISK_PARAMETERS::default()
        };
        // SAFETY: `disk.0` is the handle just created; the parameters are initialised. No
        // permanent-lifetime flag: the disk is detached when the handle is closed.
        let rc = unsafe {
            AttachVirtualDisk(
                disk.0,
                std::ptr::null_mut(),
                ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                0,
                &raw const attach,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(format!("AttachVirtualDisk failed (error {rc})"));
        }
        let mut buf = vec![0u16; 260];
        let mut bytes = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(0);
        // SAFETY: `buf` has `bytes` writable bytes; the call writes a NUL-terminated path.
        let rc = unsafe { GetVirtualDiskPhysicalPath(disk.0, &raw mut bytes, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(format!("GetVirtualDiskPhysicalPath failed (error {rc})"));
        }
        let units = usize::try_from(bytes / 2).unwrap_or(0).min(buf.len());
        let s = buf.get(..units).unwrap_or_default();
        let s = s.split(|c| *c == 0).next().unwrap_or_default();
        let physical = String::from_utf16_lossy(s);
        if !physical
            .to_ascii_lowercase()
            .starts_with(r"\\.\physicaldrive")
        {
            return Err(format!(
                "unexpected physical path {physical:?}; refusing to write"
            ));
        }
        Ok((disk, physical))
    }

    /// Writes one 512-byte sector at offset 0 of `physical` (our own scratch disk).
    fn write_first_sector(physical: &str) -> Result<(), String> {
        let wpath = wide(physical);
        // SAFETY: `wpath` is NUL-terminated; plain CreateFileW without security attributes or
        // template.
        let h = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_WRITE_THROUGH,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot open {physical}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let disk = Owned(h);
        // A 4096-aligned 512-byte sector inside a larger buffer (raw disk I/O may require
        // aligned buffers).
        let mut buf = vec![0u8; 8192];
        let skew = buf.as_ptr().align_offset(4096);
        let sector = buf
            .get_mut(skew..skew.saturating_add(512))
            .ok_or_else(|| "sector buffer".to_owned())?;
        for (b, m) in sector.iter_mut().zip(MARKER.iter().cycle()) {
            *b = *m;
        }
        let mut written = 0u32;
        // SAFETY: `sector` is a live 512-byte buffer; synchronous handle (no OVERLAPPED).
        let ok = unsafe {
            WriteFile(
                disk.0,
                sector.as_ptr(),
                512,
                &raw mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || written != 512 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() {
                // A refused write (the OpenAV disk filter in enforce mode, D-444): show that the
                // sector really stayed as it was.
                let state = match read_first_sector(&disk, sector) {
                    Ok(true) => "sector 0 CHANGED",
                    Ok(false) => "sector 0 unchanged",
                    Err(e) => return Err(format!("write to {physical} refused; {e}")),
                };
                return Err(format!("write to {physical} refused ({error}); {state}"));
            }
            return Err(format!("write to {physical} failed: {error}"));
        }
        Ok(())
    }

    /// Reads sector 0 of `disk` into `sector`; true if it holds the simulator's marker.
    fn read_first_sector(disk: &Owned, sector: &mut [u8]) -> Result<bool, String> {
        sector.fill(0);
        let Ok(length) = u32::try_from(sector.len()) else {
            return Err("sector buffer".to_owned());
        };
        // Offset 0 given explicitly: the failed write may have left the position anywhere.
        // SAFETY: OVERLAPPED is plain data; all zero is offset 0 without an event.
        let mut at: OVERLAPPED = unsafe { std::mem::zeroed() };
        let mut read = 0u32;
        // SAFETY: `sector` is a live writable buffer of `length` bytes; synchronous handle, so
        // the call completes before it returns and `at` outlives it.
        let ok = unsafe {
            ReadFile(
                disk.0,
                sector.as_mut_ptr(),
                length,
                &raw mut read,
                &raw mut at,
            )
        };
        if ok == 0 || read != length {
            return Err(format!(
                "read-back of sector 0 failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(sector
            .iter()
            .zip(MARKER.iter().cycle())
            .all(|(b, m)| b == m))
    }

    pub(crate) fn raw_disk(dir: &Path) -> Result<String, String> {
        let vhd = dir.join(RAW_VHD);
        if vhd.exists() {
            return Err(format!(
                "raw-disk: {} exists; run --undo first",
                vhd.display()
            ));
        }
        let result = (|| {
            let (disk, physical) = create_and_attach(&vhd, VHD_SIZE_MB)?;
            write_first_sector(&physical)?;
            drop(disk);
            Ok::<_, String>(physical)
        })();
        // The handle is closed (disk detached) in every case; remove our file once the
        // virtual-disk service has released it.
        let removed = when_released(&vhd, || fs::remove_file(&vhd));
        let physical = result.map_err(|e| format!("raw-disk: {e}"))?;
        removed.map_err(|e| format!("raw-disk: cannot delete {e}"))?;
        Ok(format!(
            "raw-disk: wrote one sector of the scratch disk {physical} and removed it"
        ))
    }

    pub(crate) fn raw_disk_undo(dir: &Path) -> Result<String, String> {
        let vhd = dir.join(RAW_VHD);
        if fs::symlink_metadata(&vhd).is_err() {
            return Ok("raw-disk --undo: nothing to undo".to_owned());
        }
        when_released(&vhd, || fs::remove_file(&vhd))
            .map_err(|e| format!("raw-disk --undo: {e}"))?;
        Ok(format!("raw-disk --undo: removed {}", vhd.display()))
    }

    // ---- driver-service ------------------------------------------------------------------

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the key was opened by a successful RegCreateKeyExW and is closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn set_value(key: &Key, name: &str, kind: u32, data: &[u8]) -> Result<(), String> {
        let wname = wide(name);
        let len = u32::try_from(data.len()).map_err(|_| "value too large".to_owned())?;
        // SAFETY: open key; NUL-terminated name; `data` has `len` readable bytes.
        let rc = unsafe { RegSetValueExW(key.0, wname.as_ptr(), 0, kind, data.as_ptr(), len) };
        if rc != 0 {
            return Err(format!("cannot set {name} (error {rc})"));
        }
        Ok(())
    }

    fn wide_bytes(s: &str) -> Vec<u8> {
        wide(s).into_iter().flat_map(u16::to_le_bytes).collect()
    }

    pub(crate) fn driver_service(dir: &Path) -> Result<String, String> {
        if marker_present()? == Some(false) {
            return Err("driver-service: the service key exists and is not ours".to_owned());
        }
        let sub = wide(&format!(r"{SERVICES}\{DRIVER_SERVICE}"));
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: predefined root, NUL-terminated sub key, out pointer to a local.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                sub.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                std::ptr::null(),
                &raw mut key,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!(
                "driver-service: cannot create the service key (error {rc})"
            ));
        }
        let key = Key(key);
        // The marker first, so an interrupted run can always be undone.
        set_value(
            &key,
            DRIVER_MARKER_VALUE,
            REG_SZ,
            &wide_bytes(DRIVER_MARKER_DATA),
        )
        .map_err(|e| format!("driver-service: {e}"))?;
        set_value(&key, "Type", REG_DWORD, &1u32.to_le_bytes())
            .map_err(|e| format!("driver-service: {e}"))?;
        set_value(
            &key,
            "ImagePath",
            REG_EXPAND_SZ,
            &wide_bytes(&driver_image_path(dir)),
        )
        .map_err(|e| format!("driver-service: {e}"))?;
        drop(key);
        // The key stays until `--undo`: the sensor reads the values back when it releases the
        // events (Kernel-Registry records carry no data; D-134), seconds later.
        Ok(format!(
            "driver-service: wrote Type=1 and ImagePath under HKLM\\{SERVICES}\\{DRIVER_SERVICE} \
             (nothing loaded, no driver file; the key stays until --undo)"
        ))
    }

    /// `Some(true)`: the key exists with our marker; `Some(false)`: the key exists without
    /// it; `None`: no key.
    fn marker_present() -> Result<Option<bool>, String> {
        let sub = wide(&format!(r"{SERVICES}\{DRIVER_SERVICE}"));
        let name = wide(DRIVER_MARKER_VALUE);
        let mut buf = vec![0u16; 128];
        let mut bytes = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(0);
        // SAFETY: NUL-terminated names; `buf` has `bytes` writable bytes.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                sub.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        if rc == 0 {
            let units = usize::try_from(bytes / 2).unwrap_or(0).min(buf.len());
            let s = buf.get(..units).unwrap_or_default();
            let s = s.split(|c| *c == 0).next().unwrap_or_default();
            return Ok(Some(String::from_utf16_lossy(s) == DRIVER_MARKER_DATA));
        }
        if rc == ERROR_FILE_NOT_FOUND {
            // Either the key or only the value is missing.
            let mut key: HKEY = std::ptr::null_mut();
            // SAFETY: as above; read-only open of the key to tell the two cases apart.
            let open = unsafe {
                windows_sys::Win32::System::Registry::RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sub.as_ptr(),
                    0,
                    KEY_QUERY_VALUE,
                    &raw mut key,
                )
            };
            if open == 0 {
                drop(Key(key));
                return Ok(Some(false));
            }
            return Ok(None);
        }
        Ok(Some(false))
    }

    pub(crate) fn driver_service_undo(_dir: &Path) -> Result<String, String> {
        match marker_present()? {
            None => Ok("driver-service --undo: no service key; nothing to undo".to_owned()),
            Some(false) => Err(
                "driver-service --undo: the service key has no av-sim marker; left alone"
                    .to_owned(),
            ),
            Some(true) => {
                let sub = wide(&format!(r"{SERVICES}\{DRIVER_SERVICE}"));
                // SAFETY: predefined root and a NUL-terminated sub key we created.
                let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, sub.as_ptr()) };
                if rc != 0 {
                    return Err(format!("driver-service --undo: delete failed (error {rc})"));
                }
                // RegDeleteTreeW removes the values and subkeys; remove the key itself.
                let parent = wide(SERVICES);
                let name = wide(DRIVER_SERVICE);
                let mut key: HKEY = std::ptr::null_mut();
                // SAFETY: as above.
                let open = unsafe {
                    windows_sys::Win32::System::Registry::RegOpenKeyExW(
                        HKEY_LOCAL_MACHINE,
                        parent.as_ptr(),
                        0,
                        windows_sys::Win32::System::Registry::KEY_ALL_ACCESS,
                        &raw mut key,
                    )
                };
                if open != 0 {
                    return Err(format!("driver-service --undo: open failed (error {open})"));
                }
                let parent_key = Key(key);
                // SAFETY: open parent key and a NUL-terminated child name.
                let rc = unsafe {
                    windows_sys::Win32::System::Registry::RegDeleteKeyW(parent_key.0, name.as_ptr())
                };
                if rc != 0 && rc != ERROR_FILE_NOT_FOUND {
                    return Err(format!("driver-service --undo: delete failed (error {rc})"));
                }
                Ok("removed the throw-away service key".to_owned())
            }
        }
    }

    // ---- usb-autorun ---------------------------------------------------------------------

    fn diskpart(script: &str, dir: &Path, name: &str) -> Result<(), String> {
        let path = dir.join(name);
        // create_new: never overwrites (or writes through) anything that is already there.
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        // diskpart reads plain text; the marker line is a comment for it (`rem`).
        f.write_all(b"rem AV-SIM HARMLESS TEST FILE v1\n")
            .and_then(|()| f.write_all(script.as_bytes()))
            .map_err(|e| e.to_string())?;
        drop(f);
        let program = crate::platform_system_program("diskpart.exe")?;
        let code = crate::platform_spawn(&program, &["/s".to_owned(), path.display().to_string()]);
        let _ = fs::remove_file(&path);
        match code? {
            0 => Ok(()),
            c => Err(format!("diskpart exited with {c}")),
        }
    }

    pub(crate) fn usb_autorun(dir: &Path) -> Result<String, String> {
        let vhd = dir.join(USB_VHD);
        let mnt = dir.join(USB_MOUNT);
        if vhd.exists() || mnt.exists() {
            return Err(
                "usb-autorun: scratch disk or mount folder exists; run --undo first".to_owned(),
            );
        }
        fs::create_dir(&mnt).map_err(|e| format!("usb-autorun: {e}"))?;
        let result = (|| {
            diskpart(&usb_create_script(dir), dir, "avsim-diskpart-create.txt")?;
            let autorun = mnt.join("autorun.inf");
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&autorun)
                .map_err(|e| format!("cannot create {}: {e}", autorun.display()))?;
            f.write_all(b"; AV-SIM HARMLESS TEST FILE v1\r\n[autorun]\r\nlabel=AVSIM\r\n")
                .and_then(|()| f.sync_all())
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        })();
        let undo = usb_autorun_undo(dir);
        result.map_err(|e| format!("usb-autorun: {e}"))?;
        Ok(format!(
            "usb-autorun: wrote autorun.inf at the root of the scratch volume; {}",
            undo?
        ))
    }

    /// Dismounts the volume mounted at `mnt` (if it is a mount point) and removes the mount
    /// point. `Ok(false)` when `mnt` is not a mount point.
    fn dismount(mnt: &Path) -> Result<bool, String> {
        let mut point = mnt.as_os_str().to_owned();
        point.push("\\");
        let wpoint: Vec<u16> = point.encode_wide().chain(std::iter::once(0)).collect();
        let mut volume = vec![0u16; 64];
        let len = u32::try_from(volume.len()).unwrap_or(0);
        // SAFETY: NUL-terminated mount point with a trailing backslash; `volume` has `len` units.
        if unsafe { GetVolumeNameForVolumeMountPointW(wpoint.as_ptr(), volume.as_mut_ptr(), len) }
            == 0
        {
            return Ok(false);
        }
        let end = volume.iter().position(|c| *c == 0).unwrap_or(volume.len());
        let name = String::from_utf16_lossy(volume.get(..end).unwrap_or_default());
        // `\\?\Volume{GUID}` without the trailing backslash opens the volume itself.
        let wdev = wide(name.trim_end_matches('\\'));
        // SAFETY: NUL-terminated device path; plain CreateFileW.
        let h = unsafe {
            CreateFileW(
                wdev.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot open the scratch volume {name}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let vol = Owned(h);
        let mut got = 0u32;
        // A lock fails while others have files open; the dismount below closes them anyway.
        // SAFETY: valid volume handle; no buffers; synchronous call.
        let _ = unsafe {
            DeviceIoControl(
                vol.0,
                FSCTL_LOCK_VOLUME,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &raw mut got,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: as above.
        let ok = unsafe {
            DeviceIoControl(
                vol.0,
                FSCTL_DISMOUNT_VOLUME,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &raw mut got,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "cannot dismount the scratch volume {name}: {}",
                std::io::Error::last_os_error()
            ));
        }
        drop(vol);
        // SAFETY: the NUL-terminated mount point from above.
        if unsafe { DeleteVolumeMountPointW(wpoint.as_ptr()) } == 0 {
            return Err(format!(
                "cannot remove the mount point {}: {}",
                mnt.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(true)
    }

    /// Opens the virtual disk file `path` for detaching and querying (its own handle, by file).
    fn open_vhd(path: &Path) -> Result<Owned, u32> {
        let storage = VIRTUAL_STORAGE_TYPE {
            DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_UNKNOWN,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_UNKNOWN,
        };
        let mut params = OPEN_VIRTUAL_DISK_PARAMETERS {
            Version: OPEN_VIRTUAL_DISK_VERSION_1,
            ..OPEN_VIRTUAL_DISK_PARAMETERS::default()
        };
        params.Anonymous.Version1.RWDepth = OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT;
        let wpath = wide_path(path);
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: initialised storage type and parameters; NUL-terminated path; out pointer to a
        // local.
        let rc = unsafe {
            OpenVirtualDisk(
                &raw const storage,
                wpath.as_ptr(),
                VIRTUAL_DISK_ACCESS_DETACH | VIRTUAL_DISK_ACCESS_GET_INFO,
                OPEN_VIRTUAL_DISK_FLAG_NONE,
                &raw const params,
                &raw mut handle,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(Owned(handle))
    }

    /// Whether the disk behind `disk` is attached (only an attached disk has a physical path).
    fn attached(disk: &Owned) -> bool {
        let mut buf = vec![0u16; 260];
        let mut bytes = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(0);
        // SAFETY: valid virtual-disk handle with GET_INFO access; `buf` has `bytes` bytes.
        let rc = unsafe { GetVirtualDiskPhysicalPath(disk.0, &raw mut bytes, buf.as_mut_ptr()) };
        rc == 0
    }

    /// Detaches the virtual disk file `vhd` if it is attached, checking every return code;
    /// `Ok(false)` when it was not attached. The virtual-disk API is tried first, `diskpart`
    /// (selecting the disk by the same file) second; the disk must be detached afterwards.
    fn detach_vhd(dir: &Path, vhd: &Path) -> Result<bool, String> {
        let disk = open_vhd(vhd).map_err(|rc| format!("OpenVirtualDisk failed (error {rc})"))?;
        if !attached(&disk) {
            return Ok(false);
        }
        // SAFETY: valid virtual-disk handle opened with DETACH access.
        let rc = unsafe { DetachVirtualDisk(disk.0, DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
        drop(disk);
        if rc == 0 {
            return Ok(true);
        }
        diskpart(&usb_detach_script(dir), dir, "avsim-diskpart-detach.txt").map_err(|e| {
            format!("DetachVirtualDisk failed (error {rc}) and the diskpart detach failed: {e}")
        })?;
        let disk = open_vhd(vhd).map_err(|e| format!("OpenVirtualDisk failed (error {e})"))?;
        if attached(&disk) {
            return Err(format!(
                "the scratch disk is still attached (DetachVirtualDisk error {rc}, diskpart \
                 detach reported success)"
            ));
        }
        Ok(true)
    }

    pub(crate) fn usb_autorun_undo(dir: &Path) -> Result<String, String> {
        let vhd = dir.join(USB_VHD);
        let mnt = dir.join(USB_MOUNT);
        let mut done = Vec::new();
        if mnt.exists() && dismount(&mnt).map_err(|e| format!("usb-autorun --undo: {e}"))? {
            done.push("dismounted the scratch volume");
        }
        if vhd.exists() {
            if detach_vhd(dir, &vhd).map_err(|e| format!("usb-autorun --undo: {e}"))? {
                done.push("detached the scratch disk");
            }
            when_released(&vhd, || fs::remove_file(&vhd))
                .map_err(|e| format!("usb-autorun --undo: {e}"))?;
            done.push("removed the scratch disk");
        }
        if mnt.exists() {
            // Empty once the volume is gone; remove_dir refuses anything else.
            when_released(&mnt, || fs::remove_dir(&mnt))
                .map_err(|e| format!("usb-autorun --undo: {e}"))?;
            done.push("removed the mount folder");
        }
        Ok(if done.is_empty() {
            "nothing to undo".to_owned()
        } else {
            done.join(", ")
        })
    }

    // ---- remote-service-dryrun -----------------------------------------------------------

    pub(crate) fn remote_service_dryrun(_dir: &Path) -> Result<String, String> {
        let program = crate::platform_system_program("sc.exe")?;
        let args = remote_service_args();
        let code = crate::platform_spawn(&program, &args)?;
        if code == 0 {
            return Err("remote-service-dryrun: sc.exe unexpectedly succeeded".to_owned());
        }
        Ok(format!(
            "remote-service-dryrun: ran sc.exe {} (failed as intended, exit code {code})",
            args.join(" ")
        ))
    }

    // ---- hidden-share-write --------------------------------------------------------------

    pub(crate) fn hidden_share_write(dir: &Path) -> Result<String, String> {
        let folder = dir.join(SHARE_DIR);
        if folder.exists() {
            return Err("hidden-share-write: share folder exists; run --undo first".to_owned());
        }
        fs::create_dir(&folder).map_err(|e| format!("hidden-share-write: {e}"))?;
        let result = (|| {
            add_share(&folder)?;
            let target =
                std::path::PathBuf::from(format!(r"\\127.0.0.1\{SHARE_NAME}\{SHARE_FILE}"));
            write_marked(&target, "harmless text file with an executable's name\n")
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            if !is_marked(&folder.join(SHARE_FILE)) {
                return Err("the file did not arrive in the shared folder".to_owned());
            }
            fs::remove_file(&target).map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        })();
        let undo = hidden_share_undo(dir);
        result.map_err(|e| format!("hidden-share-write: {e}"))?;
        Ok(format!(
            "hidden-share-write: wrote {SHARE_FILE} through \\\\127.0.0.1\\{SHARE_NAME}; {}",
            undo?
        ))
    }

    fn add_share(folder: &Path) -> Result<(), String> {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // Everyone: full share access (file access is still governed by the folder's ACL,
        // which belongs to the test user).
        let sddl = wide("D:(A;;FA;;;WD)");
        // SAFETY: NUL-terminated SDDL; revision 1; out pointer to a local, freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &raw mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err("cannot build the share security descriptor".to_owned());
        }
        let mut name = wide(SHARE_NAME);
        let mut path = wide_path(folder);
        let mut remark = wide("av-sim harmless test share");
        let info = SHARE_INFO_502 {
            shi502_netname: name.as_mut_ptr(),
            shi502_type: STYPE_DISKTREE,
            shi502_remark: remark.as_mut_ptr(),
            shi502_permissions: ACCESS_ALL,
            shi502_max_uses: 4,
            shi502_current_uses: 0,
            shi502_path: path.as_mut_ptr(),
            shi502_passwd: std::ptr::null_mut(),
            shi502_reserved: 0,
            shi502_security_descriptor: sd,
        };
        let mut parm_err = 0u32;
        // SAFETY: local server (null); level 502 with a fully initialised SHARE_INFO_502 whose
        // strings and descriptor stay alive for the call.
        let rc = unsafe {
            NetShareAdd(
                std::ptr::null(),
                502,
                (&raw const info).cast(),
                &raw mut parm_err,
            )
        };
        // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(sd as HLOCAL) };
        if rc != 0 {
            return Err(format!(
                "NetShareAdd failed (error {rc}, parameter {parm_err})"
            ));
        }
        Ok(())
    }

    pub(crate) fn hidden_share_undo(dir: &Path) -> Result<String, String> {
        // Close the loopback connection first (the redirector caches handles and leases on the
        // shared folder), then the share, then the server-side session, so that no handle on
        // the folder stays open.
        let unc = wide(&format!(r"\\127.0.0.1\{SHARE_NAME}"));
        // SAFETY: NUL-terminated remote name; no flags; force = TRUE closes open files. "Not
        // connected" (2250) is the normal case after a clean run and is ignored.
        let _ = unsafe { WNetCancelConnection2W(unc.as_ptr(), 0, 1) };
        let name = wide(SHARE_NAME);
        // SAFETY: local server; NUL-terminated share name.
        let rc = unsafe { NetShareDel(std::ptr::null(), name.as_ptr(), 0) };
        let client = wide(r"\\127.0.0.1");
        // SAFETY: local server; NUL-terminated client name; any user. "No such session" (2312)
        // is ignored.
        let _ = unsafe { NetSessionDel(std::ptr::null(), client.as_ptr(), std::ptr::null()) };
        // 2310 = NERR_NetNameNotFound: no share.
        let mut done = Vec::new();
        match rc {
            0 => done.push("removed the share"),
            2310 => {}
            other => {
                return Err(format!(
                    "hidden-share-write --undo: NetShareDel error {other}"
                ));
            }
        }
        let folder = dir.join(SHARE_DIR);
        if folder.exists() {
            let file = folder.join(SHARE_FILE);
            if is_marked(&file) {
                when_released(&file, || fs::remove_file(&file))
                    .map_err(|e| format!("hidden-share-write --undo: {e}"))?;
            }
            when_released(&folder, || fs::remove_dir(&folder))
                .map_err(|e| format!("hidden-share-write --undo: {e}"))?;
            done.push("removed the share folder");
        }
        Ok(if done.is_empty() {
            "nothing to undo".to_owned()
        } else {
            done.join(", ")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diskpart_scripts_select_the_scratch_disk_by_file_only() {
        let dir = Path::new(r"C:\t\sim");
        let create = usb_create_script(dir);
        let detach = usb_detach_script(dir);
        for script in [&create, &detach] {
            assert!(
                !script.to_ascii_lowercase().contains("select disk"),
                "never select a disk by number: {script}"
            );
            assert!(script.contains("select vdisk file="), "{script}");
            assert!(script.contains(USB_VHD), "{script}");
        }
        assert!(create.contains("assign mount="));
        assert!(create.contains(USB_MOUNT));
        assert!(create.contains("remove all noerr"), "no drive letter");
        assert!(detach.contains("detach vdisk"));
    }

    #[test]
    fn remote_service_target_never_resolves() {
        let args = remote_service_args();
        assert_eq!(args.first().map(String::as_str), Some(r"\\avsim.invalid"));
        assert!(REMOTE_HOST.ends_with(".invalid"));
        assert!(args.iter().any(|a| a == "create"));
    }

    #[test]
    fn driver_image_is_inside_the_test_directory() {
        let p = driver_image_path(Path::new(r"C:\Users\u\AppData\Local\Temp\sim"));
        assert!(
            p.starts_with(r"\??\C:\Users\u\AppData\Local\Temp\sim"),
            "{p}"
        );
        assert!(p.ends_with(DRIVER_IMAGE), "{p}");
        assert!(SHARE_NAME.ends_with('$'));
    }
}
