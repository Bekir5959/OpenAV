// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Which volumes the filter attaches to (D-201).
//!
//! Local disk volumes (fixed and removable — USB execution is a goal, P-4) and optical/UDF media
//! (ISO mounts are a common delivery route) are attached. Network redirectors are declined in this
//! phase: their image mappings go through the redirector's own caching and a verdict request would
//! make every network load wait on the service (blind spot T-270, documented). Named pipes and
//! mailslots are never attached (the registration does not opt into them).

/// The file-system kind, mapped from `FLT_FILESYSTEM_TYPE` by the kernel crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    /// NTFS.
    Ntfs,
    /// ReFS.
    Refs,
    /// FAT12/16/32.
    Fat,
    /// exFAT.
    ExFat,
    /// CDFS or UDF (optical media, mounted ISO images).
    Optical,
    /// RAW, network redirectors and anything else.
    Other,
}

/// The volume's device type, mapped from `FILE_DEVICE_*` by the kernel crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    /// `FILE_DEVICE_DISK_FILE_SYSTEM`.
    Disk,
    /// `FILE_DEVICE_CD_ROM_FILE_SYSTEM`.
    CdRom,
    /// `FILE_DEVICE_NETWORK_FILE_SYSTEM`.
    Network,
    /// Anything else.
    Other,
}

/// Whether to attach an instance to the volume.
#[must_use]
pub const fn should_attach(fs: FsKind, device: DeviceKind) -> bool {
    match device {
        DeviceKind::Disk => matches!(
            fs,
            FsKind::Ntfs | FsKind::Refs | FsKind::Fat | FsKind::ExFat | FsKind::Optical
        ),
        DeviceKind::CdRom => matches!(fs, FsKind::Optical | FsKind::Fat | FsKind::ExFat),
        DeviceKind::Network | DeviceKind::Other => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_file_systems_are_attached() {
        for fs in [
            FsKind::Ntfs,
            FsKind::Refs,
            FsKind::Fat,
            FsKind::ExFat,
            FsKind::Optical,
        ] {
            assert!(should_attach(fs, DeviceKind::Disk), "{fs:?}");
        }
        assert!(should_attach(FsKind::Optical, DeviceKind::CdRom));
    }

    #[test]
    fn network_raw_and_unknown_are_declined() {
        for fs in [
            FsKind::Ntfs,
            FsKind::Refs,
            FsKind::Fat,
            FsKind::ExFat,
            FsKind::Optical,
            FsKind::Other,
        ] {
            assert!(!should_attach(fs, DeviceKind::Network), "{fs:?}");
            assert!(!should_attach(fs, DeviceKind::Other), "{fs:?}");
        }
        assert!(!should_attach(FsKind::Other, DeviceKind::Disk));
        assert!(!should_attach(FsKind::Other, DeviceKind::CdRom));
    }
}
