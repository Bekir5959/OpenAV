// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Volume classification: platform-neutral parsing and decision logic behind the device-arrival
//! sensor (`win::arrival`).

use av_core::VolumeKind;

use crate::bytes::u32_at;

/// `BusTypeUsb`.
pub const BUS_TYPE_USB: u32 = 7;
/// `BusTypeSd`.
pub const BUS_TYPE_SD: u32 = 12;
/// `BusTypeMmc`.
pub const BUS_TYPE_MMC: u32 = 13;
/// `BusTypeVirtual` (VHD/VHDX, Storage Spaces virtual disks).
pub const BUS_TYPE_VIRTUAL: u32 = 14;
/// `BusTypeFileBackedVirtual` (mounted ISO/VHD image files).
pub const BUS_TYPE_FILE_BACKED_VIRTUAL: u32 = 15;

/// `DRIVE_REMOVABLE` (`GetDriveTypeW`).
pub const DRIVE_REMOVABLE: u32 = 2;
/// `DRIVE_REMOTE`.
pub const DRIVE_REMOTE: u32 = 4;
/// `DRIVE_CDROM`.
pub const DRIVE_CDROM: u32 = 5;

/// `GUID_DEVINTERFACE_VOLUME` (`53f5630d-b6bf-11d0-94f2-00a0c91efb8b`) in its in-memory layout.
pub const GUID_DEVINTERFACE_VOLUME_BYTES: [u8; 16] = [
    0x0d, 0x63, 0xf5, 0x53, 0xbf, 0xb6, 0xd0, 0x11, 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b,
];

/// Longest device interface path accepted from a notification, in UTF-16 units.
pub const MAX_INTERFACE_PATH: usize = 1024;

/// The fields of `STORAGE_DEVICE_DESCRIPTOR` the classifier needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageDescriptor {
    /// `RemovableMedia`: the media can be ejected (card readers, optical drives, some USB sticks).
    pub removable_media: bool,
    /// `BusType` (`STORAGE_BUS_TYPE`).
    pub bus_type: u32,
}

/// Parses the head of a `STORAGE_DEVICE_DESCRIPTOR` returned by `IOCTL_STORAGE_QUERY_PROPERTY`.
/// `None` when the buffer or the descriptor's own `Size` does not cover the `BusType` field.
#[must_use]
pub fn parse_storage_descriptor(output: &[u8]) -> Option<StorageDescriptor> {
    /// Offset of `BusType`; the descriptor must be at least this long plus the field.
    const BUS_TYPE_OFFSET: usize = 28;
    let size = usize::try_from(u32_at(output, 4)?).ok()?;
    if size < BUS_TYPE_OFFSET.saturating_add(4) {
        return None;
    }
    Some(StorageDescriptor {
        removable_media: *output.get(10)? != 0,
        bus_type: u32_at(output, BUS_TYPE_OFFSET)?,
    })
}

/// Decides the [`VolumeKind`] from the storage bus (if the device could be queried) and the
/// `GetDriveTypeW` result.
///
/// * USB, SD and MMC buses, removable media and `DRIVE_REMOVABLE` → `removable`; optical drives
///   (`DRIVE_CDROM`) too, unless the bus says the "disc" is a mounted image.
/// * `BusTypeVirtual` / `BusTypeFileBackedVirtual` → `virtual_disk` (mounted ISO/VHD/VHDX: treated
///   as untrusted, `docs/RESEARCH.md` §2).
/// * `DRIVE_REMOTE` → `network`.
#[must_use]
pub fn classify_volume(descriptor: Option<StorageDescriptor>, drive_type: u32) -> VolumeKind {
    let bus = descriptor.map(|d| d.bus_type);
    let virtual_disk = matches!(bus, Some(BUS_TYPE_VIRTUAL | BUS_TYPE_FILE_BACKED_VIRTUAL));
    let removable_bus = matches!(bus, Some(BUS_TYPE_USB | BUS_TYPE_SD | BUS_TYPE_MMC));
    let removable_media = descriptor.is_some_and(|d| d.removable_media);
    let removable_drive = matches!(drive_type, DRIVE_REMOVABLE | DRIVE_CDROM);
    VolumeKind {
        removable: removable_bus || (!virtual_disk && (removable_media || removable_drive)),
        virtual_disk,
        network: drive_type == DRIVE_REMOTE,
    }
}

/// Turns a volume root (`E:\`, `E:`, `\\?\Volume{guid}\`) into the path that opens the volume
/// *device* (`\\.\E:`, `\\?\Volume{guid}`): a root path with a trailing backslash would open the
/// root directory instead. `None` for anything that is not a drive letter or volume GUID root
/// (for example UNC shares, which have no volume device).
#[must_use]
pub fn volume_device_path(root: &str) -> Option<String> {
    let trimmed = root.trim_end_matches('\\');
    let drive = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .unwrap_or(trimmed);
    let mut chars = drive.chars();
    if let (Some(letter), Some(':'), None) = (chars.next(), chars.next(), chars.next())
        && letter.is_ascii_alphabetic()
    {
        return Some(format!(r"\\.\{letter}:"));
    }
    let guid = trimmed.strip_prefix(r"\\?\Volume{")?.strip_suffix('}')?;
    let valid = guid.len() == 36 && guid.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    valid.then(|| trimmed.to_string())
}

/// Extracts the device interface path from a `CM_NOTIFY_EVENT_DATA` blob delivered to a
/// `CM_Register_Notification` callback (`event_data_size` bytes).
///
/// Returns the symbolic link (UTF-16, without the terminating NUL) when the event is a device
/// interface event for `GUID_DEVINTERFACE_VOLUME`; `None` for other filter types or classes, a
/// missing terminator, an empty or over-long path.
#[must_use]
pub fn parse_interface_event(event_data: &[u8]) -> Option<Vec<u16>> {
    /// `CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE`.
    const FILTER_TYPE_DEVICE_INTERFACE: u32 = 0;
    /// `FilterType` (4) + `Reserved` (4).
    const GUID_OFFSET: usize = 8;
    /// The class GUID is followed by the NUL-terminated symbolic link.
    const LINK_OFFSET: usize = 24;

    if u32_at(event_data, 0)? != FILTER_TYPE_DEVICE_INTERFACE {
        return None;
    }
    if event_data.get(GUID_OFFSET..LINK_OFFSET)? != GUID_DEVINTERFACE_VOLUME_BYTES {
        return None;
    }
    let units = crate::bytes::utf16le_units(event_data.get(LINK_OFFSET..)?);
    let len = units.iter().position(|&u| u == 0)?;
    if len == 0 || len > MAX_INTERFACE_PATH {
        return None;
    }
    units.get(..len).map(<[u16]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(bus: u32, removable: bool) -> Vec<u8> {
        let mut d = vec![0u8; 40];
        d[..4].copy_from_slice(&40u32.to_le_bytes());
        d[4..8].copy_from_slice(&40u32.to_le_bytes());
        d[10] = u8::from(removable);
        d[28..32].copy_from_slice(&bus.to_le_bytes());
        d
    }

    #[test]
    fn storage_descriptor() {
        assert_eq!(
            parse_storage_descriptor(&descriptor(BUS_TYPE_USB, true)),
            Some(StorageDescriptor {
                removable_media: true,
                bus_type: BUS_TYPE_USB
            })
        );
        // Too short, or the descriptor's own size does not cover BusType.
        assert_eq!(parse_storage_descriptor(&descriptor(7, false)[..31]), None);
        let mut small = descriptor(7, false);
        small[4..8].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(parse_storage_descriptor(&small), None);
        assert_eq!(parse_storage_descriptor(&[]), None);
    }

    #[test]
    fn classification() {
        let d = |bus, removable_media| {
            Some(StorageDescriptor {
                removable_media,
                bus_type: bus,
            })
        };
        let kind = |removable, virtual_disk, network| VolumeKind {
            removable,
            virtual_disk,
            network,
        };
        const FIXED: u32 = 3;
        const SATA: u32 = 11;
        // USB stick that reports itself as a fixed disk, SD card, card reader.
        assert_eq!(
            classify_volume(d(BUS_TYPE_USB, false), FIXED),
            kind(true, false, false)
        );
        assert_eq!(
            classify_volume(d(BUS_TYPE_SD, true), DRIVE_REMOVABLE),
            kind(true, false, false)
        );
        assert_eq!(
            classify_volume(d(BUS_TYPE_MMC, false), FIXED),
            kind(true, false, false)
        );
        // Internal disk.
        assert_eq!(
            classify_volume(d(SATA, false), FIXED),
            kind(false, false, false)
        );
        // Mounted VHD and mounted ISO (the latter shows up as a CD-ROM drive).
        assert_eq!(
            classify_volume(d(BUS_TYPE_VIRTUAL, false), FIXED),
            kind(false, true, false)
        );
        assert_eq!(
            classify_volume(d(BUS_TYPE_FILE_BACKED_VIRTUAL, true), DRIVE_CDROM),
            kind(false, true, false)
        );
        // Physical optical drive.
        assert_eq!(
            classify_volume(d(SATA, true), DRIVE_CDROM),
            kind(true, false, false)
        );
        // Device could not be queried: fall back to the drive type.
        assert_eq!(
            classify_volume(None, DRIVE_REMOVABLE),
            kind(true, false, false)
        );
        assert_eq!(
            classify_volume(None, DRIVE_REMOTE),
            kind(false, false, true)
        );
        assert_eq!(classify_volume(None, FIXED), VolumeKind::default());
    }

    #[test]
    fn device_paths() {
        assert_eq!(volume_device_path(r"E:\").as_deref(), Some(r"\\.\E:"));
        assert_eq!(volume_device_path("c:").as_deref(), Some(r"\\.\c:"));
        assert_eq!(volume_device_path(r"\\?\D:\").as_deref(), Some(r"\\.\D:"));
        let guid = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}";
        assert_eq!(
            volume_device_path(&format!(r"{guid}\")).as_deref(),
            Some(guid)
        );
        assert_eq!(volume_device_path(guid).as_deref(), Some(guid));
        for bad in [
            "",
            r"\",
            r"E:\dir",
            r"\\server\share\",
            r"1:\",
            r"\\?\Volume{xyz}\",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\dir",
            r"\\.\PhysicalDrive0",
        ] {
            assert_eq!(volume_device_path(bad), None, "{bad}");
        }
    }

    fn event(filter: u32, guid: [u8; 16], link: &str, terminate: bool) -> Vec<u8> {
        let mut e = filter.to_le_bytes().to_vec();
        e.extend_from_slice(&0u32.to_le_bytes());
        e.extend_from_slice(&guid);
        e.extend(link.encode_utf16().flat_map(u16::to_le_bytes));
        if terminate {
            e.extend_from_slice(&[0, 0]);
        }
        e
    }

    #[test]
    fn interface_event() {
        let link = r"\\?\STORAGE#Volume#_??_USBSTOR#Disk#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
        let wide: Vec<u16> = link.encode_utf16().collect();
        let good = event(0, GUID_DEVINTERFACE_VOLUME_BYTES, link, true);
        assert_eq!(parse_interface_event(&good), Some(wide));
        // Wrong filter type, wrong class, no terminator, empty, too long, truncated header.
        assert_eq!(
            parse_interface_event(&event(1, GUID_DEVINTERFACE_VOLUME_BYTES, link, true)),
            None
        );
        assert_eq!(parse_interface_event(&event(0, [0; 16], link, true)), None);
        assert_eq!(
            parse_interface_event(&event(0, GUID_DEVINTERFACE_VOLUME_BYTES, link, false)),
            None
        );
        assert_eq!(
            parse_interface_event(&event(0, GUID_DEVINTERFACE_VOLUME_BYTES, "", true)),
            None
        );
        let long = "x".repeat(MAX_INTERFACE_PATH + 1);
        assert_eq!(
            parse_interface_event(&event(0, GUID_DEVINTERFACE_VOLUME_BYTES, &long, true)),
            None
        );
        assert_eq!(parse_interface_event(&good[..20]), None);
        assert_eq!(parse_interface_event(&[]), None);
    }
}
