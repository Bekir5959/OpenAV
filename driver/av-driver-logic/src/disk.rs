// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Raw-disk protection (Phase 13 WP 6, D-444): what the disk upper filter `av-disk` checks and
//! what it does with a request.
//!
//! The filter sits on every disk's device stack (an upper filter of the disk class) and sees the
//! requests a program sends to `\\.\PhysicalDriveN`. It guards the **boot area**: the first
//! [`BOOT_AREA_BYTES`] bytes of the disk, which hold the MBR or the protective MBR, the primary
//! GPT header and partition entries and the gap where boot code and bootkits live (on an old
//! layout whose first partition starts at sector 63, also that partition's boot sector). A
//! request is a *boot-area change* when it is
//!
//! - a write (`IRP_MJ_WRITE`) whose start offset lies in the boot area;
//! - a partition-table rewrite (`IOCTL_DISK_SET_DRIVE_LAYOUT(_EX)`, `IOCTL_DISK_CREATE_DISK`,
//!   `IOCTL_DISK_DELETE_DRIVE_LAYOUT`, `IOCTL_DISK_SET_PARTITION_INFO(_EX)`,
//!   `IOCTL_DISK_GROW_PARTITION`) or a change of the disk's visible size (ATA SET MAX ADDRESS);
//! - a SCSI, ATA or NVMe pass-through command that writes from a block in the boot area (the
//!   block number is compared at 512 bytes per block, which over-protects 4 KiB-sector disks), or
//!   that wipes or locks the medium whatever its address (SCSI FORMAT UNIT, UNMAP, SANITIZE, the
//!   variable-length CDBs; ATA DATA SET MANAGEMENT, SANITIZE, SECURITY ERASE UNIT, SECURITY SET
//!   PASSWORD; NVMe Format NVM, Sanitize, Dataset Management). ATA commands inside a SCSI CDB
//!   (ATA PASS-THROUGH(12)/(16), SAT) are judged as ATA commands (audit I-2, D-449);
//! - a data-set management request (`IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES`, TRIM) that
//!   destroys a range starting in the boot area or the whole disk, or
//!   `IOCTL_STORAGE_REINITIALIZE_MEDIA` (audit M-1, D-451).
//!
//! Not judged (T-480): firmware downloads (ATA DOWNLOAD MICROCODE 0x92/0x93, SCSI WRITE BUFFER
//! 0x3B), `IOCTL_SCSI_MINIPORT` (miniport-defined contents; SMART tools use it) and vendor-specific
//! NVMe commands.
//!
//! Requests from kernel mode (file systems, the partition manager, the volume manager) always
//! pass. A user-mode request passes when its process image is one of Windows' own disk tools in
//! `<SystemRoot>\System32` ([`ALLOWED_TOOLS`]) on the system volume. Anything else is recorded
//! (audit, the default) or refused with `STATUS_ACCESS_DENIED` (enforce). Every malformed or
//! unreadable request is passed: the filter fails open (the lower drivers validate the buffers).

/// Bytes at the start of a disk that make up the guarded boot area (1 MiB: everything before the
/// first partition of a disk partitioned by Windows Vista or later).
pub const BOOT_AREA_BYTES: u64 = 1 << 20;

/// Block size used for the block addresses of pass-through commands.
pub const PASS_THROUGH_BLOCK: u64 = 512;

/// Blocks of [`PASS_THROUGH_BLOCK`] bytes in the boot area.
pub const BOOT_AREA_BLOCKS: u64 = BOOT_AREA_BYTES / PASS_THROUGH_BLOCK;

/// `CTL_CODE` of the I/O controls the filter inspects (checked against the WDK headers at compile
/// time in `av-disk`).
pub mod ioctl {
    /// `IOCTL_DISK_SET_PARTITION_INFO`.
    pub const DISK_SET_PARTITION_INFO: u32 = 0x0007_C008;
    /// `IOCTL_DISK_SET_DRIVE_LAYOUT`.
    pub const DISK_SET_DRIVE_LAYOUT: u32 = 0x0007_C010;
    /// `IOCTL_DISK_SET_PARTITION_INFO_EX`.
    pub const DISK_SET_PARTITION_INFO_EX: u32 = 0x0007_C04C;
    /// `IOCTL_DISK_SET_DRIVE_LAYOUT_EX`.
    pub const DISK_SET_DRIVE_LAYOUT_EX: u32 = 0x0007_C054;
    /// `IOCTL_DISK_CREATE_DISK`.
    pub const DISK_CREATE_DISK: u32 = 0x0007_C058;
    /// `IOCTL_DISK_DELETE_DRIVE_LAYOUT`.
    pub const DISK_DELETE_DRIVE_LAYOUT: u32 = 0x0007_C100;
    /// `IOCTL_SCSI_PASS_THROUGH`.
    pub const SCSI_PASS_THROUGH: u32 = 0x0004_D004;
    /// `IOCTL_SCSI_PASS_THROUGH_DIRECT`.
    pub const SCSI_PASS_THROUGH_DIRECT: u32 = 0x0004_D014;
    /// `IOCTL_ATA_PASS_THROUGH`.
    pub const ATA_PASS_THROUGH: u32 = 0x0004_D02C;
    /// `IOCTL_ATA_PASS_THROUGH_DIRECT`.
    pub const ATA_PASS_THROUGH_DIRECT: u32 = 0x0004_D030;
    /// `IOCTL_SCSI_PASS_THROUGH_EX`.
    pub const SCSI_PASS_THROUGH_EX: u32 = 0x0004_D044;
    /// `IOCTL_SCSI_PASS_THROUGH_DIRECT_EX`.
    pub const SCSI_PASS_THROUGH_DIRECT_EX: u32 = 0x0004_D048;
    /// `IOCTL_DISK_GROW_PARTITION`.
    pub const DISK_GROW_PARTITION: u32 = 0x0007_C0D0;
    /// `IOCTL_STORAGE_PROTOCOL_COMMAND`.
    pub const STORAGE_PROTOCOL_COMMAND: u32 = 0x002D_D3C0;
    /// `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES`.
    pub const STORAGE_MANAGE_DATA_SET_ATTRIBUTES: u32 = 0x002D_9404;
    /// `IOCTL_STORAGE_REINITIALIZE_MEDIA`.
    pub const STORAGE_REINITIALIZE_MEDIA: u32 = 0x002D_9640;
}

/// Byte offsets inside the pass-through structures (`ntddscsi.h`, checked against the WDK headers
/// in `av-disk`). The `_32` values are the layouts a 32-bit process sends on 64-bit Windows.
pub mod layout {
    /// `SCSI_PASS_THROUGH(_DIRECT)`: `CdbLength` (`UCHAR`), 64-bit and 32-bit layouts.
    pub const SPT_CDB_LENGTH: usize = 6;
    /// `SCSI_PASS_THROUGH(_DIRECT)`: `Cdb[16]`, 64-bit.
    pub const SPT_CDB: usize = 36;
    /// `SCSI_PASS_THROUGH32(_DIRECT32)`: `Cdb[16]`.
    pub const SPT_CDB_32: usize = 28;
    /// `SCSI_PASS_THROUGH(_DIRECT)_EX`: `CdbLength` (`ULONG`), 64-bit and 32-bit layouts.
    pub const SPTX_CDB_LENGTH: usize = 8;
    /// `SCSI_PASS_THROUGH(_DIRECT)_EX`: `Cdb[]`, 64-bit.
    pub const SPTX_CDB: usize = 56;
    /// `SCSI_PASS_THROUGH(_DIRECT)32_EX`: `Cdb[]`.
    pub const SPTX_CDB_32: usize = 48;
    /// `ATA_PASS_THROUGH_EX` / `_DIRECT`: `AtaFlags` (`USHORT`), both layouts.
    pub const ATA_FLAGS: usize = 2;
    /// `ATA_PASS_THROUGH_EX` / `_DIRECT`: `PreviousTaskFile[8]`, 64-bit.
    pub const ATA_PREVIOUS: usize = 32;
    /// `ATA_PASS_THROUGH_EX32` / `_DIRECT32`: `PreviousTaskFile[8]`.
    pub const ATA_PREVIOUS_32: usize = 24;
    /// `ATA_PASS_THROUGH_EX` / `_DIRECT`: `CurrentTaskFile[8]`, 64-bit.
    pub const ATA_CURRENT: usize = 40;
    /// `ATA_PASS_THROUGH_EX32` / `_DIRECT32`: `CurrentTaskFile[8]`.
    pub const ATA_CURRENT_32: usize = 32;
    /// `ATA_FLAGS_48BIT_COMMAND`: the previous task file holds the high address bytes.
    pub const ATA_FLAGS_48BIT_COMMAND: u16 = 0x08;
    /// `STORAGE_PROTOCOL_COMMAND`: `ProtocolType` (`ULONG`; the structure has one layout).
    pub const SPC_PROTOCOL_TYPE: usize = 8;
    /// `STORAGE_PROTOCOL_COMMAND`: `CommandSpecific` (`ULONG`).
    pub const SPC_COMMAND_SPECIFIC: usize = 56;
    /// `STORAGE_PROTOCOL_COMMAND`: `Command[]`.
    pub const SPC_COMMAND: usize = 80;
    /// `ProtocolTypeNvme`.
    pub const PROTOCOL_TYPE_NVME: u32 = 3;
    /// `STORAGE_PROTOCOL_SPECIFIC_NVME_ADMIN_COMMAND`.
    pub const NVME_ADMIN_COMMAND: u32 = 1;
    /// `STORAGE_PROTOCOL_SPECIFIC_NVME_NVM_COMMAND`.
    pub const NVME_NVM_COMMAND: u32 = 2;
    /// Bytes of an NVMe command.
    pub const NVME_COMMAND_LENGTH: usize = 64;
    /// `DEVICE_MANAGE_DATA_SET_ATTRIBUTES`: `Action` (`ULONG`; the structure has one layout).
    pub const DSM_ACTION: usize = 4;
    /// `DEVICE_MANAGE_DATA_SET_ATTRIBUTES`: `Flags` (`ULONG`).
    pub const DSM_FLAGS: usize = 8;
    /// `DEVICE_MANAGE_DATA_SET_ATTRIBUTES`: `DataSetRangesOffset` (`ULONG`).
    pub const DSM_RANGES_OFFSET: usize = 20;
    /// `DEVICE_MANAGE_DATA_SET_ATTRIBUTES`: `DataSetRangesLength` (`ULONG`).
    pub const DSM_RANGES_LENGTH: usize = 24;
    /// Bytes of a `DEVICE_DATA_SET_RANGE` (`StartingOffset`, `LengthInBytes`).
    pub const DSM_RANGE: usize = 16;
    /// `DeviceDsmActionFlag_NonDestructive`: the action changes no data.
    pub const DSM_ACTION_NON_DESTRUCTIVE: u32 = 0x8000_0000;
    /// `DEVICE_DSM_FLAG_ENTIRE_DATA_SET_RANGE`: the action covers the whole device.
    pub const DSM_FLAG_ENTIRE_DATA_SET_RANGE: u32 = 1;
}

/// Mode of the disk filter, read from the service's `Parameters\Mode` value when the driver loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskMode {
    /// Boot-area changes are recorded and proceed (the default: passive first, D-41).
    Audit,
    /// Boot-area changes from programs outside the allow list are refused.
    Enforce,
}

impl DiskMode {
    /// The mode for a `Parameters\Mode` `REG_DWORD` (`None`: missing or unreadable). Only `1`
    /// enforces; anything else, including a missing value, audits.
    #[must_use]
    pub const fn from_registry(value: Option<u32>) -> Self {
        match value {
            Some(1) => Self::Enforce,
            _ => Self::Audit,
        }
    }
}

/// Why a request is a boot-area change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A write, or a destructive data-set management range, that starts in the boot area.
    BootAreaWrite = 1,
    /// A partition-table rewrite or a change of the disk's visible size.
    Layout = 2,
    /// A pass-through write that starts in the boot area.
    PassThroughWrite = 3,
    /// A command that wipes or locks the medium.
    PassThroughWipe = 4,
}

/// What the filter does with one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskAction {
    /// Pass it down without a record.
    Pass,
    /// Pass it down and record it.
    Audit,
    /// Complete it with `STATUS_ACCESS_DENIED` and record it.
    Deny,
}

/// The process that sent a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requestor<'a> {
    /// A kernel-mode request.
    Kernel,
    /// A user-mode request whose process image is known: its NT path
    /// (`\Device\HarddiskVolumeN\...`) and the target of `\SystemRoot`
    /// (`\Device\HarddiskVolumeN\Windows`).
    User {
        /// NT path of the process image.
        image: &'a [u16],
        /// NT path of the Windows directory.
        system_root: &'a [u16],
    },
    /// A user-mode request whose process image could not be read.
    UnknownUser,
}

/// Windows' own disk tools allowed to change the boot area: the Virtual Disk Service (Disk
/// Management, its loader), `diskpart`, the Storage Management Provider host and the Windows
/// Backup engine, all in `<SystemRoot>\System32`.
pub const ALLOWED_TOOLS: &[&str] = &[
    "vds.exe",
    "vdsldr.exe",
    "diskpart.exe",
    "smphost.exe",
    "wbengine.exe",
];

const BACKSLASH: u16 = b'\\' as u16;

/// Case-insensitive (ASCII) equality of UTF-16 text and an ASCII string.
fn eq_ascii(text: &[u16], ascii: &str) -> bool {
    text.len() == ascii.len()
        && text
            .iter()
            .zip(ascii.bytes())
            .all(|(&unit, byte)| u8::try_from(unit).is_ok_and(|u| u.eq_ignore_ascii_case(&byte)))
}

/// Case-insensitive (ASCII letters only; other units compare exactly) equality of two UTF-16
/// strings.
fn eq_fold(a: &[u16], b: &[u16]) -> bool {
    fn fold(unit: u16) -> u16 {
        if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
            unit | 0x20
        } else {
            unit
        }
    }
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| fold(x) == fold(y))
}

/// Whether `image` is `<system_root>\System32\<tool>` for a tool in [`ALLOWED_TOOLS`].
#[must_use]
pub fn allowed_image(image: &[u16], system_root: &[u16]) -> bool {
    if system_root.is_empty() || system_root.last() == Some(&BACKSLASH) {
        return false;
    }
    let Some((root, rest)) = image.split_at_checked(system_root.len()) else {
        return false;
    };
    if !eq_fold(root, system_root) {
        return false;
    }
    // rest = "\System32\<tool>"
    let mut parts = rest.split(|&unit| unit == BACKSLASH);
    let (Some(lead), Some(dir), Some(tool), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    lead.is_empty()
        && eq_ascii(dir, "System32")
        && ALLOWED_TOOLS.iter().any(|allowed| eq_ascii(tool, allowed))
}

/// The reason a write of `length` bytes at byte `offset` is a boot-area change, if it is one.
#[must_use]
pub const fn classify_write(offset: u64, length: u64) -> Option<Reason> {
    if length > 0 && offset < BOOT_AREA_BYTES {
        Some(Reason::BootAreaWrite)
    } else {
        None
    }
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

/// The reason a SCSI command descriptor block is a boot-area change, if it is one. A CDB shorter
/// than its operation code's length is judged as if padded with zeros (the bytes a device would
/// see beyond it are not the caller's to hide an address in; audit I-2). An empty CDB is passed.
#[must_use]
pub fn classify_cdb(cdb: &[u8]) -> Option<Reason> {
    if cdb.is_empty() {
        return None;
    }
    let mut full = [0u8; 16];
    for (to, from) in full.iter_mut().zip(cdb) {
        *to = *from;
    }
    let [
        op,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        _,
    ] = full;
    let block = match op {
        // FORMAT UNIT, UNMAP, SANITIZE, variable-length CDBs (WRITE(32), ATA PASS-THROUGH(32)
        // and others).
        0x04 | 0x42 | 0x48 | 0x7F => return Some(Reason::PassThroughWipe),
        // WRITE(6): 21-bit block address.
        0x0A => be(&[b1 & 0x1F, b2, b3]),
        // WRITE(10), WRITE AND VERIFY(10), WRITE LONG(10), WRITE SAME(10), WRITE(12), WRITE AND
        // VERIFY(12).
        0x2A | 0x2E | 0x3F | 0x41 | 0xAA | 0xAE => be(&[b2, b3, b4, b5]),
        // WRITE(16), WRITE AND VERIFY(16), WRITE SAME(16), COMPARE AND WRITE.
        0x8A | 0x8E | 0x93 | 0x89 => be(&[b2, b3, b4, b5, b6, b7, b8, b9]),
        // SERVICE ACTION OUT(16) / WRITE LONG(16).
        0x9F if b1 & 0x1F == 0x11 => be(&[b2, b3, b4, b5, b6, b7, b8, b9]),
        // ATA PASS-THROUGH(12) and (16) (SAT): the ATA command inside decides. Protocols 0, 1
        // (resets) and 15 (return response information) send no command.
        0xA1 | 0x85 if matches!((b1 >> 1) & 0x0F, 0 | 1 | 15) => return None,
        0xA1 => return classify_ata(0, &[0; 8], &[b3, b4, b5, b6, b7, b8, b9, 0]),
        0x85 => {
            let flags = if b1 & 1 == 0 {
                0
            } else {
                layout::ATA_FLAGS_48BIT_COMMAND
            };
            return classify_ata(
                flags,
                &[b3, b5, b7, b9, b11, 0, 0, 0],
                &[b4, b6, b8, b10, b12, b13, b14, 0],
            );
        }
        _ => return None,
    };
    (block < BOOT_AREA_BLOCKS).then_some(Reason::PassThroughWrite)
}

/// The reason an ATA command (task files of `ATA_PASS_THROUGH_EX`) is a boot-area change, if it
/// is one. Whether the command addresses 48 bits follows from its operation code, never from the
/// caller's flags; `flags` only says whether `previous` was sent at all (without
/// `ATA_FLAGS_48BIT_COMMAND` the high address bytes count as zero, the lowest block the command
/// can mean). A 28-bit command in CHS mode (device bit 6 clear) is judged by its cylinder, which
/// never exceeds its block number.
#[must_use]
pub fn classify_ata(flags: u16, previous: &[u8; 8], current: &[u8; 8]) -> Option<Reason> {
    let [features, _, low, mid, high, device, command, _] = *current;
    let extended = match command {
        // DATA SET MANAGEMENT (TRIM) and its XL form, SEND FPDMA QUEUED (queued TRIM), SANITIZE,
        // SECURITY SET PASSWORD (locks the disk at the next power cycle), SECURITY ERASE UNIT.
        0x06 | 0x07 | 0x64 | 0xB4 | 0xF1 | 0xF4 => return Some(Reason::PassThroughWipe),
        // SET MAX ADDRESS EXT; SET MAX ADDRESS and its password and lock features (not UNLOCK
        // and FREEZE LOCK): the disk's visible size changes or is locked.
        0x37 => return Some(Reason::Layout),
        0xF9 if !matches!(features, 0x03 | 0x04) => return Some(Reason::Layout),
        // WRITE SECTORS EXT, WRITE DMA (QUEUED) EXT, WRITE MULTIPLE EXT, WRITE STREAM (DMA) EXT,
        // WRITE DMA FUA EXT, WRITE DMA QUEUED FUA EXT, WRITE UNCORRECTABLE EXT, WRITE FPDMA
        // QUEUED, WRITE MULTIPLE FUA EXT.
        0x34..=0x36 | 0x39..=0x3B | 0x3D | 0x3E | 0x45 | 0x61 | 0xCE => true,
        // WRITE SECTORS (and LONG), CFA WRITE SECTORS WITHOUT ERASE, WRITE VERIFY, WRITE
        // MULTIPLE, WRITE DMA, WRITE DMA QUEUED, CFA WRITE MULTIPLE WITHOUT ERASE.
        0x30..=0x33 | 0x38 | 0x3C | 0xC5 | 0xCA..=0xCD => false,
        _ => return None,
    };
    let low24 = u64::from(low) | (u64::from(mid) << 8) | (u64::from(high) << 16);
    let block = if extended {
        if flags & layout::ATA_FLAGS_48BIT_COMMAND == 0 {
            low24
        } else {
            let [_, _, plow, pmid, phigh, _, _, _] = *previous;
            low24 | (u64::from(plow) << 24) | (u64::from(pmid) << 32) | (u64::from(phigh) << 40)
        }
    } else if device & 0x40 == 0 {
        // CHS: block = (cylinder * heads + head) * sectors + sector - 1 >= cylinder.
        u64::from(mid) | (u64::from(high) << 8)
    } else {
        low24 | (u64::from(device & 0x0F) << 24)
    };
    (block < BOOT_AREA_BLOCKS).then_some(Reason::PassThroughWrite)
}

fn le32(input: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = input.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

/// The reason an NVMe command sent through `IOCTL_STORAGE_PROTOCOL_COMMAND` is a boot-area
/// change, if it is one. Other protocols and vendor-specific operation codes are passed.
fn classify_protocol_command(input: &[u8]) -> Option<Reason> {
    if le32(input, layout::SPC_PROTOCOL_TYPE)? != layout::PROTOCOL_TYPE_NVME {
        return None;
    }
    let kind = le32(input, layout::SPC_COMMAND_SPECIFIC)?;
    let end = layout::SPC_COMMAND.checked_add(layout::NVME_COMMAND_LENGTH)?;
    let command = input.get(layout::SPC_COMMAND..end)?;
    let opcode = *command.first()?;
    match (kind, opcode) {
        // Format NVM, Sanitize.
        (layout::NVME_ADMIN_COMMAND, 0x80 | 0x84) => Some(Reason::PassThroughWipe),
        // Dataset Management (deallocate).
        (layout::NVME_NVM_COMMAND, 0x09) => Some(Reason::PassThroughWipe),
        // Write, Write Uncorrectable, Write Zeroes, Copy: the starting LBA is CDW10/CDW11.
        (layout::NVME_NVM_COMMAND, 0x01 | 0x04 | 0x08 | 0x19) => {
            let block = u64::from(le32(command, 40)?) | (u64::from(le32(command, 44)?) << 32);
            (block < BOOT_AREA_BLOCKS).then_some(Reason::PassThroughWrite)
        }
        _ => None,
    }
}

/// The reason an `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` request is a boot-area change, if it
/// is one: a destructive action (TRIM and every action without the non-destructive flag) on the
/// whole device or on a range that starts in the boot area.
fn classify_data_set(input: &[u8]) -> Option<Reason> {
    if le32(input, layout::DSM_ACTION)? & layout::DSM_ACTION_NON_DESTRUCTIVE != 0 {
        return None;
    }
    if le32(input, layout::DSM_FLAGS)? & layout::DSM_FLAG_ENTIRE_DATA_SET_RANGE != 0 {
        return Some(Reason::PassThroughWipe);
    }
    let at = usize::try_from(le32(input, layout::DSM_RANGES_OFFSET)?).ok()?;
    let length = usize::try_from(le32(input, layout::DSM_RANGES_LENGTH)?).ok()?;
    // Ranges cut off by the end of the buffer are judged as far as they are there.
    let ranges = input.get(at..)?;
    let ranges = ranges.get(..length).unwrap_or(ranges);
    ranges
        .chunks_exact(layout::DSM_RANGE)
        .any(|range| {
            let (start, bytes) = range.split_at(8);
            // A negative StartingOffset reads as a huge one; the lower drivers refuse it.
            le64(start) < BOOT_AREA_BYTES && le64(bytes) > 0
        })
        .then_some(Reason::BootAreaWrite)
}

fn le64(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

fn array8(input: &[u8], at: usize) -> Option<[u8; 8]> {
    input.get(at..at.checked_add(8)?)?.try_into().ok()
}

/// The reason a device I/O control is a boot-area change, if it is one. `input` is the request's
/// system buffer (all inspected controls are `METHOD_BUFFERED`), `wow64` whether a 32-bit process
/// sent it. An input too short for its structure is passed.
#[must_use]
pub fn classify_ioctl(code: u32, input: &[u8], wow64: bool) -> Option<Reason> {
    match code {
        ioctl::DISK_SET_PARTITION_INFO
        | ioctl::DISK_SET_DRIVE_LAYOUT
        | ioctl::DISK_SET_PARTITION_INFO_EX
        | ioctl::DISK_SET_DRIVE_LAYOUT_EX
        | ioctl::DISK_CREATE_DISK
        | ioctl::DISK_DELETE_DRIVE_LAYOUT
        | ioctl::DISK_GROW_PARTITION => Some(Reason::Layout),
        ioctl::STORAGE_REINITIALIZE_MEDIA => Some(Reason::PassThroughWipe),
        ioctl::STORAGE_PROTOCOL_COMMAND => classify_protocol_command(input),
        ioctl::STORAGE_MANAGE_DATA_SET_ATTRIBUTES => classify_data_set(input),
        ioctl::SCSI_PASS_THROUGH | ioctl::SCSI_PASS_THROUGH_DIRECT => {
            let length = usize::from(*input.get(layout::SPT_CDB_LENGTH)?).min(16);
            let at = if wow64 {
                layout::SPT_CDB_32
            } else {
                layout::SPT_CDB
            };
            classify_cdb(input.get(at..at.checked_add(length)?)?)
        }
        ioctl::SCSI_PASS_THROUGH_EX | ioctl::SCSI_PASS_THROUGH_DIRECT_EX => {
            let raw: [u8; 4] = input
                .get(layout::SPTX_CDB_LENGTH..layout::SPTX_CDB_LENGTH.checked_add(4)?)?
                .try_into()
                .ok()?;
            let length = usize::try_from(u32::from_le_bytes(raw)).ok()?;
            let at = if wow64 {
                layout::SPTX_CDB_32
            } else {
                layout::SPTX_CDB
            };
            classify_cdb(input.get(at..at.checked_add(length)?)?)
        }
        ioctl::ATA_PASS_THROUGH | ioctl::ATA_PASS_THROUGH_DIRECT => {
            let raw: [u8; 2] = input
                .get(layout::ATA_FLAGS..layout::ATA_FLAGS.checked_add(2)?)?
                .try_into()
                .ok()?;
            let (previous, current) = if wow64 {
                (layout::ATA_PREVIOUS_32, layout::ATA_CURRENT_32)
            } else {
                (layout::ATA_PREVIOUS, layout::ATA_CURRENT)
            };
            classify_ata(
                u16::from_le_bytes(raw),
                &array8(input, previous)?,
                &array8(input, current)?,
            )
        }
        _ => None,
    }
}

/// What happens to a request with `reason` (from the `classify_*` functions) sent by
/// `requestor`.
#[must_use]
pub fn disk_action(mode: DiskMode, reason: Option<Reason>, requestor: Requestor<'_>) -> DiskAction {
    if reason.is_none() {
        return DiskAction::Pass;
    }
    match requestor {
        Requestor::Kernel => DiskAction::Pass,
        Requestor::User { image, system_root } if allowed_image(image, system_root) => {
            DiskAction::Pass
        }
        Requestor::User { .. } | Requestor::UnknownUser => match mode {
            DiskMode::Audit => DiskAction::Audit,
            DiskMode::Enforce => DiskAction::Deny,
        },
    }
}

/// Per-second bound on event-log records, so that a program hammering the disk cannot flood the
/// System log. [`LogLimiter::admit`] is lock-free.
#[derive(Debug)]
pub struct LogLimiter {
    window: core::sync::atomic::AtomicU64,
    count: core::sync::atomic::AtomicU32,
}

/// Event-log records written per one-second window.
pub const LOG_PER_SECOND: u32 = 16;

impl Default for LogLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LogLimiter {
    /// An empty limiter (usable in a `static`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            window: core::sync::atomic::AtomicU64::new(0),
            count: core::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Whether a record may be written at `now_100ns` (interrupt time in 100 ns units). Races at a
    /// window change may admit a few records more than [`LOG_PER_SECOND`]; never unboundedly many.
    pub fn admit(&self, now_100ns: u64) -> bool {
        use core::sync::atomic::Ordering;
        let window = now_100ns / 10_000_000;
        if self.window.swap(window, Ordering::AcqRel) != window {
            self.count.store(0, Ordering::Release);
        }
        self.count.fetch_add(1, Ordering::AcqRel) < LOG_PER_SECOND
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // test-only: fixed offsets into small test buffers
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    const ROOT: &str = "\\Device\\HarddiskVolume3\\Windows";

    fn allowed(image: &str) -> bool {
        allowed_image(&wide(image), &wide(ROOT))
    }

    #[test]
    fn the_registry_mode_enforces_only_on_one() {
        assert_eq!(DiskMode::from_registry(Some(1)), DiskMode::Enforce);
        for value in [None, Some(0), Some(2), Some(u32::MAX)] {
            assert_eq!(DiskMode::from_registry(value), DiskMode::Audit, "{value:?}");
        }
    }

    #[test]
    fn writes_starting_in_the_boot_area_are_boot_area_changes() {
        for offset in [0, 512, 17_408, BOOT_AREA_BYTES - 512, BOOT_AREA_BYTES - 1] {
            assert_eq!(
                classify_write(offset, 512),
                Some(Reason::BootAreaWrite),
                "{offset}"
            );
        }
        assert_eq!(classify_write(0, 0), None, "an empty write changes nothing");
        for offset in [BOOT_AREA_BYTES, BOOT_AREA_BYTES + 512, u64::MAX] {
            assert_eq!(classify_write(offset, 4096), None, "{offset}");
        }
    }

    #[test]
    fn windows_disk_tools_on_the_system_volume_are_allowed() {
        for tool in ALLOWED_TOOLS {
            assert!(allowed(&std::format!("{ROOT}\\System32\\{tool}")), "{tool}");
        }
        assert!(allowed(
            "\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\DISKPART.EXE"
        ));
        assert!(allowed(
            "\\device\\harddiskvolume3\\windows\\system32\\vds.exe"
        ));
    }

    #[test]
    fn look_alikes_are_not_allowed() {
        for image in [
            // Another volume (a USB stick or a mounted image with its own Windows folder).
            "\\Device\\HarddiskVolume5\\Windows\\System32\\diskpart.exe",
            "\\Device\\HarddiskVolume33\\Windows\\System32\\diskpart.exe",
            // Another folder or a deeper one.
            "\\Device\\HarddiskVolume3\\Windows\\SysWOW64\\diskpart.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\x\\diskpart.exe",
            "\\Device\\HarddiskVolume3\\Windows\\Temp\\System32\\diskpart.exe",
            "\\Device\\HarddiskVolume3\\Windows2\\System32\\diskpart.exe",
            "\\Device\\HarddiskVolume3\\Users\\a\\diskpart.exe",
            // Other names.
            "\\Device\\HarddiskVolume3\\Windows\\System32\\diskpart.exe.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\xdiskpart.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe",
            "\\Device\\HarddiskVolume3\\Windows\\System32\\",
            "\\Device\\HarddiskVolume3\\Windows\\System32",
            "\\Device\\HarddiskVolume3\\Windows",
            "",
        ] {
            assert!(!allowed(image), "{image}");
        }
        // No system root, or one with a trailing backslash: nothing is allowed.
        let image = wide("\\Device\\HarddiskVolume3\\Windows\\System32\\vds.exe");
        assert!(!allowed_image(&image, &[]));
        assert!(!allowed_image(
            &image,
            &wide("\\Device\\HarddiskVolume3\\Windows\\")
        ));
        // Non-ASCII units never fold onto ASCII letters.
        let mut odd = image.clone();
        if let Some(unit) = odd.last_mut() {
            *unit = 0x0165; // 'ť' instead of 'e'
        }
        assert!(!allowed_image(&odd, &wide(ROOT)));
    }

    fn cdb10(opcode: u8, block: u32) -> [u8; 10] {
        let mut cdb = [0u8; 10];
        cdb[0] = opcode;
        cdb[2..6].copy_from_slice(&block.to_be_bytes());
        cdb
    }

    fn cdb16(opcode: u8, block: u64) -> [u8; 16] {
        let mut cdb = [0u8; 16];
        cdb[0] = opcode;
        cdb[2..10].copy_from_slice(&block.to_be_bytes());
        cdb
    }

    #[test]
    fn scsi_writes_into_the_boot_area_are_found() {
        let last = u32::try_from(BOOT_AREA_BLOCKS - 1).unwrap_or(0);
        let first_free = u32::try_from(BOOT_AREA_BLOCKS).unwrap_or(0);
        for opcode in [0x2A, 0x2E, 0x41, 0xAA, 0xAE] {
            assert_eq!(
                classify_cdb(&cdb10(opcode, 0)),
                Some(Reason::PassThroughWrite)
            );
            assert_eq!(
                classify_cdb(&cdb10(opcode, last)),
                Some(Reason::PassThroughWrite)
            );
            assert_eq!(
                classify_cdb(&cdb10(opcode, first_free)),
                None,
                "{opcode:#x}"
            );
        }
        for opcode in [0x8A, 0x8E, 0x93, 0x89] {
            assert_eq!(
                classify_cdb(&cdb16(opcode, 0)),
                Some(Reason::PassThroughWrite)
            );
            assert_eq!(classify_cdb(&cdb16(opcode, BOOT_AREA_BLOCKS)), None);
            assert_eq!(classify_cdb(&cdb16(opcode, u64::MAX)), None);
        }
        // WRITE(6): 21-bit address; the top three bits of byte 1 are the LUN.
        assert_eq!(
            classify_cdb(&[0x0A, 0xE0, 0, 0, 1, 0]),
            Some(Reason::PassThroughWrite)
        );
        assert_eq!(classify_cdb(&[0x0A, 0x01, 0, 0, 1, 0]), None, "block 65536");
        // Reads and other commands are not changes.
        assert_eq!(classify_cdb(&cdb10(0x28, 0)), None, "READ(10)");
        assert_eq!(classify_cdb(&[0x12, 0, 0, 0, 36, 0]), None, "INQUIRY");
        assert_eq!(classify_cdb(&[0x3B, 0, 0, 0, 0, 0]), None, "WRITE BUFFER");
    }

    #[test]
    fn scsi_wipes_are_found_wherever_they_point() {
        for opcode in [0x04, 0x42, 0x48, 0x7F] {
            assert_eq!(
                classify_cdb(&[opcode]),
                Some(Reason::PassThroughWipe),
                "{opcode:#x}"
            );
        }
    }

    /// Audit I-2 (c): a CDB cut short of its address field is judged zero-padded (block 0 or
    /// the block its present bytes name), never passed unjudged. Only an empty CDB is passed.
    #[test]
    fn short_cdbs_are_judged_zero_padded() {
        assert_eq!(classify_cdb(&[]), None);
        let write = Some(Reason::PassThroughWrite);
        assert_eq!(classify_cdb(&[0x2A]), write);
        assert_eq!(classify_cdb(&[0x2A, 0, 0, 0]), write);
        assert_eq!(classify_cdb(&[0x8A, 0, 0, 0, 0, 0, 0, 0, 0]), write);
        assert_eq!(classify_cdb(&[0x0A, 0, 0]), write);
        assert_eq!(
            classify_cdb(&[0x85, 5 << 1, 0, 0, 0, 0, 0, 0]),
            None,
            "no command byte"
        );
        // The bytes that are there still count: block 0x0100_0000 and above is outside.
        assert_eq!(classify_cdb(&[0x2A, 0, 1]), None);
        assert_eq!(
            classify_cdb(&[0x8A, 0, 0, 0, 0, 0, 0, 0, 8]),
            None,
            "block 0x800_00"
        );
        for len in 0..=16 {
            let full = cdb16(0x8A, 0);
            let expected = if len == 0 { None } else { write };
            assert_eq!(classify_cdb(&full[..len]), expected, "{len}");
        }
    }

    /// SAT ATA PASS-THROUGH(16): `[0x85, protocol << 1 | extend, flags, features 15:8, 7:0,
    /// count 15:8, 7:0, LBA 31:24, 7:0, 39:32, 15:8, 47:40, 23:16, device, command, control]`.
    fn sat16(protocol: u8, extend: bool, command: u8, lba: u64, device: u8) -> [u8; 16] {
        let l = lba.to_le_bytes();
        [
            0x85,
            (protocol << 1) | u8::from(extend),
            0,
            0,
            0,
            0,
            1,
            l[3],
            l[0],
            l[4],
            l[1],
            l[5],
            l[2],
            device,
            command,
            0,
        ]
    }

    /// SAT ATA PASS-THROUGH(12).
    fn sat12(protocol: u8, command: u8, lba: u32, device: u8) -> [u8; 12] {
        let l = lba.to_le_bytes();
        [
            0xA1,
            protocol << 1,
            0,
            0,
            1,
            l[0],
            l[1],
            l[2],
            device,
            command,
            0,
            0,
        ]
    }

    /// Audit I-2 (b): ATA commands wrapped in SCSI ATA PASS-THROUGH CDBs are judged as ATA.
    #[test]
    fn ata_commands_inside_scsi_cdbs_are_judged() {
        let write = Some(Reason::PassThroughWrite);
        let wipe = Some(Reason::PassThroughWipe);
        // 16-byte form, 48-bit and 28-bit commands, PIO-out (5), DMA (6) and FPDMA (12).
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 0, 0x40)), write);
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 2047, 0x40)), write);
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 2048, 0x40)), None);
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 1 << 24, 0x40)), None);
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 1 << 40, 0x40)), None);
        assert_eq!(classify_cdb(&sat16(12, true, 0x61, 0, 0x40)), write);
        assert_eq!(classify_cdb(&sat16(5, false, 0x30, 0, 0xE0)), write);
        assert_eq!(classify_cdb(&sat16(5, false, 0x30, 2048, 0xE0)), None);
        // An EXT write without the extend bit: the high bytes are not sent, block 0.
        assert_eq!(classify_cdb(&sat16(6, false, 0x35, 1 << 24, 0x40)), write);
        // The claimed protocol does not hide a write (non-data 3, PIO-in 4).
        assert_eq!(classify_cdb(&sat16(3, true, 0x35, 0, 0x40)), write);
        assert_eq!(classify_cdb(&sat16(4, true, 0x35, 0, 0x40)), write);
        assert_eq!(classify_cdb(&sat16(6, true, 0xF4, 0, 0)), wipe);
        assert_eq!(classify_cdb(&sat16(6, true, 0x06, u64::MAX >> 16, 0)), wipe);
        // Reads, identify and the protocols that send no command.
        assert_eq!(
            classify_cdb(&sat16(6, true, 0x25, 0, 0x40)),
            None,
            "READ DMA EXT"
        );
        assert_eq!(classify_cdb(&sat16(4, false, 0xEC, 0, 0)), None, "IDENTIFY");
        for protocol in [0, 1, 15] {
            assert_eq!(classify_cdb(&sat16(protocol, true, 0x35, 0, 0x40)), None);
            assert_eq!(classify_cdb(&sat12(protocol, 0xCA, 0, 0xE0)), None);
        }
        // 12-byte form.
        assert_eq!(classify_cdb(&sat12(6, 0xCA, 0, 0xE0)), write);
        assert_eq!(classify_cdb(&sat12(6, 0xCA, 2047, 0xE0)), write);
        assert_eq!(classify_cdb(&sat12(6, 0xCA, 2048, 0xE0)), None);
        assert_eq!(
            classify_cdb(&sat12(6, 0xCA, 0, 0xE1)),
            None,
            "LBA28 bits 24..28"
        );
        assert_eq!(classify_cdb(&sat12(6, 0x35, 0x00FF_FFFF, 0x40)), None);
        assert_eq!(classify_cdb(&sat12(6, 0x35, 5, 0x4F)), write);
        assert_eq!(classify_cdb(&sat12(6, 0xF4, 0, 0)), wipe);
        assert_eq!(classify_cdb(&sat12(4, 0xEC, 0, 0)), None);
        // Cut short: the missing command byte reads as zero (NOP), the present ones count.
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 0, 0x40)[..15]), write);
        assert_eq!(classify_cdb(&sat16(6, true, 0x35, 0, 0x40)[..14]), None);
    }

    #[test]
    fn scsi_write_long_is_a_write() {
        let write = Some(Reason::PassThroughWrite);
        assert_eq!(classify_cdb(&cdb10(0x3F, 0)), write);
        assert_eq!(classify_cdb(&cdb10(0x3F, 2048)), None);
        let mut long16 = cdb16(0x9F, 0);
        long16[1] = 0x11;
        assert_eq!(classify_cdb(&long16), write);
        long16[2..10].copy_from_slice(&BOOT_AREA_BLOCKS.to_be_bytes());
        assert_eq!(classify_cdb(&long16), None);
        assert_eq!(
            classify_cdb(&cdb16(0x9F, 0)),
            None,
            "another service action"
        );
    }

    /// Audit I-2 (a): 48-bit addressing follows from the operation code, not from the caller's
    /// flag, and the device nibble is no part of a 48-bit address.
    #[test]
    fn ata_addressing_follows_the_operation_code() {
        let zero = [0u8; 8];
        let write = Some(Reason::PassThroughWrite);
        let flag = layout::ATA_FLAGS_48BIT_COMMAND;
        for command in [
            0x34, 0x35, 0x36, 0x39, 0x3A, 0x3B, 0x3D, 0x3E, 0x45, 0x61, 0xCE,
        ] {
            for flags in [0, flag] {
                // The audit's case: LBA 0 with a device nibble that would read as bit 24..28.
                assert_eq!(
                    classify_ata(flags, &zero, &task(command, 0, 0, 0, 0x4F)),
                    write,
                    "{command:#x} {flags:#x}"
                );
                assert_eq!(
                    classify_ata(flags, &zero, &task(command, 0, 0x08, 0, 0x40)),
                    None,
                    "block 2048"
                );
            }
            // Without the flag the previous task file is not sent: block 0, not 2^24.
            let high = [0, 0, 1, 0, 0, 0, 0, 0];
            assert_eq!(classify_ata(0, &high, &task(command, 0, 0, 0, 0x40)), write);
            assert_eq!(
                classify_ata(flag, &high, &task(command, 0, 0, 0, 0x40)),
                None
            );
        }
        // 28-bit commands never read the previous task file, whatever the flag says.
        let high = [0, 0, 1, 0, 0, 0, 0, 0];
        for command in [
            0x30, 0x31, 0x32, 0x33, 0x38, 0x3C, 0xC5, 0xCA, 0xCB, 0xCC, 0xCD,
        ] {
            assert_eq!(
                classify_ata(flag, &high, &task(command, 0, 0, 0, 0xE0)),
                write
            );
            assert_eq!(
                classify_ata(flag, &zero, &task(command, 0, 0, 0, 0xE1)),
                None
            );
            // CHS (device bit 6 clear): cylinder 0, head 1, sector 1 is block 63 at most
            // geometries; the head nibble is no address bit. Cylinder 2048 is outside.
            assert_eq!(classify_ata(0, &zero, &task(command, 1, 0, 0, 0xA1)), write);
            assert_eq!(
                classify_ata(0, &zero, &task(command, 1, 0xFF, 0x07, 0xAF)),
                write
            );
            assert_eq!(
                classify_ata(0, &zero, &task(command, 1, 0, 0x08, 0xA0)),
                None
            );
        }
    }

    #[test]
    fn ata_locks_and_size_changes_are_found() {
        let zero = [0u8; 8];
        for command in [0x07, 0x64, 0xF1] {
            assert_eq!(
                classify_ata(0, &zero, &task(command, 0xFF, 0xFF, 0xFF, 0x0F)),
                Some(Reason::PassThroughWipe),
                "{command:#x}"
            );
        }
        assert_eq!(
            classify_ata(0, &zero, &task(0x37, 0, 0, 0, 0x40)),
            Some(Reason::Layout)
        );
        for (features, expected) in [
            (0x00, Some(Reason::Layout)),
            (0x01, Some(Reason::Layout)),
            (0x02, Some(Reason::Layout)),
            (0x03, None),
            (0x04, None),
        ] {
            let mut set_max = task(0xF9, 0, 0, 0, 0x40);
            set_max[0] = features;
            assert_eq!(classify_ata(0, &zero, &set_max), expected, "{features:#x}");
        }
        // Not judged (T-480): firmware downloads, SECURITY UNLOCK.
        for command in [0x92, 0x93, 0xF2] {
            assert_eq!(classify_ata(0, &zero, &task(command, 0, 0, 0, 0)), None);
        }
    }

    fn nvme(protocol: u32, kind: u32, opcode: u8, slba: u64) -> Vec<u8> {
        let mut buf = std::vec![0u8; layout::SPC_COMMAND + layout::NVME_COMMAND_LENGTH];
        buf[layout::SPC_PROTOCOL_TYPE..layout::SPC_PROTOCOL_TYPE + 4]
            .copy_from_slice(&protocol.to_le_bytes());
        buf[layout::SPC_COMMAND_SPECIFIC..layout::SPC_COMMAND_SPECIFIC + 4]
            .copy_from_slice(&kind.to_le_bytes());
        buf[layout::SPC_COMMAND] = opcode;
        buf[layout::SPC_COMMAND + 40..layout::SPC_COMMAND + 48]
            .copy_from_slice(&slba.to_le_bytes());
        buf
    }

    /// Audit M-1: NVMe commands through `IOCTL_STORAGE_PROTOCOL_COMMAND`.
    #[test]
    fn nvme_protocol_commands_are_judged() {
        let code = ioctl::STORAGE_PROTOCOL_COMMAND;
        let nvm = layout::NVME_NVM_COMMAND;
        let admin = layout::NVME_ADMIN_COMMAND;
        let judge = |kind, opcode, slba| classify_ioctl(code, &nvme(3, kind, opcode, slba), false);
        for opcode in [0x01, 0x04, 0x08, 0x19] {
            assert_eq!(judge(nvm, opcode, 0), Some(Reason::PassThroughWrite));
            assert_eq!(judge(nvm, opcode, 2047), Some(Reason::PassThroughWrite));
            assert_eq!(judge(nvm, opcode, 2048), None);
            assert_eq!(judge(nvm, opcode, 1 << 32), None);
            assert_eq!(
                judge(admin, opcode, 0),
                None,
                "an admin command of that code"
            );
        }
        assert_eq!(judge(nvm, 0x09, u64::MAX), Some(Reason::PassThroughWipe));
        assert_eq!(judge(admin, 0x80, 0), Some(Reason::PassThroughWipe));
        assert_eq!(judge(admin, 0x84, 0), Some(Reason::PassThroughWipe));
        assert_eq!(judge(nvm, 0x80, 1 << 40), None, "a vendor NVM command");
        assert_eq!(judge(nvm, 0x02, 0), None, "Read");
        assert_eq!(judge(admin, 0x06, 0), None, "Identify");
        assert_eq!(judge(admin, 0xC1, 0), None, "vendor specific");
        assert_eq!(judge(0, 0x01, 0), None);
        // Other protocols and truncated buffers are passed.
        for protocol in [0, 1, 2, 4] {
            assert_eq!(
                classify_ioctl(code, &nvme(protocol, nvm, 0x01, 0), false),
                None
            );
        }
        let full = nvme(3, admin, 0x80, 0);
        for len in 0..full.len() {
            assert_eq!(classify_ioctl(code, &full[..len], false), None, "{len}");
        }
        assert_eq!(
            classify_ioctl(code, &full, true),
            Some(Reason::PassThroughWipe)
        );
    }

    fn dsm(action: u32, flags: u32, ranges: &[(u64, u64)]) -> Vec<u8> {
        let mut buf = std::vec![0u8; 32];
        buf[0..4].copy_from_slice(&28u32.to_le_bytes());
        buf[layout::DSM_ACTION..layout::DSM_ACTION + 4].copy_from_slice(&action.to_le_bytes());
        buf[layout::DSM_FLAGS..layout::DSM_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        buf[layout::DSM_RANGES_OFFSET..layout::DSM_RANGES_OFFSET + 4]
            .copy_from_slice(&32u32.to_le_bytes());
        let bytes = u32::try_from(ranges.len() * layout::DSM_RANGE).unwrap_or(0);
        buf[layout::DSM_RANGES_LENGTH..layout::DSM_RANGES_LENGTH + 4]
            .copy_from_slice(&bytes.to_le_bytes());
        for (start, length) in ranges {
            buf.extend_from_slice(&start.to_le_bytes());
            buf.extend_from_slice(&length.to_le_bytes());
        }
        buf
    }

    /// Audit M-1: TRIM and the other storage controls that destroy or reshape the disk.
    #[test]
    fn data_set_management_and_storage_controls_are_judged() {
        let code = ioctl::STORAGE_MANAGE_DATA_SET_ATTRIBUTES;
        let judge = |action, flags, ranges: &[(u64, u64)]| {
            classify_ioctl(code, &dsm(action, flags, ranges), false)
        };
        const TRIM: u32 = 1;
        let hit = Some(Reason::BootAreaWrite);
        assert_eq!(judge(TRIM, 0, &[(0, 512)]), hit);
        assert_eq!(judge(TRIM, 0, &[(BOOT_AREA_BYTES - 1, 1)]), hit);
        assert_eq!(judge(TRIM, 0, &[(BOOT_AREA_BYTES, 1 << 30)]), None);
        assert_eq!(judge(TRIM, 0, &[(0, 0)]), None, "an empty range");
        assert_eq!(judge(TRIM, 0, &[(1 << 63, 512)]), None, "a negative offset");
        assert_eq!(judge(TRIM, 0, &[]), None);
        // Every range counts, however many come first.
        let mut many: Vec<(u64, u64)> = (1..=1000).map(|i| (i * BOOT_AREA_BYTES, 4096)).collect();
        assert_eq!(judge(TRIM, 0, &many), None);
        many.push((4096, 4096));
        assert_eq!(judge(TRIM, 0, &many), hit);
        // The whole device.
        assert_eq!(judge(TRIM, 1, &[]), Some(Reason::PassThroughWipe));
        // Offload write (4) and unknown actions without the non-destructive flag are judged;
        // non-destructive actions (notification, allocation query, scrub, ...) are passed.
        assert_eq!(judge(4, 0, &[(0, 512)]), hit);
        assert_eq!(judge(0x7F, 1, &[]), Some(Reason::PassThroughWipe));
        for action in [2u32, 3, 5, 7] {
            let action = action | layout::DSM_ACTION_NON_DESTRUCTIVE;
            assert_eq!(judge(action, 0, &[(0, 512)]), None);
            assert_eq!(judge(action, 1, &[]), None);
        }
        // A ranges length beyond the buffer judges the ranges that are there; truncated headers
        // are passed.
        let mut long = dsm(TRIM, 0, &[(0, 512)]);
        long[layout::DSM_RANGES_LENGTH..layout::DSM_RANGES_LENGTH + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(classify_ioctl(code, &long, false), hit);
        let full = dsm(TRIM, 0, &[(0, 512)]);
        for len in 0..full.len() {
            assert_eq!(classify_ioctl(code, &full[..len], false), None, "{len}");
        }
        let mut beyond = dsm(TRIM, 0, &[(0, 512)]);
        beyond[layout::DSM_RANGES_OFFSET..layout::DSM_RANGES_OFFSET + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(classify_ioctl(code, &beyond, false), None);

        assert_eq!(
            classify_ioctl(ioctl::STORAGE_REINITIALIZE_MEDIA, &[], false),
            Some(Reason::PassThroughWipe)
        );
        assert_eq!(
            classify_ioctl(ioctl::DISK_GROW_PARTITION, &[0; 16], false),
            Some(Reason::Layout)
        );
        // IOCTL_SCSI_MINIPORT is not judged (T-480).
        assert_eq!(classify_ioctl(0x0004_D008, &[0xFF; 64], false), None);
    }

    fn task(command: u8, low: u8, mid: u8, high: u8, device: u8) -> [u8; 8] {
        [0, 1, low, mid, high, device, command, 0]
    }

    #[test]
    fn ata_writes_into_the_boot_area_are_found() {
        let zero = [0u8; 8];
        for command in [0x30, 0x34, 0x35, 0x39, 0x3D, 0x61, 0xC5, 0xCA, 0xCE] {
            assert_eq!(
                classify_ata(0, &zero, &task(command, 0, 0, 0, 0xE0)),
                Some(Reason::PassThroughWrite),
                "{command:#x}"
            );
            // Block 2048 (0x000800): outside.
            assert_eq!(
                classify_ata(0, &zero, &task(command, 0, 0x08, 0, 0xE0)),
                None
            );
        }
        // LBA28 uses the low nibble of the device register.
        assert_eq!(classify_ata(0, &zero, &task(0xCA, 0, 0, 0, 0xE1)), None);
        // LBA48 uses the previous task file for bits 24..48.
        let flags = layout::ATA_FLAGS_48BIT_COMMAND;
        let high = [0, 0, 1, 0, 0, 0, 0, 0];
        assert_eq!(classify_ata(flags, &high, &task(0x35, 0, 0, 0, 0x40)), None);
        assert_eq!(
            classify_ata(flags, &zero, &task(0x35, 0xFF, 0x07, 0, 0x4F)),
            Some(Reason::PassThroughWrite),
            "block 2047; the device nibble is ignored for 48-bit commands"
        );
        // Reads and identify are not changes; wipes are, wherever they point.
        assert_eq!(
            classify_ata(0, &zero, &task(0xC8, 0, 0, 0, 0)),
            None,
            "READ DMA"
        );
        assert_eq!(
            classify_ata(0, &zero, &task(0xEC, 0, 0, 0, 0)),
            None,
            "IDENTIFY"
        );
        for command in [0x06, 0xB4, 0xF4] {
            assert_eq!(
                classify_ata(0, &zero, &task(command, 0xFF, 0xFF, 0xFF, 0x0F)),
                Some(Reason::PassThroughWipe)
            );
        }
    }

    fn spt(cdb: &[u8], wow64: bool) -> Vec<u8> {
        let (size, at) = if wow64 {
            (44, layout::SPT_CDB_32)
        } else {
            (56, layout::SPT_CDB)
        };
        let mut buf = std::vec![0u8; size];
        buf[layout::SPT_CDB_LENGTH] = u8::try_from(cdb.len()).unwrap_or(0);
        buf[at..at + cdb.len()].copy_from_slice(cdb);
        buf
    }

    fn sptx(cdb: &[u8], wow64: bool) -> Vec<u8> {
        let at = if wow64 {
            layout::SPTX_CDB_32
        } else {
            layout::SPTX_CDB
        };
        let mut buf = std::vec![0u8; at + cdb.len()];
        let len = u32::try_from(cdb.len()).unwrap_or(0).to_le_bytes();
        buf[layout::SPTX_CDB_LENGTH..layout::SPTX_CDB_LENGTH + 4].copy_from_slice(&len);
        buf[at..].copy_from_slice(cdb);
        buf
    }

    fn apt(flags: u16, previous: [u8; 8], current: [u8; 8], wow64: bool) -> Vec<u8> {
        let (size, p, c) = if wow64 {
            (40, layout::ATA_PREVIOUS_32, layout::ATA_CURRENT_32)
        } else {
            (48, layout::ATA_PREVIOUS, layout::ATA_CURRENT)
        };
        let mut buf = std::vec![0u8; size];
        buf[layout::ATA_FLAGS..layout::ATA_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
        buf[p..p + 8].copy_from_slice(&previous);
        buf[c..c + 8].copy_from_slice(&current);
        buf
    }

    #[test]
    fn pass_through_structures_are_read_in_both_layouts() {
        let write0 = cdb10(0x2A, 0);
        let write_far = cdb10(0x2A, 1 << 20);
        for wow64 in [false, true] {
            for code in [ioctl::SCSI_PASS_THROUGH, ioctl::SCSI_PASS_THROUGH_DIRECT] {
                assert_eq!(
                    classify_ioctl(code, &spt(&write0, wow64), wow64),
                    Some(Reason::PassThroughWrite)
                );
                assert_eq!(classify_ioctl(code, &spt(&write_far, wow64), wow64), None);
            }
            for code in [
                ioctl::SCSI_PASS_THROUGH_EX,
                ioctl::SCSI_PASS_THROUGH_DIRECT_EX,
            ] {
                assert_eq!(
                    classify_ioctl(code, &sptx(&write0, wow64), wow64),
                    Some(Reason::PassThroughWrite)
                );
                assert_eq!(classify_ioctl(code, &sptx(&write_far, wow64), wow64), None);
            }
            for code in [ioctl::ATA_PASS_THROUGH, ioctl::ATA_PASS_THROUGH_DIRECT] {
                let buf = apt(0, [0; 8], task(0xCA, 0, 0, 0, 0xE0), wow64);
                assert_eq!(
                    classify_ioctl(code, &buf, wow64),
                    Some(Reason::PassThroughWrite)
                );
                let buf = apt(0, [0; 8], task(0xC8, 0, 0, 0, 0xE0), wow64);
                assert_eq!(classify_ioctl(code, &buf, wow64), None);
            }
        }
        // The 64-bit layout read as 32-bit (and the other way round) finds a different CDB.
        assert_eq!(
            classify_ioctl(ioctl::SCSI_PASS_THROUGH, &spt(&write0, false), true),
            None
        );
    }

    #[test]
    fn layout_controls_are_changes_and_others_are_not() {
        for code in [
            ioctl::DISK_SET_PARTITION_INFO,
            ioctl::DISK_SET_DRIVE_LAYOUT,
            ioctl::DISK_SET_PARTITION_INFO_EX,
            ioctl::DISK_SET_DRIVE_LAYOUT_EX,
            ioctl::DISK_CREATE_DISK,
            ioctl::DISK_DELETE_DRIVE_LAYOUT,
        ] {
            assert_eq!(
                classify_ioctl(code, &[], false),
                Some(Reason::Layout),
                "{code:#x}"
            );
        }
        // IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_STORAGE_QUERY_PROPERTY.
        for code in [0x0007_0000, 0x0007_0050, 0x002D_1400] {
            assert_eq!(classify_ioctl(code, &[0xFF; 64], false), None, "{code:#x}");
        }
    }

    #[test]
    fn truncated_pass_through_buffers_are_passed() {
        let full = spt(&cdb10(0x2A, 0), false);
        for len in 0..full.len() {
            let cut = full.get(..len).unwrap_or(&[]);
            let expected = if len >= layout::SPT_CDB + 10 {
                Some(Reason::PassThroughWrite)
            } else {
                None
            };
            assert_eq!(
                classify_ioctl(ioctl::SCSI_PASS_THROUGH, cut, false),
                expected,
                "{len}"
            );
        }
        let full = apt(0, [0; 8], task(0xCA, 0, 0, 0, 0xE0), false);
        for len in 0..layout::ATA_CURRENT + 8 {
            let cut = full.get(..len).unwrap_or(&[]);
            assert_eq!(
                classify_ioctl(ioctl::ATA_PASS_THROUGH, cut, false),
                None,
                "{len}"
            );
        }
        // A CdbLength far beyond the buffer.
        let mut huge = sptx(&cdb10(0x2A, 0), false);
        huge[layout::SPTX_CDB_LENGTH..layout::SPTX_CDB_LENGTH + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            classify_ioctl(ioctl::SCSI_PASS_THROUGH_EX, &huge, false),
            None
        );
    }

    #[test]
    fn random_inputs_never_panic() {
        // Small LCG: deterministic, no dependency.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };
        let codes = [
            ioctl::SCSI_PASS_THROUGH,
            ioctl::SCSI_PASS_THROUGH_DIRECT,
            ioctl::SCSI_PASS_THROUGH_EX,
            ioctl::SCSI_PASS_THROUGH_DIRECT_EX,
            ioctl::ATA_PASS_THROUGH,
            ioctl::ATA_PASS_THROUGH_DIRECT,
        ];
        for round in 0..20_000u32 {
            let len = usize::try_from(next() % 96).unwrap_or(0);
            let buf: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
            let code = codes[usize::try_from(next()).unwrap_or(0) % codes.len()];
            let _ = classify_ioctl(code, &buf, round % 2 == 0);
            let _ = classify_cdb(&buf);
            let image: Vec<u16> = buf.iter().map(|&b| u16::from(b % 128)).collect();
            let _ = allowed_image(&image, &wide(ROOT));
        }
    }

    #[test]
    fn the_action_follows_the_requestor_and_the_mode() {
        let tool = wide("\\Device\\HarddiskVolume3\\Windows\\System32\\vds.exe");
        let other = wide("\\Device\\HarddiskVolume3\\Users\\a\\wiper.exe");
        let root = wide(ROOT);
        let reason = Some(Reason::BootAreaWrite);
        for mode in [DiskMode::Audit, DiskMode::Enforce] {
            assert_eq!(
                disk_action(mode, None, Requestor::UnknownUser),
                DiskAction::Pass
            );
            assert_eq!(
                disk_action(mode, reason, Requestor::Kernel),
                DiskAction::Pass
            );
            let allowed = Requestor::User {
                image: &tool,
                system_root: &root,
            };
            assert_eq!(disk_action(mode, reason, allowed), DiskAction::Pass);
        }
        let stranger = Requestor::User {
            image: &other,
            system_root: &root,
        };
        assert_eq!(
            disk_action(DiskMode::Audit, reason, stranger),
            DiskAction::Audit
        );
        assert_eq!(
            disk_action(DiskMode::Enforce, reason, stranger),
            DiskAction::Deny
        );
        assert_eq!(
            disk_action(
                DiskMode::Enforce,
                Some(Reason::Layout),
                Requestor::UnknownUser
            ),
            DiskAction::Deny
        );
        assert_eq!(
            disk_action(
                DiskMode::Audit,
                Some(Reason::PassThroughWipe),
                Requestor::UnknownUser
            ),
            DiskAction::Audit
        );
    }

    #[test]
    fn the_log_limiter_bounds_each_second() {
        let limiter = LogLimiter::new();
        let admitted = (0..100).filter(|_| limiter.admit(5 * 10_000_000)).count();
        assert_eq!(admitted, usize::try_from(LOG_PER_SECOND).unwrap_or(0));
        assert!(limiter.admit(6 * 10_000_000), "a new second admits again");
    }
}
