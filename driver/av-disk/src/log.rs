// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Records of audited and refused boot-area changes in the System event log (source
//! `OpenAVDisk`, registered by `openavdisk.inf`), through `IoWriteErrorLogEntry`.
//!
//! Event ID 1 (warning) is an audited change, event ID 2 (error) a refused one. The dump data holds
//! six `ULONG`s: the reason ([`av_driver_logic::disk::Reason`] as a number), the action (1 audit,
//! 2 deny), the process ID, the low and high halves of the byte offset (writes) and the I/O
//! control code (controls). The one insertion string is the end of the process image's NT path.
//! At most [`av_driver_logic::disk::LOG_PER_SECOND`] records are written per second.

use av_driver_logic::disk::{DiskAction, LogLimiter, Reason};
use av_flt_sys::{
    _IO_ERROR_LOG_PACKET, IoAllocateErrorLogEntry, IoWriteErrorLogEntry,
    KeQueryInterruptTimePrecise, OPENAV_ERROR_LOG_MAXIMUM_SIZE, OPENAV_ERROR_LOG_PACKET_DUMP_DATA,
    OPENAV_STATUS_ACCESS_DENIED, OPENAV_STATUS_SUCCESS, PDEVICE_OBJECT,
};

static LIMITER: LogLimiter = LogLimiter::new();

/// `ErrorCode` of an audited change: severity warning, customer bit, event ID 1.
const AUDITED: i32 = i32::from_ne_bytes(0xA000_0001u32.to_ne_bytes());
/// `ErrorCode` of a refused change: severity error, customer bit, event ID 2.
const DENIED: i32 = i32::from_ne_bytes(0xE000_0002u32.to_ne_bytes());

const DUMP_WORDS: usize = 6;
const DUMP_BYTES: usize = DUMP_WORDS * 4;
const HEADER: usize = OPENAV_ERROR_LOG_PACKET_DUMP_DATA as usize;
const STRING_AT: usize = HEADER + DUMP_BYTES;
const MAXIMUM: usize = OPENAV_ERROR_LOG_MAXIMUM_SIZE as usize;
/// UTF-16 units of the image path that fit after the dump data, leaving room for the NUL.
const TAIL_UNITS: usize = (MAXIMUM - STRING_AT) / 2 - 1;

const _: () = assert!(HEADER + 4 <= core::mem::size_of::<_IO_ERROR_LOG_PACKET>());
const _: () = assert!(STRING_AT < MAXIMUM);

/// Shown instead of an image path that is unknown.
const UNKNOWN: [u16; 9] = [40, 117, 110, 107, 110, 111, 119, 110, 41]; // "(unknown)"

/// One request to record.
pub struct Entry<'a> {
    /// What the filter did.
    pub action: DiskAction,
    /// Why the request is a boot-area change.
    pub reason: Reason,
    /// The `IRP_MJ_*` code.
    pub major: u8,
    /// The requesting process.
    pub pid: u64,
    /// Byte offset of a write (0 for controls).
    pub offset: u64,
    /// I/O control code (0 for writes).
    pub code: u32,
    /// NT path of the process image (empty if unknown).
    pub image: &'a [u16],
}

/// Writes `entry` to the System log (never blocks, may drop it: rate limit or no memory).
pub fn record(device: PDEVICE_OBJECT, entry: &Entry<'_>) {
    let (code, final_status, action) = match entry.action {
        DiskAction::Pass => return,
        DiskAction::Audit => (AUDITED, OPENAV_STATUS_SUCCESS, 1u32),
        DiskAction::Deny => (DENIED, OPENAV_STATUS_ACCESS_DENIED, 2u32),
    };
    let mut qpc = 0u64;
    // SAFETY: callable at any IRQL; `qpc` is a valid out pointer.
    let now = unsafe { KeQueryInterruptTimePrecise(&mut qpc) };
    if !LIMITER.admit(now) {
        return;
    }
    let image = if entry.image.is_empty() {
        &UNKNOWN[..]
    } else {
        entry
            .image
            .get(entry.image.len().saturating_sub(TAIL_UNITS)..)
            .unwrap_or(&UNKNOWN[..])
    };
    // At most TAIL_UNITS + 1 units after STRING_AT: never above ERROR_LOG_MAXIMUM_SIZE.
    let Some(total) = image
        .len()
        .checked_add(1)
        .and_then(|units| units.checked_mul(2))
        .and_then(|bytes| bytes.checked_add(STRING_AT))
    else {
        return;
    };
    let Ok(size) = u8::try_from(total) else {
        return;
    };
    // SAFETY: `device` is our filter device object (a valid I/O object); callable at
    // <= DISPATCH_LEVEL; `size` is at most ERROR_LOG_MAXIMUM_SIZE.
    let packet = unsafe { IoAllocateErrorLogEntry(device.cast(), size) }.cast::<u8>();
    if packet.is_null() {
        return;
    }
    // SAFETY: the packet has `total` writable bytes, owned by us until IoWriteErrorLogEntry.
    let bytes = unsafe { core::slice::from_raw_parts_mut(packet, total) };
    bytes.fill(0);
    let words: [u32; DUMP_WORDS] = [
        entry.reason as u32,
        action,
        u32::try_from(entry.pid & 0xFFFF_FFFF).unwrap_or(u32::MAX),
        u32::try_from(entry.offset & 0xFFFF_FFFF).unwrap_or(u32::MAX),
        u32::try_from(entry.offset >> 32).unwrap_or(u32::MAX),
        entry.code,
    ];
    if let Some(dump) = bytes.get_mut(HEADER..STRING_AT) {
        for (slot, word) in dump.chunks_exact_mut(4).zip(words) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
    }
    if let Some(text) = bytes.get_mut(STRING_AT..) {
        // The last two bytes stay zero: the NUL terminator.
        for (slot, unit) in text.chunks_exact_mut(2).zip(image) {
            slot.copy_from_slice(&unit.to_le_bytes());
        }
    }
    // SAFETY: the packet starts with an IO_ERROR_LOG_PACKET (asserted to fit before the dump
    // data), is pool memory (suitably aligned) and is not accessed through `bytes` any more.
    let header = unsafe { &mut *packet.cast::<_IO_ERROR_LOG_PACKET>() };
    header.MajorFunctionCode = entry.major;
    header.DumpDataSize = u16::try_from(DUMP_BYTES).unwrap_or(0);
    header.NumberOfStrings = 1;
    header.StringOffset = u16::try_from(STRING_AT).unwrap_or(0);
    header.ErrorCode = code;
    header.FinalStatus = final_status;
    header.IoControlCode = entry.code;
    header.DeviceOffset.QuadPart = i64::try_from(entry.offset).unwrap_or(i64::MAX);
    // SAFETY: a packet from IoAllocateErrorLogEntry, filled in, handed over exactly once.
    unsafe { IoWriteErrorLogEntry(packet.cast()) };
}
