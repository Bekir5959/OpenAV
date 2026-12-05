// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Records of the boot drivers in the System event log (source `OpenAVElam`, registered by
//! `openavelam.inf`), through `IoWriteErrorLogEntry` (queued at boot until the log service runs).
//!
//! Event ID 3 (informational) is a boot driver, ID 4 (warning) one that failed code integrity.
//! The dump data holds three `ULONG`s: the classification returned, the kernel's image flags and
//! the record's sequence number (1-based; the last admitted record has bit 31 set). The two
//! insertion strings are the ends of the image path and of the certificate publisher.

use av_driver_logic::elam::{Record, tail};
use av_flt_sys::{
    _IO_ERROR_LOG_PACKET, IoAllocateErrorLogEntry, IoWriteErrorLogEntry,
    OPENAV_ERROR_LOG_MAXIMUM_SIZE, OPENAV_ERROR_LOG_PACKET_DUMP_DATA, OPENAV_STATUS_SUCCESS,
    PDRIVER_OBJECT,
};

const DUMP_WORDS: usize = 3;
const DUMP_BYTES: usize = DUMP_WORDS * 4;
const HEADER: usize = OPENAV_ERROR_LOG_PACKET_DUMP_DATA as usize;
const STRING_AT: usize = HEADER + DUMP_BYTES;
const MAXIMUM: usize = OPENAV_ERROR_LOG_MAXIMUM_SIZE as usize;
/// UTF-16 units left for both strings and their two NUL terminators.
const STRING_UNITS: usize = (MAXIMUM - STRING_AT) / 2 - 2;
/// Units of the publisher; the image path gets the rest.
const PUBLISHER_UNITS: usize = 32;
const NAME_UNITS: usize = STRING_UNITS - PUBLISHER_UNITS;

const _: () = assert!(HEADER + 4 <= core::mem::size_of::<_IO_ERROR_LOG_PACKET>());
const _: () = assert!(STRING_AT < MAXIMUM && STRING_UNITS > PUBLISHER_UNITS);

/// `ErrorCode` severity bits: informational and warning, customer bit set.
const INFORMATIONAL: u32 = 0x6000_0000;
const WARNING: u32 = 0xA000_0000;
/// Marks the last record of a boot in the sequence word.
const LAST_BIT: u32 = 1 << 31;

/// Shown instead of an empty string.
const NONE: [u16; 6] = [40, 110, 111, 110, 101, 41]; // "(none)"

/// One boot driver to record.
pub struct Entry<'a> {
    /// What the driver answered.
    pub record: Record,
    /// `BDCB_IMAGE_INFORMATION.ImageFlags`.
    pub flags: u32,
    /// Records admitted so far, this one included.
    pub sequence: u32,
    /// The record limit is reached with this one.
    pub last: bool,
    /// Image path (empty if unknown).
    pub name: &'a [u16],
    /// Certificate publisher (empty if unsigned or unknown).
    pub publisher: &'a [u16],
}

/// The end of `text` (at most `max` units), or "(none)" when it is empty.
fn pick(text: &[u16], max: usize) -> &[u16] {
    if text.is_empty() {
        &NONE[..]
    } else {
        tail(text, max)
    }
}

/// Writes `entry` to the System log (never blocks; dropped when the pool is short).
pub fn record(driver: PDRIVER_OBJECT, entry: &Entry<'_>) {
    if driver.is_null() {
        return;
    }
    let name = pick(entry.name, NAME_UNITS);
    let publisher = pick(entry.publisher, PUBLISHER_UNITS);
    // Both strings and their terminators; at most STRING_UNITS + 2 units after STRING_AT.
    let Some(total) = name
        .len()
        .checked_add(publisher.len())
        .and_then(|units| units.checked_add(2))
        .and_then(|units| units.checked_mul(2))
        .and_then(|bytes| bytes.checked_add(STRING_AT))
    else {
        return;
    };
    let Ok(size) = u8::try_from(total) else {
        return;
    };
    // SAFETY: `driver` is our driver object (a valid I/O object); callable at <= DISPATCH_LEVEL;
    // `size` is at most ERROR_LOG_MAXIMUM_SIZE.
    let packet = unsafe { IoAllocateErrorLogEntry(driver.cast(), size) }.cast::<u8>();
    if packet.is_null() {
        return;
    }
    // SAFETY: the packet has `total` writable bytes, owned by us until IoWriteErrorLogEntry.
    let bytes = unsafe { core::slice::from_raw_parts_mut(packet, total) };
    bytes.fill(0);
    let sequence = if entry.last {
        entry.sequence | LAST_BIT
    } else {
        entry.sequence
    };
    let words: [u32; DUMP_WORDS] = [entry.record.classification as u32, entry.flags, sequence];
    if let Some(dump) = bytes.get_mut(HEADER..STRING_AT) {
        for (slot, word) in dump.chunks_exact_mut(4).zip(words) {
            slot.copy_from_slice(&word.to_le_bytes());
        }
    }
    // The name, a NUL, the publisher, a NUL (the buffer is zero-filled).
    let publisher_at = STRING_AT
        .saturating_add(name.len().saturating_mul(2))
        .saturating_add(2);
    for (at, text) in [(STRING_AT, name), (publisher_at, publisher)] {
        if let Some(slots) = bytes.get_mut(at..) {
            for (slot, unit) in slots.chunks_exact_mut(2).zip(text) {
                slot.copy_from_slice(&unit.to_le_bytes());
            }
        }
    }
    let severity = if entry.record.failed_code_integrity {
        WARNING
    } else {
        INFORMATIONAL
    };
    let code = severity | u32::from(entry.record.event_id);
    // SAFETY: the packet starts with an IO_ERROR_LOG_PACKET (asserted to fit before the dump
    // data), is pool memory (suitably aligned) and is not accessed through `bytes` any more.
    let header = unsafe { &mut *packet.cast::<_IO_ERROR_LOG_PACKET>() };
    header.DumpDataSize = u16::try_from(DUMP_BYTES).unwrap_or(0);
    header.NumberOfStrings = 2;
    header.StringOffset = u16::try_from(STRING_AT).unwrap_or(0);
    header.ErrorCode = i32::from_ne_bytes(code.to_ne_bytes());
    header.FinalStatus = OPENAV_STATUS_SUCCESS;
    // SAFETY: a packet from IoAllocateErrorLogEntry, filled in, handed over exactly once.
    unsafe { IoWriteErrorLogEntry(packet.cast()) };
}
