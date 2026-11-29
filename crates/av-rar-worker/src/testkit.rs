// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Test-only RAR5 builder for the worker's own tests (store-only, hand-built from the documented
//! RAR5 format; no UnRAR code). A copy of the builder in `av-testkit`, relicensed
//! `MIT OR Apache-2.0` by the copyright holder (D-80) because this crate must not depend on any
//! AGPL crate, not even for tests. Never compiled into the program.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

/// One entry of a hand-built RAR5 archive (see [`rar5`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rar5Entry<'a> {
    pub(crate) name: &'a str,
    pub(crate) payload: &'a [u8],
    pub(crate) directory: bool,
    /// Adds a file-encryption record; the data itself is not encrypted.
    pub(crate) encrypted: bool,
    /// Dictionary size as `128 KiB << dict_log` (0..=15).
    pub(crate) dict_log: u8,
    /// Stores a wrong CRC32 for the (intact) data.
    pub(crate) bad_crc: bool,
    /// Marks the entry as continuing in the next volume.
    pub(crate) split_after: bool,
}

impl<'a> Rar5Entry<'a> {
    pub(crate) fn file(name: &'a str, payload: &'a [u8]) -> Self {
        Self {
            name,
            payload,
            directory: false,
            encrypted: false,
            dict_log: 0,
            bad_crc: false,
            split_after: false,
        }
    }

    pub(crate) fn file_bad_crc(name: &'a str, payload: &'a [u8]) -> Self {
        Self {
            bad_crc: true,
            ..Self::file(name, payload)
        }
    }

    pub(crate) fn dir(name: &'a str) -> Self {
        Self {
            directory: true,
            ..Self::file(name, &[])
        }
    }
}

/// Single stored entry.
pub(crate) fn rar5_stored(name: &str, payload: &[u8]) -> Vec<u8> {
    rar5(&[Rar5Entry::file(name, payload)])
}

/// Non-solid RAR5 archive with stored entries.
pub(crate) fn rar5(entries: &[Rar5Entry<'_>]) -> Vec<u8> {
    rar5_with_archive_flags(entries, 0)
}

/// Like [`rar5`], but the main header declares the first volume of a set.
pub(crate) fn rar5_volume(entries: &[Rar5Entry<'_>]) -> Vec<u8> {
    rar5_with_archive_flags(entries, 0x0001)
}

fn rar5_with_archive_flags(entries: &[Rar5Entry<'_>], archive_flags: u64) -> Vec<u8> {
    fn vint(mut v: u64, o: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                o.push(b);
                break;
            }
            o.push(b | 0x80);
        }
    }
    fn block(body: &[u8], out: &mut Vec<u8>) {
        let mut h = Vec::new();
        vint(body.len() as u64, &mut h);
        h.extend_from_slice(body);
        out.extend_from_slice(&crc32(&h).to_le_bytes());
        out.extend_from_slice(&h);
    }
    let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
    let mut b = Vec::new();
    vint(1, &mut b);
    vint(0, &mut b);
    vint(archive_flags, &mut b);
    block(&b, &mut out);
    for e in entries {
        let payload: &[u8] = if e.directory { &[] } else { e.payload };
        let mut extra = Vec::new();
        if e.encrypted {
            let mut record = Vec::new();
            vint(1, &mut record);
            vint(0, &mut record);
            vint(0, &mut record);
            record.push(15);
            record.extend_from_slice(&[0x11; 16]);
            record.extend_from_slice(&[0x22; 16]);
            vint(record.len() as u64, &mut extra);
            extra.extend_from_slice(&record);
        }
        let mut b = Vec::new();
        vint(2, &mut b);
        let split = if e.split_after { 0x10 } else { 0 };
        vint(split | if extra.is_empty() { 0x02 } else { 0x03 }, &mut b);
        if !extra.is_empty() {
            vint(extra.len() as u64, &mut b);
        }
        vint(payload.len() as u64, &mut b);
        vint(0x04 | u64::from(e.directory), &mut b);
        vint(payload.len() as u64, &mut b);
        vint(if e.directory { 0x10 } else { 0x20 }, &mut b);
        let crc = crc32(payload) ^ if e.bad_crc { 0x5a5a_5a5a } else { 0 };
        b.extend_from_slice(&crc.to_le_bytes());
        vint(u64::from(e.dict_log & 0x0f) << 10, &mut b);
        vint(0, &mut b);
        vint(e.name.len() as u64, &mut b);
        b.extend_from_slice(e.name.as_bytes());
        b.extend_from_slice(&extra);
        block(&b, &mut out);
        out.extend_from_slice(payload);
    }
    let mut b = Vec::new();
    vint(5, &mut b);
    vint(0, &mut b);
    vint(0, &mut b);
    block(&b, &mut out);
    out
}

/// CRC-32 (IEEE).
pub(crate) fn crc32(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &byte in d {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}
