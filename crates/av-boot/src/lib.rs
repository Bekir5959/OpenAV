// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! User-mode boot-record protection (Phase 8 WP F, P-3; D-154..D-159).
//!
//! | Module | Role |
//! |---|---|
//! | [`mbr`] | MBR parser: partition table, disk signature, protective / hybrid MBR |
//! | [`gpt`] | GPT header and entry parsers with CRC-32 checks |
//! | [`vbr`] | volume boot record summary (file-system kind, OEM id) |
//! | [`fat`] | bounded, read-only FAT12/16/32 reader for the EFI System Partition |
//! | [`esp`] | ESP location (GPT/MBR type) and boot-file inventory |
//! | [`disk`] | device trait: disk images (development, tests, restore) and read-only `\\.\PhysicalDriveN` (Windows) |
//! | [`layout`] | reads a disk's boot structures into one snapshot |
//! | [`baseline`] | integrity-protected baseline file (HMAC-SHA256), key file |
//! | [`check`] | structural checks and diff against the baseline |
//! | [`restore`] | opt-in restore of the saved sectors — image files only |
//! | [`secureboot`] | Secure Boot / setup mode / dbx state report |
//!
//! Every parser treats its input as hostile (checked offsets, capped counts, `av_core::Budget`
//! for the FAT walk) and has a fuzz target (`boot_mbr_gpt`, `boot_baseline`, `boot_fat`). Nothing
//! here writes to a physical disk; the ESP is read without mounting it.

// Parses hostile input (sectors, file systems, baseline files): no slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod baseline;
pub mod check;
pub mod disk;
pub mod esp;
pub mod fat;
pub mod gpt;
pub mod layout;
pub mod mbr;
pub mod restore;
pub mod secureboot;
pub mod vbr;

mod bytes;

pub use bytes::Guid;
