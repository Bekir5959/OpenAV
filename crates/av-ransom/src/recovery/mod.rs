// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Post-infection recovery assistant (Phase 8 WP E, P-2; D-150..D-153).
//!
//! For files encrypted before OpenAV was installed or while it was not running. It never
//! promises decryption: it looks for what may still exist and says honestly what it found.
//!
//! | Module | Role |
//! |---|---|
//! | [`vss`] | list Volume Shadow Copies (WMI) and copy files out of them (Windows) |
//! | [`ntfs`] | bounded NTFS structure parsers (boot sector, FILE records, runs; fuzzed) |
//! | [`undelete`] | deleted originals in `$MFT`, cluster-reuse check against `$Bitmap`, extraction |
//! | [`volume`] | read-only positional access to an image file or a raw volume |
//! | [`family`] | offline family identification from names and markers, decryptor references |
//!
//! Every operation here reads; the only writes are new output files the user names, which
//! must never lie on the volume being examined (the CLI enforces that for undelete).

pub mod family;
pub mod ntfs;
#[cfg(windows)]
pub mod privilege;
pub mod undelete;
pub mod volume;
pub mod vss;

/// The limits of recovery, shown with every recovery report.
pub const LIMITS: &str = "Recovery is best effort and never promised. Shadow copies exist only \
if Windows or a backup tool created them and the ransomware did not delete them. Undelete finds \
only originals that were deleted (not overwritten in place) and whose clusters were not reused; \
on SSDs, TRIM usually erases deleted data within minutes. Encrypted files themselves cannot be \
decrypted without the key unless a public decryptor exists for that exact variant.";
