// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Encrypted quarantine with metadata, an audit log and handle-based, junction-safe
//! move/restore (`docs/PHASE2_PLAN.md` §2.2).
//!
//! Remediation is the most dangerous code path of an antivirus (`docs/THREAT_MODEL.md` §2.5,
//! T-12, T-13, T-16, T-47): whoever controls a path component can try to redirect our delete or
//! write to a file of their choice. This crate therefore never acts on a path twice:
//!
//! * **Quarantine** opens the file without following links, reads it through that handle,
//!   optionally checks that the content is what was scanned (`expected_sha256`), stores an
//!   encrypted copy (create-new, fsync, read-back verification) and only then deletes the
//!   original *through the same handle*. A failed delete is reported, never hidden.
//! * **Restore** verifies the item, opens the destination directory without following links and
//!   creates the file with create-new — it never overwrites and never writes through a link.
//! * Quarantine is **reversible**: items are only removed by an explicit [`Store::purge`].
//! * Every action, including refused and failed ones, is appended to a hash-chained audit log
//!   ([`audit`]); file contents are never logged. Appends are serialized across threads and
//!   processes with a file lock, and a record that cannot be written is never dropped silently
//!   ([`QuarantineOutcome::audit_error`], [`Error::AuditLog`], [`Error::Unrecorded`]).
//! * The store is **private to its user**: the directory and the key file are created
//!   owner-only and an existing store with a foreign owner or (Unix) group/other permission
//!   bits is refused ([`Error::InsecureStore`]).
//!
//! # What the encryption is for
//!
//! **Neutralisation and integrity — not confidentiality against a local administrator.** A
//! stored sample cannot be executed or re-detected by other scanners, and any modification of
//! an item is detected on restore. The master key is kept next to the items (raw `0600` file on
//! Unix; DPAPI machine-scope wrapping on Windows, which defeats offline copying of the store
//! but not a local administrator). See
//! [`format`](mod@format) for the construction.
//!
//! Algorithms: AES-256-GCM (NIST SP 800-38D) under a per-item key derived with HKDF-SHA256
//! (RFC 5869 / NIST SP 800-56C) from the master key and a random per-item salt; SHA-256 for
//! content hashes and the audit chain. The crate *uses NIST-approved algorithms*; the RustCrypto
//! implementations are **not** FIPS 140-3 validated and must not be described as such.
//!
//! # Limits and known gaps (Phase 2)
//!
//! * **Size cap:** files are processed in memory (peak roughly twice the file size); the
//!   default limit is 512 MiB ([`DEFAULT_MAX_FILE_SIZE`]). Streaming/chunked encryption for very
//!   large files is deferred.
//! * The never-touch check is path based (the Windows directory); the "catalog-signed Microsoft
//!   file" check is done by the caller with `av-sig`.
//! * Windows: a file is removed with the caller's own `DELETE` right; the read-only attribute
//!   does not protect it (it is ignored or cleared through the handle). Unix: a file the caller
//!   cannot open for writing is refused (deliberate privilege check, kept from Phase 2 as is).
//! * Only the unnamed data stream is stored; NTFS alternate data streams, ACLs, ownership and
//!   Unix modes are not preserved (a restored file is private to the user, not executable).
//! * The store relies on file system permissions (Unix `0700`/`0600`, checked on every open;
//!   Windows: an owner-only protected DACL set at creation and an owner check on open — the
//!   DACL of an existing store is not re-verified); service-owned ACLs and "only an
//!   administrator can restore" arrive with the service (Phase 9).
//! * The audit chain is unkeyed and unanchored: it exposes edits, removals and reordering, but
//!   not truncation of the tail or a consistent rewrite by someone who can write the store.
//! * Key material is wiped from our own buffers (`zeroize`); copies inside the HKDF/HMAC state
//!   of the dependency are not guaranteed to be.
//! * Residual races of the underlying primitives are documented in `av-fs`.
//!
//! The only `unsafe` code is the DPAPI wrapper on Windows; all file access goes through `av-fs`.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]
// `deny`, not `forbid`: the Windows DPAPI wrapper in `key` is the single allowed exception.
#![deny(unsafe_code)]

pub mod audit;
mod error;
pub mod format;
mod key;
mod store;

pub use audit::{AuditAction, AuditError, AuditOutcome, AuditRecord};
pub use error::{Error, Result};
pub use format::{FormatError, Metadata, OriginalPath, PathPlatform, StoredFileId};
pub use store::{
    DEFAULT_MAX_FILE_SIZE, Entry, MAX_REASON_LEN, MAX_VERDICT_LEN, QuarantineOutcome,
    QuarantineRequest, Store,
};
