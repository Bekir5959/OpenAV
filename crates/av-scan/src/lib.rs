// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Scan engine: SHA-256 hash DB, YARA-X, file type detection, bounded archive extraction, PE
//! analysis, overlay carving, padding removal, file name tricks, TLSH fuzzy hashing and the icon
//! pHash masquerade check, capability rules (capa-rules, [`capa`]) and the static ML vote (the
//! committed EMBER2024 models, [`ml`]). Handles untrusted input; inside the service it runs only in the
//! worker process (in Phase 1 it runs in-process inside the CLI).
//!
//! The detection modules (`filetype`, `names`, `pe`, `archive`, `carve`, `hashdb`, `yara`,
//! `fuzzy`, `icon`, `capa`, `ml`) do not call each other (only `icon` uses the resource walker in `pe`);
//! [`engine`] combines them into a per-object report tree. RAR archives are read through the
//! separate `av-rar-worker` program over the `av-rar-proto` pipe protocol
//! ([`archive::RarWorker`], D-80); this crate links no UnRAR code. Emulation runs in the separate
//! emulator worker program over the `av-emu-proto` pipe protocol ([`emu::emulate`], D-103); no
//! emulator is linked either.
//!
//! Covered by the fuzz targets `filetype_detect`, `archive_walk`, `rar_proto_decode`,
//! `emu_proto_decode`,
//! `pe_analyze`, `overlay_carve`, `engine_carve`, `names_check`, `hashdb_parse`, `hashdb_v2_open`,
//! `pe_icon_extract`, `icon_decode`, `fuzzy_lists_parse`, `tlsh_digest`, `capa_rules_parse` and
//! `capa_match` (`fuzz/README.md`); the ML stage parses only through `av-ml` (fuzz targets
//! `ml_features`, `ml_model_load`).
//!
//! Platform-independent.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod archive;
pub mod capa;
pub mod carve;
pub mod emu;
pub mod engine;
pub mod filetype;
pub mod fuzzy;
pub mod hashdb;
pub mod icon;
pub mod lists;
pub mod ml;
pub mod names;
pub mod pe;
pub mod yara;
