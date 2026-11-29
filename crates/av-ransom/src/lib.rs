// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Ransomware protection: canary files, entropy/magic-corruption counters, pre-write backup, rollback and SMB share monitoring.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
