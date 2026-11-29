// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ACL-protected named-pipe IPC between the service and its clients, client verification and the message schema.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
