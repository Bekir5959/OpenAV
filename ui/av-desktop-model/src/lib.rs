// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The OpenAV desktop app's platform-independent part (Phase 12 WP E, D-305, D-306):
//! number, date and duration formats ([`format`]), the view model of every screen ([`view`])
//! and the AV mark with the icons drawn from it ([`mark`]). The Tauri shell (`av-desktop`,
//! Windows only) turns service answers into these view models; the front end only draws them.

pub mod capevm;
pub mod format;
pub mod machine;
pub mod mark;
pub mod remote;
pub mod tools;
pub mod view;
