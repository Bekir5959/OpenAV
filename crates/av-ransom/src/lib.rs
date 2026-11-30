// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Ransomware protection, response and recovery (Phase 8, `docs/PHASE8_PLAN.md`).
//!
//! | Module | Role | WP |
//! |---|---|---|
//! | [`magic`] | small file-signature table for content evidence | A |
//! | [`sample`] | bounded content sampling, magic-loss / entropy-rise evidence | A |
//! | [`note`] | ransom-note recognition (own patterns, fuzzed) | A |
//! | [`detect`] | distinct-file counters per process / family / machine, `RANSOM-*` indicators | A |
//! | [`canary`] | opt-in canary files | A |
//! | [`journal`] | append-only remediation journal (fuzzed parser) | B/D |
//! | [`backup`] | encrypted backup cache (baseline + capture on first sight, quota) | B |
//! | `devsensor` | polling development sensor with caller attribution (Unix) | A |
//! | [`rollback`] | tree-grouped rollback with the last-writer rule | D |
//! | [`process`] | inspect / suspend / resume / terminate with PID + creation-time checks | C |
//! | [`netblock`] | WFP dynamic-session network block (Windows) | C |
//! | [`guard`] | the pipeline: events → activities → indicators → response → rollback | A–D |
//! | [`persist`] | persistence-point baseline: snapshot, diff, confirmed restore (fuzzed parser) | D |
//! | [`recovery`] | recovery assistant: shadow copies, NTFS undelete, family identification | E |
//! | `wmi` | WMI queries and the two explicit snapshot operations (Windows) | D/E |
//!
//! Pure logic is platform-independent; the only operating-system effects are file operations
//! through `av-fs` / `av-quarantine` and the process response (Windows; Linux development
//! backend). Every action that stops, quarantines or restores is opt-in (passive default,
//! D-41); the response policy is [`av_core::plan_response`].

// Parses hostile input (notes, journals, snapshots, boot records): no slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod backup;
pub mod canary;
pub mod detect;
#[cfg(unix)]
pub mod devsensor;
pub mod guard;
pub mod journal;
pub mod magic;
pub mod netblock;
pub mod note;
pub mod persist;
pub mod process;
pub mod recovery;
pub mod rollback;
pub mod sample;
#[cfg(windows)]
pub mod wmi;
