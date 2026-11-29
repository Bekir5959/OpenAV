// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded per-session condition memory (multi-condition rules split across scans).
//!
//! PowerShell submits every command and script block of one runspace under the same
//! `AMSI_ATTRIBUTE_SESSION`; an attacker can put a rule's conditions into separate submissions
//! (`$c = 'AmsiUtils'` in one, the field access in the next). The memory keeps, per session, which
//! conditions of a rule already matched, and completes the rule when a later scan supplies the
//! rest. It is bounded: at most [`MAX_SESSIONS`] sessions × [`MAX_ENTRIES`] rules, entries expire
//! after [`ENTRY_TTL_MS`], the oldest session/entry is evicted when full, and `CloseSession`
//! forgets a session. Session id 0 (no session) is never remembered.
#![deny(clippy::indexing_slicing)]

use crate::script::{Hit, ScanOutcome, ScriptEngine};

/// Most sessions remembered at once (oldest evicted).
pub const MAX_SESSIONS: usize = 64;
/// Most partially matched rules remembered per session (oldest evicted).
pub const MAX_ENTRIES: usize = 32;
/// Age after which a remembered partial match is forgotten (milliseconds).
pub const ENTRY_TTL_MS: u64 = 10 * 60 * 1000;

#[derive(Debug)]
struct Entry {
    rule: usize,
    mask: u8,
    excerpt: Option<String>,
    updated_ms: u64,
}

#[derive(Debug)]
struct Session {
    id: u64,
    entries: Vec<Entry>,
    updated_ms: u64,
}

/// The per-session condition memory of one provider instance.
#[derive(Debug, Default)]
pub struct SessionMemory {
    sessions: Vec<Session>,
}

fn expired(updated_ms: u64, now_ms: u64) -> bool {
    // A clock that went backwards also expires entries (never keeps them forever).
    now_ms < updated_ms || now_ms.saturating_sub(updated_ms) > ENTRY_TTL_MS
}

impl SessionMemory {
    /// Empty memory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Forgets a session (`IAntimalwareProvider::CloseSession`).
    pub fn close(&mut self, id: u64) {
        self.sessions.retain(|s| s.id != id);
    }

    /// Number of remembered sessions.
    #[must_use]
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Number of remembered partial matches of `id`.
    #[must_use]
    pub fn entries(&self, id: u64) -> usize {
        self.sessions
            .iter()
            .find(|s| s.id == id)
            .map_or(0, |s| s.entries.len())
    }

    /// Merges the rule matches of one scan of session `id` into the memory and returns the
    /// rules that this scan completed together with earlier scans (rules complete within the
    /// scan alone are reported by [`ScriptEngine::hits`] and forgotten here).
    pub fn merge(
        &mut self,
        engine: &ScriptEngine,
        id: u64,
        now_ms: u64,
        outcome: &ScanOutcome,
    ) -> Vec<Hit> {
        for s in &mut self.sessions {
            s.entries.retain(|e| !expired(e.updated_ms, now_ms));
        }
        self.sessions
            .retain(|s| !s.entries.is_empty() && !expired(s.updated_ms, now_ms));
        if id == 0 {
            return Vec::new();
        }
        let partial = outcome
            .matches
            .iter()
            .any(|m| m.mask != engine.full_mask(m.rule));
        let pos = match self.sessions.iter().position(|s| s.id == id) {
            Some(p) => p,
            None if !partial => return Vec::new(),
            None => {
                if self.sessions.len() >= MAX_SESSIONS
                    && let Some(oldest) = (0..self.sessions.len())
                        .min_by_key(|&i| self.sessions.get(i).map_or(0, |s| s.updated_ms))
                {
                    self.sessions.swap_remove(oldest);
                }
                self.sessions.push(Session {
                    id,
                    entries: Vec::new(),
                    updated_ms: now_ms,
                });
                self.sessions.len().saturating_sub(1)
            }
        };
        let Some(session) = self.sessions.get_mut(pos) else {
            return Vec::new();
        };
        session.updated_ms = now_ms;
        let mut hits = Vec::new();
        for m in &outcome.matches {
            let full = engine.full_mask(m.rule);
            let existing = session.entries.iter().position(|e| e.rule == m.rule);
            if m.mask == full {
                if let Some(i) = existing {
                    session.entries.swap_remove(i);
                }
                continue;
            }
            let i = match existing {
                Some(i) => i,
                None => {
                    if session.entries.len() >= MAX_ENTRIES
                        && let Some(oldest) = (0..session.entries.len())
                            .min_by_key(|&i| session.entries.get(i).map_or(0, |e| e.updated_ms))
                    {
                        session.entries.swap_remove(oldest);
                    }
                    session.entries.push(Entry {
                        rule: m.rule,
                        mask: 0,
                        excerpt: None,
                        updated_ms: now_ms,
                    });
                    session.entries.len().saturating_sub(1)
                }
            };
            let Some(entry) = session.entries.get_mut(i) else {
                continue;
            };
            entry.mask |= m.mask;
            entry.updated_ms = now_ms;
            if m.excerpt.is_some() {
                entry.excerpt.clone_from(&m.excerpt);
            }
            if entry.mask == full {
                let excerpt = entry.excerpt.take().unwrap_or_default();
                session.entries.swap_remove(i);
                if let Some(hit) = engine.hit(m.rule, excerpt, true) {
                    hits.push(hit);
                }
            }
        }
        hits.sort_by(|a, b| a.rule.cmp(&b.rule));
        hits
    }
}
