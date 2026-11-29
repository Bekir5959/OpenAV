// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Behavior engine: ETW consumer, event normalization, process tree, ATT&CK-tagged rule engine and per-process risk scoring.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
//! Phase 4 plan: `docs/PHASE4_PLAN.md`.
//!
//! | Module | Role |
//! |---|---|
//! | [`event`] | Normalized event contract between sensors and the engine |
//! | [`matcher`] | Normalization of untrusted strings and field matchers |
//! | [`tree`] | Bounded, PID-reuse-safe process tree |
//! | [`rules`] | TOML rule schema, loader and validator (`docs/RULES.md` §2) |
//! | [`engine`] | Rule evaluation, alerts, per-process scoring and verdicts |
//! | [`builtin`] | The built-in rule pack (`rules/behavior/`, embedded) |
//! | [`etw`] | ETW sensor configuration, statistics and the record normalizer (platform-neutral) |
//! | [`etw_decode`] | Bounds-checked decoding of ETW property bytes (fuzzed) |
//! | `win` | Windows ETW real-time consumer, process snapshot, device map (`cfg(windows)`) |
//!
//! Typical use (a sensor or a replay): load a [`RuleSet`], build an [`Engine`], feed every
//! [`Event`] in time order to [`Engine::process`] and report the returned [`Alert`]s and, at the
//! end, [`Engine::metrics`].

#![deny(clippy::indexing_slicing)]

pub mod builtin;
pub mod engine;
pub mod etw;
pub mod etw_decode;
pub mod event;
pub mod matcher;
pub mod rules;
pub mod tree;
#[cfg(windows)]
pub mod win;

pub use engine::{Alert, Engine, EngineConfig, EngineError, MatchedEvent, Metrics};
pub use etw::{EtwConfig, EtwError, EtwStats, NormalizerStats};
pub use event::{Event, EventKind, EventSource, Integrity, ProcessKey, Transport};
pub use matcher::DeviceMap;
pub use rules::{Rule, RuleError, RuleSet, parse_rules, parse_rules_bytes};
pub use tree::{ProcessNode, ProcessTree, TreeLimits, TreeStats};
