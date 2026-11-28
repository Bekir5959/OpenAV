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
//!
//! Typical use (a sensor or a replay): load a [`RuleSet`], build an [`Engine`], feed every
//! [`Event`] in time order to [`Engine::process`] and report the returned [`Alert`]s and, at the
//! end, [`Engine::metrics`].

#![deny(clippy::indexing_slicing)]

pub mod engine;
pub mod event;
pub mod matcher;
pub mod rules;
pub mod tree;

pub use engine::{Alert, Engine, EngineConfig, EngineError, MatchedEvent, Metrics};
pub use event::{Event, EventKind, EventSource, Integrity, ProcessKey, Transport};
pub use matcher::DeviceMap;
pub use rules::{Rule, RuleError, RuleSet, parse_rules, parse_rules_bytes};
pub use tree::{ProcessNode, ProcessTree, TreeLimits, TreeStats};
