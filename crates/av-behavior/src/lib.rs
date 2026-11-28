//! Behavior engine: ETW consumer, event normalization, process tree, ATT&CK-tagged rule engine and per-process risk scoring.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
//! Phase 4 plan: `docs/PHASE4_PLAN.md`. The normalized event contract is [`event`].

pub mod event;

pub use event::{Event, EventKind, EventSource, Integrity, ProcessKey, Transport};
