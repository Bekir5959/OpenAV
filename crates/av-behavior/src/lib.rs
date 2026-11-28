//! Behavior engine: ETW consumer, event normalization, process tree, ATT&CK-tagged rule engine and per-process risk scoring.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
