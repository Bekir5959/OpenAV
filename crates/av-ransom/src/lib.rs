//! Ransomware protection: canary files, entropy/magic-corruption counters, pre-write backup, rollback and SMB share monitoring.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
