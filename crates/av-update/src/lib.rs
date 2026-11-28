//! Signed updates: Ed25519, monotonic version counter, expiry and freeze-attack protection.
//!
//! Platform-independent.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]
