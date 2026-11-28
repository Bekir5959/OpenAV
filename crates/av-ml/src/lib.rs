//! Static ML: EMBER v3-compatible feature extraction, a dependency-free flat-array tree evaluator, calibration and the signed model format.
//!
//! Platform-independent.

// Crate handles untrusted input: use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]
