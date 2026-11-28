//! AMSI provider (in-process COM server implementing IAntimalwareProvider). Loaded into every AMSI host process, so it must stay minimal and panic-safe.
//!
//! Windows-specific; compiles to an empty crate on other platforms.
