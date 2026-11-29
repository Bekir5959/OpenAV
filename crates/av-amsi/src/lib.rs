//! AMSI provider (in-process COM server implementing IAntimalwareProvider). Loaded into every AMSI host process, so it must stay minimal and panic-safe.
//!
//! Phase 5 plan: `docs/PHASE5_PLAN.md`. The provider is deliberately lightweight: no YARA-X, no
//! wasmtime, no file engine in-process — only the platform-neutral [`script`] matcher over the
//! embedded `rules/amsi/*.toml` pack. Passive by default: findings are logged and the host is told
//! `AMSI_RESULT_NOT_DETECTED` unless `HKLM\SOFTWARE\AvProject\Amsi\Block` = 1.
//!
//! | Module | Role |
//! |---|---|
//! | [`script`] | Decoding, normalisation, script-rule schema and bounded Aho-Corasick matching |
//! | [`builtin`] | The embedded script rule pack |
//! | [`record`] | Scan evaluation and the bounded JSON Lines findings record |
//! | `win` (Windows) | HKLM configuration, findings log with restrictive ACL, registration |
//! | `com` (Windows) | `IClassFactory` / `IAntimalwareProvider(2)` vtables and the DLL exports |

pub mod builtin;
pub mod record;
pub mod script;

#[cfg(windows)]
mod com;
#[cfg(windows)]
pub mod win;

/// The provider's COM class id.
pub const CLSID: u128 = 0x43b9_b587_732e_41bd_bf0d_6979_eb23_34da;
/// [`CLSID`] in registry form.
pub const CLSID_STR: &str = "{43B9B587-732E-41BD-BF0D-6979EB2334DA}";
/// Display name (COM class, AMSI provider key, `DisplayName`).
pub const PROVIDER_NAME: &str = "AvProject AMSI provider";
/// Configuration key under `HKEY_LOCAL_MACHINE` (`LogPath` REG_SZ, `Block` REG_DWORD).
pub const CONFIG_KEY: &str = r"SOFTWARE\AvProject\Amsi";
/// Product directory under `%ProgramData%` (temporary name, the product name is undecided).
pub const PRODUCT_DIR: &str = "AvProject";
/// Log file name inside [`PRODUCT_DIR`].
pub const LOG_FILE: &str = "amsi.log";

#[cfg(test)]
mod tests;
