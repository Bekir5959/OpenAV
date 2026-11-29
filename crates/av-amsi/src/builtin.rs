// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The built-in script rule pack: `rules/amsi/*.toml`, embedded at compile time. The provider
//! never reads rule files at run time (it runs inside every AMSI host process). A test keeps this
//! list in sync with the directory.

use crate::script::{RuleError, ScriptEngine, parse_rules};

/// `(origin, text)` of every built-in rule file, sorted by name.
pub const BUILTIN_RULE_FILES: &[(&str, &str)] = &[
    (
        "builtin/S-0001_test_marker.toml",
        include_str!("../../../rules/amsi/S-0001_test_marker.toml"),
    ),
    (
        "builtin/S-0002_amsi_utils_bypass.toml",
        include_str!("../../../rules/amsi/S-0002_amsi_utils_bypass.toml"),
    ),
    (
        "builtin/S-0003_amsi_scanbuffer_patch.toml",
        include_str!("../../../rules/amsi/S-0003_amsi_scanbuffer_patch.toml"),
    ),
    (
        "builtin/S-0004_download_cradle.toml",
        include_str!("../../../rules/amsi/S-0004_download_cradle.toml"),
    ),
    (
        "builtin/S-0005_base64_execute.toml",
        include_str!("../../../rules/amsi/S-0005_base64_execute.toml"),
    ),
    (
        "builtin/S-0006_defender_tamper.toml",
        include_str!("../../../rules/amsi/S-0006_defender_tamper.toml"),
    ),
    (
        "builtin/S-0007_powershell_downgrade.toml",
        include_str!("../../../rules/amsi/S-0007_powershell_downgrade.toml"),
    ),
];

/// Compiles the built-in pack.
///
/// # Errors
/// A rule file fails validation (prevented by the unit tests).
pub fn builtin_engine() -> Result<ScriptEngine, RuleError> {
    let mut rules = Vec::new();
    for (origin, text) in BUILTIN_RULE_FILES {
        rules.extend(parse_rules(text, origin)?);
    }
    ScriptEngine::new(rules)
}
