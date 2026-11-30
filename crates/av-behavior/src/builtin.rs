// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The built-in behaviour rule pack: `rules/behavior/*.toml`, embedded at compile time (the
//! same way `av-scan` embeds its built-in YARA rules), so `av-cli behave` works without a rule
//! directory. A test keeps this list in sync with the directory.

use crate::rules::{RuleError, RuleSet, parse_rules};

/// `(origin, text)` of every built-in rule file, sorted by name.
pub const BUILTIN_RULE_FILES: &[(&str, &str)] = &[
    (
        "builtin/B-0001_office_script_host.toml",
        include_str!("../../../rules/behavior/B-0001_office_script_host.toml"),
    ),
    (
        "builtin/B-0002_shadow_copy_delete.toml",
        include_str!("../../../rules/behavior/B-0002_shadow_copy_delete.toml"),
    ),
    (
        "builtin/B-0003_run_key_persistence.toml",
        include_str!("../../../rules/behavior/B-0003_run_key_persistence.toml"),
    ),
    (
        "builtin/B-0004_encoded_powershell.toml",
        include_str!("../../../rules/behavior/B-0004_encoded_powershell.toml"),
    ),
    (
        "builtin/B-0005_mass_rename_new_extension.toml",
        include_str!("../../../rules/behavior/B-0005_mass_rename_new_extension.toml"),
    ),
    (
        "builtin/B-0006_lolbin_download.toml",
        include_str!("../../../rules/behavior/B-0006_lolbin_download.toml"),
    ),
    (
        "builtin/B-0007_raw_disk_write.toml",
        include_str!("../../../rules/behavior/B-0007_raw_disk_write.toml"),
    ),
    (
        "builtin/B-0008_kernel_driver_service_user_path.toml",
        include_str!("../../../rules/behavior/B-0008_kernel_driver_service_user_path.toml"),
    ),
    (
        "builtin/B-0009_autorun_inf_volume_root.toml",
        include_str!("../../../rules/behavior/B-0009_autorun_inf_volume_root.toml"),
    ),
    (
        "builtin/B-0010_remote_admin_port_fanout.toml",
        include_str!("../../../rules/behavior/B-0010_remote_admin_port_fanout.toml"),
    ),
    (
        "builtin/B-0011_remote_service_or_task_creation.toml",
        include_str!("../../../rules/behavior/B-0011_remote_service_or_task_creation.toml"),
    ),
    (
        "builtin/B-0012_executable_to_hidden_share.toml",
        include_str!("../../../rules/behavior/B-0012_executable_to_hidden_share.toml"),
    ),
];

/// Parses and validates the built-in pack.
///
/// # Errors
/// Only if an embedded file is invalid (prevented by the tests).
pub fn builtin_rules() -> Result<RuleSet, RuleError> {
    let mut rules = Vec::new();
    for (origin, text) in BUILTIN_RULE_FILES {
        rules.extend(parse_rules(text, origin)?);
    }
    RuleSet::new(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_pack_matches_the_rule_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/behavior");
        let mut on_disk: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".toml"))
            .collect();
        on_disk.sort();
        let embedded: Vec<String> = BUILTIN_RULE_FILES
            .iter()
            .map(|(o, _)| o.trim_start_matches("builtin/").to_owned())
            .collect();
        assert_eq!(embedded, on_disk, "update BUILTIN_RULE_FILES");
        let set = builtin_rules().unwrap();
        assert_eq!(set.len(), RuleSet::load_dir(&dir).unwrap().len());
        assert_eq!(set.len(), 12);
    }
}
