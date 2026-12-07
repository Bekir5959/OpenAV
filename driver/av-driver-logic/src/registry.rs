// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Registry protection (Phase 13 WP 5, D-441): which keys the registry callback protects or
//! audits, and what it does with a change.
//!
//! The kernel crate registers `CmRegisterCallbackEx` and hands the full object name of the key
//! that a set-value, delete-value, delete-key, rename-key, set-security or create-key operation
//! targets to [`classify`]. Names are NT registry paths (`\REGISTRY\MACHINE\...`,
//! `\REGISTRY\USER\<SID>\...`), compared case-insensitively (ASCII; the protected names are ASCII).
//!
//! - **Protected:** the service's and the drivers' own service keys
//!   (`\REGISTRY\MACHINE\SYSTEM\<CurrentControlSet | ControlSetNNN>\Services\OpenAV`,
//!   `...\OpenAVFilter`, `...\OpenAVDisk` and `...\OpenAVElam`, with their subkeys; audit M-2).
//!   A change from user mode by any process other than
//!   the connected client is denied in `Enforce` mode while the client is connected; it is
//!   counted as audited in `Audit` mode. With no client connected (the service stopped, e.g. for
//!   an uninstall through the service control manager) nothing is denied. One exception
//!   ([`launch_protection_change`], audit I-1, D-450): the service control manager, a protected
//!   process, may write the service's `LaunchProtected` value, because the protected service
//!   lifts and re-arms its launch protection through it (D-446).
//! - **Audited:** autostart keys (`...\CurrentVersion\Run` and `RunOnce`, for the machine, its
//!   32-bit view and every user hive) and the Defender policy key
//!   (`\REGISTRY\MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender`) and the disk class key
//!   (`...\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}`, whose `UpperFilters` value
//!   lists the disk filter; the key itself, not its per-device subkeys). A change is counted,
//!   never denied: Group Policy writes these keys legitimately, and Defender guards its own
//!   settings (passive mode first, D-41).

use crate::policy::Mode;

/// What a key is to the driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClass {
    /// A service key of OpenAV: changes are denied in enforce mode.
    Protected,
    /// An autostart or Defender policy key: changes are counted.
    Audited,
    /// Anything else.
    Other,
}

/// What the registry callback does with one change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryAction {
    /// Let it proceed without a record.
    Allow,
    /// Let it proceed and count it (`registry_audited`).
    Audit,
    /// Fail it with `STATUS_ACCESS_DENIED` and count it (`registry_denied`).
    Deny,
}

/// Who changes the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changer {
    /// The operation comes from kernel mode (previous mode `KernelMode`).
    pub kernel_mode: bool,
    /// The calling process is the connected client.
    pub is_client: bool,
    /// The change is the service control manager's own write of the service's launch
    /// protection ([`launch_protection_change`]).
    pub launch_protection: bool,
}

/// The service's own key name below `Services`.
pub const SERVICE_KEY: &str = "OpenAV";

/// The value the service control manager keeps a service's launch protection in.
pub const LAUNCH_PROTECTED_VALUE: &str = "LaunchProtected";

/// The GUID of the disk device class (`GUID_DEVCLASS_DISKDRIVE`).
pub const DISK_CLASS: &str = "{4d36e967-e325-11ce-bfc1-08002be10318}";

/// A change of one registry value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueChange<'a> {
    /// The value `name` is set; `dword` is its new data when that is a `REG_DWORD` of at least
    /// four bytes.
    Set {
        /// The value's name.
        name: &'a [u16],
        /// The new data of a `REG_DWORD`.
        dword: Option<u32>,
    },
    /// The value `name` is deleted.
    Delete {
        /// The value's name.
        name: &'a [u16],
    },
}

/// Whether `key` is exactly the service's own key
/// (`\REGISTRY\MACHINE\SYSTEM\<control set>\Services\OpenAV`, no subkey).
#[must_use]
pub fn is_service_key(key: &[u16]) -> bool {
    let Some(mut parts) = starts_with(components(key), &["REGISTRY", "MACHINE", "SYSTEM"]) else {
        return false;
    };
    parts.next().is_some_and(is_control_set)
        && parts.next().is_some_and(|p| eq_ascii(p, "Services"))
        && parts.next().is_some_and(|p| eq_ascii(p, SERVICE_KEY))
        && parts.next().is_none()
}

/// Whether a value change of `key` is the service control manager's write of the service's
/// launch protection, which stays allowed while the client is connected (audit I-1, D-450).
///
/// The protected service lifts its launch protection for an authorised stop and re-arms it
/// (`ChangeServiceConfig2W`); the service control manager then writes `LaunchProtected` in the
/// service's key from its own process, which is a protected process. The change is recognised by
/// - the caller being a protected process (`caller_protected`; an administrator cannot run code
///   in one, and the service control manager itself refuses an unprotected caller's request to
///   change a protected service);
/// - the key being the service's own key and the value `LaunchProtected`;
/// - the new state: deleting the value or setting it to 0 (no protection) only ever follows a
///   request the service control manager accepted; any other value is allowed only while the
///   connected client itself runs protected (`client_protected`), i.e. on an installation whose
///   service is launch protected already. On an unprotected installation nobody can switch the
///   launch protection on behind the service's back (it would not start again unless its
///   signer is registered).
#[must_use]
pub fn launch_protection_change(
    key: &[u16],
    change: ValueChange<'_>,
    caller_protected: bool,
    client_protected: bool,
) -> bool {
    if !caller_protected || !is_service_key(key) {
        return false;
    }
    match change {
        ValueChange::Delete { name } => eq_ascii(name, LAUNCH_PROTECTED_VALUE),
        ValueChange::Set { name, dword } => {
            eq_ascii(name, LAUNCH_PROTECTED_VALUE)
                && match dword {
                    Some(0) => true,
                    Some(_) => client_protected,
                    None => false,
                }
        }
    }
}

const BACKSLASH: u16 = b'\\' as u16;

/// The path components of an NT name (empty components from doubled or leading backslashes are
/// skipped).
fn components(name: &[u16]) -> impl Iterator<Item = &[u16]> {
    name.split(|&unit| unit == BACKSLASH)
        .filter(|component| !component.is_empty())
}

/// Case-insensitive (ASCII) equality of a UTF-16 component and an ASCII string.
fn eq_ascii(component: &[u16], ascii: &str) -> bool {
    component.len() == ascii.len()
        && component
            .iter()
            .zip(ascii.bytes())
            .all(|(&unit, byte)| u8::try_from(unit).is_ok_and(|u| u.eq_ignore_ascii_case(&byte)))
}

/// `CurrentControlSet` or `ControlSet` followed by exactly three digits.
fn is_control_set(component: &[u16]) -> bool {
    if eq_ascii(component, "CurrentControlSet") {
        return true;
    }
    let Some((prefix, digits)) = component.split_at_checked(10) else {
        return false;
    };
    eq_ascii(prefix, "ControlSet")
        && digits.len() == 3
        && digits
            .iter()
            .all(|&unit| u8::try_from(unit).is_ok_and(|u| u.is_ascii_digit()))
}

/// Whether the components start with `expected` (ASCII, case-insensitive).
fn starts_with<'a>(
    mut parts: impl Iterator<Item = &'a [u16]>,
    expected: &[&str],
) -> Option<impl Iterator<Item = &'a [u16]>> {
    for want in expected {
        let part = parts.next()?;
        if !eq_ascii(part, want) {
            return None;
        }
    }
    Some(parts)
}

/// The autostart tail `SOFTWARE\Microsoft\Windows\CurrentVersion\(Run|RunOnce)` (with subkeys).
fn is_run_key<'a>(parts: impl Iterator<Item = &'a [u16]>) -> bool {
    let Some(mut rest) = starts_with(
        parts,
        &["SOFTWARE", "Microsoft", "Windows", "CurrentVersion"],
    ) else {
        return false;
    };
    rest.next()
        .is_some_and(|last| eq_ascii(last, "Run") || eq_ascii(last, "RunOnce"))
}

/// The class of the key named `name` (its full NT object name).
#[must_use]
pub fn classify(name: &[u16]) -> KeyClass {
    let Some(mut parts) = starts_with(components(name), &["REGISTRY"]) else {
        return KeyClass::Other;
    };
    match parts.next() {
        Some(hive) if eq_ascii(hive, "MACHINE") => {
            let rest: [Option<&[u16]>; 6] = core::array::from_fn(|_| parts.next());
            classify_machine(rest)
        }
        Some(hive) if eq_ascii(hive, "USER") => {
            // \REGISTRY\USER\<SID>\SOFTWARE\...\Run
            if parts.next().is_none() {
                return KeyClass::Other;
            }
            if is_run_key(parts) {
                KeyClass::Audited
            } else {
                KeyClass::Other
            }
        }
        _ => KeyClass::Other,
    }
}

/// The service keys that are protected: the service, the minifilter, the disk filter and the
/// early-launch driver.
pub const PROTECTED_SERVICES: &[&str] = &[SERVICE_KEY, "OpenAVFilter", "OpenAVDisk", "OpenAVElam"];

/// Classifies the first six components below `\REGISTRY\MACHINE`.
fn classify_machine(rest: [Option<&[u16]>; 6]) -> KeyClass {
    let present = rest.iter().map_while(|part| *part);
    // SYSTEM\<control set>\Services\<OpenAV | OpenAVFilter | OpenAVDisk | OpenAVElam>
    let mut it = present.clone();
    if let (Some(system), Some(set), Some(third), Some(fourth)) =
        (it.next(), it.next(), it.next(), it.next())
        && eq_ascii(system, "SYSTEM")
        && is_control_set(set)
    {
        if eq_ascii(third, "Services")
            && PROTECTED_SERVICES
                .iter()
                .any(|service| eq_ascii(fourth, service))
        {
            return KeyClass::Protected;
        }
        // SYSTEM\<control set>\Control\Class\<disk class>: the key itself (UpperFilters).
        if eq_ascii(third, "Control")
            && eq_ascii(fourth, "Class")
            && it.next().is_some_and(|class| eq_ascii(class, DISK_CLASS))
            && it.next().is_none()
        {
            return KeyClass::Audited;
        }
    }
    if starts_with(
        present.clone(),
        &["SOFTWARE", "Policies", "Microsoft", "Windows Defender"],
    )
    .is_some()
    {
        return KeyClass::Audited;
    }
    if is_run_key(present.clone()) {
        return KeyClass::Audited;
    }
    // SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run
    let mut it = present.clone();
    if let (Some(software), Some(wow)) = (it.next(), it.next())
        && eq_ascii(software, "SOFTWARE")
        && eq_ascii(wow, "WOW6432Node")
        && is_run_key(core::iter::once(software).chain(it))
    {
        return KeyClass::Audited;
    }
    KeyClass::Other
}

/// What happens to a change of a key of class `class` by `changer`, in `mode`, with or without a
/// connected client.
#[must_use]
pub fn registry_action(
    mode: Mode,
    class: KeyClass,
    changer: Changer,
    client_connected: bool,
) -> RegistryAction {
    if mode == Mode::Off || changer.kernel_mode || changer.is_client || changer.launch_protection {
        return RegistryAction::Allow;
    }
    match class {
        KeyClass::Other => RegistryAction::Allow,
        KeyClass::Audited => RegistryAction::Audit,
        KeyClass::Protected if !client_connected => RegistryAction::Allow,
        KeyClass::Protected if mode == Mode::Enforce => RegistryAction::Deny,
        KeyClass::Protected => RegistryAction::Audit,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn class(s: &str) -> KeyClass {
        classify(&wide(s))
    }

    #[test]
    fn the_service_keys_are_protected_in_every_control_set() {
        for name in [
            "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\OpenAV",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAV",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet002\\Services\\OpenAVFilter\\Instances",
            "\\registry\\machine\\system\\controlset001\\services\\openavfilter",
            "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\OpenAVDisk",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVDisk\\Parameters",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVElam",
            "\\registry\\machine\\system\\controlset003\\services\\openavelam\\Enum",
        ] {
            assert_eq!(class(name), KeyClass::Protected, "{name}");
        }
    }

    #[test]
    fn similar_names_are_not_protected() {
        for name in [
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVX",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVDisks",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVEla",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\OpenAVDisk",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet01\\Services\\OpenAV",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSetABC\\Services\\OpenAV",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\EventLog\\Application\\OpenAV",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\OpenAV",
            "\\REGISTRY\\USER\\S-1-5-21\\SYSTEM\\ControlSet001\\Services\\OpenAV",
            "",
            "\\",
        ] {
            assert_eq!(class(name), KeyClass::Other, "{name}");
        }
    }

    #[test]
    fn autostart_and_defender_policy_keys_are_audited() {
        for name in [
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Setup",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",
        ] {
            assert_eq!(class(name), KeyClass::Audited, "{name}");
        }
        for name in [
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
            "\\REGISTRY\\USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defenders",
        ] {
            assert_eq!(class(name), KeyClass::Other, "{name}");
        }
    }

    /// Audit M-2: the disk class key (its `UpperFilters` value) is audited; its per-device
    /// subkeys and the other classes are not.
    #[test]
    fn the_disk_class_key_is_audited() {
        let class_key = "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Class";
        for name in [
            std::format!("{class_key}\\{DISK_CLASS}"),
            std::format!("{class_key}\\{}", DISK_CLASS.to_ascii_uppercase()),
            std::format!("{class_key}\\{DISK_CLASS}\\")
                .replace("ControlSet001", "CurrentControlSet"),
        ] {
            assert_eq!(class(&name), KeyClass::Audited, "{name}");
        }
        for name in [
            std::format!("{class_key}\\{DISK_CLASS}\\0000"),
            std::format!("{class_key}\\{{4d36e968-e325-11ce-bfc1-08002be10318}}"),
            std::string::String::from(class_key),
            std::format!("{class_key}\\{DISK_CLASS}").replace("ControlSet001", "ControlSet1"),
        ] {
            assert_eq!(class(&name), KeyClass::Other, "{name}");
        }
        let user = Changer {
            kernel_mode: false,
            is_client: false,
            launch_protection: false,
        };
        assert_eq!(
            registry_action(Mode::Enforce, KeyClass::Audited, user, true),
            RegistryAction::Audit
        );
    }

    /// Audit I-1: the service control manager's write of the service's launch protection is
    /// recognised, and nothing else is.
    #[test]
    fn only_the_scm_launch_protection_write_is_let_through() {
        let key = wide("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAV");
        let name = wide("LaunchProtected");
        let lower = wide("launchprotected");
        let set = |dword| ValueChange::Set { name: &name, dword };
        let delete = ValueChange::Delete { name: &name };
        // Lifting (0 or deleting) from a protected caller, with or without a protected client.
        for client in [false, true] {
            assert!(launch_protection_change(&key, set(Some(0)), true, client));
            assert!(launch_protection_change(&key, delete, true, client));
            assert!(launch_protection_change(
                &key,
                ValueChange::Set {
                    name: &lower,
                    dword: Some(0)
                },
                true,
                client
            ));
        }
        // Arming only on an installation whose service already runs protected.
        for level in [1, 2, 3, u32::MAX] {
            assert!(launch_protection_change(&key, set(Some(level)), true, true));
            assert!(!launch_protection_change(
                &key,
                set(Some(level)),
                true,
                false
            ));
        }
        // Never for an unprotected caller.
        for change in [set(Some(0)), set(Some(3)), delete] {
            for client in [false, true] {
                assert!(!launch_protection_change(&key, change, false, client));
            }
        }
        // Not a DWORD, another value, another key.
        assert!(!launch_protection_change(&key, set(None), true, true));
        for other in [
            "Start",
            "ImagePath",
            "LaunchProtectedX",
            "LaunchProtecte",
            "",
        ] {
            let other = wide(other);
            assert!(!launch_protection_change(
                &key,
                ValueChange::Set {
                    name: &other,
                    dword: Some(0)
                },
                true,
                true
            ));
            assert!(!launch_protection_change(
                &key,
                ValueChange::Delete { name: &other },
                true,
                true
            ));
        }
        for other in [
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVFilter",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVDisk",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAV\\Parameters",
            "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services",
            "\\REGISTRY\\MACHINE\\SOFTWARE\\OpenAV",
            "\\REGISTRY\\USER\\SYSTEM\\ControlSet001\\Services\\OpenAV",
            "",
        ] {
            let other = wide(other);
            assert!(!launch_protection_change(&other, set(Some(0)), true, true));
            assert!(!launch_protection_change(&other, delete, true, true));
        }
        for same in [
            "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\OpenAV",
            "\\registry\\machine\\system\\controlset002\\services\\openav\\",
        ] {
            assert!(is_service_key(&wide(same)), "{same}");
        }

        // The decision: the recognised write passes where every other change is denied.
        let scm = Changer {
            kernel_mode: false,
            is_client: false,
            launch_protection: true,
        };
        let other = Changer {
            launch_protection: false,
            ..scm
        };
        let p = KeyClass::Protected;
        assert_eq!(
            registry_action(Mode::Enforce, p, scm, true),
            RegistryAction::Allow
        );
        assert_eq!(
            registry_action(Mode::Enforce, p, other, true),
            RegistryAction::Deny
        );
    }

    #[test]
    fn non_ascii_units_never_match() {
        let mut name = wide("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAV");
        let last = name.len() - 1;
        name[last] = u16::from(b'V') | 0x0100;
        assert_eq!(classify(&name), KeyClass::Other);
    }

    #[test]
    fn protected_keys_are_denied_only_in_enforce_mode_while_the_client_is_connected() {
        let user = Changer {
            kernel_mode: false,
            is_client: false,
            launch_protection: false,
        };
        let p = KeyClass::Protected;
        assert_eq!(
            registry_action(Mode::Enforce, p, user, true),
            RegistryAction::Deny
        );
        assert_eq!(
            registry_action(Mode::Audit, p, user, true),
            RegistryAction::Audit
        );
        assert_eq!(
            registry_action(Mode::Off, p, user, true),
            RegistryAction::Allow
        );
        assert_eq!(
            registry_action(Mode::Enforce, p, user, false),
            RegistryAction::Allow
        );
        let client = Changer {
            kernel_mode: false,
            is_client: true,
            launch_protection: false,
        };
        assert_eq!(
            registry_action(Mode::Enforce, p, client, true),
            RegistryAction::Allow
        );
        let kernel = Changer {
            kernel_mode: true,
            is_client: false,
            launch_protection: false,
        };
        assert_eq!(
            registry_action(Mode::Enforce, p, kernel, true),
            RegistryAction::Allow
        );
    }

    #[test]
    fn audited_keys_are_never_denied() {
        let user = Changer {
            kernel_mode: false,
            is_client: false,
            launch_protection: false,
        };
        for mode in [Mode::Audit, Mode::Enforce] {
            for connected in [false, true] {
                assert_eq!(
                    registry_action(mode, KeyClass::Audited, user, connected),
                    RegistryAction::Audit
                );
            }
        }
        assert_eq!(
            registry_action(Mode::Enforce, KeyClass::Other, user, true),
            RegistryAction::Allow
        );
    }

    #[allow(clippy::cast_possible_truncation)] // test-only pseudo-random values
    /// Hostile names (any UTF-16, backslash runs, very long components) never panic, and a
    /// protected name in any letter case stays protected.
    #[test]
    fn property_hostile_names_and_case() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: Vec<u16> =
            wide("\\REGISTRYMACHINESYSTEMControlSet0123ServicesOpenAVRun\u{e9}");
        for _ in 0..20_000 {
            let len = (next() % 120) as usize;
            let name: Vec<u16> = (0..len)
                .map(|_| {
                    if next() % 4 == 0 {
                        (next() % 0x1_0000) as u16
                    } else {
                        alphabet[(next() % alphabet.len() as u64) as usize]
                    }
                })
                .collect();
            let _ = classify(&name);
        }
        let base = "\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\OpenAVFilter";
        for _ in 0..1_000 {
            let mixed: std::string::String = base
                .chars()
                .map(|c| {
                    if next() % 2 == 0 {
                        c.to_ascii_lowercase()
                    } else {
                        c.to_ascii_uppercase()
                    }
                })
                .collect();
            assert_eq!(class(&mixed), KeyClass::Protected, "{mixed}");
        }
    }
}
