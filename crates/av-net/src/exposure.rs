// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Passive exposure checks (WP F, P-5, D-407): settings that make a machine reachable for
//! worms and lateral movement. Read-only: nothing here changes a setting.
//!
//! | Id | Exposed when | Severity |
//! |---|---|---|
//! | `EXPOSURE-SMB1-SERVER` | the SMBv1 server driver (`srv`) is installed and not disabled, and `LanmanServer\Parameters\SMB1` is not 0 (absent = enabled) | warning |
//! | `EXPOSURE-SMB1-CLIENT` | the SMBv1 client driver (`mrxsmb10`) is installed and not disabled | warning |
//! | `EXPOSURE-RDP-NO-NLA` | Remote Desktop accepts connections (`fDenyTSConnections` = 0) without Network Level Authentication (`UserAuthentication` = 0); each value is taken from the Group Policy key `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` when it is set there, else from the local `Terminal Server` keys; an absent `UserAuthentication` is the OS default, NLA required | warning |
//! | `EXPOSURE-SMB-SIGNING-NOT-REQUIRED` | the SMB server does not require signing (`RequireSecuritySignature` ≠ 1) | info |
//!
//! The evaluation ([`evaluate`]) is a pure function of the registry values so every combination
//! is unit-tested; [`read_registry`] reads them on Windows. A read error other than "not found"
//! makes the check `unknown` with the reason — never a guess.

use serde::Serialize;

/// One registry DWORD as read: `Ok(None)` = the key or value does not exist.
pub type Reading = Result<Option<u32>, String>;

/// The registry values the checks use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureInputs {
    /// `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1`.
    pub smb1_server_setting: Reading,
    /// `HKLM\SYSTEM\CurrentControlSet\Services\srv\Start` (SMBv1 server driver).
    pub smb1_server_driver_start: Reading,
    /// `HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10\Start` (SMBv1 client driver).
    pub smb1_client_driver_start: Reading,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections`.
    pub rdp_deny_connections: Reading,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication`.
    pub rdp_user_authentication: Reading,
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fDenyTSConnections`
    /// (Group Policy; wins over the local value when set).
    pub rdp_policy_deny_connections: Reading,
    /// `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\UserAuthentication`
    /// (Group Policy; wins over the local value when set).
    pub rdp_policy_user_authentication: Reading,
    /// `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`.
    pub smb_require_signing: Reading,
}

/// State of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureState {
    /// The machine is exposed.
    Exposed,
    /// Not exposed.
    NotExposed,
    /// Could not be determined (see the detail).
    Unknown,
}

/// Severity of an exposed check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureSeverity {
    /// Hardening advice.
    Info,
    /// A known worm / lateral-movement vector.
    Warning,
}

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExposureCheck {
    /// Stable id.
    pub id: &'static str,
    /// What it checks.
    pub title: &'static str,
    /// The state.
    pub state: ExposureState,
    /// Severity when exposed.
    pub severity: ExposureSeverity,
    /// Why (the values that decided it, or the read error).
    pub detail: String,
    /// Related ATT&CK techniques.
    pub attack: &'static [&'static str],
}

/// Service start type "disabled".
const DISABLED: u32 = 4;

fn driver(start: &Reading, what: &str) -> Result<Option<String>, String> {
    match start {
        Err(e) => Err(format!("{what} driver: {e}")),
        Ok(None) => Ok(Some(format!("the {what} driver is not installed"))),
        Ok(Some(DISABLED)) => Ok(Some(format!("the {what} driver is disabled (Start = 4)"))),
        Ok(Some(_)) => Ok(None),
    }
}

fn check(
    id: &'static str,
    title: &'static str,
    severity: ExposureSeverity,
    attack: &'static [&'static str],
    result: Result<(bool, String), String>,
) -> ExposureCheck {
    let (state, detail) = match result {
        Ok((true, d)) => (ExposureState::Exposed, d),
        Ok((false, d)) => (ExposureState::NotExposed, d),
        Err(e) => (ExposureState::Unknown, e),
    };
    ExposureCheck {
        id,
        title,
        state,
        severity,
        detail,
        attack,
    }
}

/// Evaluates every check.
#[must_use]
pub fn evaluate(i: &ExposureInputs) -> Vec<ExposureCheck> {
    let smb1_server = driver(&i.smb1_server_driver_start, "SMBv1 server (srv)").and_then(|off| {
        if let Some(why) = off {
            return Ok((false, why));
        }
        match &i.smb1_server_setting {
            Err(e) => Err(format!("LanmanServer SMB1: {e}")),
            Ok(Some(0)) => Ok((false, "SMB1 = 0 (SMBv1 server disabled)".to_owned())),
            Ok(Some(v)) => Ok((true, format!("SMBv1 server driver active and SMB1 = {v}"))),
            Ok(None) => Ok((
                true,
                "SMBv1 server driver active and SMB1 not set (enabled by default)".to_owned(),
            )),
        }
    });
    let smb1_client = driver(&i.smb1_client_driver_start, "SMBv1 client (mrxsmb10)").map(|off| {
        off.map_or_else(
            || {
                (
                    true,
                    "the SMBv1 client driver is installed and enabled".to_owned(),
                )
            },
            |why| (false, why),
        )
    });
    // Group Policy wins over the local value when it sets one (audit B-17); a policy value that
    // cannot be read leaves the effective setting unknown.
    let effective = |policy: &Reading, local: &Reading| -> Reading {
        match policy {
            Ok(Some(v)) => Ok(Some(*v)),
            Ok(None) => local.clone(),
            Err(e) => Err(format!("policy: {e}")),
        }
    };
    let deny = effective(&i.rdp_policy_deny_connections, &i.rdp_deny_connections);
    let nla = effective(
        &i.rdp_policy_user_authentication,
        &i.rdp_user_authentication,
    );
    let rdp = match (&deny, &nla) {
        (Err(e), _) => Err(format!("fDenyTSConnections: {e}")),
        (Ok(None | Some(1..)), _) => Ok((
            false,
            "Remote Desktop does not accept connections".to_owned(),
        )),
        (Ok(Some(0)), Err(e)) => Err(format!("UserAuthentication: {e}")),
        (Ok(Some(0)), Ok(Some(0))) => Ok((
            true,
            "Remote Desktop accepts connections without Network Level Authentication".to_owned(),
        )),
        (Ok(Some(0)), Ok(_)) => Ok((
            false,
            "Remote Desktop accepts connections with Network Level Authentication".to_owned(),
        )),
    };
    let signing = match &i.smb_require_signing {
        Err(e) => Err(format!("RequireSecuritySignature: {e}")),
        Ok(Some(1)) => Ok((false, "the SMB server requires signing".to_owned())),
        Ok(v) => Ok((
            true,
            format!(
                "the SMB server does not require signing (RequireSecuritySignature = {})",
                v.map_or_else(|| "not set".to_owned(), |v| v.to_string())
            ),
        )),
    };
    vec![
        check(
            "EXPOSURE-SMB1-SERVER",
            "SMBv1 server enabled (EternalBlue-class worms)",
            ExposureSeverity::Warning,
            &["T1210", "T1021.002"],
            smb1_server,
        ),
        check(
            "EXPOSURE-SMB1-CLIENT",
            "SMBv1 client enabled",
            ExposureSeverity::Warning,
            &["T1210", "T1021.002"],
            smb1_client,
        ),
        check(
            "EXPOSURE-RDP-NO-NLA",
            "Remote Desktop without Network Level Authentication (BlueKeep-class)",
            ExposureSeverity::Warning,
            &["T1210", "T1021.001"],
            rdp,
        ),
        check(
            "EXPOSURE-SMB-SIGNING-NOT-REQUIRED",
            "SMB server signing not required (relay attacks)",
            ExposureSeverity::Info,
            &["T1557.001"],
            signing,
        ),
    ]
}

/// Reads the inputs from the registry (Windows); elsewhere every value is an error.
#[must_use]
pub fn read_registry() -> ExposureInputs {
    let r = |key: &str, value: &str| imp::dword(key, value);
    ExposureInputs {
        smb1_server_setting: r(
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "SMB1",
        ),
        smb1_server_driver_start: r(r"SYSTEM\CurrentControlSet\Services\srv", "Start"),
        smb1_client_driver_start: r(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"),
        rdp_deny_connections: r(
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        ),
        rdp_user_authentication: r(
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication",
        ),
        rdp_policy_deny_connections: r(
            r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
            "fDenyTSConnections",
        ),
        rdp_policy_user_authentication: r(
            r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
            "UserAuthentication",
        ),
        smb_require_signing: r(
            r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "RequireSecuritySignature",
        ),
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };

    use super::Reading;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn dword(key: &str, value: &str) -> Reading {
        let (k, v) = (wide(key), wide(value));
        let mut data: u32 = 0;
        let mut size = u32::try_from(size_of::<u32>()).unwrap_or(4);
        // SAFETY: NUL-terminated key and value names; `data` is a writable DWORD and `size`
        // holds its size; the type filter guarantees at most 4 bytes are written.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                k.as_ptr(),
                v.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&raw mut data).cast(),
                &raw mut size,
            )
        };
        match rc {
            0 => Ok(Some(data)),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            code => Err(format!("RegGetValueW failed ({code})")),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Reading;

    pub(super) fn dword(_key: &str, _value: &str) -> Reading {
        Err("the exposure checks read the Windows registry (Windows only)".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> ExposureInputs {
        ExposureInputs {
            smb1_server_setting: Ok(Some(0)),
            smb1_server_driver_start: Ok(None),
            smb1_client_driver_start: Ok(None),
            rdp_deny_connections: Ok(Some(1)),
            rdp_user_authentication: Ok(Some(1)),
            rdp_policy_deny_connections: Ok(None),
            rdp_policy_user_authentication: Ok(None),
            smb_require_signing: Ok(Some(1)),
        }
    }

    fn state(i: &ExposureInputs, id: &str) -> ExposureState {
        evaluate(i).into_iter().find(|c| c.id == id).unwrap().state
    }

    use ExposureState::{Exposed, NotExposed, Unknown};

    #[test]
    fn hardened_machine_is_not_exposed() {
        assert!(evaluate(&base()).iter().all(|c| c.state == NotExposed));
    }

    #[test]
    fn smb1_server_combinations() {
        let id = "EXPOSURE-SMB1-SERVER";
        let cases: [(Reading, Reading, ExposureState); 8] = [
            (Ok(None), Ok(None), NotExposed),
            (Ok(Some(4)), Ok(None), NotExposed),
            (Ok(Some(3)), Ok(Some(0)), NotExposed),
            (Ok(Some(3)), Ok(None), Exposed),
            (Ok(Some(2)), Ok(Some(1)), Exposed),
            (Err("x".into()), Ok(Some(1)), Unknown),
            (Ok(Some(3)), Err("x".into()), Unknown),
            // A missing driver decides it even when the setting cannot be read.
            (Ok(None), Err("x".into()), NotExposed),
        ];
        for (driver_start, setting, want) in cases {
            let i = ExposureInputs {
                smb1_server_driver_start: driver_start.clone(),
                smb1_server_setting: setting.clone(),
                ..base()
            };
            assert_eq!(state(&i, id), want, "{driver_start:?} {setting:?}");
        }
    }

    #[test]
    fn smb1_client_combinations() {
        let id = "EXPOSURE-SMB1-CLIENT";
        for (start, want) in [
            (Ok(None), NotExposed),
            (Ok(Some(4)), NotExposed),
            (Ok(Some(3)), Exposed),
            (Ok(Some(2)), Exposed),
            (Err("x".to_owned()), Unknown),
        ] {
            let i = ExposureInputs {
                smb1_client_driver_start: start.clone(),
                ..base()
            };
            assert_eq!(state(&i, id), want, "{start:?}");
        }
    }

    #[test]
    fn rdp_combinations() {
        let id = "EXPOSURE-RDP-NO-NLA";
        let cases: [(Reading, Reading, ExposureState); 7] = [
            (Ok(None), Ok(Some(0)), NotExposed),
            (Ok(Some(1)), Ok(Some(0)), NotExposed),
            (Ok(Some(0)), Ok(Some(1)), NotExposed),
            (Ok(Some(0)), Ok(None), NotExposed),
            (Ok(Some(0)), Ok(Some(0)), Exposed),
            (Err("x".into()), Ok(Some(0)), Unknown),
            (Ok(Some(0)), Err("x".into()), Unknown),
        ];
        for (deny, nla, want) in cases {
            let i = ExposureInputs {
                rdp_deny_connections: deny.clone(),
                rdp_user_authentication: nla.clone(),
                ..base()
            };
            assert_eq!(state(&i, id), want, "{deny:?} {nla:?}");
        }
    }

    /// Audit B-17: a Group Policy value wins over the local one in both directions, and an
    /// unreadable policy value makes the check unknown.
    #[test]
    fn rdp_group_policy_wins_over_the_local_values() {
        let id = "EXPOSURE-RDP-NO-NLA";
        // (policy deny, local deny, policy NLA, local NLA, expected)
        let cases: [(Reading, Reading, Reading, Reading, ExposureState); 6] = [
            // Local settings are safe, but policy allows connections without NLA.
            (Ok(Some(0)), Ok(Some(1)), Ok(Some(0)), Ok(Some(1)), Exposed),
            // Local settings are exposed, but policy denies connections.
            (Ok(Some(1)), Ok(Some(0)), Ok(None), Ok(Some(0)), NotExposed),
            // Local settings are exposed, but policy requires NLA.
            (Ok(None), Ok(Some(0)), Ok(Some(1)), Ok(Some(0)), NotExposed),
            // No policy: the local values decide, as before.
            (Ok(None), Ok(Some(0)), Ok(None), Ok(Some(0)), Exposed),
            (Err("x".into()), Ok(Some(1)), Ok(None), Ok(Some(1)), Unknown),
            (
                Ok(Some(0)),
                Ok(Some(1)),
                Err("x".into()),
                Ok(Some(1)),
                Unknown,
            ),
        ];
        for (pdeny, deny, pnla, nla, want) in cases {
            let i = ExposureInputs {
                rdp_policy_deny_connections: pdeny.clone(),
                rdp_deny_connections: deny.clone(),
                rdp_policy_user_authentication: pnla.clone(),
                rdp_user_authentication: nla.clone(),
                ..base()
            };
            assert_eq!(state(&i, id), want, "{pdeny:?} {deny:?} {pnla:?} {nla:?}");
        }
    }

    #[test]
    fn signing_and_metadata() {
        let id = "EXPOSURE-SMB-SIGNING-NOT-REQUIRED";
        for (v, want) in [
            (Ok(Some(1)), NotExposed),
            (Ok(Some(0)), Exposed),
            (Ok(None), Exposed),
            (Err("x".to_owned()), Unknown),
        ] {
            let i = ExposureInputs {
                smb_require_signing: v.clone(),
                ..base()
            };
            assert_eq!(state(&i, id), want, "{v:?}");
        }
        let all = evaluate(&base());
        assert_eq!(all.len(), 4);
        assert!(
            all.iter()
                .all(|c| !c.attack.is_empty() && !c.detail.is_empty())
        );
        let unknown = evaluate(&ExposureInputs {
            smb_require_signing: Err("boom".into()),
            ..base()
        });
        assert!(
            unknown
                .iter()
                .any(|c| c.state == Unknown && c.detail.contains("boom"))
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn everything_is_unknown_outside_windows() {
        assert!(
            evaluate(&read_registry())
                .iter()
                .all(|c| c.state == Unknown)
        );
    }
}
