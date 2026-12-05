// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Machine checks the desktop app shows next to the service's own state (Phase 12 WP F,
//! D-313..): the posture of the machine (network exposure, script scanning, Secure Boot), a
//! verification of the event log, the boot records against the service's baseline and the
//! shadow copies a recovery could use. Every value is bounded by [`Bounded::check`] on the
//! receiving side as well as by the frame limit.

use serde::{Deserialize, Serialize};

use crate::app::{Bounded, MAX_PATH, MAX_SHORT};

/// Most posture checks.
pub const MAX_CHECKS: usize = 32;
/// Most boot findings.
pub const MAX_BOOT_FINDINGS: usize = 64;
/// Most shadow copies.
pub const MAX_SHADOW_COPIES: usize = 512;

/// What a posture check is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckGroup {
    /// Network exposure (SMBv1, Remote Desktop, SMB signing).
    Network,
    /// The script scanning (AMSI) provider.
    Scripts,
    /// Boot security (Secure Boot).
    Boot,
}

/// The state of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// As it should be.
    Ok,
    /// Needs the user's attention.
    Attention,
    /// Could not be determined (the detail says why).
    Unknown,
}

/// One posture check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable id (`EXPOSURE-SMB1-SERVER`, `script_scanning`, `secure_boot`, ...).
    pub id: String,
    /// Group.
    pub group: CheckGroup,
    /// What it checks.
    pub title: String,
    /// State.
    pub state: CheckState,
    /// A known attack path when it needs attention (otherwise hardening advice).
    pub warning: bool,
    /// Why: the values that decided it, or the error.
    pub detail: String,
}

impl Bounded for Check {
    fn check(&self) -> Result<(), String> {
        if self.id.len() > MAX_SHORT || self.title.len() > MAX_SHORT || self.detail.len() > MAX_PATH
        {
            return Err("posture check text too long".into());
        }
        Ok(())
    }
}

/// The result of an event log verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCheck {
    /// The log verified: chain, MACs, sequence numbers and anchor agree with the writer.
    pub intact: bool,
    /// Sequence number of the newest record.
    pub last_record: u64,
    /// What was wrong (the service sealed the segment and raised an alarm).
    pub problem: Option<String>,
}

impl Bounded for LogCheck {
    fn check(&self) -> Result<(), String> {
        if self.problem.as_ref().is_some_and(|p| p.len() > MAX_PATH) {
            return Err("log problem too long".into());
        }
        Ok(())
    }
}

/// How the boot records compare with the service's baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootState {
    /// No finding above information.
    Ok,
    /// Something needs a look (legitimate causes exist: an update, a new partition).
    Warning,
    /// Boot code or partition structures changed or are invalid.
    Critical,
    /// The disk could not be read (the detail says why).
    Unreadable,
}

/// One boot finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootFinding {
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// Stable code (`MBR-BOOT-CODE-CHANGED`, ...).
    pub code: String,
    /// Detail.
    pub message: String,
}

/// The boot records of the system disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootReport {
    /// Physical disk number read.
    pub disk: u32,
    /// Overall state.
    pub state: BootState,
    /// When the service's baseline was taken (Unix seconds); `None`: no baseline yet.
    pub baseline_taken: Option<u64>,
    /// Findings (structure checks and the comparison with the baseline), worst first.
    pub findings: Vec<BootFinding>,
    /// Why the disk or the baseline could not be read.
    pub detail: Option<String>,
}

impl Bounded for BootReport {
    fn check(&self) -> Result<(), String> {
        if self.findings.len() > MAX_BOOT_FINDINGS {
            return Err("too many boot findings".into());
        }
        if self.detail.as_ref().is_some_and(|d| d.len() > MAX_PATH) {
            return Err("boot detail too long".into());
        }
        self.findings.iter().try_for_each(|f| {
            if f.severity.len() > MAX_SHORT
                || f.code.len() > MAX_SHORT
                || f.message.len() > MAX_PATH
            {
                Err("boot finding text too long".into())
            } else {
                Ok(())
            }
        })
    }
}

/// One shadow copy (a Windows "previous version" snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowCopy {
    /// Shadow copy id (`{GUID}`).
    pub id: String,
    /// The volume it was taken of (`\\?\Volume{GUID}\`).
    pub volume: String,
    /// When it was taken (Unix seconds), if the creation time could be read.
    pub created: Option<i64>,
    /// Shown as "Previous Versions" in Explorer.
    pub client_accessible: bool,
    /// The snapshot's device (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`), for
    /// restoring a file from it (D-320).
    #[serde(default)]
    pub device: String,
}

impl Bounded for ShadowCopy {
    fn check(&self) -> Result<(), String> {
        if self.id.len() > MAX_SHORT
            || self.volume.len() > MAX_SHORT
            || self.device.len() > MAX_SHORT
        {
            return Err("shadow copy text too long".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_reject_oversized_text() {
        let c = Check {
            id: "smb1_server".into(),
            group: CheckGroup::Network,
            title: "SMBv1 server".into(),
            state: CheckState::Attention,
            warning: true,
            detail: "x".repeat(MAX_PATH),
        };
        assert!(c.check().is_ok());
        let mut long = c;
        long.detail.push('x');
        assert!(long.check().is_err());

        let mut b = BootReport {
            disk: 0,
            state: BootState::Ok,
            baseline_taken: None,
            findings: vec![],
            detail: None,
        };
        assert!(b.check().is_ok());
        b.findings = vec![
            BootFinding {
                severity: "info".into(),
                code: "X".into(),
                message: String::new(),
            };
            MAX_BOOT_FINDINGS + 1
        ];
        assert!(b.check().is_err());

        let s = ShadowCopy {
            id: "x".repeat(MAX_SHORT + 1),
            volume: String::new(),
            created: None,
            client_accessible: true,
            device: String::new(),
        };
        assert!(s.check().is_err());
        let l = LogCheck {
            intact: false,
            last_record: 1,
            problem: Some("x".repeat(MAX_PATH + 1)),
        };
        assert!(l.check().is_err());
    }
}
