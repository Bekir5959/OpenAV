// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Response policy (P-VK-1 (b), D-144): what to do about a verdict, kept separate from
//! [`crate::decide`].
//!
//! [`plan_response`] is pure. It turns a verdict and a few facts about the acting process into a
//! [`ResponsePlan`]; [`ResponsePlan::take`] then applies what the user allowed (every action that
//! stops, quarantines or restores is opt-in while the passive default of D-41 holds) and records
//! the reason for every difference, so a report can show `response_planned`, `response_taken`
//! and why they differ.
//!
//! Rules:
//!
//! 1. `Clean` → nothing. `Suspicious` → alert only (monitoring and backups continue).
//! 2. `Malicious` → alert, terminate the process tree, quarantine its image, roll back its file
//!    changes.
//! 3. Trust (an OS-verified trusted signer or a clean-hash hit on the image) softens only the
//!    **irreversible** part: terminate → suspend, no image quarantine. It never removes the
//!    alert, the rollback or the monitoring.
//! 4. No softening for interpreters / script hosts / LOLBins (the image is trusted, the code is
//!    not), for a process with a memory-scanner finding, or when any signer-list hit or a
//!    signature hash mismatch is present.
//! 5. An interpreter image is never quarantined (the script is the attacking object, V-9).
//! 6. A protected process (system-critical, protected/PPL, session-critical system process, our
//!    own process, or one that could not be opened and checked) is never stopped or
//!    quarantined; the alert and the rollback stay.

use serde::{Deserialize, Serialize};

use crate::decision::Verdict;

/// File names of script hosts, interpreters and LOLBins: the image is trusted, the code it runs
/// is not (V-1 b, V-9). The **one** list of the project (D-234): the ransomware guard and the
/// service's default response both ask [`is_interpreter`], so an image is an interpreter for
/// every layer or for none. Trust never softens a response to one of these, and such an image
/// is never quarantined.
pub const INTERPRETERS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "installutil.exe",
    "msbuild.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "java.exe",
    "javaw.exe",
    "bash.exe",
    "wsl.exe",
    "sh",
    "bash",
    "python3",
    "perl",
    "node",
];

/// Whether the file name of `path` (any directory, either separator) is one of
/// [`INTERPRETERS`] (ASCII case-insensitive).
#[must_use]
pub fn is_interpreter(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    INTERPRETERS.iter().any(|i| base.eq_ignore_ascii_case(i))
}

/// How a process tree is stopped. Ordered from mildest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopAction {
    /// Leave it running.
    None,
    /// Suspend every thread (reversible; the user decides).
    Suspend,
    /// Terminate the process tree.
    Terminate,
}

/// Facts about the acting process that the policy needs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseFacts {
    /// The main image is trusted (OS-verified signer on the trusted list, or a clean-hash hit).
    pub trusted_image: bool,
    /// The main image is a script host, interpreter or LOLBin.
    pub interpreter: bool,
    /// The memory scanner reported a finding for the process (hollowing, injected code).
    pub memory_finding: bool,
    /// Any signer of the image is on a signer list (block list or PUA).
    pub listed_signer: bool,
    /// The image's signature does not match its content (`SIG-HASH-MISMATCH`).
    pub hash_mismatch: bool,
    /// Why the process must never be touched, if so (critical, protected, own process, …).
    pub protected: Option<String>,
    /// The image file is known through the process (a handle, not a re-resolved path).
    pub image_known: bool,
}

/// The planned response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponsePlan {
    /// Raise an alert / log entry.
    pub alert: bool,
    /// Stop the process tree.
    pub stop: StopAction,
    /// Quarantine the attacker's image (never victim files).
    pub quarantine_image: bool,
    /// Roll back the file changes of the process tree.
    pub rollback: bool,
    /// Why each part differs from the full Malicious response.
    pub reasons: Vec<String>,
}

/// What the user allowed (all off = passive).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseMode {
    /// Allow suspending a process tree.
    pub allow_suspend: bool,
    /// Allow terminating a process tree (implies suspending).
    pub allow_terminate: bool,
    /// Allow quarantining the attacker's image.
    pub allow_quarantine: bool,
    /// Allow restoring files from the backup cache.
    pub allow_rollback: bool,
}

/// The response that may be carried out under a [`ResponseMode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseTaken {
    /// Stop action to carry out.
    pub stop: StopAction,
    /// Quarantine the image.
    pub quarantine_image: bool,
    /// Restore files.
    pub rollback: bool,
    /// Why the taken response differs from the plan (one entry per difference).
    pub reasons: Vec<String>,
}

/// Plans the response to `verdict` for a process described by `facts`. Pure.
#[must_use]
pub fn plan_response(verdict: Verdict, facts: &ResponseFacts) -> ResponsePlan {
    match verdict {
        Verdict::Clean => ResponsePlan {
            alert: false,
            stop: StopAction::None,
            quarantine_image: false,
            rollback: false,
            reasons: Vec::new(),
        },
        Verdict::Suspicious => ResponsePlan {
            alert: true,
            stop: StopAction::None,
            quarantine_image: false,
            rollback: false,
            reasons: vec!["suspicious only: alert, monitoring and backups continue".to_owned()],
        },
        Verdict::Malicious => {
            let mut reasons = Vec::new();
            let mut stop = StopAction::Terminate;
            let mut quarantine = facts.image_known;
            if !facts.image_known {
                reasons.push("image not identified through the process: no quarantine".to_owned());
            }
            let no_softening = facts.interpreter
                || facts.memory_finding
                || facts.listed_signer
                || facts.hash_mismatch;
            if facts.interpreter && quarantine {
                quarantine = false;
                reasons.push(
                    "interpreter / script host image: never quarantined (the script is the \
                     attacking object)"
                        .to_owned(),
                );
            }
            if facts.trusted_image {
                if no_softening {
                    reasons.push(
                        "trusted image but interpreter, memory finding, listed signer or hash \
                         mismatch: no softening"
                            .to_owned(),
                    );
                } else {
                    stop = StopAction::Suspend;
                    if quarantine {
                        quarantine = false;
                    }
                    reasons.push(
                        "trusted image: terminate softened to suspend, no image quarantine \
                         (alert and rollback stay)"
                            .to_owned(),
                    );
                }
            }
            if let Some(why) = &facts.protected {
                stop = StopAction::None;
                quarantine = false;
                reasons.push(format!(
                    "protected process ({why}): never stopped or quarantined"
                ));
            }
            ResponsePlan {
                alert: true,
                stop,
                quarantine_image: quarantine,
                rollback: true,
                reasons,
            }
        }
    }
}

impl ResponsePlan {
    /// The part of this plan that `mode` allows, with a reason for every difference.
    #[must_use]
    pub fn take(&self, mode: ResponseMode) -> ResponseTaken {
        let mut reasons = Vec::new();
        let stop = match self.stop {
            StopAction::None => StopAction::None,
            StopAction::Suspend if mode.allow_suspend || mode.allow_terminate => {
                StopAction::Suspend
            }
            StopAction::Terminate if mode.allow_terminate => StopAction::Terminate,
            StopAction::Terminate if mode.allow_suspend => {
                reasons.push("terminate not allowed: suspended instead".to_owned());
                StopAction::Suspend
            }
            planned => {
                reasons.push(format!(
                    "{} not allowed (passive mode): not stopped",
                    match planned {
                        StopAction::Terminate => "terminate",
                        _ => "suspend",
                    }
                ));
                StopAction::None
            }
        };
        let quarantine_image = self.quarantine_image && mode.allow_quarantine;
        if self.quarantine_image && !mode.allow_quarantine {
            reasons.push("image quarantine not allowed: not quarantined".to_owned());
        }
        let rollback = self.rollback && mode.allow_rollback;
        if self.rollback && !mode.allow_rollback {
            reasons.push("rollback not allowed: files not restored (backups kept)".to_owned());
        }
        ResponseTaken {
            stop,
            quarantine_image,
            rollback,
            reasons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> ResponseFacts {
        ResponseFacts {
            image_known: true,
            ..ResponseFacts::default()
        }
    }

    /// D-234: one interpreter list. Every name of the two lists it replaces (the ransomware
    /// guard's and the service's) is in it, whatever the directory or the case.
    #[test]
    fn one_interpreter_list_for_every_layer() {
        // The guard's former list (`av_ransom::guard::INTERPRETERS`).
        let guard = [
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "msbuild.exe",
            "installutil.exe",
            "python.exe",
            "pythonw.exe",
            "node.exe",
            "java.exe",
            "javaw.exe",
            "bash",
            "sh",
            "python3",
            "perl",
            "node",
        ];
        // The service's former list (`av_service::response::INTERPRETERS`).
        let service = [
            "powershell.exe",
            "pwsh.exe",
            "powershell_ise.exe",
            "cmd.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "msiexec.exe",
            "installutil.exe",
            "msbuild.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "wmic.exe",
            "python.exe",
            "pythonw.exe",
            "node.exe",
            "java.exe",
            "javaw.exe",
            "bash.exe",
            "wsl.exe",
            "sh",
            "bash",
            "python3",
            "perl",
        ];
        for name in guard.iter().chain(&service) {
            assert!(INTERPRETERS.contains(name), "{name}");
            assert!(is_interpreter(name), "{name}");
            assert!(is_interpreter(&name.to_uppercase()), "{name}");
        }
        // Nothing else was added: the list is exactly the union.
        for name in INTERPRETERS {
            assert!(guard.contains(name) || service.contains(name), "{name}");
        }
        assert!(is_interpreter(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"
        ));
        assert!(is_interpreter("/usr/bin/python3"));
        assert!(is_interpreter(r"C:\Windows\System32\certutil.exe"));
        for other in [
            "notepad.exe",
            "powershell.exe.txt",
            "mycmd.exe",
            "",
            "sh.exe",
        ] {
            assert!(!is_interpreter(other), "{other}");
        }
    }

    /// The table of P-VK-1 (b): the alert is present in every row, trust only softens.
    #[test]
    fn trust_softens_only_the_irreversible_part() {
        let plain = plan_response(Verdict::Malicious, &facts());
        assert_eq!(
            (
                plain.alert,
                plain.stop,
                plain.quarantine_image,
                plain.rollback
            ),
            (true, StopAction::Terminate, true, true)
        );

        let trusted = ResponseFacts {
            trusted_image: true,
            ..facts()
        };
        let p = plan_response(Verdict::Malicious, &trusted);
        assert_eq!(p.stop, StopAction::Suspend, "trusted ⇒ suspend, never none");
        assert!(p.alert && p.rollback && !p.quarantine_image);

        for (name, f) in [
            (
                "listed signer",
                ResponseFacts {
                    listed_signer: true,
                    ..trusted.clone()
                },
            ),
            (
                "hash mismatch",
                ResponseFacts {
                    hash_mismatch: true,
                    ..trusted.clone()
                },
            ),
            (
                "memory finding",
                ResponseFacts {
                    memory_finding: true,
                    ..trusted.clone()
                },
            ),
        ] {
            let p = plan_response(Verdict::Malicious, &f);
            assert_eq!(p.stop, StopAction::Terminate, "{name}: no softening");
            assert!(p.alert && p.rollback, "{name}");
            assert!(p.quarantine_image, "{name}: image quarantined");
        }

        // powershell.exe (trusted, interpreter): terminate, but the image is never quarantined.
        let ps = ResponseFacts {
            trusted_image: true,
            interpreter: true,
            ..facts()
        };
        let p = plan_response(Verdict::Malicious, &ps);
        assert_eq!(p.stop, StopAction::Terminate);
        assert!(!p.quarantine_image && p.alert && p.rollback);
    }

    #[test]
    fn protected_processes_are_never_stopped_and_lower_verdicts_only_alert() {
        let p = plan_response(
            Verdict::Malicious,
            &ResponseFacts {
                protected: Some("system-critical process".to_owned()),
                ..facts()
            },
        );
        assert_eq!(p.stop, StopAction::None);
        assert!(!p.quarantine_image && p.alert && p.rollback);
        assert!(p.reasons.iter().any(|r| r.contains("system-critical")));

        let s = plan_response(Verdict::Suspicious, &facts());
        assert_eq!(
            (s.alert, s.stop, s.quarantine_image, s.rollback),
            (true, StopAction::None, false, false)
        );
        let c = plan_response(Verdict::Clean, &facts());
        assert!(!c.alert && c.stop == StopAction::None && !c.rollback);

        let unknown = plan_response(
            Verdict::Malicious,
            &ResponseFacts {
                image_known: false,
                ..ResponseFacts::default()
            },
        );
        assert!(!unknown.quarantine_image);
        assert_eq!(unknown.stop, StopAction::Terminate);
    }

    #[test]
    fn taking_a_plan_applies_the_opt_in_mode_and_explains_differences() {
        let plan = plan_response(Verdict::Malicious, &facts());
        let passive = plan.take(ResponseMode::default());
        assert_eq!(passive.stop, StopAction::None);
        assert!(!passive.quarantine_image && !passive.rollback);
        assert_eq!(passive.reasons.len(), 3, "{:?}", passive.reasons);

        let suspend_only = plan.take(ResponseMode {
            allow_suspend: true,
            allow_rollback: true,
            ..ResponseMode::default()
        });
        assert_eq!(suspend_only.stop, StopAction::Suspend);
        assert!(suspend_only.rollback && !suspend_only.quarantine_image);
        assert!(
            suspend_only
                .reasons
                .iter()
                .any(|r| r.contains("suspended instead"))
        );

        let full = plan.take(ResponseMode {
            allow_suspend: true,
            allow_terminate: true,
            allow_quarantine: true,
            allow_rollback: true,
        });
        assert_eq!(full.stop, StopAction::Terminate);
        assert!(full.quarantine_image && full.rollback && full.reasons.is_empty());

        // A softened plan is never strengthened by the mode.
        let soft = plan_response(
            Verdict::Malicious,
            &ResponseFacts {
                trusted_image: true,
                ..facts()
            },
        )
        .take(ResponseMode {
            allow_terminate: true,
            ..ResponseMode::default()
        });
        assert_eq!(soft.stop, StopAction::Suspend);
        assert!(
            StopAction::None < StopAction::Suspend && StopAction::Suspend < StopAction::Terminate
        );
    }
}
