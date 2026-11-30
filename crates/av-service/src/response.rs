// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The default response policy (Phase 9 WP H; P-VK-1 (b), D-173).
//!
//! Separate from `av_core::decide`: a verdict is not an action. Rules:
//!
//! * Every Suspicious or Malicious result is **alerted and logged**, in every mode.
//! * Files: Malicious with **decisive** evidence (hash database, YARA, signer block list) is
//!   quarantined — reversible, the original's SHA-256 must still match the scanned bytes.
//!   Malicious by accumulated score only, and Suspicious, are alerted (the user decides).
//! * Processes (planned here, executed by the Phase 8 executor): Malicious → terminate the tree.
//! * **Trust only softens the irreversible part** (V-1): a trusted file or image (OS-verified
//!   trusted signer or clean-hash hit, reputation `Known`) turns quarantine into *alert and
//!   ask* and terminate into *suspend*; it never removes the alert. **No softening** for script
//!   hosts, interpreters and LOLBins (the image is trusted, the code is not), for processes with
//!   a memory-scanner finding, or when any listed signer or a signature hash mismatch is present.
//! * `passive` mode plans nothing beyond the alert.
//!
//! The record of every detection carries `response_planned`, `response_taken` and the reason
//! for any difference (`softened`).
//!
//! **One policy for processes, one interpreter list (D-234).** The interpreter list is
//! `av_core::INTERPRETERS` (re-exported here), the same one the ransomware guard uses.
//! [`plan_process`] takes its stop decision from `av_core::plan_response` — the policy the
//! guard executes — and only maps it to this module's [`Action`] and to the service's
//! configuration mode; the rows of this module's tests hold for both. What stays different:
//! this module also plans **files** ([`plan_file`]: quarantine needs decisive evidence), which
//! `av_core::plan_response` does not cover, and the service's mode is `passive` / `policy`
//! while the guard's opt-in switches (`av_core::ResponseMode`) allow each action separately.
//! Nothing in the service executes a process plan yet (D-233).

use av_core::Verdict;
use serde::Serialize;

use crate::config::ResponseMode;

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Nothing (clean).
    None,
    /// Alert and log only.
    Alert,
    /// Alert and ask the user (a softened or non-decisive Malicious result).
    AlertAndAsk,
    /// Quarantine the file (reversible).
    Quarantine,
    /// Suspend the process tree (reversible).
    Suspend,
    /// Terminate the process tree.
    Terminate,
}

impl Action {
    /// Name for records.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Alert => "alert",
            Self::AlertAndAsk => "alert_and_ask",
            Self::Quarantine => "quarantine",
            Self::Suspend => "suspend",
            Self::Terminate => "terminate",
        }
    }
}

/// The facts the policy looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Facts {
    /// The verdict.
    pub verdict: Option<Verdict>,
    /// A decisive source convicted it.
    pub decisive: bool,
    /// The file / main image is trusted (reputation `Known`).
    pub trusted: bool,
    /// The file / image is a script host, interpreter or LOLBin.
    pub interpreter: bool,
    /// A memory-scanner finding in the process (processes only).
    pub memory_finding: bool,
    /// A `pua` / `revoked-malicious` signer-list entry applies.
    pub listed_signer: bool,
    /// An embedded signature does not match the content.
    pub hash_mismatch: bool,
}

/// The plan for one result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    /// Alert and log (true for every Suspicious or Malicious result).
    pub alert: bool,
    /// The action.
    pub action: Action,
    /// Why the action is weaker than the full response, when it is.
    pub softened: Option<&'static str>,
}

pub use av_core::{INTERPRETERS, is_interpreter};

fn trust_softens(f: &Facts) -> bool {
    f.trusted && !f.interpreter && !f.memory_finding && !f.listed_signer && !f.hash_mismatch
}

/// The plan for a scanned file.
#[must_use]
pub fn plan_file(mode: ResponseMode, f: &Facts) -> Plan {
    let alert = matches!(f.verdict, Some(Verdict::Suspicious | Verdict::Malicious));
    let full = match f.verdict {
        Some(Verdict::Malicious) if f.decisive => Action::Quarantine,
        Some(Verdict::Malicious) => Action::AlertAndAsk,
        Some(Verdict::Suspicious) => Action::Alert,
        Some(Verdict::Clean) | None => Action::None,
    };
    match (mode, full) {
        (_, Action::None) => Plan {
            alert,
            action: Action::None,
            softened: None,
        },
        (ResponseMode::Passive, _) => Plan {
            alert,
            action: Action::Alert,
            softened: Some("passive mode"),
        },
        (ResponseMode::Policy, Action::Quarantine) if trust_softens(f) => Plan {
            alert,
            action: Action::AlertAndAsk,
            softened: Some("trusted file: quarantine needs the user's confirmation"),
        },
        (ResponseMode::Policy, Action::AlertAndAsk) => Plan {
            alert,
            action: Action::AlertAndAsk,
            softened: Some("not decisive: automatic quarantine needs decisive evidence"),
        },
        (ResponseMode::Policy, action) => Plan {
            alert,
            action,
            softened: None,
        },
    }
}

/// The plan for a running process: the stop decision of `av_core::plan_response` (the policy
/// the ransomware guard executes, D-234) expressed as an [`Action`], under the service's mode.
#[must_use]
pub fn plan_process(mode: ResponseMode, f: &Facts) -> Plan {
    let alert = matches!(f.verdict, Some(Verdict::Suspicious | Verdict::Malicious));
    let Some(verdict) = f.verdict.filter(|v| *v != Verdict::Clean) else {
        return Plan {
            alert,
            action: Action::None,
            softened: None,
        };
    };
    if mode == ResponseMode::Passive {
        return Plan {
            alert,
            action: Action::Alert,
            softened: Some("passive mode"),
        };
    }
    let planned = av_core::plan_response(
        verdict,
        &av_core::ResponseFacts {
            trusted_image: f.trusted,
            interpreter: f.interpreter,
            memory_finding: f.memory_finding,
            listed_signer: f.listed_signer,
            hash_mismatch: f.hash_mismatch,
            // Protection and the image's identity are facts of a running process that the
            // executor of a plan establishes (the guard does); they are not known here.
            protected: None,
            image_known: false,
        },
    );
    match (verdict, planned.stop) {
        (Verdict::Malicious, av_core::StopAction::Terminate) => Plan {
            alert,
            action: Action::Terminate,
            softened: None,
        },
        (Verdict::Malicious, av_core::StopAction::Suspend) => Plan {
            alert,
            action: Action::Suspend,
            softened: Some("trusted image: suspended, the user decides"),
        },
        _ => Plan {
            alert,
            action: Action::Alert,
            softened: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mal(trusted: bool) -> Facts {
        Facts {
            verdict: Some(Verdict::Malicious),
            decisive: true,
            trusted,
            ..Facts::default()
        }
    }

    /// The acceptance rows of P-VK-1 (b) (`docs/PLAN_ADDENDUM_VIRUSKOV.md` V-1).
    #[test]
    fn p_vk_1_rows() {
        let p = ResponseMode::Policy;
        // Malicious + trusted image ⇒ Suspend + alert, never nothing.
        let r = plan_process(p, &mal(true));
        assert_eq!((r.action, r.alert), (Action::Suspend, true));
        // + listed signer ⇒ Terminate.
        let r = plan_process(
            p,
            &Facts {
                listed_signer: true,
                ..mal(true)
            },
        );
        assert_eq!((r.action, r.alert), (Action::Terminate, true));
        // Malicious + powershell.exe ⇒ Terminate (no softening).
        let r = plan_process(
            p,
            &Facts {
                interpreter: is_interpreter(
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe",
                ),
                ..mal(true)
            },
        );
        assert_eq!((r.action, r.alert), (Action::Terminate, true));
        // Memory finding and hash mismatch also cancel the softening.
        for f in [
            Facts {
                memory_finding: true,
                ..mal(true)
            },
            Facts {
                hash_mismatch: true,
                ..mal(true)
            },
        ] {
            assert_eq!(plan_process(p, &f).action, Action::Terminate);
        }
        assert_eq!(plan_process(p, &mal(false)).action, Action::Terminate);
    }

    /// D-234: the service's process plan is the guard's policy. For every combination of the
    /// facts the action is exactly the stop `av_core::plan_response` plans, and the two
    /// layers agree on what an interpreter is.
    #[test]
    fn process_plans_follow_the_core_policy() {
        for bits in 0u8..32 {
            let flag = |n: u8| bits & (1 << n) != 0;
            for verdict in [Verdict::Clean, Verdict::Suspicious, Verdict::Malicious] {
                let f = Facts {
                    verdict: Some(verdict),
                    decisive: true,
                    trusted: flag(0),
                    interpreter: flag(1),
                    memory_finding: flag(2),
                    listed_signer: flag(3),
                    hash_mismatch: flag(4),
                };
                let core = av_core::plan_response(
                    verdict,
                    &av_core::ResponseFacts {
                        trusted_image: f.trusted,
                        interpreter: f.interpreter,
                        memory_finding: f.memory_finding,
                        listed_signer: f.listed_signer,
                        hash_mismatch: f.hash_mismatch,
                        protected: None,
                        image_known: true,
                    },
                );
                let plan = plan_process(ResponseMode::Policy, &f);
                let expected = match (verdict, core.stop) {
                    (Verdict::Clean, _) => Action::None,
                    (_, av_core::StopAction::Terminate) => Action::Terminate,
                    (_, av_core::StopAction::Suspend) => Action::Suspend,
                    (_, av_core::StopAction::None) => Action::Alert,
                };
                assert_eq!(plan.action, expected, "{f:?}");
                assert_eq!(plan.alert, core.alert, "{f:?}");
            }
        }
        // The same list in both layers.
        assert_eq!(INTERPRETERS, av_core::INTERPRETERS);
        for name in ["certutil.exe", "msiexec.exe", "powershell_ise.exe", "node"] {
            assert!(
                is_interpreter(name) && av_core::is_interpreter(name),
                "{name}"
            );
        }
    }

    #[test]
    fn file_plans() {
        let p = ResponseMode::Policy;
        assert_eq!(plan_file(p, &mal(false)).action, Action::Quarantine);
        let soft = plan_file(p, &mal(true));
        assert_eq!(soft.action, Action::AlertAndAsk);
        assert!(soft.alert && soft.softened.is_some());
        let listed = Facts {
            listed_signer: true,
            ..mal(true)
        };
        assert_eq!(plan_file(p, &listed).action, Action::Quarantine);
        let score_only = Facts {
            decisive: false,
            ..mal(false)
        };
        assert_eq!(plan_file(p, &score_only).action, Action::AlertAndAsk);
        let sus = Facts {
            verdict: Some(Verdict::Suspicious),
            ..Facts::default()
        };
        let r = plan_file(p, &sus);
        assert_eq!((r.action, r.alert), (Action::Alert, true));
        let clean = Facts {
            verdict: Some(Verdict::Clean),
            ..Facts::default()
        };
        assert_eq!(
            plan_file(p, &clean),
            Plan {
                alert: false,
                action: Action::None,
                softened: None
            }
        );
        // Passive: alert only, for files and processes.
        let r = plan_file(ResponseMode::Passive, &mal(false));
        assert_eq!((r.action, r.alert), (Action::Alert, true));
        assert_eq!(
            plan_process(ResponseMode::Passive, &mal(false)).action,
            Action::Alert
        );
        assert!(is_interpreter("/usr/bin/python3"));
        assert!(!is_interpreter("notepad.exe"));
    }
}
