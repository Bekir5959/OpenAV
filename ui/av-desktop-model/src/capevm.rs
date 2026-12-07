// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The local CAPE VM's set-up scripts as the app shows them (Phase 12 WP F3, D-326): the
//! closed list of scripts in their order, and a strict, size-bounded reading of the one JSON
//! object each script writes with `-Json` (contract of `tools/windows/cape-vm`, D-428). Every
//! string from a script is untrusted text; the app shows it with `textContent` only.

use serde::{Deserialize, Serialize};

use crate::view::Word;

/// Largest script output read.
pub const MAX_OUTPUT: usize = 256 * 1024;
/// Most steps, checks and warnings shown.
const MAX_ITEMS: usize = 64;
/// Longest text kept.
const MAX_TEXT: usize = 2000;

/// A set-up script: file stem, what it does, whether it needs an administrator, whether it
/// takes the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Script {
    /// File stem (`02-create-vm`).
    pub id: &'static str,
    /// What it does.
    pub title: &'static str,
    /// Runs elevated (UAC).
    pub elevated: bool,
    /// Takes `-Profile`.
    pub profile: bool,
    /// Takes `-DryRun`.
    pub dry_run: bool,
    /// Needs ISO files (`03`: Ubuntu ISO and SHA256SUMS; `09`: Windows ISO).
    pub files: u8,
    /// Part of the guided set-up (in this order); `false`: a separate action.
    pub setup: bool,
}

const fn script(
    id: &'static str,
    title: &'static str,
    elevated: bool,
    profile: bool,
    dry_run: bool,
    files: u8,
    setup: bool,
) -> Script {
    Script {
        id,
        title,
        elevated,
        profile,
        dry_run,
        files,
        setup,
    }
}

/// The scripts: the guided set-up in its order, then resize.
pub const SCRIPTS: [Script; 10] = [
    script("00-preflight", "Check this PC", true, true, false, 0, true),
    script(
        "01-enable-hyperv",
        "Turn on Hyper-V",
        true,
        false,
        true,
        0,
        true,
    ),
    script("02-create-vm", "Create the VM", true, true, true, 0, true),
    script(
        "03-ubuntu-autoinstall",
        "Install Ubuntu",
        true,
        false,
        true,
        2,
        true,
    ),
    script(
        "04-install-cape",
        "Install CAPE (an hour or more)",
        true,
        false,
        true,
        0,
        true,
    ),
    script(
        "05-api-token",
        "Connect OpenAV to CAPE",
        true,
        false,
        true,
        0,
        true,
    ),
    script(
        "09-guest-install",
        "Install the Windows analysis guest (1–3 hours)",
        true,
        false,
        true,
        1,
        true,
    ),
    script(
        "07-guest-check",
        "Check the analysis guest",
        false,
        false,
        false,
        0,
        true,
    ),
    script(
        "06-finish",
        "Finish and isolate the VM",
        true,
        false,
        true,
        0,
        true,
    ),
    script("08-resize", "Resize the VM", true, true, true, 0, false),
];

/// The script with this id.
#[must_use]
pub fn script_by_id(id: &str) -> Option<Script> {
    SCRIPTS.iter().copied().find(|s| s.id == id)
}

/// `Balanced` or `Max`, nothing else.
#[must_use]
pub fn profile_ok(p: &str) -> bool {
    matches!(p, "Balanced" | "Max")
}

#[derive(Debug, Deserialize)]
struct Output {
    v: u32,
    script: String,
    state: String,
    message: String,
    steps: Vec<StepIn>,
    sizing: Option<Sizing>,
    checks: Option<Vec<CheckIn>>,
    #[serde(default)]
    warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct StepIn {
    step: String,
    state: String,
}

#[derive(Debug, Deserialize)]
struct CheckIn {
    id: String,
    state: String,
    detail: String,
}

/// The VM's size and the host's, as a script computed them.
#[derive(Debug, Clone, Deserialize)]
struct Sizing {
    profile: String,
    host_ram_gb: u64,
    host_cpus: u64,
    vm_ram_gb: u64,
    vm_cpus: u64,
    disk_gb: u64,
    drive_total_gb: u64,
    drive_free_gb: u64,
    ok: bool,
    problem: String,
}

/// One line of a script's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResultRow {
    /// State word.
    pub word: Word,
    /// What.
    pub title: String,
    /// Why.
    pub detail: String,
}

/// A script's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptResult {
    /// The script.
    pub script: String,
    /// `Done`, `Dry run`, `Blocked`, `Failed`, `Restart Windows`.
    pub word: Word,
    /// The script's message.
    pub message: String,
    /// `VM: 12 GB memory, 6 processors, 120 GB disk (Balanced)` and the host line.
    pub sizing: Vec<String>,
    /// The sizing is not possible on this PC.
    pub sizing_problem: Option<String>,
    /// Checks, blocking first.
    pub checks: Vec<ResultRow>,
    /// Steps and their state.
    pub steps: Vec<ResultRow>,
    /// Warnings.
    pub warnings: Vec<String>,
}

fn cut(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect()
}

fn state_word(state: &str) -> Word {
    match state {
        "ok" | "done" => Word {
            text: "Done",
            tone: "plain",
        },
        "dry-run" => Word {
            text: "Dry run",
            tone: "muted",
        },
        "skipped" => Word {
            text: "Already done",
            tone: "muted",
        },
        "reboot-required" => Word {
            text: "Restart Windows",
            tone: "warn",
        },
        "blocked" => Word {
            text: "Blocked",
            tone: "warn",
        },
        _ => Word {
            text: "Failed",
            tone: "danger",
        },
    }
}

/// Reads a script's JSON object (the whole standard output, at most [`MAX_OUTPUT`] bytes).
///
/// # Errors
/// Output that is too large, not exactly the contract's object (version 1), or names another
/// script.
pub fn parse(expected: &str, text: &str) -> Result<ScriptResult, String> {
    if text.len() > MAX_OUTPUT {
        return Err("the script's output is too large".into());
    }
    let o: Output = serde_json::from_str(text.trim_start_matches('\u{feff}').trim())
        .map_err(|e| format!("the script's output is not its result: {e}"))?;
    if o.v != 1 {
        return Err(format!("unknown result version {}", o.v));
    }
    if o.script != expected {
        return Err("the result names another script".into());
    }
    let mut checks: Vec<(u8, ResultRow)> = o
        .checks
        .unwrap_or_default()
        .iter()
        .take(MAX_ITEMS)
        .map(|c| {
            let (rank, word) = match c.state.as_str() {
                "blocking" => (
                    0,
                    Word {
                        text: "Blocks",
                        tone: "danger",
                    },
                ),
                "attention" => (
                    1,
                    Word {
                        text: "Needs attention",
                        tone: "warn",
                    },
                ),
                "ok" => (
                    3,
                    Word {
                        text: "Fine",
                        tone: "plain",
                    },
                ),
                _ => (
                    2,
                    Word {
                        text: "Unknown",
                        tone: "muted",
                    },
                ),
            };
            (
                rank,
                ResultRow {
                    word,
                    title: cut(&c.id),
                    detail: cut(&c.detail),
                },
            )
        })
        .collect();
    checks.sort_by_key(|(r, _)| *r);
    let (sizing, sizing_problem) = o.sizing.map_or((Vec::new(), None), |z| {
        (
            vec![
                format!(
                    "VM: {} GB memory, {} processors, {} GB disk ({})",
                    z.vm_ram_gb,
                    z.vm_cpus,
                    z.disk_gb,
                    cut(&z.profile)
                ),
                format!(
                    "This PC: {} GB memory, {} processors; the drive has {} GB free of {} GB",
                    z.host_ram_gb, z.host_cpus, z.drive_free_gb, z.drive_total_gb
                ),
            ],
            (!z.ok).then(|| cut(&z.problem)),
        )
    });
    Ok(ScriptResult {
        script: cut(&o.script),
        word: state_word(&o.state),
        message: cut(&o.message),
        sizing,
        sizing_problem,
        checks: checks.into_iter().map(|(_, r)| r).collect(),
        steps: o
            .steps
            .iter()
            .take(MAX_ITEMS)
            .map(|s| ResultRow {
                word: state_word(&s.state),
                title: cut(&s.step),
                detail: String::new(),
            })
            .collect(),
        warnings: o.warnings.iter().take(MAX_ITEMS).map(|w| cut(w)).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = r#"{ "v":1, "script":"02-create-vm", "state":"dry-run", "message":"would create the VM",
      "steps":[{"step":"switch","state":"skipped"},{"step":"vm","state":"dry-run"}],
      "sizing":{"profile":"Balanced","host_ram_gb":32,"host_cpus":16,"vm_ram_gb":12,"vm_cpus":6,"disk_gb":120,"drive_total_gb":476,"drive_free_gb":300,"ok":true,"problem":""},
      "checks":null }"#;

    #[test]
    fn a_result_is_read_strictly() {
        let r = parse("02-create-vm", OUT).unwrap();
        assert_eq!(r.word.text, "Dry run");
        assert_eq!(
            r.sizing[0],
            "VM: 12 GB memory, 6 processors, 120 GB disk (Balanced)"
        );
        assert_eq!(
            r.sizing[1],
            "This PC: 32 GB memory, 16 processors; the drive has 300 GB free of 476 GB"
        );
        assert!(r.sizing_problem.is_none());
        assert_eq!(r.steps[0].word.text, "Already done");
        assert!(r.warnings.is_empty(), "warnings are optional");
        // Another script's result, another version, garbage, oversized: refused.
        assert!(parse("08-resize", OUT).is_err());
        assert!(parse("02-create-vm", &OUT.replace("\"v\":1", "\"v\":2")).is_err());
        assert!(parse("02-create-vm", "progress\n{}").is_err());
        assert!(parse("02-create-vm", &" ".repeat(MAX_OUTPUT + 1)).is_err());
    }

    #[test]
    fn checks_warnings_and_states() {
        let out = r#"{"v":1,"script":"00-preflight","state":"blocked","message":"not possible","steps":[],
          "sizing":{"profile":"Max","host_ram_gb":8,"host_cpus":4,"vm_ram_gb":4,"vm_cpus":2,"disk_gb":120,"drive_total_gb":200,"drive_free_gb":50,"ok":false,"problem":"not enough disk"},
          "checks":[{"id":"memory","state":"ok","detail":"8 GB"},{"id":"edition","state":"blocking","detail":"Home"}],
          "warnings":["slow\u0007 disk"]}"#;
        let r = parse("00-preflight", out).unwrap();
        assert_eq!(r.word.text, "Blocked");
        assert_eq!(r.sizing_problem.as_deref(), Some("not enough disk"));
        assert_eq!(
            (r.checks[0].title.as_str(), r.checks[0].word.text),
            ("edition", "Blocks")
        );
        assert_eq!(r.warnings, ["slow disk"], "control characters are dropped");
        assert_eq!(state_word("reboot-required").text, "Restart Windows");
        assert_eq!(state_word("anything else").text, "Failed");
    }

    #[test]
    fn the_scripts_are_a_closed_ordered_list() {
        let setup: Vec<&str> = SCRIPTS.iter().filter(|s| s.setup).map(|s| s.id).collect();
        assert_eq!(
            setup,
            [
                "00-preflight",
                "01-enable-hyperv",
                "02-create-vm",
                "03-ubuntu-autoinstall",
                "04-install-cape",
                "05-api-token",
                "09-guest-install",
                "07-guest-check",
                "06-finish"
            ]
        );
        assert!(script_by_id("08-resize").is_some_and(|s| s.profile && !s.setup));
        assert!(script_by_id("07-guest-check").is_some_and(|s| !s.elevated));
        assert!(script_by_id("../x").is_none());
        assert!(profile_ok("Max") && !profile_ok("max") && !profile_ok(""));
    }
}
