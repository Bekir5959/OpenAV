// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! View models of the Protection page (Phase 12 WP F, D-313..D-317): the machine checks, the
//! boot records, the shadow copies and the event log verification, from the service's answers.
//! Every state that could not be determined says so; nothing unknown reads as fine.

use av_ipc::checks::{BootReport, BootState, Check, CheckGroup, CheckState, LogCheck, ShadowCopy};
use serde::Serialize;

use crate::format;
use crate::view::{Word, display_path};

/// One check row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckRow {
    /// What it checks.
    pub title: String,
    /// `Fine`, `Needs attention`, `Unknown`.
    pub word: Word,
    /// Why.
    pub detail: String,
}

/// A titled group of check rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckSection {
    /// Section title.
    pub title: &'static str,
    /// Its rows, those needing attention first.
    pub rows: Vec<CheckRow>,
    /// `2 need attention` or empty.
    pub info: String,
}

fn state_word(state: CheckState, warning: bool) -> Word {
    match state {
        CheckState::Ok => Word {
            text: "Fine",
            tone: "plain",
        },
        CheckState::Attention => Word {
            text: "Needs attention",
            tone: if warning { "danger" } else { "warn" },
        },
        CheckState::Unknown => Word {
            text: "Unknown",
            tone: "muted",
        },
    }
}

fn rank(c: &Check) -> u8 {
    match (c.state, c.warning) {
        (CheckState::Attention, true) => 0,
        (CheckState::Attention, false) => 1,
        (CheckState::Unknown, _) => 2,
        (CheckState::Ok, _) => 3,
    }
}

/// The checks in three sections: network, scripts, boot.
#[must_use]
pub fn sections(checks: &[Check]) -> Vec<CheckSection> {
    [
        (CheckGroup::Network, "Network exposure"),
        (CheckGroup::Scripts, "Script scanning"),
        (CheckGroup::Boot, "Secure Boot"),
    ]
    .into_iter()
    .filter_map(|(group, title)| {
        let mut list: Vec<&Check> = checks.iter().filter(|c| c.group == group).collect();
        if list.is_empty() {
            return None;
        }
        list.sort_by_key(|c| rank(c));
        let attention = list
            .iter()
            .filter(|c| c.state == CheckState::Attention)
            .count();
        Some(CheckSection {
            title,
            info: match attention {
                0 => String::new(),
                1 => "1 needs attention".to_owned(),
                n => format!("{n} need attention"),
            },
            rows: list
                .into_iter()
                .map(|c| CheckRow {
                    title: c.title.clone(),
                    word: state_word(c.state, c.warning),
                    detail: c.detail.clone(),
                })
                .collect(),
        })
    })
    .collect()
}

/// One boot finding row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootRow {
    /// `Changed`, `Check`, `Note`.
    pub word: Word,
    /// Stable code.
    pub code: String,
    /// Detail.
    pub message: String,
}

/// The boot records block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootView {
    /// Overall word.
    pub word: Word,
    /// `Disk 0 · baseline taken 3 days ago` / `Disk 0 · no baseline yet`.
    pub line: String,
    /// Why the disk could not be read, or that there is no baseline.
    pub detail: Option<String>,
    /// Findings, worst first.
    pub rows: Vec<BootRow>,
    /// The button's label: `Take baseline` or `Take new baseline`.
    pub baseline_label: &'static str,
}

/// The boot records block from the service's report.
#[must_use]
pub fn boot(r: &BootReport, now: i64, offset: i64) -> BootView {
    let word = match r.state {
        BootState::Ok => Word {
            text: "Unchanged",
            tone: "plain",
        },
        BootState::Warning => Word {
            text: "Check",
            tone: "warn",
        },
        BootState::Critical => Word {
            text: "Changed",
            tone: "danger",
        },
        BootState::Unreadable => Word {
            text: "Not checked",
            tone: "muted",
        },
    };
    let baseline = r.baseline_taken.map_or_else(
        || "no baseline yet".to_owned(),
        |t| {
            format!(
                "baseline taken {}",
                format::ago(i64::try_from(t).unwrap_or(i64::MAX), now, offset).to_lowercase()
            )
        },
    );
    BootView {
        word,
        line: format!("Disk {} \u{b7} {baseline}", r.disk),
        detail: r.detail.clone(),
        rows: r
            .findings
            .iter()
            .map(|f| BootRow {
                word: match f.severity.as_str() {
                    "critical" => Word {
                        text: "Changed",
                        tone: "danger",
                    },
                    "warning" => Word {
                        text: "Check",
                        tone: "warn",
                    },
                    _ => Word {
                        text: "Note",
                        tone: "muted",
                    },
                },
                code: f.code.clone(),
                message: f.message.clone(),
            })
            .collect(),
        baseline_label: if r.baseline_taken.is_some() {
            "Take new baseline"
        } else {
            "Take baseline"
        },
    }
}

/// One shadow copy row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShadowRow {
    /// When it was taken.
    pub when: String,
    /// The volume.
    pub volume: String,
    /// `Previous Versions` or `Backup`.
    pub kind: &'static str,
    /// The snapshot's device, for a restore (empty: not restorable from the app).
    pub device: String,
}

/// The shadow copy rows.
#[must_use]
pub fn shadows(items: &[ShadowCopy], now: i64, offset: i64) -> Vec<ShadowRow> {
    items
        .iter()
        .map(|s| ShadowRow {
            when: s.created.map_or_else(
                || "Unknown time".to_owned(),
                |t| format::stamp(t, now, offset),
            ),
            volume: display_path(&s.volume),
            kind: if s.client_accessible {
                "Previous Versions"
            } else {
                "Backup"
            },
            device: s.device.clone(),
        })
        .collect()
}

/// The line under "Verify log".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogVerdict {
    /// The sentence.
    pub text: String,
    /// `plain` or `danger`.
    pub tone: &'static str,
}

/// The result of a log verification.
#[must_use]
pub fn log_verdict(c: &LogCheck) -> LogVerdict {
    if c.intact {
        LogVerdict {
            text: format!(
                "The event log is intact: every record up to number {} checks out",
                format::count(c.last_record)
            ),
            tone: "plain",
        }
    } else {
        LogVerdict {
            text: format!(
                "The event log was changed: {}. OpenAV sealed it and raised an alarm",
                c.problem.as_deref().unwrap_or("the check failed")
            ),
            tone: "danger",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_ipc::checks::BootFinding;

    const NOW: i64 = 1_796_130_000;

    fn check(id: &str, group: CheckGroup, state: CheckState, warning: bool) -> Check {
        Check {
            id: id.into(),
            group,
            title: id.into(),
            state,
            warning,
            detail: format!("{id} detail"),
        }
    }

    #[test]
    fn sections_order_attention_first_and_never_call_unknown_fine() {
        let s = sections(&[
            check("a", CheckGroup::Network, CheckState::Ok, true),
            check("b", CheckGroup::Network, CheckState::Attention, false),
            check("c", CheckGroup::Network, CheckState::Attention, true),
            check("d", CheckGroup::Network, CheckState::Unknown, true),
            check("e", CheckGroup::Boot, CheckState::Ok, false),
        ]);
        assert_eq!(s.len(), 2, "no scripts section without a script check");
        let net = &s[0];
        assert_eq!(net.title, "Network exposure");
        assert_eq!(net.info, "2 need attention");
        let order: Vec<&str> = net.rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(order, ["c", "b", "d", "a"]);
        assert_eq!(net.rows[0].word.tone, "danger");
        assert_eq!(net.rows[1].word.tone, "warn");
        assert_eq!(net.rows[2].word.text, "Unknown");
        assert_eq!(s[1].info, "");
        assert_eq!(s[1].rows[0].word.text, "Fine");
    }

    fn report(state: BootState, taken: Option<u64>) -> BootReport {
        BootReport {
            disk: 0,
            state,
            baseline_taken: taken,
            findings: vec![
                BootFinding {
                    severity: "critical".into(),
                    code: "MBR-BOOT-CODE-CHANGED".into(),
                    message: "boot code differs".into(),
                },
                BootFinding {
                    severity: "info".into(),
                    code: "GPT".into(),
                    message: "protective MBR".into(),
                },
            ],
            detail: None,
        }
    }

    #[test]
    fn boot_view_words_and_baseline_line() {
        let v = boot(
            &report(
                BootState::Critical,
                Some(u64::try_from(NOW - 3 * 86_400).unwrap()),
            ),
            NOW,
            0,
        );
        assert_eq!((v.word.text, v.word.tone), ("Changed", "danger"));
        assert_eq!(v.line, "Disk 0 \u{b7} baseline taken 3 days ago");
        assert_eq!(v.baseline_label, "Take new baseline");
        assert_eq!(v.rows[0].word.text, "Changed");
        assert_eq!(v.rows[1].word.text, "Note");

        let none = boot(&report(BootState::Ok, None), NOW, 0);
        assert_eq!(none.line, "Disk 0 \u{b7} no baseline yet");
        assert_eq!(none.baseline_label, "Take baseline");
        assert_eq!(none.word.text, "Unchanged");
        let unread = boot(&report(BootState::Unreadable, None), NOW, 0);
        assert_eq!(
            (unread.word.text, unread.word.tone),
            ("Not checked", "muted")
        );
    }

    #[test]
    fn shadow_rows_and_log_verdicts() {
        let rows = shadows(
            &[
                ShadowCopy {
                    id: "{1}".into(),
                    volume: "\\\\?\\Volume{abc}\\".into(),
                    created: Some(NOW - 60),
                    client_accessible: true,
                    device: "dev".into(),
                },
                ShadowCopy {
                    id: "{2}".into(),
                    volume: "C:\\".into(),
                    created: None,
                    client_accessible: false,
                    device: String::new(),
                },
            ],
            NOW,
            0,
        );
        assert_eq!(rows[0].volume, "Volume{abc}\\");
        assert_eq!(
            (rows[0].kind, rows[0].device.as_str()),
            ("Previous Versions", "dev")
        );
        assert!(rows[0].when.starts_with("Today"), "{}", rows[0].when);
        assert_eq!(
            (rows[1].when.as_str(), rows[1].kind),
            ("Unknown time", "Backup")
        );

        let ok = log_verdict(&LogCheck {
            intact: true,
            last_record: 12_345,
            problem: None,
        });
        assert_eq!(ok.tone, "plain");
        assert!(ok.text.contains("12,345"), "{}", ok.text);
        let bad = log_verdict(&LogCheck {
            intact: false,
            last_record: 3,
            problem: Some("line 2: MAC mismatch".into()),
        });
        assert_eq!(bad.tone, "danger");
        assert!(bad.text.contains("line 2: MAC mismatch"));
    }
}
