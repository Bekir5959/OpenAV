// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli memscan`: process memory scanning (Phase 6). Passive: report only — nothing is ever
//! written to, suspended in or terminated in a scanned process.

use av_core::{Policy, SignalSource, Verdict};
use av_memscan::{
    ImageCheck, MemScanLimits, ProcessOutcome, ProcessReport, Summary, platform, scan_process,
};
use av_scan::yara::RuleSet;

use crate::display_safe;

/// Which processes to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// One process.
    Pid(u32),
    /// Every process the platform backend can list (Windows), except this one.
    All,
}

/// Region lines printed per process in the human format (the JSON Lines format has all).
pub const HUMAN_REGION_LINES: usize = 20;

/// Scans the target processes, calling `emit` once per process report.
///
/// # Errors
/// The process list could not be obtained.
pub fn run_memscan(
    target: &Target,
    rules: &RuleSet,
    limits: &MemScanLimits,
    emit: &mut dyn FnMut(&ProcessReport),
) -> Result<Summary, String> {
    let list = match target {
        Target::Pid(p) => platform::ProcessList {
            pids: vec![*p],
            truncated: false,
        },
        Target::All => platform::list_processes()?,
    };
    let policy = Policy::default();
    let mut summary = Summary {
        process_list_truncated: list.truncated,
        ..Summary::default()
    };
    for pid in list.pids {
        let report = if pid == std::process::id() {
            ProcessReport::not_scanned(
                pid,
                ProcessOutcome::Skipped {
                    reason: "this scanner's own process (it holds the rule set) is not scanned"
                        .to_owned(),
                },
            )
        } else {
            match platform::open(pid) {
                Ok(mut source) => {
                    let mut scanner = rules.scanner();
                    let mut matcher = |d: &[u8], t| scanner.scan(d, t);
                    scan_process(pid, source.as_mut(), &mut matcher, limits, &policy)
                }
                Err(e) => e.into_report(pid),
            }
        };
        summary.add(&report);
        emit(&report);
    }
    Ok(summary)
}

fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "SUSPICIOUS",
        Verdict::Malicious => "MALICIOUS",
    }
}

/// Human-readable lines for one process (addresses, protections, rule ids — never contents).
#[must_use]
pub fn human_lines(r: &ProcessReport) -> Vec<String> {
    let mut out = Vec::new();
    let image = r.image.as_deref().map(display_safe).unwrap_or_default();
    match &r.outcome {
        ProcessOutcome::Scanned => {}
        ProcessOutcome::Skipped { reason } => {
            out.push(format!("pid {} skipped: {}", r.pid, display_safe(reason)));
            return out;
        }
        ProcessOutcome::Failed { reason } => {
            out.push(format!("pid {} failed: {}", r.pid, display_safe(reason)));
            return out;
        }
    }
    let reasons = if r.reasons.is_empty() {
        String::new()
    } else {
        format!(" [{}]", display_safe(&r.reasons.join(", ")))
    };
    out.push(format!(
        "pid {} {image}: {} score {}{reasons} | regions {}/{} scanned, {} unscannable, {} partial, \
         {} over budget | {} bytes | {} ms",
        r.pid,
        verdict_word(r.verdict),
        r.score,
        r.regions_scanned,
        r.regions_total,
        r.regions_unscannable,
        r.regions_partial,
        r.regions_over_budget,
        r.bytes_scanned,
        r.duration_ms
    ));
    let mut shown = 0usize;
    for region in &r.regions {
        let ids: Vec<&str> = region.signals.iter().map(|s| s.id.as_str()).collect();
        if ids.is_empty() {
            continue;
        }
        if shown == HUMAN_REGION_LINES {
            out.push("  … more regions in the JSON Lines report (--format jsonl)".to_owned());
            break;
        }
        shown = shown.saturating_add(1);
        let yara = region
            .signals
            .iter()
            .any(|s| s.source == SignalSource::Yara);
        out.push(format!(
            "  {}{:#x}-{:#x} ({} bytes) {} {:?}{}: {}",
            if yara { "! " } else { "" },
            region.base,
            region.base.saturating_add(region.size),
            region.size,
            region.protection,
            region.kind,
            region
                .label
                .as_deref()
                .map(|l| format!(" {}", display_safe(l)))
                .unwrap_or_default(),
            display_safe(&ids.join(", "))
        ));
    }
    if r.regions_not_reported > 0 {
        out.push(format!(
            "  {} further regions not listed (report cap)",
            r.regions_not_reported
        ));
    }
    match &r.image_check {
        ImageCheck::NotApplicable { .. } => {}
        ImageCheck::Unmodified {
            compared,
            masked,
            relocated,
        } => out.push(format!(
            "  image check: code unmodified ({compared} bytes compared, {relocated} relocated, \
             {masked} masked)"
        )),
        ImageCheck::Modified {
            differing,
            first_difference_rva,
            ..
        } => out.push(format!(
            "  image check: CODE MODIFIED ({differing} bytes, first at RVA \
             {first_difference_rva:#x})"
        )),
        ImageCheck::HeaderMismatch { reason } => out.push(format!(
            "  image check: HEADERS DO NOT MATCH THE FILE ({})",
            display_safe(reason)
        )),
        ImageCheck::Incomplete {
            compared, reason, ..
        } => out.push(format!(
            "  image check: incomplete after {compared} matching bytes ({})",
            display_safe(reason)
        )),
        ImageCheck::Failed { reason } => {
            out.push(format!(
                "  image check: not completed ({})",
                display_safe(reason)
            ));
        }
    }
    for reason in r.status.reasons() {
        out.push(format!("  incomplete: {}", display_safe(reason)));
    }
    out
}

/// Human summary line.
#[must_use]
pub fn human_summary(s: &Summary) -> String {
    format!(
        "\nprocesses {} | scanned {} | skipped {} | failed {} | clean {} | suspicious {} | \
         malicious {} | incomplete {}{} | regions {} | bytes {} | exit {}",
        s.processes,
        s.scanned,
        s.skipped,
        s.failed,
        s.clean,
        s.suspicious,
        s.malicious,
        s.incomplete,
        if s.process_list_truncated {
            " | PROCESS LIST TRUNCATED"
        } else {
            ""
        },
        s.regions_scanned,
        s.bytes_scanned,
        s.exit_code()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_skipped_and_counts_as_incomplete() {
        let rules = RuleSet::builtin().unwrap();
        let mut seen = Vec::new();
        let s = run_memscan(
            &Target::Pid(std::process::id()),
            &rules,
            &MemScanLimits::default(),
            &mut |r| seen.push(r.clone()),
        )
        .unwrap();
        assert_eq!((s.processes, s.skipped, s.exit_code()), (1, 1, 3));
        let lines = human_lines(&seen[0]);
        assert!(lines[0].contains("skipped"), "{lines:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unrelated_process_is_skipped_on_the_dev_backend() {
        let rules = RuleSet::builtin().unwrap();
        let s = run_memscan(
            &Target::Pid(1),
            &rules,
            &MemScanLimits::default(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!((s.scanned, s.exit_code()), (0, 3));
        assert!(run_memscan(&Target::All, &rules, &MemScanLimits::default(), &mut |_| {}).is_err());
    }
}
