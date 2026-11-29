// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Per-process reports and the run summary. Reports carry addresses, sizes, protections, rule ids
//! and reasons only — never memory contents (THREAT_MODEL: a memory scanner must not become a
//! secret dumper).

use av_core::{ScanStatus, Signal, Verdict};
use serde::Serialize;

use crate::region::{Region, RegionKind};

/// One region worth reporting (it has signals or was not scanned completely).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionReport {
    /// Base address.
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
    /// Allocation base.
    pub allocation_base: u64,
    /// Protection (`rwx` text).
    pub protection: String,
    /// Backing.
    pub kind: RegionKind,
    /// Backing file or pseudo name (Linux development backend).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Bytes handed to the matcher (overlap counted once).
    pub bytes_scanned: u64,
    /// Bytes on kernel-confirmed guard pages inside this region (no data there; not a gap).
    #[serde(skip_serializing_if = "is_zero")]
    pub guard_bytes: u64,
    /// Matcher hits and heuristics for this region.
    pub signals: Vec<Signal>,
    /// Scan status of this region.
    pub status: ScanStatus,
}

impl RegionReport {
    /// A report skeleton for `region`.
    #[must_use]
    pub fn new(region: &Region) -> Self {
        Self {
            base: region.base,
            size: region.size,
            allocation_base: region.allocation_base,
            protection: region.protection.text(),
            kind: region.kind,
            label: region.label.clone(),
            bytes_scanned: 0,
            guard_bytes: 0,
            signals: Vec::new(),
            status: ScanStatus::Complete,
        }
    }
}

/// `serde` helper: omit zero counters.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes fields by reference
fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Outcome of the main image's image-vs-disk check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ImageCheck {
    /// Not performed by design (backend without PE images, e.g. the Linux development backend).
    NotApplicable {
        /// Why.
        reason: String,
    },
    /// Every executable section matches the file after applying the relocations.
    Unmodified {
        /// Bytes compared.
        compared: u64,
        /// Bytes not compared (import address table, relocation types not recomputed).
        masked: u64,
        /// Compared bytes the loader relocates (checked against file value plus load delta).
        relocated: u64,
    },
    /// Code differs from the file.
    Modified {
        /// Bytes compared.
        compared: u64,
        /// Bytes not compared (import address table, relocation types not recomputed).
        masked: u64,
        /// Compared bytes the loader relocates.
        relocated: u64,
        /// Differing bytes.
        differing: u64,
        /// RVA of the first difference.
        first_difference_rva: u64,
    },
    /// The compared code matched but not all code was compared (cap or unreadable memory);
    /// makes the scan incomplete.
    Incomplete {
        /// Bytes compared.
        compared: u64,
        /// Bytes not compared (import address table, relocation types not recomputed).
        masked: u64,
        /// Compared bytes the loader relocates.
        relocated: u64,
        /// Why the comparison stopped.
        reason: String,
    },
    /// The in-memory image does not match the image file (headers, location or mapping).
    HeaderMismatch {
        /// Why.
        reason: String,
    },
    /// The check could not be performed; makes the scan incomplete.
    Failed {
        /// Why.
        reason: String,
    },
}

/// What happened to a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProcessOutcome {
    /// The memory was scanned (see the status for completeness).
    Scanned,
    /// The process was not scanned by design or for lack of access (protected process, access
    /// denied, exited, this scanner's own process).
    Skipped {
        /// Why.
        reason: String,
    },
    /// Scanning failed.
    Failed {
        /// Why.
        reason: String,
    },
}

/// Report for one process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessReport {
    /// Process id.
    pub pid: u32,
    /// Image path, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Outcome.
    pub outcome: ProcessOutcome,
    /// Verdict over all regions (`av_core::decide`).
    pub verdict: Verdict,
    /// Score.
    pub score: i32,
    /// Signal ids that determined the verdict.
    pub reasons: Vec<String>,
    /// Completeness.
    pub status: ScanStatus,
    /// Committed regions enumerated.
    pub regions_total: u64,
    /// Regions read and matched.
    pub regions_scanned: u64,
    /// Regions not read by design (guard pages, no access, special kernel mappings).
    pub regions_unscannable: u64,
    /// Regions not scanned because a budget was exhausted.
    pub regions_over_budget: u64,
    /// Regions only partially read (read errors, size cap).
    pub regions_partial: u64,
    /// Bytes handed to the matcher.
    pub bytes_scanned: u64,
    /// Bytes skipped inside scanned regions because the kernel confirmed them as guard pages
    /// (they hold no data; counted so the skip is never silent).
    pub guard_bytes: u64,
    /// Main image check.
    pub image_check: ImageCheck,
    /// Regions with signals or an incomplete status.
    pub regions: Vec<RegionReport>,
    /// Reportable regions left out because of the report cap (counted, never silent).
    pub regions_not_reported: u64,
    /// Wall-clock duration.
    pub duration_ms: u64,
}

impl ProcessReport {
    /// A report for a process that was not scanned.
    #[must_use]
    pub fn not_scanned(pid: u32, outcome: ProcessOutcome) -> Self {
        let reason = match &outcome {
            ProcessOutcome::Skipped { reason } | ProcessOutcome::Failed { reason } => {
                reason.clone()
            }
            ProcessOutcome::Scanned => "not scanned".to_owned(),
        };
        Self {
            pid,
            image: None,
            outcome,
            verdict: Verdict::Clean,
            score: 0,
            reasons: Vec::new(),
            status: ScanStatus::unscanned(reason),
            regions_total: 0,
            regions_scanned: 0,
            regions_unscannable: 0,
            regions_over_budget: 0,
            regions_partial: 0,
            bytes_scanned: 0,
            guard_bytes: 0,
            image_check: ImageCheck::NotApplicable {
                reason: "process not scanned".to_owned(),
            },
            regions: Vec::new(),
            regions_not_reported: 0,
            duration_ms: 0,
        }
    }

    /// Whether not everything could be scanned.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.outcome != ProcessOutcome::Scanned || !self.status.is_complete()
    }
}

/// Totals over a run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Processes considered.
    pub processes: u64,
    /// Processes scanned.
    pub scanned: u64,
    /// Processes skipped.
    pub skipped: u64,
    /// Processes that failed.
    pub failed: u64,
    /// Verdict counts.
    pub clean: u64,
    /// Verdict counts.
    pub suspicious: u64,
    /// Verdict counts.
    pub malicious: u64,
    /// Processes not scanned completely (including skipped and failed ones).
    pub incomplete: u64,
    /// Regions scanned.
    pub regions_scanned: u64,
    /// Bytes scanned.
    pub bytes_scanned: u64,
    /// The process list was cut at its cap: processes past it were not considered (exit code 3).
    pub process_list_truncated: bool,
}

impl Summary {
    /// Adds one process report.
    pub fn add(&mut self, r: &ProcessReport) {
        let inc = |v: &mut u64| *v = v.saturating_add(1);
        inc(&mut self.processes);
        match r.outcome {
            ProcessOutcome::Scanned => inc(&mut self.scanned),
            ProcessOutcome::Skipped { .. } => inc(&mut self.skipped),
            ProcessOutcome::Failed { .. } => inc(&mut self.failed),
        }
        match r.verdict {
            Verdict::Clean => inc(&mut self.clean),
            Verdict::Suspicious => inc(&mut self.suspicious),
            Verdict::Malicious => inc(&mut self.malicious),
        }
        if r.incomplete() {
            inc(&mut self.incomplete);
        }
        self.regions_scanned = self.regions_scanned.saturating_add(r.regions_scanned);
        self.bytes_scanned = self.bytes_scanned.saturating_add(r.bytes_scanned);
    }

    /// Exit code like `av-cli scan`: 2 malicious, 1 suspicious, 3 anything skipped/partial/failed
    /// (or a truncated process list) with nothing worse found, 0 clean and complete.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.malicious > 0 {
            2
        } else if self.suspicious > 0 {
            1
        } else if self.incomplete > 0 || self.processes == 0 || self.process_list_truncated {
            3
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes() {
        let mut s = Summary::default();
        assert_eq!(s.exit_code(), 3, "nothing scanned is not clean");
        let mut clean = ProcessReport::not_scanned(1, ProcessOutcome::Scanned);
        clean.status = ScanStatus::Complete;
        s.add(&clean);
        assert_eq!(s.exit_code(), 0);
        s.add(&ProcessReport::not_scanned(
            2,
            ProcessOutcome::Skipped {
                reason: "protected process".to_owned(),
            },
        ));
        assert_eq!((s.skipped, s.incomplete, s.exit_code()), (1, 1, 3));
        let mut sus = clean.clone();
        sus.verdict = Verdict::Suspicious;
        s.add(&sus);
        assert_eq!(s.exit_code(), 1);
        let mut mal = clean;
        mal.verdict = Verdict::Malicious;
        s.add(&mal);
        assert_eq!(s.exit_code(), 2);
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"malicious\":1"));
    }

    #[test]
    fn a_truncated_process_list_is_never_clean() {
        let mut s = Summary::default();
        let mut clean = ProcessReport::not_scanned(1, ProcessOutcome::Scanned);
        clean.status = ScanStatus::Complete;
        s.add(&clean);
        assert_eq!(s.exit_code(), 0);
        s.process_list_truncated = true;
        assert_eq!(s.exit_code(), 3);
    }
}
