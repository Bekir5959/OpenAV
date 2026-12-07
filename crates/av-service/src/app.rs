// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The service side of the desktop app's verbs (Phase 12 WP E2, D-307, D-308): findings, the
//! vault and trust. Scan jobs are in [`crate::scan`].

use std::path::Path;

use av_ipc::app::{
    FindingRecord, FindingSummary, FoundBy, MAX_REASONS, MAX_SUMMARY_SIGNALS, MovedBy, VaultItem,
    cut,
};
use av_ipc::{ClientIdentity, Request, Response};
use av_tlog::{Entry, Severity};
use av_worker::report::WorkerReport;

use crate::core::{Responded, ServiceCore, now_unix};

/// Serialises `set_switch` (read-modify-write of the configuration).
static SWITCH_CHANGE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The reason recorded with a file a user moved into the vault (the app's "You moved it").
pub const USER_REQUEST: &str = "user request";

fn error(code: &str, message: impl Into<String>) -> Response {
    Response::Error {
        code: code.into(),
        message: message.into(),
    }
}

fn done(message: impl Into<String>) -> Response {
    Response::Done {
        message: message.into(),
    }
}

impl ServiceCore {
    /// Records a non-clean result as a finding (Phase 12 WP E2). Failing to record is logged,
    /// never fatal: the event log already holds the detection.
    pub(crate) fn record_finding(
        &self,
        path: &Path,
        report: &WorkerReport,
        found_by: FoundBy,
        responded: &Responded,
        size: u64,
        trusted: bool,
    ) -> Option<u64> {
        let zone = av_device::read_motw(path)
            .ok()
            .flatten()
            .and_then(|m| m.zone);
        let (shown, full_path) = shown_path(path.display().to_string());
        let record = FindingRecord {
            summary: FindingSummary {
                id: 0,
                at: now_unix(),
                found_by,
                path: shown,
                verdict: report.verdict,
                score: report.score,
                complete: report.complete,
                reviewed: trusted,
                trusted,
                in_vault: responded.vault_id.is_some(),
                signals: report
                    .signals
                    .iter()
                    .take(MAX_SUMMARY_SIGNALS)
                    .map(|s| cut(&s.id, av_ipc::app::MAX_SHORT))
                    .collect(),
            },
            sha256: report.sha256.clone(),
            size: Some(size),
            zone,
            reasons: report
                .reasons
                .iter()
                .take(MAX_REASONS)
                .map(|r| cut(r, av_ipc::app::MAX_PATH))
                .collect(),
            explanation: report.explanation.clone(),
            response_planned: responded.planned.name().to_string(),
            response_taken: cut(&responded.taken, av_ipc::app::MAX_SHORT),
            softened: responded
                .softened
                .as_deref()
                .map(|s| cut(s, av_ipc::app::MAX_SHORT)),
            vault_id: responded.vault_id.clone(),
            full_path,
        };
        match self.inner.app.add(record) {
            Ok(id) => Some(id),
            Err(e) => {
                self.record(Entry::new(
                    Severity::Warning,
                    "finding.unrecorded",
                    "app",
                    &format!("a detection could not be recorded as a finding: {e}"),
                ));
                None
            }
        }
    }

    /// Answers the desktop app's verbs (`handle` routes only those here).
    pub(crate) fn handle_app(&self, request: &Request, client: &ClientIdentity) -> Response {
        match request {
            Request::Findings { before, max } => {
                let (items, more) = self.inner.app.page(*before, *max);
                Response::Findings { items, more }
            }
            Request::Finding { id } => match self.inner.app.get(*id) {
                Some(f) => Response::Finding(Box::new(for_client(f))),
                None => error("not_found", format!("no finding {id}")),
            },
            Request::ReviewFinding { id } => {
                match self.inner.app.update(*id, |f| f.summary.reviewed = true) {
                    Ok(()) => done("reviewed"),
                    Err(e) => error("not_found", e),
                }
            }
            Request::QuarantineFinding { id } => self.quarantine_finding(*id, client),
            Request::Vault => self.vault_items(),
            Request::VaultRestore { id } => self.vault_restore(id, client),
            Request::VaultDelete { id } => self.vault_delete(id, client),
            Request::TrustFinding { id } => self.trust_finding(*id, client),
            Request::Activity => {
                let (hours, scans) = self.inner.app.activity();
                Response::Activity {
                    hours,
                    scans,
                    unreviewed: self.inner.app.unreviewed(),
                }
            }
            Request::ScanStart { kind, path } => self.scan_start(*kind, path.as_deref(), client),
            Request::ScanStatus => Response::Scan {
                state: self.inner.scans.state_for(client).map(Box::new),
            },
            Request::ScanControl { action } => self.scan_control(*action, client),
            Request::Settings => Response::Settings(self.switches()),
            Request::SetSwitch { switch, on } => self.set_switch(*switch, *on, client),
            other => error(
                "bad_request",
                format!("{} is not a desktop-app verb", other.verb()),
            ),
        }
    }

    /// Moves a finding's file into the vault — only the file that was found: the path is
    /// opened without following links and its SHA-256 must still be the finding's; the store's
    /// never-touch list applies (no `force`).
    fn quarantine_finding(&self, id: u64, client: &ClientIdentity) -> Response {
        let Some(finding) = self.inner.app.get(id) else {
            return error("not_found", format!("no finding {id}"));
        };
        if finding.vault_id.is_some() {
            return error("invalid", "the file is already in the vault");
        }
        let Some(expected) = av_update::unhex32(&finding.sha256) else {
            return error("invalid", "the finding has no usable SHA-256");
        };
        let request = av_quarantine::QuarantineRequest {
            expected_sha256: Some(expected),
            reason: USER_REQUEST.to_string(),
            verdict: Some(
                match finding.summary.verdict {
                    av_core::Verdict::Malicious => "malicious",
                    av_core::Verdict::Suspicious => "suspicious",
                    av_core::Verdict::Clean => "clean",
                }
                .to_string(),
            ),
            force: false,
        };
        let outcome = {
            let guard = match self.quarantine_store() {
                Ok(g) => g,
                Err(e) => return error("failed", e),
            };
            let Some(store) = guard.as_ref() else {
                return error("failed", "the vault is unavailable");
            };
            let path = finding
                .full_path
                .as_deref()
                .unwrap_or(&finding.summary.path);
            store.quarantine(Path::new(path), &request)
        };
        match outcome {
            Ok(out) => {
                let vault = out.id.clone();
                let _ = self.inner.app.update(id, |f| {
                    f.vault_id = Some(vault.clone());
                    f.summary.in_vault = true;
                    f.summary.reviewed = true;
                    f.response_taken = cut(
                        &format!("quarantine {vault} (user request)"),
                        av_ipc::app::MAX_SHORT,
                    );
                });
                self.record(
                    Entry::new(
                        Severity::Info,
                        "vault.added",
                        "app",
                        "a user moved a found file into the vault",
                    )
                    .field("finding", id)
                    .field("vault", &out.id)
                    .field("path", &finding.summary.path)
                    .field("pid", client.peer.pid)
                    .field("user", &client.peer.user),
                );
                done(out.id)
            }
            Err(e) => error("failed", e.to_string()),
        }
    }

    fn vault_items(&self) -> Response {
        let guard = match self.quarantine_store() {
            Ok(g) => g,
            Err(e) => return error("failed", e),
        };
        let Some(store) = guard.as_ref() else {
            return error("failed", "the vault is unavailable");
        };
        match store.list() {
            Ok(entries) => {
                let mut items: Vec<VaultItem> = entries
                    .into_iter()
                    .filter_map(|e| {
                        let m = e.metadata?;
                        Some(VaultItem {
                            id: cut(&m.id, av_ipc::app::MAX_SHORT),
                            original_path: cut(&m.original_path.display, av_ipc::app::MAX_PATH),
                            verdict: cut(
                                m.verdict.as_deref().unwrap_or_default(),
                                av_ipc::app::MAX_SHORT,
                            ),
                            quarantined_at: cut(&m.quarantined_at, av_ipc::app::MAX_SHORT),
                            size: m.size,
                            moved_by: if m.reason == USER_REQUEST {
                                MovedBy::User
                            } else {
                                MovedBy::Automatic
                            },
                        })
                    })
                    .collect();
                // RFC 3339 UTC times sort as text: newest first.
                items.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
                items.truncate(av_ipc::app::MAX_VAULT_ITEMS);
                Response::Vault { items }
            }
            Err(e) => error("failed", e.to_string()),
        }
    }

    fn vault_restore(&self, id: &str, client: &ClientIdentity) -> Response {
        let result = {
            let guard = match self.quarantine_store() {
                Ok(g) => g,
                Err(e) => return error("failed", e),
            };
            let Some(store) = guard.as_ref() else {
                return error("failed", "the vault is unavailable");
            };
            // A restored file leaves the vault (the command-line `quarantine restore` keeps the
            // item until `purge`; the app's restore is both).
            store.restore(id, None).map(|to| (to, store.purge(id)))
        };
        match result {
            Ok((to, purged)) => {
                if let Err(e) = purged {
                    self.record(
                        Entry::new(
                            Severity::Warning,
                            "vault.restore_kept",
                            "app",
                            "a restored file's vault entry could not be removed",
                        )
                        .field("vault", id)
                        .field("error", e.to_string()),
                    );
                }
                self.record(
                    Entry::new(
                        Severity::Warning,
                        "vault.restored",
                        "app",
                        "an administrator restored a file from the vault",
                    )
                    .field("vault", id)
                    .field("path", to.display())
                    .field("pid", client.peer.pid)
                    .field("user", &client.peer.user),
                );
                done(to.display().to_string())
            }
            Err(e) => error("failed", e.to_string()),
        }
    }

    fn vault_delete(&self, id: &str, client: &ClientIdentity) -> Response {
        let result = {
            let guard = match self.quarantine_store() {
                Ok(g) => g,
                Err(e) => return error("failed", e),
            };
            let Some(store) = guard.as_ref() else {
                return error("failed", "the vault is unavailable");
            };
            store.purge(id)
        };
        match result {
            Ok(()) => {
                self.record(
                    Entry::new(
                        Severity::Info,
                        "vault.deleted",
                        "app",
                        "an administrator deleted a vault entry",
                    )
                    .field("vault", id)
                    .field("pid", client.peer.pid)
                    .field("user", &client.peer.user),
                );
                done("deleted")
            }
            Err(e) => error("failed", e.to_string()),
        }
    }

    /// The configuration switches in force.
    #[must_use]
    pub fn switches(&self) -> av_ipc::app::Switches {
        let c = self.config();
        av_ipc::app::Switches {
            respond: c.response == crate::config::ResponseMode::Policy,
            realtime: c.realtime.enabled,
            devices: c.realtime.devices,
            guard: c.guard.enabled,
            terminate: c.guard.terminate,
            block_network: c.guard.block_network,
            memory_scan: c.guard.memory_scan,
            driver: c.driver.enabled,
            driver_enforce: c.driver.enforce,
            network: c.network.enabled,
        }
    }

    /// Changes one switch through the same path as `set_config` (validated, written,
    /// re-baselined, `config.changed`, components restarted).
    fn set_switch(
        &self,
        switch: av_ipc::app::Switch,
        on: bool,
        client: &ClientIdentity,
    ) -> Response {
        use av_ipc::app::Switch;
        // One switch change at a time: each reads the current configuration, changes one value
        // and writes it back; two at once would lose one of them (audit B-5, D-279).
        let _one = SWITCH_CHANGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut c = (*self.config()).clone();
        match switch {
            Switch::Respond => {
                c.response = if on {
                    crate::config::ResponseMode::Policy
                } else {
                    crate::config::ResponseMode::Passive
                };
            }
            Switch::Terminate => c.guard.terminate = on,
            Switch::Rollback => c.guard.enabled = on,
            Switch::BlockNetwork => c.guard.block_network = on,
            Switch::NetworkMonitor => c.network.enabled = on,
        }
        let text = match c.render() {
            Ok(t) => t,
            Err(e) => return error("failed", e),
        };
        match self.set_config(&text, client) {
            Ok(()) => Response::Settings(self.switches()),
            Err(e) => error("invalid", e),
        }
    }

    fn trust_finding(&self, id: u64, client: &ClientIdentity) -> Response {
        let Some(finding) = self.inner.app.get(id) else {
            return error("not_found", format!("no finding {id}"));
        };
        if let Err(e) = self.inner.app.trust(&finding.sha256) {
            return error("failed", e);
        }
        let _ = self.inner.app.update(id, |f| {
            f.summary.trusted = true;
            f.summary.reviewed = true;
        });
        self.record(
            Entry::new(
                Severity::Warning,
                "finding.trusted",
                "app",
                "an administrator trusted a file's content: later detections get no response",
            )
            .field("finding", id)
            .field("sha256", &finding.sha256)
            .field("path", &finding.summary.path)
            .field("pid", client.peer.pid)
            .field("user", &client.peer.user),
        );
        done("trusted")
    }
}

/// The path a finding shows, and the exact path when it had to be shortened: a path too long to
/// show whole is kept exactly, server-side only, so the app can still move the file into the
/// vault (audit B-8).
fn shown_path(display: String) -> (String, Option<String>) {
    let shown = cut(&display, av_ipc::app::MAX_PATH);
    let full = (shown != display).then_some(display);
    (shown, full)
}

/// A finding as clients see it: without the server-side exact path (audit B-8).
fn for_client(mut f: FindingRecord) -> FindingRecord {
    f.full_path = None;
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit B-8: a path longer than the display bound keeps its exact form server-side, and
    /// clients never get it.
    #[test]
    fn a_long_path_is_kept_exactly_and_never_sent_to_clients() {
        let short = "C:\\Users\\a\\eicar.com".to_owned();
        assert_eq!(shown_path(short.clone()), (short, None));
        let long = format!("C:\\{}eicar.com", "dir\\".repeat(av_ipc::app::MAX_PATH));
        let (shown, full) = shown_path(long.clone());
        assert!(shown.len() <= av_ipc::app::MAX_PATH);
        assert_eq!(full.as_deref(), Some(long.as_str()));
        let mut record = FindingRecord {
            summary: FindingSummary {
                id: 1,
                at: 0,
                found_by: FoundBy::Realtime,
                path: shown,
                verdict: av_core::Verdict::Malicious,
                score: 100,
                complete: true,
                reviewed: false,
                trusted: false,
                in_vault: false,
                signals: Vec::new(),
            },
            sha256: "ab".repeat(32),
            size: None,
            zone: None,
            reasons: Vec::new(),
            explanation: None,
            response_planned: "alert".into(),
            response_taken: "alert".into(),
            softened: None,
            vault_id: None,
            full_path: full,
        };
        record = for_client(record);
        assert_eq!(record.full_path, None);
        let wire = serde_json::to_string(&record).unwrap();
        assert!(!wire.contains("full_path"), "{wire}");
    }
}
