// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Rollback grouped by process tree, with the last-writer rule (Phase 8 WP D, P-VK-10, D-147).
//!
//! The **convicted set** is the convicted process, every process whose journaled ancestors
//! contain it (its descendants, also those that already exited) and, for a family conviction,
//! the family members. For each file the set touched (by identity), the journal gives the order
//! of all activities on it:
//!
//! * **created by the set** (a new file: ransom note, encrypted copy) → the current file is moved
//!   into the store (reversible), if the set was its last writer;
//! * **existing file changed by the set** → the newest backup version whose copy ended before the
//!   set's first write ([`crate::backup::BackupCache::pre_write_version`]) is restored:
//!   - if the set is the **last writer**, the attacker's current file is moved into the store and
//!     the original content is written to the original path (create-new; if that path is taken
//!     by now, next to it as `<name>.openav-restored`);
//!   - if **anyone else wrote after the set**, nothing is overwritten: the pre-attack version is
//!     written next to the current file (`<name>.openav-restored`) and the conflict is reported
//!     (V-10: rollback can never destroy newer legitimate changes);
//! * no pre-attack version → reported as not restorable (never silently skipped).
//!
//! Every step is journaled; every file the rollback moves away is kept in the store, so the
//! rollback itself can be undone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::backup::BackupCache;
use crate::detect::{FileIdentity, FileOp};
use crate::journal::{Proc, Record};

/// Suffix inserted before the extension of a file restored next to another one.
pub const RESTORED_SUFFIX: &str = ".openav-restored";

/// The processes whose changes are rolled back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Convicted {
    /// The convicted subject.
    pub subject: Option<Proc>,
    /// Further members (family members, known descendants).
    pub members: BTreeSet<Proc>,
}

impl Convicted {
    /// The set for `subject` plus `members`.
    #[must_use]
    pub fn new(subject: Proc, members: impl IntoIterator<Item = Proc>) -> Self {
        let mut m: BTreeSet<Proc> = members.into_iter().collect();
        m.insert(subject);
        Self {
            subject: Some(subject),
            members: m,
        }
    }

    fn contains(&self, process: &Proc, ancestors: &[Proc]) -> bool {
        self.members.contains(process) || self.subject.is_some_and(|s| ancestors.contains(&s))
    }
}

/// One planned step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Step {
    /// Move the attacker's current file away (if any) and restore the original content.
    Restore {
        /// Backup version.
        version: String,
        /// Where the original content goes.
        to: String,
        /// The attacker's current file to move into the store first (if it still exists).
        current: Option<String>,
    },
    /// Someone else changed the file after the attack: restore next to it, overwrite nothing.
    RestoreBeside {
        /// Backup version.
        version: String,
        /// Path of the current (newer) file, kept.
        current: String,
        /// Where the pre-attack content goes.
        to: String,
    },
    /// Move a file created by the convicted set into the store.
    RemoveCreated {
        /// Path of the created file.
        path: String,
    },
    /// Nothing can be done for this file.
    Skip {
        /// Path concerned.
        path: String,
        /// Why.
        reason: String,
    },
}

/// What happened to one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepResult {
    /// The step.
    pub step: Step,
    /// Whether it completed.
    pub ok: bool,
    /// Details: restored path, store ids, error.
    pub detail: String,
}

#[derive(Debug, Clone)]
struct Seen {
    time: u64,
    convicted: bool,
    op: FileOp,
    path: String,
    from: Option<String>,
    pre_existing: bool,
}

/// Plans the rollback of `convicted` from the journal `records` and the versions in `cache`.
#[must_use]
pub fn plan(records: &[Record], convicted: &Convicted, cache: &BackupCache) -> Vec<Step> {
    let mut by_file: BTreeMap<FileIdentity, Vec<Seen>> = BTreeMap::new();
    for r in records {
        if let Record::Activity {
            time,
            process,
            ancestors,
            op,
            path,
            from,
            file,
            pre_existing,
            ..
        } = r
        {
            by_file.entry(*file).or_default().push(Seen {
                time: *time,
                convicted: convicted.contains(process, ancestors),
                op: *op,
                path: path.clone(),
                from: from.clone(),
                pre_existing: *pre_existing,
            });
        }
    }
    let mut steps = Vec::new();
    for (file, mut seen) in by_file {
        seen.sort_by_key(|s| s.time);
        let Some(first) = seen.iter().find(|s| s.convicted).cloned() else {
            continue;
        };
        let Some(last) = seen.last().cloned() else {
            continue;
        };
        let current = (last.op != FileOp::Delete).then(|| last.path.clone());
        let created_by_set = first.op == FileOp::Create && !first.pre_existing;
        if created_by_set {
            match (&current, last.convicted) {
                (Some(path), true) => steps.push(Step::RemoveCreated { path: path.clone() }),
                (Some(path), false) => steps.push(Step::Skip {
                    path: path.clone(),
                    reason: "created by the convicted process but changed by another process \
                             afterwards; kept"
                        .to_owned(),
                }),
                (None, _) => {}
            }
            continue;
        }
        let version = cache.pre_write_version(&file, first.time);
        // The original path: the old name of the set's first rename; for a rename whose old
        // name the sensor did not report, the name the backup copy was taken under; else the
        // path at the first change.
        let original = match (first.op, first.from.as_deref(), version) {
            (FileOp::Rename, Some(from), _) if !from.is_empty() => from.to_owned(),
            (FileOp::Rename, _, Some(v)) => v.path.clone(),
            _ => first.path.clone(),
        };
        let Some(version) = version else {
            steps.push(Step::Skip {
                path: original,
                reason: "no backup version taken before the convicted process changed it"
                    .to_owned(),
            });
            continue;
        };
        if last.convicted {
            steps.push(Step::Restore {
                version: version.id.clone(),
                to: original,
                current,
            });
        } else {
            match current {
                Some(cur) => steps.push(Step::RestoreBeside {
                    version: version.id.clone(),
                    to: beside(&cur),
                    current: cur,
                }),
                None => steps.push(Step::Restore {
                    version: version.id.clone(),
                    to: original,
                    current: None,
                }),
            }
        }
    }
    steps
}

/// `<dir>/<stem>.openav-restored.<ext>` (or `<name>.openav-restored` without an extension).
#[must_use]
pub fn beside(path: &str) -> String {
    let p = Path::new(path);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let new_name = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}{RESTORED_SUFFIX}.{ext}"),
        _ => format!("{name}{RESTORED_SUFFIX}"),
    };
    p.with_file_name(new_name).to_string_lossy().into_owned()
}

/// A free name next to `path` (`beside`, then numbered variants).
fn free_beside(path: &str) -> PathBuf {
    let first = PathBuf::from(beside(path));
    if std::fs::symlink_metadata(&first).is_err() {
        return first;
    }
    for n in 2..1000u32 {
        let cand = PathBuf::from(beside(&format!("{path}-{n}")));
        if std::fs::symlink_metadata(&cand).is_err() {
            return cand;
        }
    }
    first
}

/// Carries out `steps`, journaling each one for `subject`. `now` gives FILETIME ticks.
pub fn execute(
    steps: &[Step],
    cache: &mut BackupCache,
    subject: Proc,
    now: &dyn Fn() -> u64,
) -> Vec<StepResult> {
    let mut results = Vec::new();
    for step in steps {
        let (ok, detail, action, path) = match step {
            Step::Restore {
                version,
                to,
                current,
            } => {
                let mut notes = Vec::new();
                let mut moved_ok = true;
                if let Some(cur) = current
                    && std::fs::symlink_metadata(cur).is_ok()
                {
                    match cache.quarantine(Path::new(cur), "rollback: attacker's version") {
                        Ok(out) if out.original_deleted => {
                            notes.push(format!("moved {cur} into the store as {}", out.id));
                        }
                        Ok(out) => {
                            moved_ok = false;
                            notes.push(format!(
                                "stored {cur} as {} but could not remove it: {}",
                                out.id,
                                out.delete_error.unwrap_or_default()
                            ));
                        }
                        Err(e) => {
                            moved_ok = false;
                            notes.push(format!("could not move {cur} away: {e}"));
                        }
                    }
                }
                let target = if std::fs::symlink_metadata(to).is_ok() {
                    let alt = free_beside(to);
                    notes.push(format!("{to} exists; restored next to it"));
                    alt
                } else {
                    PathBuf::from(to)
                };
                match cache.restore_to(version, &target) {
                    Ok(p) => {
                        notes.push(format!("restored {} from {version}", p.display()));
                        (moved_ok, notes.join("; "), "restored", to.clone())
                    }
                    Err(e) => {
                        notes.push(format!("restore of {version} failed: {e}"));
                        (false, notes.join("; "), "failed", to.clone())
                    }
                }
            }
            Step::RestoreBeside {
                version,
                current,
                to,
            } => {
                let target = free_beside(current);
                match cache.restore_to(version, &target) {
                    Ok(p) => (
                        true,
                        format!(
                            "{current} was changed by another process after the attack and is \
                             kept; pre-attack version written to {}",
                            p.display()
                        ),
                        "restored-beside",
                        to.clone(),
                    ),
                    Err(e) => (
                        false,
                        format!("restore of {version} failed: {e}"),
                        "failed",
                        to.clone(),
                    ),
                }
            }
            Step::RemoveCreated { path } => {
                if std::fs::symlink_metadata(path).is_err() {
                    (
                        true,
                        "already gone".to_owned(),
                        "created-gone",
                        path.clone(),
                    )
                } else {
                    match cache
                        .quarantine(Path::new(path), "rollback: file created by the attacker")
                    {
                        Ok(out) if out.original_deleted => (
                            true,
                            format!("moved into the store as {}", out.id),
                            "quarantined-created",
                            path.clone(),
                        ),
                        Ok(out) => (
                            false,
                            format!(
                                "stored as {} but not removed: {}",
                                out.id,
                                out.delete_error.unwrap_or_default()
                            ),
                            "failed",
                            path.clone(),
                        ),
                        Err(e) => (false, e.to_string(), "failed", path.clone()),
                    }
                }
            }
            Step::Skip { path, reason } => (false, reason.clone(), "skipped", path.clone()),
        };
        let _ = cache.journal().append(&Record::Rollback {
            time: now(),
            subject,
            action: action.to_owned(),
            path,
            detail: detail.clone(),
        });
        results.push(StepResult {
            step: step.clone(),
            ok,
            detail,
        });
    }
    let _ = cache.journal().flush();
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{BackupConfig, CAPTURE_MARGIN};

    fn private_dir(base: &Path, name: &str) -> PathBuf {
        let p = base.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&p).unwrap();
        p
    }

    #[allow(clippy::too_many_arguments)] // one journal record per call, all fields given
    fn act(
        t: u64,
        p: Proc,
        anc: &[Proc],
        op: FileOp,
        path: &Path,
        from: Option<&Path>,
        file: FileIdentity,
        pre: bool,
    ) -> Record {
        Record::Activity {
            time: t,
            process: p,
            ancestors: anc.to_vec(),
            creator: None,
            op,
            path: path.to_string_lossy().into_owned(),
            from: from.map(|f| f.to_string_lossy().into_owned()),
            file,
            pre_existing: pre,
        }
    }

    /// V-10 acceptance in miniature: two children of the convicted launcher encrypt disjoint
    /// files, an unrelated editor changes a third file, and edits one of the attacked files
    /// afterwards; PID reuse does not change the result.
    #[test]
    fn tree_rollback_with_last_writer_rule() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();
        let (mut cache, _) = BackupCache::open(&state, BackupConfig::default()).unwrap();

        let launcher = Proc { pid: 100, start: 1 };
        let child_a = Proc { pid: 101, start: 2 };
        let child_b = Proc { pid: 102, start: 3 };
        let editor = Proc { pid: 200, start: 4 };
        // PID 101 reused later by an unrelated process.
        let reused = Proc {
            pid: 101,
            start: 99,
        };

        let names = ["a.docx", "b.docx", "c.docx", "d.docx"];
        let mut ids = Vec::new();
        for (i, n) in names.iter().enumerate() {
            let p = work.join(n);
            std::fs::write(&p, format!("original {n}")).unwrap();
            let id = FileIdentity::Id {
                volume: 1,
                index: i as u128,
            };
            cache.capture(&p, id, None, || 1000).unwrap();
            ids.push((p, id));
        }
        let t0 = 1000 + CAPTURE_MARGIN + 10;
        let locked = |p: &Path| PathBuf::from(format!("{}.locked", p.display()));
        let mut rec = Vec::new();
        // Child A encrypts a.docx in place and renames it; child B does b.docx.
        for (i, child) in [(0usize, child_a), (1usize, child_b)] {
            let (p, id) = &ids[i];
            std::fs::write(p, b"\x8f ciphertext").unwrap();
            std::fs::rename(p, locked(p)).unwrap();
            rec.push(act(
                t0 + i as u64,
                child,
                &[launcher],
                FileOp::Modify,
                p,
                None,
                *id,
                true,
            ));
            rec.push(act(
                t0 + 10 + i as u64,
                child,
                &[launcher],
                FileOp::Rename,
                &locked(p),
                Some(p),
                *id,
                true,
            ));
        }
        // Child A also encrypts d.docx; the editor changes it afterwards (newer legitimate work).
        let (pd, idd) = &ids[3];
        rec.push(act(
            t0 + 20,
            child_a,
            &[launcher],
            FileOp::Modify,
            pd,
            None,
            *idd,
            true,
        ));
        std::fs::write(pd, b"newer legitimate edit").unwrap();
        rec.push(act(
            t0 + 30,
            editor,
            &[],
            FileOp::Modify,
            pd,
            None,
            *idd,
            true,
        ));
        // The editor changes c.docx (never touched by the attacker).
        let (pc, idc) = &ids[2];
        std::fs::write(pc, b"edited c").unwrap();
        rec.push(act(
            t0 + 40,
            editor,
            &[],
            FileOp::Modify,
            pc,
            None,
            *idc,
            true,
        ));
        // A note created by the launcher; a file created by the reused PID.
        let note = work.join("README-RESTORE.txt");
        std::fs::write(&note, b"pay").unwrap();
        rec.push(act(
            t0 + 50,
            launcher,
            &[],
            FileOp::Create,
            &note,
            None,
            FileIdentity::path(&note.to_string_lossy()),
            false,
        ));
        let other = work.join("other.txt");
        std::fs::write(&other, b"unrelated").unwrap();
        rec.push(act(
            t0 + 60,
            reused,
            &[],
            FileOp::Create,
            &other,
            None,
            FileIdentity::path(&other.to_string_lossy()),
            false,
        ));

        let convicted = Convicted::new(launcher, []);
        let steps = plan(&rec, &convicted, &cache);
        assert_eq!(steps.len(), 4, "{steps:#?}");
        let results = execute(&steps, &mut cache, launcher, &|| t0 + 100);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");

        assert_eq!(
            std::fs::read_to_string(&ids[0].0).unwrap(),
            "original a.docx"
        );
        assert_eq!(
            std::fs::read_to_string(&ids[1].0).unwrap(),
            "original b.docx"
        );
        assert!(!locked(&ids[0].0).exists() && !locked(&ids[1].0).exists());
        assert_eq!(
            std::fs::read_to_string(pc).unwrap(),
            "edited c",
            "unrelated edit untouched"
        );
        assert_eq!(
            std::fs::read(pd).unwrap(),
            b"newer legitimate edit",
            "newer edit kept"
        );
        assert_eq!(
            std::fs::read_to_string(beside(&pd.to_string_lossy())).unwrap(),
            "original d.docx",
            "pre-attack version offered next to it"
        );
        assert!(!note.exists(), "the note moved into the store");
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"unrelated",
            "PID reuse is not convicted"
        );
        // Every moved file is in the store (reversible): two encrypted files and the note.
        let quarantined = cache
            .store()
            .list()
            .unwrap()
            .into_iter()
            .filter(|e| {
                e.metadata
                    .as_ref()
                    .is_some_and(|m| m.verdict.as_deref() == Some("ransomware rollback"))
            })
            .count();
        assert_eq!(quarantined, 3);
    }

    /// A rename whose old name the sensor did not report (`from` missing): the file goes back
    /// under the name its backup copy was taken under, not under the attacker's name.
    #[test]
    fn rename_without_old_name_restores_under_the_backup_name() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();
        let (mut cache, _) = BackupCache::open(&state, BackupConfig::default()).unwrap();
        let original = work.join("report.docx");
        std::fs::write(&original, b"original report").unwrap();
        let id = FileIdentity::Id {
            volume: 1,
            index: 7,
        };
        cache.capture(&original, id, None, || 1000).unwrap();
        let locked = work.join("report.docx.locked");
        std::fs::write(&original, b"\x8f ciphertext").unwrap();
        std::fs::rename(&original, &locked).unwrap();
        let p = Proc { pid: 5, start: 6 };
        let t0 = 1000 + CAPTURE_MARGIN + 10;
        let rec = vec![act(t0, p, &[], FileOp::Rename, &locked, None, id, true)];
        let steps = plan(&rec, &Convicted::new(p, []), &cache);
        assert!(
            matches!(&steps[..], [Step::Restore { to, current: Some(cur), .. }]
                if Path::new(to) == original && Path::new(cur) == locked),
            "{steps:#?}"
        );
        let results = execute(&steps, &mut cache, p, &|| t0 + 100);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");
        assert_eq!(std::fs::read(&original).unwrap(), b"original report");
        assert!(!locked.exists());
    }

    #[test]
    fn missing_backup_is_reported_not_hidden() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let (cache, _) = BackupCache::open(&state, BackupConfig::default()).unwrap();
        let p = Proc { pid: 1, start: 1 };
        let rec = vec![act(
            10,
            p,
            &[],
            FileOp::Modify,
            Path::new("/x/y.txt"),
            None,
            FileIdentity::path("/x/y.txt"),
            true,
        )];
        let steps = plan(&rec, &Convicted::new(p, []), &cache);
        assert!(matches!(&steps[..], [Step::Skip { reason, .. }] if reason.contains("no backup")));
        // Compared as paths (component by component): the new name is joined with the
        // platform's separator, the directory is kept.
        assert_eq!(
            Path::new(&beside("/a/b/report.docx")),
            Path::new("/a/b/report.openav-restored.docx")
        );
        assert_eq!(
            Path::new(&beside("/a/README")),
            Path::new("/a/README.openav-restored")
        );
        let dir = Path::new("a").join("b");
        assert_eq!(
            PathBuf::from(beside(&dir.join("report.docx").to_string_lossy())),
            dir.join("report.openav-restored.docx")
        );
    }
}
