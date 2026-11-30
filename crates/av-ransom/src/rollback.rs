// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Rollback grouped by process tree, with the last-writer rule (Phase 8 WP D, P-VK-10, D-147,
//! D-220).
//!
//! The **convicted set** is the convicted process, every process whose journaled ancestors
//! contain it (its descendants, also those that already exited) and, for a family conviction,
//! the family members. One incident is often split over several convictions (the family head,
//! then a worker on its own): the sets of the **other convictions** known to the caller are
//! attackers as well — their changes are never "someone else's newer work". For each file the
//! set touched (by identity), the journal gives the order of all activities on it:
//!
//! * **created by an attacker** (a new file: ransom note, encrypted copy) → the current file is
//!   moved into the store (reversible), unless someone else changed it afterwards;
//! * **existing file changed by the set** → the newest backup version whose copy ended before
//!   the first attacker's write ([`crate::backup::BackupCache::pre_write_version`]) is restored
//!   to the **original path** (the old name of the first rename, else the name the backup copy
//!   was taken under, else the path at the first change — never a name derived from the
//!   attacker's):
//!   - if the attackers are the **last writers**, their current file is moved into the store
//!     and the original content is written to the original path (create-new; if that path is
//!     taken by other content, next to it as `<name>.openav-restored.<ext>`);
//!   - if **someone else changed the content after them**, nothing is moved or overwritten:
//!     the newer file is kept where it is and the pre-attack version is written to the
//!     original path when that is free, else next to it, and the conflict is reported (V-10:
//!     rollback can never destroy newer legitimate changes);
//! * no pre-attack version → reported as not restorable (never silently skipped).
//!
//! **A later change needs evidence.** A sensor event names a process and a file, not a change
//! of content: a write is attributed to `System` when the cache manager flushes the attacker's
//! data, to an unknown key when it is logged after the writer's exit record, and to the wrong
//! file when a file object's address is reused. The journal therefore records, with every
//! activity, the content sample the guard took through its own handle
//! ([`crate::sample::ContentState`]). An activity of a process outside the convicted sets
//! after the attackers' last change counts as newer work only when its sample **differs** from
//! the sample at the attackers' last change (or no such sample exists to compare with); an
//! activity without a sample of its own (the file was not there under that name) proves
//! nothing. A file whose restore target already holds the pre-attack content is not written
//! again, so a repeated or overlapping rollback leaves no duplicates.
//!
//! Every step is journaled; every file the rollback moves away is kept in the store, so the
//! rollback itself can be undone.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::backup::BackupCache;
use crate::detect::{FileIdentity, FileOp};
use crate::journal::{Proc, Record};
use crate::sample::ContentState;

/// Suffix inserted before the extension of a file restored next to another one.
pub const RESTORED_SUFFIX: &str = ".openav-restored";

/// The processes whose changes are rolled back (one conviction: a subject and its tree).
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
        /// File identity (the journal key).
        file: FileIdentity,
        /// Backup version.
        version: String,
        /// Where the original content goes.
        to: String,
        /// The attacker's current file to move into the store first (if it still exists).
        current: Option<String>,
        /// Later events of processes outside the convicted sets that left the sampled content
        /// as the attackers left it (or named a file that was not there): not newer work.
        /// Reported with the step, never dropped silently.
        unchanged_events: usize,
    },
    /// Someone else changed the file after the attack: the newer file is kept, nothing is
    /// overwritten.
    RestoreBeside {
        /// File identity.
        file: FileIdentity,
        /// Backup version.
        version: String,
        /// Path of the current (newer) file, kept.
        current: String,
        /// The original path: the pre-attack content goes there when it is free, else next to
        /// it (`<name>.openav-restored.<ext>`).
        to: String,
    },
    /// Move a file created by the convicted set into the store.
    RemoveCreated {
        /// File identity.
        file: FileIdentity,
        /// Path of the created file.
        path: String,
    },
    /// Nothing can be done for this file.
    Skip {
        /// File identity.
        file: FileIdentity,
        /// Path concerned.
        path: String,
        /// Why.
        reason: String,
    },
}

impl Step {
    /// The file the step concerns.
    #[must_use]
    pub fn file(&self) -> FileIdentity {
        match self {
            Self::Restore { file, .. }
            | Self::RestoreBeside { file, .. }
            | Self::RemoveCreated { file, .. }
            | Self::Skip { file, .. } => *file,
        }
    }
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
    /// By the convicted set that is rolled back.
    own: bool,
    /// By any convicted set (the one rolled back or another conviction).
    attacker: bool,
    op: FileOp,
    path: String,
    from: Option<String>,
    pre_existing: bool,
    state: Option<ContentState>,
}

impl Seen {
    /// Whether the activity says where the file is: an attacker's event, an event that names
    /// its path itself (create, rename, delete), or a write whose file the guard found under
    /// that name. A write without a sample named a file that was not there (a stale name).
    fn positional(&self) -> bool {
        self.attacker || self.state.is_some() || self.op != FileOp::Modify
    }
}

/// Entropy difference below which two samples are the same content (the value is recomputed
/// from the same bytes; the margin only absorbs the JSON round trip of a journal read back).
const SAME_ENTROPY: f64 = 1e-9;

/// Whether two samples describe the same content.
fn same_content(a: &ContentState, b: &ContentState) -> bool {
    a.size == b.size
        && a.magic == b.magic
        && (f64::from(a.entropy) - f64::from(b.entropy)).abs() < SAME_ENTROPY
}

/// The rollback action that leaves a file handled for good: the original content back at its
/// path, the attacker's version moved away. Restores beside a newer file and removals of
/// created files are planned again (harmless: a removed file is gone, and a restore target that
/// already holds the pre-attack content is not written again), so a different incident on the
/// same file is never hidden.
const DONE_ACTIONS: &[&str] = &["restored"];

/// When each file was last handled by a completed rollback step, from the journal's rollback
/// records.
#[must_use]
pub fn rolled_back(records: &[Record]) -> BTreeMap<FileIdentity, u64> {
    let mut done = BTreeMap::new();
    for r in records {
        if let Record::Rollback {
            time,
            action,
            file: Some(file),
            ..
        } = r
            && DONE_ACTIONS.contains(&action.as_str())
        {
            let t = done.entry(*file).or_insert(0u64);
            *t = (*t).max(*time);
        }
    }
    done
}

/// Plans the rollback of `convicted` from the journal `records` and the versions in `cache`.
///
/// `attackers` are the other convicted sets known to the caller (every conviction of the run):
/// their activities are part of the incident, never a newer legitimate change, and the
/// pre-attack version and original path are taken from the first attacker's change.
///
/// A file that a rollback already handled after the set's last change to it is left alone
/// (`done`, merged with the rollback records in `records`): members of one incident convicted
/// one after another — a family, a child convicted on its own — never restore the same file
/// twice. A later attack on a restored file has newer activities and is rolled back again.
#[must_use]
pub fn plan(
    records: &[Record],
    convicted: &Convicted,
    attackers: &[Convicted],
    cache: &BackupCache,
    done: &BTreeMap<FileIdentity, u64>,
) -> Vec<Step> {
    let mut done = done.clone();
    for (file, t) in rolled_back(records) {
        let e = done.entry(file).or_insert(0);
        *e = (*e).max(t);
    }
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
            state,
            ..
        } = r
        {
            let own = convicted.contains(process, ancestors);
            by_file.entry(*file).or_default().push(Seen {
                time: *time,
                own,
                attacker: own || attackers.iter().any(|a| a.contains(process, ancestors)),
                op: *op,
                path: path.clone(),
                from: from.clone(),
                pre_existing: *pre_existing,
                state: *state,
            });
        }
    }
    let mut steps = Vec::new();
    for (file, mut seen) in by_file {
        seen.sort_by_key(|s| s.time);
        let Some(last_own) = seen.iter().filter(|s| s.own).map(|s| s.time).max() else {
            continue;
        };
        // Both times are FILETIME on the system clock (ETW timestamps; the polling sensor and
        // the rollback stamp with the same clock). A rollback runs after the sensor delivered
        // events past the stop, so a handling time is strictly later than every change it
        // covered.
        if done.get(&file).is_some_and(|handled| *handled > last_own) {
            continue;
        }
        // The incident on this file: every attacker's change, from the first to the last.
        let Some(first) = seen.iter().find(|s| s.attacker).cloned() else {
            continue;
        };
        let Some(last_attack) = seen.iter().rposition(|s| s.attacker) else {
            continue;
        };
        let later = seen
            .get(last_attack.saturating_add(1)..)
            .unwrap_or_default();
        // What the attackers left, as far as the guard sampled it.
        let left = seen
            .iter()
            .take(last_attack.saturating_add(1))
            .rev()
            .filter(|s| s.attacker)
            .find_map(|s| s.state);
        // Newer work of someone else: a sampled content that is not what the attackers left.
        let newer = later.iter().any(|s| match (&left, &s.state) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(l), Some(n)) => !same_content(l, n),
        });
        // Where the file is now.
        let last = later
            .iter()
            .rev()
            .find(|s| s.positional())
            .or_else(|| seen.get(last_attack));
        let current = last
            .filter(|l| l.op != FileOp::Delete)
            .map(|l| l.path.clone());
        let created_by_attacker = first.op == FileOp::Create && !first.pre_existing;
        if created_by_attacker {
            match (current, newer) {
                (Some(path), false) => steps.push(Step::RemoveCreated { file, path }),
                (Some(path), true) => steps.push(Step::Skip {
                    file,
                    path,
                    reason: "created by the convicted process but changed by another process \
                             afterwards; kept"
                        .to_owned(),
                }),
                (None, _) => {}
            }
            continue;
        }
        let version = cache.pre_write_version(&file, first.time);
        // The original path: the old name of the attackers' first rename; for a rename whose
        // old name the sensor did not report, the name the backup copy was taken under; else
        // the path at the first change.
        let original = match (first.op, first.from.as_deref(), version) {
            (FileOp::Rename, Some(from), _) if !from.is_empty() => from.to_owned(),
            (FileOp::Rename, _, Some(v)) => v.path.clone(),
            _ => first.path.clone(),
        };
        let Some(version) = version else {
            steps.push(Step::Skip {
                file,
                path: original,
                reason: "no backup version taken before the convicted process changed it"
                    .to_owned(),
            });
            continue;
        };
        match (newer, current) {
            (true, Some(current)) => steps.push(Step::RestoreBeside {
                file,
                version: version.id.clone(),
                current,
                to: original,
            }),
            (newer, current) => steps.push(Step::Restore {
                file,
                version: version.id.clone(),
                to: original,
                current,
                unchanged_events: if newer { 0 } else { later.len() },
            }),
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

/// Where a version goes.
enum Place {
    /// A free path: write the version there.
    Free(PathBuf),
    /// This path already holds the version's content: nothing to write.
    Held(PathBuf),
}

impl Place {
    fn path(&self) -> &Path {
        match self {
            Self::Free(p) | Self::Held(p) => p,
        }
    }
}

/// SHA-256 (lower-case hex) of the regular file at `path`, read through a handle that follows
/// no link; `None` when it cannot be read or is not `size` bytes long.
fn sha256_of(path: &Path, size: u64) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let f = av_fs::open_file_no_follow(path, false).ok()?;
    if f.file().metadata().ok()?.len() != size {
        return None;
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut file = f.file();
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > size {
            return None;
        }
        h.update(buf.get(..n)?);
    }
    Some(av_quarantine::format::hex_encode(&h.finalize()))
}

/// Where version `id` of `file` goes for the original path `to`: `to` itself, else
/// `beside(to)`, else numbered variants — the first of them that is free or already holds the
/// version's content (an earlier rollback step put it there).
fn place(cache: &BackupCache, file: &FileIdentity, id: &str, to: &str) -> Place {
    let wanted = cache
        .versions(file)
        .iter()
        .find(|v| v.id == id)
        .map(|v| (v.size, v.sha256.clone()));
    let first = PathBuf::from(to);
    let candidates = std::iter::once(first.clone())
        .chain(std::iter::once(PathBuf::from(beside(to))))
        .chain((2..1000u32).map(|n| PathBuf::from(beside(&format!("{to}-{n}")))));
    for cand in candidates {
        if std::fs::symlink_metadata(&cand).is_err() {
            return Place::Free(cand);
        }
        if let Some((size, sha)) = &wanted
            && sha256_of(&cand, *size).is_some_and(|h| h.eq_ignore_ascii_case(sha))
        {
            return Place::Held(cand);
        }
    }
    Place::Free(first)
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
                file,
                version,
                to,
                current,
                unchanged_events,
            } => {
                let mut notes = Vec::new();
                if *unchanged_events > 0 {
                    notes.push(format!(
                        "{unchanged_events} later event(s) of other processes left the content \
                         as the convicted process left it: not newer work"
                    ));
                }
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
                // `restored` only when the attacker's version was moved away too; the
                // journal's "handled" rule reads exactly this action.
                let action = if moved_ok {
                    "restored"
                } else {
                    "restored-incomplete"
                };
                match place(cache, file, version, to) {
                    Place::Held(p) => {
                        notes.push(format!(
                            "{} already holds the content of {version}",
                            p.display()
                        ));
                        (moved_ok, notes.join("; "), action, to.clone())
                    }
                    Place::Free(target) => {
                        if target != Path::new(to) {
                            notes.push(format!("{to} exists; restored next to it"));
                        }
                        match cache.restore_to(version, &target) {
                            Ok(p) => {
                                notes.push(format!("restored {} from {version}", p.display()));
                                (moved_ok, notes.join("; "), action, to.clone())
                            }
                            Err(e) => {
                                notes.push(format!("restore of {version} failed: {e}"));
                                (false, notes.join("; "), "failed", to.clone())
                            }
                        }
                    }
                }
            }
            Step::RestoreBeside {
                file,
                version,
                current,
                to,
            } => {
                let kept = format!(
                    "{current} was changed by another process after the attack and is kept"
                );
                let placed = place(cache, file, version, to);
                let done = match &placed {
                    Place::Held(_) => Ok(()),
                    Place::Free(target) => cache.restore_to(version, target).map(|_| ()),
                };
                match done {
                    Ok(()) => (
                        true,
                        format!(
                            "{kept}; pre-attack version {} {}",
                            match placed {
                                Place::Held(_) => "already at",
                                Place::Free(_) => "written to",
                            },
                            placed.path().display()
                        ),
                        "restored-beside",
                        to.clone(),
                    ),
                    Err(e) => (
                        false,
                        format!("{kept}; restore of {version} failed: {e}"),
                        "failed",
                        to.clone(),
                    ),
                }
            }
            Step::RemoveCreated { path, .. } => {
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
            Step::Skip { path, reason, .. } => (false, reason.clone(), "skipped", path.clone()),
        };
        let _ = cache.journal().append(&Record::Rollback {
            time: now(),
            subject,
            action: action.to_owned(),
            path,
            detail: detail.clone(),
            file: Some(step.file()),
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

    /// One journal record as the guard writes it: with the content sample of the file found
    /// under `path` at that moment (none for a delete or when no file is there — a write the
    /// sensor delivers after the file was renamed away).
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
            state: (op != FileOp::Delete)
                .then(|| std::fs::read(path).ok())
                .flatten()
                .map(|data| crate::sample::sample_bytes(&data)),
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A work directory, an open cache and the first usable event time.
    fn scene() -> (tempfile::TempDir, PathBuf, BackupCache, u64) {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let work = base.join("test");
        std::fs::create_dir(&work).unwrap();
        let (cache, _) = BackupCache::open(&state, BackupConfig::default()).unwrap();
        (t, work, cache, 1000 + CAPTURE_MARGIN + 10)
    }

    /// A pre-attack file with its baseline copy.
    fn victim(
        cache: &mut BackupCache,
        work: &Path,
        name: &str,
        index: u128,
    ) -> (PathBuf, FileIdentity) {
        let p = work.join(name);
        std::fs::write(&p, format!("original {name}")).unwrap();
        let id = FileIdentity::Id { volume: 1, index };
        cache.capture(&p, id, None, || 1000).unwrap();
        (p, id)
    }

    fn locked(p: &Path) -> PathBuf {
        PathBuf::from(format!("{}.avsimlocked", p.display()))
    }

    /// The children variant of the Windows acceptance run. Two workers of one launcher encrypt
    /// disjoint files; the sensor delivers each write after the file was renamed away (no
    /// sample), reports one rename without its old name, and afterwards attributes a write on
    /// the renamed file to a process outside the family (`System` flushing the attacker's
    /// data, a recycled file object, or the worker's own pid after its exit record: key with
    /// start time 0). The content the guard samples at that event is still the attacker's, so
    /// it is not newer work: every file goes back to its original path and name, nothing with
    /// the attacker's extension or a `.openav-restored` name is left, and the members'
    /// own rollbacks afterwards find nothing to do.
    #[test]
    fn an_unchanged_write_by_another_process_is_not_newer_work() {
        let (_t, work, mut cache, t0) = scene();
        let head = Proc {
            pid: 4992,
            start: 1,
        };
        let worker0 = Proc { pid: 528, start: 2 };
        let worker1 = Proc {
            pid: 7888,
            start: 3,
        };
        let system = Proc { pid: 4, start: 9 };
        let exited = Proc {
            pid: 7888,
            start: 0,
        };
        let mut rec = Vec::new();
        let mut files = Vec::new();
        for (i, (worker, other)) in [(worker0, system), (worker1, system), (worker1, exited)]
            .into_iter()
            .enumerate()
        {
            let n = u64::try_from(i).unwrap() * 100;
            let (p, id) = victim(
                &mut cache,
                &work,
                &format!("avsim-doc-00{i}.docx"),
                i as u128,
            );
            std::fs::write(&p, format!("ciphertext {i} of the worker")).unwrap();
            std::fs::rename(&p, locked(&p)).unwrap();
            // The write arrives after the rename: no file under the old name, no sample.
            rec.push(act(
                t0 + n,
                worker,
                &[head],
                FileOp::Modify,
                &p,
                None,
                id,
                true,
            ));
            // The first worker's rename is complete; the others lost their old name.
            let from = (i == 0).then_some(p.as_path());
            rec.push(act(
                t0 + n + 1,
                worker,
                &[head],
                FileOp::Rename,
                &locked(&p),
                from,
                id,
                true,
            ));
            if i > 0 {
                rec.push(act(
                    t0 + n + 50,
                    other,
                    &[],
                    FileOp::Modify,
                    &locked(&p),
                    None,
                    id,
                    true,
                ));
            }
            files.push((p, id));
        }
        assert!(
            matches!(rec.last(), Some(Record::Activity { state: Some(_), process, .. }) if *process == exited),
            "the foreign write carries the guard's sample"
        );

        let family = Convicted::new(head, [worker0, worker1]);
        let steps = plan(&rec, &family, &[], &cache, &BTreeMap::new());
        assert_eq!(steps.len(), 3, "{steps:#?}");
        for (step, (p, _)) in steps.iter().zip(&files) {
            assert!(
                matches!(step, Step::Restore { to, current: Some(cur), .. }
                    if Path::new(to) == p && Path::new(cur) == locked(p)),
                "{step:#?}"
            );
        }
        let results = execute(&steps, &mut cache, head, &|| t0 + 1000);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");
        for (i, (p, _)) in files.iter().enumerate() {
            assert_eq!(
                std::fs::read_to_string(p).unwrap(),
                format!("original avsim-doc-00{i}.docx")
            );
        }
        assert_eq!(
            names(&work),
            [
                "avsim-doc-000.docx",
                "avsim-doc-001.docx",
                "avsim-doc-002.docx"
            ]
        );

        // Each worker convicted on its own afterwards (as on the runner): nothing left to do.
        let mut all = rec.clone();
        all.extend(cache.journal().read().unwrap().records);
        for worker in [worker0, worker1] {
            let again = plan(
                &all,
                &Convicted::new(worker, []),
                std::slice::from_ref(&family),
                &cache,
                &BTreeMap::new(),
            );
            assert!(again.is_empty(), "{again:#?}");
        }
    }

    /// The last-writer rule still holds for real work: an editor that changes the content of
    /// a file after the attack keeps its version, whether the attacker renamed the file or
    /// not. The pre-attack version then goes to the original path when that is free (never to
    /// a name built from the attacker's extension), else next to it; a write without any
    /// attacker sample to compare with also counts as newer. Planning and running the same
    /// rollback again changes nothing (no numbered duplicates).
    #[test]
    fn newer_content_is_kept_and_the_original_gets_its_own_name() {
        let (_t, work, mut cache, t0) = scene();
        let attacker = Proc { pid: 70, start: 1 };
        let editor = Proc { pid: 80, start: 2 };
        let mut rec = Vec::new();
        // Renamed by the attacker (old name not reported), then edited under the new name.
        let (renamed, id_r) = victim(&mut cache, &work, "report.docx", 1);
        std::fs::write(&renamed, b"\x8f ciphertext").unwrap();
        std::fs::rename(&renamed, locked(&renamed)).unwrap();
        rec.push(act(
            t0,
            attacker,
            &[],
            FileOp::Rename,
            &locked(&renamed),
            None,
            id_r,
            true,
        ));
        std::fs::write(locked(&renamed), b"the editor's newer work").unwrap();
        rec.push(act(
            t0 + 5,
            editor,
            &[],
            FileOp::Modify,
            &locked(&renamed),
            None,
            id_r,
            true,
        ));
        // Encrypted in place, then edited in place.
        let (in_place, id_p) = victim(&mut cache, &work, "notes.txt", 2);
        std::fs::write(&in_place, b"\x8f ciphertext").unwrap();
        rec.push(act(
            t0 + 10,
            attacker,
            &[],
            FileOp::Modify,
            &in_place,
            None,
            id_p,
            true,
        ));
        std::fs::write(&in_place, b"newer notes").unwrap();
        rec.push(act(
            t0 + 15,
            editor,
            &[],
            FileOp::Modify,
            &in_place,
            None,
            id_p,
            true,
        ));
        // The attacker's write was never sampled (file locked at that moment): the editor's
        // sampled write cannot be shown to be unchanged, so it counts as newer.
        let (unsampled, id_u) = victim(&mut cache, &work, "plan.csv", 3);
        let mut blind = act(
            t0 + 20,
            attacker,
            &[],
            FileOp::Modify,
            &unsampled,
            None,
            id_u,
            true,
        );
        if let Record::Activity { state, .. } = &mut blind {
            *state = None;
        }
        rec.push(blind);
        std::fs::write(&unsampled, b"edited plan").unwrap();
        rec.push(act(
            t0 + 25,
            editor,
            &[],
            FileOp::Modify,
            &unsampled,
            None,
            id_u,
            true,
        ));

        let convicted = Convicted::new(attacker, []);
        let expected = [
            "notes.openav-restored.txt",
            "notes.txt",
            "plan.csv",
            "plan.openav-restored.csv",
            "report.docx",
            "report.docx.avsimlocked",
        ];
        for round in 0..2 {
            let steps = plan(&rec, &convicted, &[], &cache, &BTreeMap::new());
            assert_eq!(steps.len(), 3, "{steps:#?}");
            assert!(
                steps
                    .iter()
                    .all(|s| matches!(s, Step::RestoreBeside { to, .. }
                    if !to.contains(RESTORED_SUFFIX) && !to.contains("avsimlocked"))),
                "{steps:#?}"
            );
            assert!(
                steps
                    .iter()
                    .any(|s| matches!(s, Step::RestoreBeside { to, current, .. }
                    if Path::new(to) == renamed && Path::new(current) == locked(&renamed))),
                "{steps:#?}"
            );
            let results = execute(&steps, &mut cache, attacker, &|| t0 + 100 + round);
            assert!(results.iter().all(|r| r.ok), "{results:#?}");
            assert_eq!(names(&work), expected, "round {round}");
        }
        assert_eq!(std::fs::read(&renamed).unwrap(), b"original report.docx");
        assert_eq!(
            std::fs::read(locked(&renamed)).unwrap(),
            b"the editor's newer work"
        );
        assert_eq!(std::fs::read(&in_place).unwrap(), b"newer notes");
        assert_eq!(
            std::fs::read(work.join("notes.openav-restored.txt")).unwrap(),
            b"original notes.txt"
        );
        assert_eq!(std::fs::read(&unsampled).unwrap(), b"edited plan");
        assert_eq!(
            std::fs::read(work.join("plan.openav-restored.csv")).unwrap(),
            b"original plan.csv"
        );
    }

    /// One incident split over two convictions that are not each other's descendants (two
    /// workers of a launcher that is not convicted): worker A encrypts a file, worker B
    /// encrypts it again and renames it (old name not reported), or B renames first and A
    /// writes under the attacker's name. Whichever worker is rolled back, the other one is an
    /// attacker too: the file goes back to its original path once, the other worker's rollback
    /// finds it handled. A rollback that does not know the other conviction yet keeps B's
    /// version, restores the original name, and B's own rollback then only moves B's file
    /// away (the original content is already there: no duplicate).
    #[test]
    fn an_incident_split_over_two_convictions_restores_the_original_name() {
        let (_t, work, mut cache, t0) = scene();
        let a = Proc { pid: 61, start: 1 };
        let b = Proc { pid: 62, start: 2 };
        let set_a = Convicted::new(a, []);
        let set_b = Convicted::new(b, []);
        let mut rec = Vec::new();
        // A writes, then B writes other content and renames.
        let (first, id1) = victim(&mut cache, &work, "one.docx", 1);
        std::fs::write(&first, b"\x8f A's ciphertext").unwrap();
        rec.push(act(t0, a, &[], FileOp::Modify, &first, None, id1, true));
        std::fs::write(&first, b"\x8f\x90 B's longer ciphertext").unwrap();
        std::fs::rename(&first, locked(&first)).unwrap();
        rec.push(act(
            t0 + 5,
            b,
            &[],
            FileOp::Rename,
            &locked(&first),
            None,
            id1,
            true,
        ));
        // B renames first (old name not reported), then A writes under the attacker's name.
        let (second, id2) = victim(&mut cache, &work, "two.docx", 2);
        std::fs::rename(&second, locked(&second)).unwrap();
        rec.push(act(
            t0 + 10,
            b,
            &[],
            FileOp::Rename,
            &locked(&second),
            None,
            id2,
            true,
        ));
        std::fs::write(locked(&second), b"\x8f A's ciphertext").unwrap();
        rec.push(act(
            t0 + 15,
            a,
            &[],
            FileOp::Modify,
            &locked(&second),
            None,
            id2,
            true,
        ));
        // A writes; B (not known as convicted when A is rolled back) writes other content.
        let (third, id3) = victim(&mut cache, &work, "three.docx", 3);
        std::fs::write(&third, b"\x8f A's ciphertext").unwrap();
        rec.push(act(
            t0 + 20,
            a,
            &[],
            FileOp::Modify,
            &third,
            None,
            id3,
            true,
        ));
        std::fs::write(&third, b"\x8f\x90 B's longer ciphertext").unwrap();
        std::fs::rename(&third, locked(&third)).unwrap();
        rec.push(act(
            t0 + 25,
            b,
            &[],
            FileOp::Rename,
            &locked(&third),
            Some(&third),
            id3,
            true,
        ));

        // A's rollback without knowing B: only the third file is looked at here.
        let only_third: Vec<Record> = rec
            .iter()
            .filter(|r| matches!(r, Record::Activity { file, .. } if *file == id3))
            .cloned()
            .collect();
        let steps = plan(&only_third, &set_a, &[], &cache, &BTreeMap::new());
        assert!(
            matches!(&steps[..], [Step::RestoreBeside { to, current, .. }]
                if Path::new(to) == third && Path::new(current) == locked(&third)),
            "{steps:#?}"
        );
        let results = execute(&steps, &mut cache, a, &|| t0 + 100);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");
        assert_eq!(std::fs::read(&third).unwrap(), b"original three.docx");
        assert!(
            locked(&third).exists(),
            "B's version is kept until B is rolled back"
        );

        // A's rollback knowing B's conviction: both other files go back to their names.
        let journal = |cache: &mut BackupCache| {
            let mut all = rec.clone();
            all.extend(cache.journal().read().unwrap().records);
            all
        };
        let all = journal(&mut cache);
        let steps = plan(
            &all,
            &set_a,
            std::slice::from_ref(&set_b),
            &cache,
            &BTreeMap::new(),
        );
        for (p, id) in [(&first, id1), (&second, id2), (&third, id3)] {
            assert!(
                steps.iter().any(
                    |s| matches!(s, Step::Restore { file, to, current: Some(cur), .. }
                    if *file == id && Path::new(to) == p && Path::new(cur) == locked(p))
                ),
                "{}: {steps:#?}",
                p.display()
            );
        }
        assert_eq!(steps.len(), 3, "{steps:#?}");
        let results = execute(&steps, &mut cache, a, &|| t0 + 200);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");
        assert!(
            results.iter().any(|r| r.detail.contains("already holds")),
            "the third file's content was already at its path: {results:#?}"
        );
        assert_eq!(names(&work), ["one.docx", "three.docx", "two.docx"]);
        for p in [&first, &second, &third] {
            assert!(std::fs::read_to_string(p).unwrap().starts_with("original"));
        }
        // B's rollback: every file was handled after B's last change.
        let all = journal(&mut cache);
        let again = plan(
            &all,
            &set_b,
            std::slice::from_ref(&set_a),
            &cache,
            &BTreeMap::new(),
        );
        assert!(again.is_empty(), "{again:#?}");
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
        let steps = plan(&rec, &convicted, &[], &cache, &BTreeMap::new());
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
        let steps = plan(&rec, &Convicted::new(p, []), &[], &cache, &BTreeMap::new());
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

    /// One incident, several convictions: the family (launcher + two children) is rolled back,
    /// then one child is convicted on its own (or the offline rollback runs again). The second
    /// plan finds every file already handled after the children's last change and does
    /// nothing: no file is restored twice and no `.openav-restored` duplicate appears. A later
    /// attack on a restored file is rolled back again.
    #[test]
    fn overlapping_convictions_restore_each_file_once() {
        let t = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(t.path()).unwrap();
        let state = private_dir(&base, "state");
        let work = base.join("work");
        std::fs::create_dir(&work).unwrap();
        let (mut cache, _) = BackupCache::open(&state, BackupConfig::default()).unwrap();
        let launcher = Proc { pid: 300, start: 1 };
        let child_a = Proc { pid: 301, start: 2 };
        let child_b = Proc { pid: 302, start: 3 };
        let t0 = 1000 + CAPTURE_MARGIN + 10;
        let locked = |p: &Path| PathBuf::from(format!("{}.locked", p.display()));
        let mut rec = Vec::new();
        let mut files = Vec::new();
        for (i, child) in [(0u128, child_a), (1u128, child_b), (2u128, child_a)] {
            let p = work.join(format!("doc{i}.docx"));
            std::fs::write(&p, format!("original {i}")).unwrap();
            let id = FileIdentity::Id {
                volume: 1,
                index: i,
            };
            cache.capture(&p, id, None, || 1000).unwrap();
            std::fs::write(&p, b"\x8f ciphertext").unwrap();
            std::fs::rename(&p, locked(&p)).unwrap();
            let tm = t0 + u64::try_from(i).unwrap() * 10;
            rec.push(act(
                tm,
                child,
                &[launcher],
                FileOp::Modify,
                &p,
                None,
                id,
                true,
            ));
            rec.push(act(
                tm + 1,
                child,
                &[launcher],
                FileOp::Rename,
                &locked(&p),
                Some(&p),
                id,
                true,
            ));
            files.push((p, id));
        }
        // Both children also touched doc2 (the same file).
        let (p2, id2) = files[2].clone();
        rec.push(act(
            t0 + 25,
            child_b,
            &[launcher],
            FileOp::Modify,
            &locked(&p2),
            None,
            id2,
            true,
        ));

        let family = Convicted::new(launcher, [child_a, child_b]);
        let steps = plan(&rec, &family, &[], &cache, &BTreeMap::new());
        assert_eq!(steps.len(), 3, "{steps:#?}");
        let results = execute(&steps, &mut cache, launcher, &|| t0 + 100);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");

        // The child convicted on its own afterwards: the journal's rollback records say every
        // one of its files was handled after its last change.
        let records = {
            let mut all = rec.clone();
            all.extend(cache.journal().read().unwrap().records);
            all
        };
        let again = plan(
            &records,
            &Convicted::new(child_b, []),
            &[],
            &cache,
            &BTreeMap::new(),
        );
        assert!(again.is_empty(), "{again:#?}");
        // The same from the guard's in-memory map instead of the journal.
        let done: BTreeMap<FileIdentity, u64> =
            files.iter().map(|(_, id)| (*id, t0 + 100)).collect();
        assert!(plan(&rec, &Convicted::new(child_a, []), &[], &cache, &done).is_empty());
        for (p, _) in &files {
            assert!(std::fs::read_to_string(p).unwrap().starts_with("original"));
        }
        let duplicates: Vec<_> = std::fs::read_dir(&work)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(RESTORED_SUFFIX))
            .collect();
        assert!(duplicates.is_empty(), "{duplicates:?}");

        // A new attack on doc0 after the rollback is rolled back again.
        let (p0, id0) = files[0].clone();
        let mut later = records;
        later.push(act(
            t0 + 500,
            child_a,
            &[launcher],
            FileOp::Modify,
            &p0,
            None,
            id0,
            true,
        ));
        let steps = plan(
            &later,
            &Convicted::new(child_a, []),
            &[],
            &cache,
            &BTreeMap::new(),
        );
        assert!(
            steps.iter().any(|s| s.file() == id0),
            "a newer attack is not hidden by the earlier rollback: {steps:#?}"
        );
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
        let steps = plan(&rec, &Convicted::new(p, []), &[], &cache, &BTreeMap::new());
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
