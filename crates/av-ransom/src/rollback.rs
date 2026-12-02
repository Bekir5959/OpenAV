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
//!     taken by other content, next to it as `<name>.openav-restored.<ext>` — journaled as
//!     `restored-beside`, never as `restored`: the file is not handled for good, D-226);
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
//! nothing. A rollback does not write a second copy while an existing target still holds the
//! version's content, so a repeated or overlapping rollback leaves no duplicates.
//!
//! **The plan names paths; the execution checks files (D-226).** Between the plan and the
//! execution (and between two overlapping rollbacks) a path can come to hold another file. A
//! step therefore moves a file into the store only after it has opened it without following
//! links and found the file the journal recorded: the same file identity; for a file known
//! only by its path, the content sample the attackers left, or — when the guard never sampled
//! it — no change after the attackers' last recorded one. The store then takes exactly the
//! content that was checked (its SHA-256). Anything else is left where it is and reported.
//! Files created by the attackers are removed before originals are restored, so a decoy at an
//! original path does not push the original to a side name.
//!
//! Every step is journaled (a step whose record cannot be written is reported as failed);
//! every file the rollback moves away is kept in the store, so the rollback itself can be
//! undone.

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

/// What the journal recorded about the file a step moves away; checked against the file found
/// at execute time when the file is known only by its path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Expected {
    /// The content sample at the attackers' last sampled change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<ContentState>,
    /// Time of the last recorded activity that says where the file is (FILETIME ticks).
    pub changed: u64,
}

/// One planned step.
#[derive(Debug, Clone, PartialEq, Serialize)]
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
        /// What `current` must still be when it is moved away.
        expected: Expected,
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
        /// What the file must still be when it is moved away.
        expected: Expected,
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
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StepResult {
    /// The step.
    pub step: Step,
    /// Whether it completed (and was journaled).
    pub ok: bool,
    /// The journaled action: `restored`, `restored-beside`, `restored-incomplete`,
    /// `quarantined-created`, `created-gone`, `skipped`, `failed`.
    pub outcome: String,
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

/// The rollback actions that leave a file handled for good: the original content back at its
/// **original path** with the attacker's version moved away (`restored`), or a file the
/// attackers created moved into the store or found gone. A restore next to an occupied or
/// newer file (`restored-beside`) is planned again (harmless: a target that already holds the
/// pre-attack content is not written again), so the file is never reported as handled while
/// its original path holds something else. A later change by a convicted process is newer
/// than the handling time and is always planned again.
pub const DONE_ACTIONS: &[&str] = &["restored", "quarantined-created", "created-gone"];

/// Whether a completed step with this journaled action leaves its file handled for good.
#[must_use]
pub fn handled(result: &StepResult) -> bool {
    result.ok && DONE_ACTIONS.contains(&result.outcome.as_str())
}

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
        let expected = Expected {
            state: left,
            changed: last.map_or(0, |l| l.time),
        };
        let created_by_attacker = first.op == FileOp::Create && !first.pre_existing;
        if created_by_attacker {
            match (current, newer) {
                (Some(path), false) => steps.push(Step::RemoveCreated {
                    file,
                    path,
                    expected,
                }),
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
                expected,
            }),
        }
    }
    // Files the attackers created go first: a decoy at an original path must be gone before
    // the original is restored there (stable: the order by file is kept within each group).
    steps.sort_by_key(|s| !matches!(s, Step::RemoveCreated { .. }));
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

/// Margin for comparing a file's own timestamps with journal times (FILETIME ticks, 2 s:
/// file systems round timestamps, and an event is stamped when the operation is logged).
const TIMESTAMP_MARGIN: u64 = 20_000_000;

/// A `SystemTime` as FILETIME ticks.
fn filetime_of(t: std::time::SystemTime) -> u64 {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    d.as_secs()
        .saturating_add(EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(d.subsec_nanos() / 100))
}

/// The identity of the file now at `path` (opened without following links).
#[must_use]
pub fn identity_at(path: &Path) -> Option<FileIdentity> {
    let f = av_fs::open_file_no_follow(path, false).ok()?;
    let id = f.id();
    Some(FileIdentity::id(av_core::FileRef {
        volume: id.volume,
        index: id.index,
    }))
}

/// Checks that the file now at `path` is still the file the journal recorded as `file`
/// (module documentation) and returns the SHA-256 of the content that was checked, for the
/// store to take exactly that content.
///
/// # Errors
/// Why the file is not (or cannot be shown to be) the recorded one; it must be left alone.
fn verify_recorded(
    path: &Path,
    file: &FileIdentity,
    expected: &Expected,
) -> Result<[u8; 32], String> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom};
    let f = av_fs::open_file_no_follow(path, false).map_err(|e| format!("cannot open it: {e}"))?;
    let meta = f
        .file()
        .metadata()
        .map_err(|e| format!("cannot read its attributes: {e}"))?;
    let mut reader = f.file();
    match file {
        FileIdentity::Id { volume, index } => {
            let id = f.id();
            if id.volume != *volume || id.index != *index {
                return Err("another file now has this name (the file identity differs)".to_owned());
            }
        }
        FileIdentity::Path { .. } => match &expected.state {
            Some(left) => {
                let now = crate::sample::sample_reader(&mut reader, meta.len())
                    .map_err(|e| format!("cannot sample it: {e}"))?;
                if !same_content(left, &now) {
                    return Err(
                        "its content is not what the convicted process left (the file is known \
                         only by its path)"
                            .to_owned(),
                    );
                }
            }
            None => {
                // Never sampled: the only evidence left is time. A file created or changed
                // after the last recorded activity is not shown to be the recorded one.
                let limit = expected.changed.saturating_add(TIMESTAMP_MARGIN);
                let newest = [meta.modified().ok(), meta.created().ok()]
                    .into_iter()
                    .flatten()
                    .map(filetime_of)
                    .max();
                match newest {
                    Some(t) if t <= limit => {}
                    Some(_) => {
                        return Err(
                            "it was created or changed after the last recorded activity (the \
                             file is known only by its path and was never sampled)"
                                .to_owned(),
                        );
                    }
                    None => return Err("its timestamps cannot be read".to_owned()),
                }
            }
        },
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("cannot read it: {e}"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("cannot read it: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > av_quarantine::DEFAULT_MAX_FILE_SIZE {
            return Err("larger than the store accepts".to_owned());
        }
        h.update(buf.get(..n).unwrap_or_default());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    Ok(out)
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
                expected,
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
                    let moved = verify_recorded(Path::new(cur), file, expected)
                        .map_err(|why| format!("{cur} left where it is: {why}"))
                        .and_then(|sha| {
                            cache
                                .quarantine_exact(
                                    Path::new(cur),
                                    "rollback: attacker's version",
                                    sha,
                                )
                                .map_err(|e| format!("could not move {cur} away: {e}"))
                        });
                    match moved {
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
                            notes.push(e);
                        }
                    }
                }
                // `restored` only when the attacker's version was moved away and the original
                // content is at the original path; the "handled" rule reads exactly this
                // action. Content written next to an occupied path is `restored-beside`.
                let action = |at: &Path| {
                    if !moved_ok {
                        "restored-incomplete"
                    } else if at == Path::new(to) {
                        "restored"
                    } else {
                        "restored-beside"
                    }
                };
                match place(cache, file, version, to) {
                    Place::Held(p) => {
                        notes.push(format!(
                            "{} already holds the content of {version}",
                            p.display()
                        ));
                        (moved_ok, notes.join("; "), action(&p), to.clone())
                    }
                    Place::Free(target) => {
                        if target != Path::new(to) {
                            notes.push(format!("{to} exists; restored next to it"));
                        }
                        match cache.restore_to(version, &target) {
                            Ok(p) => {
                                notes.push(format!("restored {} from {version}", p.display()));
                                (moved_ok, notes.join("; "), action(&target), to.clone())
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
            Step::RemoveCreated {
                file,
                path,
                expected,
            } => {
                match std::fs::symlink_metadata(path) {
                    // Only "no such file" means gone, and a name the operating system
                    // refuses as a file name (over-long, malformed), which no file can have.
                    // Any other error (access denied, an I/O error) says nothing about the
                    // file: it may still be there.
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidFilename
                        ) =>
                    {
                        (
                            true,
                            "already gone".to_owned(),
                            "created-gone",
                            path.clone(),
                        )
                    }
                    Err(e) => (
                        false,
                        format!("cannot tell whether it is still there: {e}"),
                        "failed",
                        path.clone(),
                    ),
                    Ok(_) => match verify_recorded(Path::new(path), file, expected) {
                        // Not the file the attackers created: kept, and said so.
                        Err(why) => (
                            false,
                            format!("left where it is: {why}"),
                            "skipped",
                            path.clone(),
                        ),
                        Ok(sha) => match cache.quarantine_exact(
                            Path::new(path),
                            "rollback: file created by the attacker",
                            sha,
                        ) {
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
                        },
                    },
                }
            }
            Step::Skip { path, reason, .. } => (false, reason.clone(), "skipped", path.clone()),
        };
        // A step that is not in the journal is not complete: a later run would not know it.
        let journaled = cache.journal().append(&Record::Rollback {
            time: now(),
            subject,
            action: action.to_owned(),
            path,
            detail: detail.clone(),
            file: Some(step.file()),
        });
        let (ok, detail) = match journaled {
            Ok(()) => (ok, detail),
            Err(e) => (false, format!("{detail}; NOT journaled: {e}")),
        };
        results.push(StepResult {
            step: step.clone(),
            ok,
            outcome: action.to_owned(),
            detail,
        });
    }
    // Every rollback record is flushed when it is appended, so normally nothing is pending
    // here. If the final flush fails, every record that is not on stable storage yet (and at
    // least the last one) may be lost: none of those steps counts as done.
    let pending = usize::try_from(cache.journal().unsynced()).unwrap_or(usize::MAX);
    if let Err(e) = cache.journal().flush() {
        let from = results.len().saturating_sub(pending.max(1));
        for r in results.iter_mut().skip(from) {
            r.ok = false;
            r.detail = format!("{}; journal not flushed: {e}", r.detail);
        }
    }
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

    /// A pre-attack file with its baseline copy, under its real file identity (the rollback
    /// checks it when it moves a file away; `_index` only numbers the call sites).
    fn victim(
        cache: &mut BackupCache,
        work: &Path,
        name: &str,
        _index: u128,
    ) -> (PathBuf, FileIdentity) {
        let p = work.join(name);
        std::fs::write(&p, format!("original {name}")).unwrap();
        let id = identity_at(&p).unwrap();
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
        // (Steps come in the order of the file identities, which are real ones here: each
        // file is looked up by its identity.)
        for (p, id) in &files {
            let step = steps.iter().find(|s| s.file() == *id).unwrap();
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
        for n in &names {
            let p = work.join(n);
            std::fs::write(&p, format!("original {n}")).unwrap();
            let id = identity_at(&p).unwrap();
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
        let id = identity_at(&original).unwrap();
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
            let id = identity_at(&p).unwrap();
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

    /// D-226 (order and journal action). The attacker renames a victim away and plants a
    /// decoy under the original name: the decoy (a created file) is removed first, so the
    /// original goes back to its own path and is journaled `restored`. When the original path
    /// is occupied by a file the rollback must keep, the content goes next to it — to the
    /// first free numbered name — and is journaled `restored-beside`: not handled, so the
    /// next rollback plans the file again and, once the path is free, restores it there.
    #[test]
    fn an_occupied_original_path_is_restored_beside_and_not_marked_handled() {
        let (_t, work, mut cache, t0) = scene();
        let attacker = Proc { pid: 50, start: 1 };
        let user = Proc { pid: 60, start: 2 };

        // (Both victims exist from the start, so that no file identity of this test is a
        // reused one.)
        let (doc, id) = victim(&mut cache, &work, "doc.txt", 1);
        let (plan_file, id2) = victim(&mut cache, &work, "plan.txt", 2);

        // 1. A decoy created by the attacker at the original path.
        std::fs::write(&doc, b"\x8f ciphertext").unwrap();
        std::fs::rename(&doc, locked(&doc)).unwrap();
        let mut rec = vec![act(
            t0,
            attacker,
            &[],
            FileOp::Rename,
            &locked(&doc),
            Some(&doc),
            id,
            true,
        )];
        std::fs::write(&doc, b"decoy").unwrap();
        let decoy = identity_at(&doc).unwrap();
        rec.push(act(
            t0 + 1,
            attacker,
            &[],
            FileOp::Create,
            &doc,
            None,
            decoy,
            false,
        ));
        let convicted = Convicted::new(attacker, []);
        let steps = plan(&rec, &convicted, &[], &cache, &BTreeMap::new());
        assert!(
            matches!(
                &steps[..],
                [Step::RemoveCreated { .. }, Step::Restore { .. }]
            ),
            "created files are removed before originals are restored: {steps:#?}"
        );
        let results = execute(&steps, &mut cache, attacker, &|| t0 + 100);
        assert!(results.iter().all(|r| r.ok), "{results:#?}");
        assert_eq!(
            results
                .iter()
                .map(|r| r.outcome.as_str())
                .collect::<Vec<_>>(),
            ["quarantined-created", "restored"]
        );
        assert!(results.iter().all(handled));
        assert_eq!(names(&work), ["doc.txt", "plan.txt"]);
        assert_eq!(std::fs::read(&doc).unwrap(), b"original doc.txt");

        // 2. The original path (and the first side name) occupied by files of someone else.
        std::fs::write(&plan_file, b"\x8f ciphertext").unwrap();
        std::fs::rename(&plan_file, locked(&plan_file)).unwrap();
        let mut rec2 = vec![act(
            t0 + 200,
            attacker,
            &[],
            FileOp::Rename,
            &locked(&plan_file),
            Some(&plan_file),
            id2,
            true,
        )];
        std::fs::write(&plan_file, b"the user's new plan").unwrap();
        let other = identity_at(&plan_file).unwrap();
        rec2.push(act(
            t0 + 201,
            user,
            &[],
            FileOp::Create,
            &plan_file,
            None,
            other,
            false,
        ));
        let side = work.join("plan.openav-restored.txt");
        std::fs::write(&side, b"something else").unwrap();
        let steps = plan(&rec2, &convicted, &[], &cache, &BTreeMap::new());
        assert!(matches!(&steps[..], [Step::Restore { .. }]), "{steps:#?}");
        let results = execute(&steps, &mut cache, attacker, &|| t0 + 300);
        assert!(results[0].ok, "{results:#?}");
        assert_eq!(
            results[0].outcome, "restored-beside",
            "content next to an occupied path is not `restored`"
        );
        assert!(!handled(&results[0]));
        let numbered = work.join("plan.openav-restored.txt-2");
        assert_eq!(
            std::fs::read(&numbered).unwrap(),
            b"original plan.txt",
            "{:?}",
            names(&work)
        );
        assert_eq!(std::fs::read(&plan_file).unwrap(), b"the user's new plan");
        assert_eq!(std::fs::read(&side).unwrap(), b"something else");
        assert!(
            !locked(&plan_file).exists(),
            "the attacker's version is in the store"
        );

        // The journal agrees: the first file is handled, the second is not, and a later
        // rollback finds the content already beside the path (no further copy).
        let (mut cache, parsed) = BackupCache::open(
            cache.store_root().parent().unwrap(),
            BackupConfig::default(),
        )
        .unwrap();
        let done = rolled_back(&parsed.records);
        assert!(done.contains_key(&id) && done.contains_key(&decoy));
        assert!(!done.contains_key(&id2), "restored-beside is not handled");
        let steps = plan(&rec2, &convicted, &[], &cache, &BTreeMap::new());
        assert_eq!(steps.len(), 1, "planned again: {steps:#?}");
        let before = names(&work);
        let results = execute(&steps, &mut cache, attacker, &|| t0 + 400);
        assert_eq!(results[0].outcome, "restored-beside");
        assert!(results[0].detail.contains("already holds"), "{results:#?}");
        assert_eq!(names(&work), before, "no second copy");
    }

    /// D-226 (identity at execute time). A path named by the plan holds another file when the
    /// step runs — replaced between plan and execute, or by the time an overlapping rollback
    /// plans the same step again: the file is left where it is and the step says so. Covers
    /// a file known by its identity, a file known only by its path with a sample, and one
    /// that was never sampled (only time is left as evidence).
    #[test]
    fn a_path_that_holds_another_file_at_execute_time_is_left_alone() {
        let (_t, work, mut cache, t0) = scene();
        let attacker = Proc { pid: 50, start: 1 };
        let convicted = Convicted::new(attacker, []);
        // Replaces `path` by a different file (the new one exists before the old one goes, so
        // the two can never share an inode number).
        let replace = |path: &Path, content: &[u8]| {
            let tmp = path.with_extension("incoming");
            std::fs::write(&tmp, content).unwrap();
            std::fs::rename(&tmp, path).unwrap();
        };

        // A note created by the attacker, known by its file identity.
        let note = work.join("READ_ME.txt");
        std::fs::write(&note, b"pay").unwrap();
        let note_id = identity_at(&note).unwrap();
        // A victim the attacker encrypted in place.
        let (doc, doc_id) = victim(&mut cache, &work, "doc.txt", 1);
        std::fs::write(&doc, b"\x8f ciphertext").unwrap();
        // A created file known only by its path, sampled.
        let sampled = work.join("sampled.bin");
        std::fs::write(&sampled, b"attacker bytes").unwrap();
        let sampled_id = FileIdentity::path(&sampled.to_string_lossy());
        // A created file known only by its path, never sampled (locked at the time).
        let unsampled = work.join("unsampled.bin");
        std::fs::write(&unsampled, b"attacker bytes 2").unwrap();
        let unsampled_id = FileIdentity::path(&unsampled.to_string_lossy());
        let mut rec = vec![
            act(
                t0,
                attacker,
                &[],
                FileOp::Create,
                &note,
                None,
                note_id,
                false,
            ),
            act(
                t0 + 1,
                attacker,
                &[],
                FileOp::Modify,
                &doc,
                None,
                doc_id,
                true,
            ),
            act(
                t0 + 2,
                attacker,
                &[],
                FileOp::Create,
                &sampled,
                None,
                sampled_id,
                false,
            ),
            act(
                t0 + 3,
                attacker,
                &[],
                FileOp::Create,
                &unsampled,
                None,
                unsampled_id,
                false,
            ),
        ];
        if let Some(Record::Activity { state, .. }) = rec.last_mut() {
            *state = None;
        }
        let steps = plan(&rec, &convicted, &[], &cache, &BTreeMap::new());
        assert_eq!(steps.len(), 4, "{steps:#?}");

        // Between plan and execute every path gets another file.
        replace(&note, b"shopping list");
        replace(&doc, b"a new document under the old name");
        replace(&sampled, b"a different, legitimate file");
        // (`unsampled` keeps its file: its timestamps are far newer than the recorded
        // activity at `t0 + 3`, which is all the plan knows about it.)
        let results = execute(&steps, &mut cache, attacker, &|| t0 + 100);
        for r in &results {
            match &r.step {
                Step::RemoveCreated { .. } => {
                    assert!(!r.ok && r.outcome == "skipped", "{r:#?}");
                    assert!(r.detail.contains("left where it is"), "{r:#?}");
                }
                Step::Restore { .. } => {
                    assert!(!r.ok, "{r:#?}");
                    assert_eq!(r.outcome, "restored-incomplete");
                    assert!(r.detail.contains("left where it is"), "{r:#?}");
                }
                other => panic!("{other:?}"),
            }
            assert!(!handled(r));
        }
        assert_eq!(std::fs::read(&note).unwrap(), b"shopping list");
        assert_eq!(
            std::fs::read(&doc).unwrap(),
            b"a new document under the old name"
        );
        assert_eq!(
            std::fs::read(&sampled).unwrap(),
            b"a different, legitimate file"
        );
        assert_eq!(std::fs::read(&unsampled).unwrap(), b"attacker bytes 2");
        // The pre-attack content was still recovered, next to the file that took the name.
        assert_eq!(
            std::fs::read(work.join("doc.openav-restored.txt")).unwrap(),
            b"original doc.txt"
        );

        // The unsampled file is removed when the journal's time covers its timestamps.
        if let Some(Record::Activity { time, .. }) = rec.last_mut() {
            *time = filetime_of(std::time::SystemTime::now());
        }
        let steps: Vec<Step> = plan(&rec, &convicted, &[], &cache, &BTreeMap::new())
            .into_iter()
            .filter(|s| s.file() == unsampled_id)
            .collect();
        assert_eq!(steps.len(), 1);
        let results = execute(&steps, &mut cache, attacker, &|| u64::MAX);
        assert!(
            results[0].ok && results[0].outcome == "quarantined-created",
            "{results:#?}"
        );
        assert!(!unsampled.exists());
    }

    /// A step whose journal record cannot be written is reported as failed, never as done
    /// (here: a record longer than a journal line).
    #[test]
    fn a_step_that_cannot_be_journaled_is_not_reported_as_done() {
        let (_t, _work, mut cache, t0) = scene();
        let attacker = Proc { pid: 50, start: 1 };
        let long = format!("/x/{}", "p".repeat(crate::journal::MAX_LINE));
        let steps = vec![Step::RemoveCreated {
            file: FileIdentity::path(&long),
            path: long,
            expected: Expected::default(),
        }];
        // The file is not there: the step itself succeeds ("already gone") ...
        let results = execute(&steps, &mut cache, attacker, &|| t0);
        assert_eq!(results[0].outcome, "created-gone");
        // ... but it is not in the journal, so it does not count.
        assert!(!results[0].ok, "{results:#?}");
        assert!(results[0].detail.contains("NOT journaled"), "{results:#?}");
        assert!(!handled(&results[0]));
    }

    /// A created file whose path cannot be examined is not "already gone": only "no such
    /// file" is. Here the lookup fails because a parent is a regular file (`ENOTDIR`; Windows
    /// reports that case as "path not found", so the test is Unix-only).
    #[cfg(unix)]
    #[test]
    fn a_created_file_that_cannot_be_examined_is_not_reported_gone() {
        let (_t, work, mut cache, t0) = scene();
        let attacker = Proc { pid: 50, start: 1 };
        let blocker = work.join("plain-file");
        std::fs::write(&blocker, b"x").unwrap();
        let path = blocker.join("note.locked").to_string_lossy().into_owned();
        let err = std::fs::symlink_metadata(&path).unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::NotFound, "{err}");
        let steps = vec![
            Step::RemoveCreated {
                file: FileIdentity::path(&path),
                path,
                expected: Expected::default(),
            },
            Step::RemoveCreated {
                file: FileIdentity::path("/x/gone"),
                path: work.join("gone.locked").to_string_lossy().into_owned(),
                expected: Expected::default(),
            },
        ];
        let results = execute(&steps, &mut cache, attacker, &|| t0);
        assert_eq!(results[0].outcome, "failed", "{results:#?}");
        assert!(!results[0].ok);
        assert!(results[0].detail.contains("cannot tell"), "{results:#?}");
        assert!(!handled(&results[0]));
        // A path that really is not there still counts as gone.
        assert_eq!(results[1].outcome, "created-gone", "{results:#?}");
        assert!(results[1].ok && handled(&results[1]));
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
