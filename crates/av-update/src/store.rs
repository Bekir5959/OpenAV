// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Installed definition sets: verify everything, then switch atomically (D-166).
//!
//! Layout under the store root (inside the service's private data directory):
//!
//! ```text
//! state.json            MAC'd UpdateState (active / previous set, counter, keyset)
//! sets/<counter>/       manifest.bin + the artefacts it names, nothing else
//! staging/<counter>-<random>/   an update being downloaded and validated
//! ```
//!
//! [`DefinitionStore::apply`]: manifest verified ([`crate::verify_manifest`]) → every artefact
//! copied into a fresh staging directory with its exact length and SHA-256 checked → the
//! caller's [`Validator`] loads the staged set as the engine would → the staging directory is
//! renamed to `sets/<counter>` → the new state (active = new, previous = old active, counter,
//! rotated keyset) replaces the old one with one atomic rename. A failure before the last step
//! leaves the old state, so the old set stays active and untouched; the staging directory is
//! removed. Only the active and the previous set are kept.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use av_tlog::LogKey;
use sha2::{Digest, Sha256};

use crate::keyset::Keyset;
use crate::manifest::{Manifest, SignedManifest};
use crate::source::{MANIFEST_FILE, UpdateSource};
use crate::state::{ActiveRecord, StateError, UpdateState};
use crate::verify::{Policy, UpdateError, verify_manifest};

const STATE_FILE: &str = "state.json";
const SETS_DIR: &str = "sets";
const STAGING_DIR: &str = "staging";

/// Validates a staged set before it becomes active (the service builds an engine from it:
/// compiles the rules, opens the databases, loads the models).
pub trait Validator {
    /// `Ok` when the set in `dir` (described by `manifest`) can be used.
    ///
    /// # Errors
    /// Why it cannot be used.
    fn validate(&self, dir: &Path, manifest: &Manifest) -> Result<(), String>;
}

/// The active definition set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSet {
    /// Its release counter.
    pub counter: u64,
    /// Its directory.
    pub dir: PathBuf,
    /// Its manifest.
    pub manifest: Manifest,
}

/// The result of an apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The new set is active.
    Applied {
        /// Its counter.
        counter: u64,
        /// The keyset version rotated to, if the manifest rotated keys.
        rotated_to: Option<u64>,
        /// The set that was active before (kept as last-known-good).
        previous: Option<u64>,
    },
}

/// Errors of the store.
#[derive(Debug)]
pub enum StoreError {
    /// The manifest was refused.
    Update(UpdateError),
    /// The state file is unusable (tampering or corruption).
    State(StateError),
    /// The source failed.
    Source(String),
    /// An artefact does not match the manifest.
    Artefact {
        /// Its name.
        name: String,
        /// What is wrong.
        reason: String,
    },
    /// The staged set failed validation (bad content).
    Validation(String),
    /// A local I/O error (`what` names the operation).
    Io {
        /// The operation.
        what: &'static str,
        /// The error.
        error: io::Error,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Update(e) => write!(f, "update refused: {e}"),
            Self::State(e) => write!(f, "{e}"),
            Self::Source(e) => write!(f, "update source: {e}"),
            Self::Artefact { name, reason } => write!(f, "artefact {name}: {reason}"),
            Self::Validation(e) => write!(f, "the new definitions do not load: {e}"),
            Self::Io { what, error } => write!(f, "{what}: {error}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl StoreError {
    /// Whether this refusal indicates an attack or tampering rather than an ordinary condition.
    #[must_use]
    pub fn is_alarm(&self) -> bool {
        match self {
            Self::Update(e) => e.is_alarm(),
            Self::State(_) | Self::Artefact { .. } => true,
            Self::Source(_) | Self::Validation(_) | Self::Io { .. } => false,
        }
    }
}

fn io_err(what: &'static str) -> impl FnOnce(io::Error) -> StoreError {
    move |error| StoreError::Io { what, error }
}

/// A difference between the installed definitions and what was verified (self-protection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetFinding {
    /// The state file is missing, unreadable or does not verify, or differs from what the
    /// running store wrote.
    State(String),
    /// The active set's manifest file changed.
    ManifestChanged,
    /// An artefact changed (length or digest).
    ArtefactChanged(String),
    /// An artefact is missing or unreadable.
    ArtefactMissing(String),
    /// A file that the manifest does not name is in the set directory.
    Unexpected(String),
    /// The active set's directory is missing.
    SetMissing(u64),
}

impl fmt::Display for SetFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(e) => write!(f, "update state: {e}"),
            Self::ManifestChanged => f.write_str("the active set's manifest changed"),
            Self::ArtefactChanged(n) => write!(f, "artefact {n} changed"),
            Self::ArtefactMissing(n) => write!(f, "artefact {n} missing or unreadable"),
            Self::Unexpected(n) => write!(f, "unexpected file {n} in the active set"),
            Self::SetMissing(c) => write!(f, "active set {c} missing"),
        }
    }
}

/// The installed definition sets and the update state.
#[derive(Debug)]
pub struct DefinitionStore {
    root: PathBuf,
    key: LogKey,
    root_keyset: Keyset,
    channel: String,
    state: UpdateState,
    /// The state file existed (or was written by this store).
    persisted: bool,
}

/// Hashes up to `limit + 1` bytes of `r`, writing them to `out` when given.
fn copy_hash(
    r: &mut dyn Read,
    mut out: Option<&mut dyn Write>,
    limit: u64,
) -> io::Result<(u64, [u8; 32])> {
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        h.update(chunk);
        if let Some(o) = out.as_deref_mut() {
            o.write_all(chunk)?;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > limit {
            break;
        }
    }
    Ok((total, h.finalize().into()))
}

fn random_suffix() -> io::Result<String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(crate::hex(&b))
}

impl DefinitionStore {
    /// Opens the store at `root` (created when missing). A state file that does not verify is
    /// reported as a finding and the store refuses to apply updates until it is resolved
    /// ([`DefinitionStore::apply`] returns the state error); the definitions compiled into the
    /// program are used meanwhile. Leftover staging directories and unreferenced sets are
    /// removed.
    ///
    /// # Errors
    /// The root cannot be created or is reached through a link.
    pub fn open(
        root: &Path,
        key: LogKey,
        root_keyset: Keyset,
        channel: &str,
    ) -> Result<(Self, Vec<SetFinding>), StoreError> {
        for dir in [
            root.to_path_buf(),
            root.join(SETS_DIR),
            root.join(STAGING_DIR),
        ] {
            match std::fs::create_dir(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_err("create the definition store")(e)),
            }
            av_fs::open_dir_no_follow(&dir).map_err(|e| StoreError::Io {
                what: "open the definition store",
                error: io::Error::other(e.to_string()),
            })?;
        }
        let mut findings = Vec::new();
        let (state, persisted) = match UpdateState::load(&root.join(STATE_FILE), &key) {
            Ok(Some(s)) => (s, true),
            Ok(None) => {
                if Self::set_dirs(root).next().is_some() {
                    findings.push(SetFinding::State(
                        "state file missing although definition sets are installed".into(),
                    ));
                }
                (UpdateState::new(channel), false)
            }
            Err(e) => {
                findings.push(SetFinding::State(e.to_string()));
                // Keep the rejected file for investigation; refuse updates until resolved.
                (UpdateState::new(channel), true)
            }
        };
        let store = Self {
            root: root.to_path_buf(),
            key,
            root_keyset,
            channel: channel.to_string(),
            state,
            persisted,
        };
        if findings.is_empty() {
            store.clean();
            findings.extend(store.verify_active());
        }
        Ok((store, findings))
    }

    fn set_dirs(root: &Path) -> impl Iterator<Item = (u64, PathBuf)> {
        std::fs::read_dir(root.join(SETS_DIR))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let n: u64 = e.file_name().to_str()?.parse().ok()?;
                Some((n, e.path()))
            })
    }

    /// Removes staging leftovers and sets that are neither active nor previous.
    fn clean(&self) {
        if let Ok(rd) = std::fs::read_dir(self.root.join(STAGING_DIR)) {
            for e in rd.flatten() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let keep: BTreeSet<u64> = [&self.state.active, &self.state.previous]
            .into_iter()
            .flatten()
            .map(|a| a.counter)
            .collect();
        for (n, path) in Self::set_dirs(&self.root) {
            if !keep.contains(&n) {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }

    /// The current state.
    #[must_use]
    pub fn state(&self) -> &UpdateState {
        &self.state
    }

    /// The keyset the next manifest is verified with.
    ///
    /// # Errors
    /// The stored keyset is invalid.
    pub fn trusted_keyset(&self) -> Result<Keyset, StoreError> {
        self.state
            .trusted_keyset(&self.root_keyset)
            .map_err(|e| StoreError::State(StateError::Keyset(e)))
    }

    fn set_dir(&self, counter: u64) -> PathBuf {
        self.root.join(SETS_DIR).join(counter.to_string())
    }

    fn read_manifest(&self, record: &ActiveRecord) -> Result<Manifest, SetFinding> {
        let path = self.set_dir(record.counter).join(MANIFEST_FILE);
        let bytes = std::fs::read(&path).map_err(|_| SetFinding::SetMissing(record.counter))?;
        if crate::hex(&Sha256::digest(&bytes)) != record.manifest_sha256 {
            return Err(SetFinding::ManifestChanged);
        }
        SignedManifest::parse(&bytes)
            .map(|s| s.manifest)
            .map_err(|_| SetFinding::ManifestChanged)
    }

    /// The active set (`None`: use the definitions compiled into the program).
    ///
    /// # Errors
    /// The active set's manifest is missing or changed.
    pub fn active(&self) -> Result<Option<ActiveSet>, SetFinding> {
        let Some(record) = &self.state.active else {
            return Ok(None);
        };
        let manifest = self.read_manifest(record)?;
        Ok(Some(ActiveSet {
            counter: record.counter,
            dir: self.set_dir(record.counter),
            manifest,
        }))
    }

    /// Re-reads the active set and compares every file with the manifest whose SHA-256 the
    /// MAC'd state holds: changed, missing and unexpected files.
    #[must_use]
    pub fn verify_active(&self) -> Vec<SetFinding> {
        let Some(record) = &self.state.active else {
            return Vec::new();
        };
        let manifest = match self.read_manifest(record) {
            Ok(m) => m,
            Err(f) => return vec![f],
        };
        let dir = self.set_dir(record.counter);
        let mut findings = Vec::new();
        for a in &manifest.artefacts {
            let ok = av_fs::open_file_no_follow(&dir.join(&a.name), false)
                .ok()
                .and_then(|f| {
                    let mut file = f.file();
                    copy_hash(&mut file, None, a.length).ok()
                });
            match ok {
                None => findings.push(SetFinding::ArtefactMissing(a.name.clone())),
                Some((len, digest)) if len != a.length || digest != a.sha256 => {
                    findings.push(SetFinding::ArtefactChanged(a.name.clone()));
                }
                Some(_) => {}
            }
        }
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name != MANIFEST_FILE && manifest.artefact(&name).is_none() {
                    findings.push(SetFinding::Unexpected(name));
                }
            }
        }
        findings
    }

    /// Re-reads the state file and compares it with the state this store holds (rollback or
    /// edit of the file while running).
    ///
    /// # Errors
    /// What differs.
    pub fn check_state(&self) -> Result<(), SetFinding> {
        let path = self.root.join(STATE_FILE);
        match UpdateState::load(&path, &self.key) {
            Ok(Some(s)) if s == self.state_with_file_mac()? => Ok(()),
            Ok(Some(s)) => Err(SetFinding::State(format!(
                "state file differs from the running state (counter {} on disk, {} in memory)",
                s.counter, self.state.counter
            ))),
            Ok(None) if !self.persisted => Ok(()),
            Ok(None) => Err(SetFinding::State("state file deleted".into())),
            Err(e) => Err(SetFinding::State(e.to_string())),
        }
    }

    fn state_with_file_mac(&self) -> Result<UpdateState, SetFinding> {
        let bytes = self
            .state
            .encode(&self.key)
            .map_err(|e| SetFinding::State(e.to_string()))?;
        UpdateState::parse(&bytes, &self.key).map_err(|e| SetFinding::State(e.to_string()))
    }

    /// Whether the active set's manifest has expired (freeze attack or no updates).
    #[must_use]
    pub fn stale(&self, now: i64) -> bool {
        self.state
            .active
            .as_ref()
            .is_some_and(|a| now >= a.expires_at)
    }

    /// Verifies and installs the update from `source` (module documentation).
    ///
    /// # Errors
    /// Any refusal; the old set stays active and intact.
    pub fn apply(
        &mut self,
        source: &dyn UpdateSource,
        validator: &dyn Validator,
        now: i64,
    ) -> Result<ApplyOutcome, StoreError> {
        // A state that failed verification must be resolved first: its counter is the
        // anti-rollback anchor.
        let on_disk = UpdateState::load(&self.root.join(STATE_FILE), &self.key);
        match on_disk {
            Err(e) => return Err(StoreError::State(e)),
            Ok(None) if self.persisted => {
                return Err(StoreError::State(StateError::Io(
                    "state file deleted".into(),
                )));
            }
            Ok(_) => {}
        }
        self.check_state()
            .map_err(|f| StoreError::State(StateError::Io(f.to_string())))?;
        let file = source
            .manifest()
            .map_err(|e| StoreError::Source(e.to_string()))?;
        let trusted = self.trusted_keyset()?;
        let policy = Policy {
            channel: self.channel.clone(),
            now,
        };
        let accepted = verify_manifest(&file, &trusted, Some(&self.state), &policy)
            .map_err(StoreError::Update)?;
        let m = &accepted.signed.manifest;
        let staging = self.root.join(STAGING_DIR).join(format!(
            "{}-{}",
            m.counter,
            random_suffix().map_err(io_err("random"))?
        ));
        std::fs::create_dir(&staging).map_err(io_err("create staging directory"))?;
        let result = self.stage_and_switch(source, validator, &file, &accepted, &staging);
        if staging.exists() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        result
    }

    fn stage_and_switch(
        &mut self,
        source: &dyn UpdateSource,
        validator: &dyn Validator,
        file: &[u8],
        accepted: &crate::verify::Accepted,
        staging: &Path,
    ) -> Result<ApplyOutcome, StoreError> {
        let m = &accepted.signed.manifest;
        for a in &m.artefacts {
            let mut r = source.open(&a.name).map_err(|e| StoreError::Artefact {
                name: a.name.clone(),
                reason: e.to_string(),
            })?;
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(staging.join(&a.name))
                .map_err(io_err("write staged artefact"))?;
            let (len, digest) =
                copy_hash(&mut *r, Some(&mut out), a.length).map_err(|e| StoreError::Artefact {
                    name: a.name.clone(),
                    reason: e.to_string(),
                })?;
            if len != a.length {
                return Err(StoreError::Artefact {
                    name: a.name.clone(),
                    reason: format!("length {len}, manifest says {}", a.length),
                });
            }
            if digest != a.sha256 {
                return Err(StoreError::Artefact {
                    name: a.name.clone(),
                    reason: "SHA-256 differs from the manifest".into(),
                });
            }
            out.sync_all().map_err(io_err("sync staged artefact"))?;
        }
        let mut mf = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(staging.join(MANIFEST_FILE))
            .map_err(io_err("write staged manifest"))?;
        mf.write_all(file)
            .map_err(io_err("write staged manifest"))?;
        mf.sync_all().map_err(io_err("sync staged manifest"))?;
        drop(mf);
        validator
            .validate(staging, m)
            .map_err(StoreError::Validation)?;

        let target = self.set_dir(m.counter);
        if target.exists() {
            // A leftover from an interrupted apply of the same counter (never active: the
            // counter is above the state's).
            std::fs::remove_dir_all(&target).map_err(io_err("remove leftover set"))?;
        }
        std::fs::rename(staging, &target).map_err(io_err("install set"))?;
        let mut next = self.state.clone();
        let previous = next.active.take();
        next.previous.clone_from(&previous);
        next.active = Some(ActiveRecord {
            counter: m.counter,
            manifest_sha256: crate::hex(&accepted.sha256),
            expires_at: m.expires_at,
        });
        next.counter = m.counter;
        next.issued_at = m.issued_at;
        if let Some(ks) = &accepted.new_keyset {
            next.keyset = Some(ks.to_text());
        }
        if let Err(e) = next.store(&self.root.join(STATE_FILE), &self.key) {
            // The old state is still in place: the new set is not active; remove it.
            let _ = std::fs::remove_dir_all(&target);
            return Err(StoreError::State(e));
        }
        self.state = next;
        self.persisted = true;
        self.clean();
        Ok(ApplyOutcome::Applied {
            counter: m.counter,
            rotated_to: accepted.new_keyset.as_ref().map(|k| k.version),
            previous: previous.map(|p| p.counter),
        })
    }

    /// Makes the previous (last-known-good) set active again, e.g. when the active set does not
    /// load. The release counter stays (anti-rollback is about what is *accepted*, not what
    /// runs). Returns the counter now active (`None`: the compiled-in definitions).
    ///
    /// # Errors
    /// The state cannot be written.
    pub fn fall_back(&mut self) -> Result<Option<u64>, StoreError> {
        let mut next = self.state.clone();
        next.active = next.previous.take();
        next.store(&self.root.join(STATE_FILE), &self.key)
            .map_err(StoreError::State)?;
        self.state = next;
        self.persisted = true;
        self.clean();
        Ok(self.state.active.as_ref().map(|a| a.counter))
    }

    /// Accepts the state file currently on disk after an administrator resolved a finding
    /// (re-reads it; a file that still does not verify is refused). Not used automatically.
    ///
    /// # Errors
    /// The state file does not verify.
    pub fn reload_state(&mut self) -> Result<(), StoreError> {
        match UpdateState::load(&self.root.join(STATE_FILE), &self.key) {
            Ok(Some(s)) => {
                self.state = s;
                self.persisted = true;
                Ok(())
            }
            Ok(None) => {
                self.state = UpdateState::new(&self.channel);
                self.persisted = false;
                Ok(())
            }
            Err(e) => Err(StoreError::State(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Artefact, ArtefactKind};
    use crate::release::sign_manifest;
    use crate::source::DirSource;
    use ed25519_dalek::SigningKey;
    use std::cell::Cell;

    struct Accept;
    impl Validator for Accept {
        fn validate(&self, _: &Path, _: &Manifest) -> Result<(), String> {
            Ok(())
        }
    }

    struct Reject(Cell<u32>);
    impl Validator for Reject {
        fn validate(&self, dir: &Path, _: &Manifest) -> Result<(), String> {
            self.0.set(self.0.get().saturating_add(1));
            assert!(dir.join("rules.yar").exists(), "validated after staging");
            Err("rule does not compile".into())
        }
    }

    fn sk() -> SigningKey {
        SigningKey::from_bytes(&[11; 32])
    }

    fn keyset() -> Keyset {
        Keyset::new(0, 1, &[sk().verifying_key().to_bytes()]).unwrap()
    }

    fn key() -> LogKey {
        LogKey::from_bytes([5; 32])
    }

    /// Writes an update directory with `rules.yar` = `content`.
    fn update_dir(dir: &Path, counter: u64, content: &[u8]) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("rules.yar"), content).unwrap();
        let m = Manifest {
            channel: "stable".into(),
            counter,
            issued_at: i64::try_from(counter).unwrap().saturating_add(1_000),
            expires_at: 100_000,
            next_keyset: None,
            artefacts: vec![Artefact {
                kind: ArtefactKind::Yara,
                name: "rules.yar".into(),
                length: content.len() as u64,
                sha256: Sha256::digest(content).into(),
            }],
        };
        std::fs::write(
            dir.join(MANIFEST_FILE),
            sign_manifest(&m, &[&sk()]).unwrap(),
        )
        .unwrap();
    }

    fn open(root: &Path) -> (DefinitionStore, Vec<SetFinding>) {
        DefinitionStore::open(root, key(), keyset(), "stable").unwrap()
    }

    #[test]
    fn apply_switches_atomically_and_keeps_last_known_good() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("defs");
        let (mut store, findings) = open(&root);
        assert!(findings.is_empty());
        assert!(store.active().unwrap().is_none());
        update_dir(&d.path().join("u1"), 1, b"rule one");
        let out = store
            .apply(&DirSource::new(&d.path().join("u1")), &Accept, 2_000)
            .unwrap();
        assert_eq!(
            out,
            ApplyOutcome::Applied {
                counter: 1,
                rotated_to: None,
                previous: None
            }
        );
        let active = store.active().unwrap().unwrap();
        assert_eq!(
            std::fs::read(active.dir.join("rules.yar")).unwrap(),
            b"rule one"
        );
        update_dir(&d.path().join("u2"), 2, b"rule two");
        store
            .apply(&DirSource::new(&d.path().join("u2")), &Accept, 2_000)
            .unwrap();
        assert_eq!(store.state().previous.as_ref().unwrap().counter, 1);
        assert!(store.verify_active().is_empty());
        store.check_state().unwrap();
        // Reopen: same state, no findings.
        drop(store);
        let (mut store, findings) = open(&root);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(store.state().counter, 2);
        // Fallback to the last-known-good set keeps the counter.
        assert_eq!(store.fall_back().unwrap(), Some(1));
        assert_eq!(store.state().counter, 2);
        assert_eq!(store.active().unwrap().unwrap().counter, 1);
        // A replay of release 1 is refused even though set 1 is active again.
        let e = store
            .apply(&DirSource::new(&d.path().join("u1")), &Accept, 2_000)
            .unwrap_err();
        assert!(
            matches!(e, StoreError::Update(UpdateError::Rollback { .. })),
            "{e}"
        );
        assert!(e.is_alarm());
    }

    #[test]
    fn failures_leave_the_old_set_active_and_intact() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("defs");
        let (mut store, _) = open(&root);
        update_dir(&d.path().join("u1"), 1, b"rule one");
        store
            .apply(&DirSource::new(&d.path().join("u1")), &Accept, 2_000)
            .unwrap();
        let before = std::fs::read(root.join(STATE_FILE)).unwrap();

        // Artefact swapped after signing.
        update_dir(&d.path().join("u2"), 2, b"rule two");
        std::fs::write(d.path().join("u2/rules.yar"), b"rule evil").unwrap();
        let e = store
            .apply(&DirSource::new(&d.path().join("u2")), &Accept, 2_000)
            .unwrap_err();
        assert!(matches!(e, StoreError::Artefact { .. }), "{e}");
        // Artefact longer than declared.
        std::fs::write(d.path().join("u2/rules.yar"), b"rule two plus").unwrap();
        assert!(matches!(
            store
                .apply(&DirSource::new(&d.path().join("u2")), &Accept, 2_000)
                .unwrap_err(),
            StoreError::Artefact { .. }
        ));
        // Validation failure (bad content update).
        update_dir(&d.path().join("u3"), 3, b"rule three");
        let v = Reject(Cell::new(0));
        assert!(matches!(
            store
                .apply(&DirSource::new(&d.path().join("u3")), &v, 2_000)
                .unwrap_err(),
            StoreError::Validation(_)
        ));
        assert_eq!(v.0.get(), 1);
        // Expired manifest.
        assert!(matches!(
            store
                .apply(&DirSource::new(&d.path().join("u3")), &Accept, 200_000)
                .unwrap_err(),
            StoreError::Update(UpdateError::Expired { .. })
        ));
        // Nothing changed.
        assert_eq!(std::fs::read(root.join(STATE_FILE)).unwrap(), before);
        assert_eq!(store.active().unwrap().unwrap().counter, 1);
        assert!(store.verify_active().is_empty());
        assert_eq!(
            std::fs::read_dir(root.join(STAGING_DIR)).unwrap().count(),
            0,
            "staging cleaned"
        );
        assert_eq!(std::fs::read_dir(root.join(SETS_DIR)).unwrap().count(), 1);
    }

    #[test]
    fn tampering_with_the_installed_set_and_state_is_found() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("defs");
        let (mut store, _) = open(&root);
        update_dir(&d.path().join("u1"), 1, b"rule one");
        store
            .apply(&DirSource::new(&d.path().join("u1")), &Accept, 2_000)
            .unwrap();
        let set = store.active().unwrap().unwrap().dir;
        std::fs::write(set.join("rules.yar"), b"rule 0ne").unwrap();
        std::fs::write(set.join("extra.yar"), b"x").unwrap();
        let f = store.verify_active();
        assert!(
            f.contains(&SetFinding::ArtefactChanged("rules.yar".into())),
            "{f:?}"
        );
        assert!(
            f.contains(&SetFinding::Unexpected("extra.yar".into())),
            "{f:?}"
        );
        std::fs::remove_file(set.join("rules.yar")).unwrap();
        assert!(
            store
                .verify_active()
                .contains(&SetFinding::ArtefactMissing("rules.yar".into()))
        );
        std::fs::write(set.join(MANIFEST_FILE), b"x").unwrap();
        assert_eq!(store.verify_active(), vec![SetFinding::ManifestChanged]);

        // State rolled back to an older, validly MAC'd copy while running.
        let d2 = tempfile::tempdir().unwrap();
        let root = d2.path().join("defs");
        let (mut store, _) = open(&root);
        update_dir(&d2.path().join("u1"), 1, b"one");
        store
            .apply(&DirSource::new(&d2.path().join("u1")), &Accept, 2_000)
            .unwrap();
        let old = std::fs::read(root.join(STATE_FILE)).unwrap();
        update_dir(&d2.path().join("u2"), 2, b"two");
        store
            .apply(&DirSource::new(&d2.path().join("u2")), &Accept, 2_000)
            .unwrap();
        std::fs::write(root.join(STATE_FILE), &old).unwrap();
        assert!(matches!(store.check_state(), Err(SetFinding::State(_))));
        // ... and the store refuses to apply on top of it.
        update_dir(&d2.path().join("u3"), 3, b"three");
        assert!(matches!(
            store
                .apply(&DirSource::new(&d2.path().join("u3")), &Accept, 2_000)
                .unwrap_err(),
            StoreError::State(_)
        ));
        // Edited state: reported at open, updates refused.
        std::fs::write(
            root.join(STATE_FILE),
            String::from_utf8(old)
                .unwrap()
                .replacen("\"counter\":1", "\"counter\":0", 1),
        )
        .unwrap();
        drop(store);
        let (mut store, findings) = open(&root);
        assert!(
            matches!(findings.as_slice(), [SetFinding::State(_)]),
            "{findings:?}"
        );
        assert!(matches!(
            store
                .apply(&DirSource::new(&d2.path().join("u3")), &Accept, 2_000)
                .unwrap_err(),
            StoreError::State(_)
        ));
        // Deleted state while sets exist.
        std::fs::remove_file(root.join(STATE_FILE)).unwrap();
        drop(store);
        let (_, findings) = open(&root);
        assert!(
            matches!(findings.as_slice(), [SetFinding::State(_)]),
            "{findings:?}"
        );
    }

    #[test]
    fn rotation_is_persisted_and_old_keys_stop_working() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("defs");
        let (mut store, _) = open(&root);
        let new = SigningKey::from_bytes(&[12; 32]);
        let dir = d.path().join("u1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rules.yar"), b"r").unwrap();
        let m = Manifest {
            channel: "stable".into(),
            counter: 1,
            issued_at: 1_000,
            expires_at: 100_000,
            next_keyset: Some((1, 1, vec![new.verifying_key().to_bytes()])),
            artefacts: vec![Artefact {
                kind: ArtefactKind::Yara,
                name: "rules.yar".into(),
                length: 1,
                sha256: Sha256::digest(b"r").into(),
            }],
        };
        std::fs::write(
            dir.join(MANIFEST_FILE),
            sign_manifest(&m, &[&sk(), &new]).unwrap(),
        )
        .unwrap();
        let out = store.apply(&DirSource::new(&dir), &Accept, 2_000).unwrap();
        assert!(matches!(
            out,
            ApplyOutcome::Applied {
                rotated_to: Some(1),
                ..
            }
        ));
        drop(store);
        let (mut store, _) = open(&root);
        assert_eq!(store.trusted_keyset().unwrap().version, 1);
        // The old key alone no longer verifies.
        update_dir(&d.path().join("u2"), 2, b"two");
        assert!(matches!(
            store
                .apply(&DirSource::new(&d.path().join("u2")), &Accept, 2_000)
                .unwrap_err(),
            StoreError::Update(UpdateError::NotEnoughSignatures { .. })
        ));
    }
}
