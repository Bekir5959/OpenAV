// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! What an installation must guarantee about its programs (D-231).
//!
//! The service and the watchdog run as `LocalSystem` from the directory `av-service install`
//! was started in. Two things follow:
//!
//! 1. **Nobody but administrators may be able to change that directory.** If the directory,
//!    one of its parents or a program in it can be written, replaced or re-secured by an
//!    ordinary user, that user gets `SYSTEM` at the next service start. [`offending`] decides
//!    this from the owner and the access-control entries the platform code read; the installer
//!    refuses such a directory.
//! 2. **A program replaced while the service is stopped must be noticed.** The integrity
//!    monitor compares files with what it found when it started, so the installer records the
//!    SHA-256 of every program under the installation key ([`record_digests`]); the service
//!    compares with these records at start ([`recorded_digest`]).
//!
//! A digest record is a fixed-size file `config/<program>.digest`: the 32-byte digest
//! followed by its 32-byte HMAC-SHA256 (label [`DIGEST_LABEL`] and the program name, key =
//! the installation key). Nothing is parsed: any other size is damage.

use std::io::Read;
use std::path::{Path, PathBuf};

use av_tlog::LogKey;

use crate::config::Layout;

/// Trustees that may hold every right on the installation: `SYSTEM`, `BUILTIN\Administrators`
/// and `TrustedInstaller`.
pub const ADMIN_SIDS: &[&str] = &[
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
/// `FILE_WRITE_DATA` / `FILE_ADD_FILE`.
const WRITE_DATA: u32 = 0x0002;
/// `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`.
const APPEND_DATA: u32 = 0x0004;
const DELETE_CHILD: u32 = 0x0040;

/// What an object is to the installation; decides which rights are dangerous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A parent of the program directory: dangerous is whatever lets someone rename or
    /// replace the directory below it (delete it, delete its children, re-secure it).
    Ancestor,
    /// The program directory itself: additionally adding files or directories to it.
    ProgramDir,
    /// A program file: writing, deleting or re-securing it.
    Program,
}

impl Role {
    fn dangerous(self) -> u32 {
        let base = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
        match self {
            Self::Ancestor => base | DELETE_CHILD,
            Self::ProgramDir => base | DELETE_CHILD | WRITE_DATA | APPEND_DATA | GENERIC_WRITE,
            Self::Program => base | WRITE_DATA | APPEND_DATA | GENERIC_WRITE,
        }
    }
}

/// One access-allowed entry as read from an object's DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    /// Trustee SID (string form).
    pub sid: String,
    /// Access mask.
    pub mask: u32,
    /// The entry only applies to children (`INHERIT_ONLY_ACE`), not to the object itself.
    pub inherit_only: bool,
}

/// The security facts of one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Security {
    /// Owner SID (an owner can always rewrite the DACL).
    pub owner: String,
    /// The access-allowed entries; `None` when the object has no DACL (everyone, everything).
    pub allow: Option<Vec<Allow>>,
}

/// Why `security` makes an object in `role` unsafe for an installation, if it does: the owner
/// or a trustee with a dangerous right is neither one of [`ADMIN_SIDS`] nor `installer` (the
/// administrator running the installation). `CREATOR OWNER` entries and inherit-only entries
/// say nothing about the object itself and are ignored.
#[must_use]
pub fn offending(security: &Security, role: Role, installer: &str) -> Option<String> {
    let trusted = |sid: &str| ADMIN_SIDS.contains(&sid) || sid == installer;
    if !trusted(&security.owner) {
        return Some(format!(
            "its owner {} is not an administrator",
            security.owner
        ));
    }
    let Some(allow) = &security.allow else {
        return Some("it has no access-control list (everyone may change it)".to_owned());
    };
    allow
        .iter()
        .filter(|a| !a.inherit_only && a.sid != "S-1-3-0" && !trusted(&a.sid))
        .find(|a| a.mask & role.dangerous() != 0)
        .map(|a| {
            format!(
                "{} may change it (access mask {:#x})",
                a.sid,
                a.mask & role.dangerous()
            )
        })
}

/// HMAC label of a digest record.
pub const DIGEST_LABEL: &str = "openav-program-digest-v1";

const DIGEST_LEN: usize = 32;
const RECORD_LEN: usize = 64;

fn record_path(layout: &Layout, program: &str) -> Option<PathBuf> {
    // Only the fixed program names: never a path component from elsewhere.
    crate::core::PROGRAMS.contains(&program).then(|| {
        layout
            .config_file()
            .with_file_name(format!("{program}.digest"))
    })
}

fn label(program: &str) -> String {
    format!("{DIGEST_LABEL}:{program}")
}

/// Records the SHA-256 of every program of the installation in `install_dir` under `key`
/// (the installer, before the services are created). Returns the programs recorded.
///
/// # Errors
/// A program that cannot be read or a record that cannot be written.
pub fn record_digests(
    layout: &Layout,
    key: &LogKey,
    install_dir: &Path,
) -> Result<Vec<String>, String> {
    let mut recorded = Vec::new();
    for name in crate::core::PROGRAMS {
        let program = crate::core::program(install_dir, name);
        if !program.is_file() {
            continue;
        }
        let digest = av_ipc::policy::file_sha256(&program)
            .map_err(|e| format!("{}: {e}", program.display()))?;
        let mut record = Vec::with_capacity(RECORD_LEN);
        record.extend_from_slice(&digest);
        record.extend_from_slice(&key.mac(&label(name), &digest));
        let path = record_path(layout, name).ok_or_else(|| format!("unknown program {name}"))?;
        std::fs::write(&path, &record).map_err(|e| format!("{}: {e}", path.display()))?;
        recorded.push((*name).to_owned());
    }
    Ok(recorded)
}

/// The installer's part in the data directory `layout` (which must exist): the installation
/// key is created (or loaded), the event log is opened with it — a key without a log would
/// read as a deleted log at the first service start — and the digests of the programs in
/// `install_dir` are recorded under the key and written to the log (`install.programs`).
/// Returns the programs recorded.
///
/// # Errors
/// Key, log or record errors.
pub fn prepare(layout: &Layout, install_dir: &Path) -> Result<Vec<String>, String> {
    let (key, created) =
        LogKey::load_or_create(&layout.key_file()).map_err(|e| format!("key: {e}"))?;
    let (mut log, _) = av_tlog::Log::open(
        &layout.log_dir(),
        key.clone(),
        av_tlog::LogOptions {
            expect_existing: !created,
            source: "installer".to_string(),
            ..av_tlog::LogOptions::default()
        },
        crate::platform::fallback(),
    )
    .map_err(|e| format!("event log: {e}"))?;
    let recorded = record_digests(layout, &key, install_dir)?;
    log.append(
        av_tlog::Entry::new(
            av_tlog::Severity::Info,
            "install.programs",
            "installer",
            &format!(
                "digests recorded for {} from {}",
                recorded.join(", "),
                install_dir.display()
            ),
        )
        .field("programs", recorded.len()),
    )
    .map_err(|e| format!("event log: {e}"))?;
    Ok(recorded)
}

/// Whether this data directory belongs to an installation that recorded its programs.
#[must_use]
pub fn has_records(layout: &Layout) -> bool {
    crate::core::PROGRAMS
        .iter()
        .filter_map(|p| record_path(layout, p))
        .any(|p| p.exists())
}

/// The digest the installer recorded for `program`: `Ok(None)` when there is no record.
///
/// # Errors
/// A record that is damaged or was not written with this installation's key (never trusted).
pub fn recorded_digest(
    layout: &Layout,
    key: &LogKey,
    program: &str,
) -> Result<Option<[u8; DIGEST_LEN]>, String> {
    let Some(path) = record_path(layout, program) else {
        return Ok(None);
    };
    let file = match av_fs::open_file_no_follow(&path, false) {
        Ok(f) => f,
        Err(av_fs::OpenError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut bytes = Vec::new();
    file.file()
        .take(
            u64::try_from(RECORD_LEN)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let (Some(digest), Some(tag), RECORD_LEN) = (
        bytes.get(..DIGEST_LEN),
        bytes.get(DIGEST_LEN..),
        bytes.len(),
    ) else {
        return Err(format!("{}: not a digest record", path.display()));
    };
    if !key.verify(&label(program), digest, tag) {
        return Err(format!(
            "{}: not written with this installation's key",
            path.display()
        ));
    }
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(digest);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    const USERS: &str = "S-1-5-32-545";
    const AUTH_USERS: &str = "S-1-5-11";
    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    const ADMIN: &str = "S-1-5-21-1-2-3-500";

    fn allow(sid: &str, mask: u32) -> Allow {
        Allow {
            sid: sid.to_owned(),
            mask,
            inherit_only: false,
        }
    }

    fn secured(owner: &str, entries: Vec<Allow>) -> Security {
        Security {
            owner: owner.to_owned(),
            allow: Some(entries),
        }
    }

    const FULL: u32 = 0x001f_01ff;
    const MODIFY: u32 = 0x0013_01bf;
    const READ_EXECUTE: u32 = 0x0012_00a9;

    /// D-231: a program directory (or a parent, or a program) that an ordinary user can
    /// change is refused; the layouts of a normal Windows installation are accepted.
    #[test]
    fn user_writable_install_locations_are_refused() {
        // `C:\Program Files\OpenAV`: administrators full, users read and execute.
        let program_files = secured(
            ADMIN_SIDS[2],
            vec![
                allow("S-1-5-18", FULL),
                allow("S-1-5-32-544", FULL),
                allow(USERS, READ_EXECUTE),
                Allow {
                    inherit_only: true,
                    ..allow("S-1-3-0", GENERIC_ALL)
                },
            ],
        );
        for role in [Role::Ancestor, Role::ProgramDir, Role::Program] {
            assert_eq!(offending(&program_files, role, ADMIN), None, "{role:?}");
        }
        // The volume root: authenticated users may add a directory there, and get Modify
        // on what they create (inherit-only). That does not let them replace a parent.
        let root = secured(
            ADMIN_SIDS[2],
            vec![
                allow("S-1-5-32-544", FULL),
                allow(AUTH_USERS, APPEND_DATA),
                Allow {
                    inherit_only: true,
                    ..allow(AUTH_USERS, MODIFY)
                },
            ],
        );
        assert_eq!(offending(&root, Role::Ancestor, ADMIN), None);
        assert!(
            offending(&root, Role::ProgramDir, ADMIN).is_some(),
            "but nobody installs into a directory users can add files to"
        );

        // A folder users may modify: refused in every role.
        let shared = secured(
            "S-1-5-32-544",
            vec![allow("S-1-5-32-544", FULL), allow(USERS, MODIFY)],
        );
        for role in [Role::Ancestor, Role::ProgramDir, Role::Program] {
            let why = offending(&shared, role, ADMIN).unwrap();
            assert!(why.contains(USERS), "{why}");
        }
        // Another user's own folder (owner and full control).
        let home = secured(ALICE, vec![allow("S-1-5-18", FULL), allow(ALICE, FULL)]);
        assert!(
            offending(&home, Role::ProgramDir, ADMIN)
                .unwrap()
                .contains("owner")
        );
        let granted = secured("S-1-5-32-544", vec![allow(ALICE, FULL)]);
        assert!(offending(&granted, Role::Program, ADMIN).is_some());
        // The installing administrator's own folder is accepted.
        let own = secured(ADMIN, vec![allow("S-1-5-18", FULL), allow(ADMIN, FULL)]);
        assert_eq!(offending(&own, Role::ProgramDir, ADMIN), None);
        // No DACL at all.
        let open = Security {
            owner: "S-1-5-32-544".to_owned(),
            allow: None,
        };
        assert!(offending(&open, Role::Ancestor, ADMIN).is_some());
        // Single dangerous rights.
        for (role, mask) in [
            (Role::Ancestor, DELETE_CHILD),
            (Role::Ancestor, DELETE),
            (Role::Ancestor, WRITE_DAC),
            (Role::ProgramDir, WRITE_DATA),
            (Role::ProgramDir, APPEND_DATA),
            (Role::Program, WRITE_DATA),
            (Role::Program, WRITE_OWNER),
            (Role::Program, GENERIC_WRITE),
        ] {
            let s = secured("S-1-5-18", vec![allow(USERS, mask)]);
            assert!(offending(&s, role, ADMIN).is_some(), "{role:?} {mask:#x}");
        }
        // Reading and executing is what users need.
        let s = secured("S-1-5-18", vec![allow(USERS, READ_EXECUTE)]);
        assert_eq!(offending(&s, Role::Program, ADMIN), None);
    }

    /// The installer's digest records: read back under the same key; a replaced record, a
    /// record of another installation, a record copied from another program and a damaged
    /// one are errors, never a digest.
    #[test]
    fn digest_records_are_bound_to_the_key_and_the_program() {
        let t = tempfile::tempdir().unwrap();
        let layout = Layout::new(&t.path().join("data"));
        layout.create().unwrap();
        let install = t.path().join("install");
        std::fs::create_dir(&install).unwrap();
        let service = crate::core::program(&install, "av-service");
        let cli = crate::core::program(&install, "av-cli");
        std::fs::write(&service, b"service program").unwrap();
        std::fs::write(&cli, b"cli program").unwrap();
        let key = LogKey::generate().unwrap();
        assert!(!has_records(&layout));
        assert_eq!(recorded_digest(&layout, &key, "av-service"), Ok(None));
        let recorded = record_digests(&layout, &key, &install).unwrap();
        assert_eq!(recorded, ["av-service", "av-cli"]);
        assert!(has_records(&layout));
        assert_eq!(
            recorded_digest(&layout, &key, "av-service").unwrap(),
            Some(av_ipc::policy::file_sha256(&service).unwrap())
        );
        assert_eq!(
            recorded_digest(&layout, &key, "av-worker"),
            Ok(None),
            "not part of this installation"
        );
        assert_eq!(recorded_digest(&layout, &key, "../x"), Ok(None));

        let service_record = record_path(&layout, "av-service").unwrap();
        let cli_record = record_path(&layout, "av-cli").unwrap();
        // Another installation's key.
        let other = LogKey::generate().unwrap();
        assert!(recorded_digest(&layout, &other, "av-service").is_err());
        // The record of another program under this one's name.
        std::fs::copy(&cli_record, &service_record).unwrap();
        assert!(recorded_digest(&layout, &key, "av-service").is_err());
        // A digest of the attacker's file without the key.
        let mut forged = av_ipc::policy::file_sha256(&cli).unwrap().to_vec();
        forged.extend_from_slice(&[0u8; 32]);
        std::fs::write(&service_record, &forged).unwrap();
        assert!(recorded_digest(&layout, &key, "av-service").is_err());
        // Wrong sizes.
        for len in [0usize, 63, 65, 4096] {
            std::fs::write(&service_record, vec![1u8; len]).unwrap();
            assert!(
                recorded_digest(&layout, &key, "av-service").is_err(),
                "{len}"
            );
        }
    }
}
