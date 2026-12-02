// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Client verification and the authorization table (D-168).

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::PeerInfo;
use crate::message::Request;

/// What a verified client is, decided by its image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientRole {
    /// The command-line tool (`av-cli`).
    Cli,
    /// The per-session agent (`av-agent`): read-only verbs.
    Agent,
    /// The watchdog (the service program itself in watchdog mode).
    Watchdog,
}

impl ClientRole {
    /// Name for logs.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Agent => "agent",
            Self::Watchdog => "watchdog",
        }
    }
}

/// An image the service accepts as a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedImage {
    /// Its role.
    pub role: ClientRole,
    /// Its full path (compared canonically; case-insensitively on Windows).
    pub path: PathBuf,
    /// SHA-256 of the file when the service started.
    pub sha256: [u8; 32],
}

/// A verified client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The OS facts.
    pub peer: PeerInfo,
    /// The role its image has.
    pub role: ClientRole,
}

/// Why a client or a request was refused (always logged as `tamper.ipc_client` by the
/// service).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// The peer could not be identified by the operating system.
    Unidentified(String),
    /// The peer's image is not one of the allowed client images.
    UnknownImage(PathBuf),
    /// The image is at an allowed path but its content changed.
    ImageChanged(PathBuf),
    /// The client may not use this verb.
    Verb {
        /// The verb.
        verb: &'static str,
        /// The client's role.
        role: ClientRole,
        /// Whether it was an administrator.
        admin: bool,
    },
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unidentified(e) => write!(f, "client could not be identified: {e}"),
            Self::UnknownImage(p) => write!(f, "client image {} is not allowed", p.display()),
            Self::ImageChanged(p) => {
                write!(
                    f,
                    "client image {} differs from the installed one",
                    p.display()
                )
            }
            Self::Verb { verb, role, admin } => write!(
                f,
                "verb {verb} not allowed for {} (administrator: {admin})",
                role.name()
            ),
        }
    }
}

impl std::error::Error for Denied {}

/// Canonical comparison of two image paths (case-insensitive on Windows).
#[must_use]
pub fn same_image(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (a, b) = (canon(a), canon(b));
    if cfg!(windows) {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    } else {
        a == b
    }
}

/// SHA-256 of a file (bounded to 1 GiB).
///
/// # Errors
/// I/O errors or a larger file.
pub fn file_sha256(path: &Path) -> io::Result<[u8; 32]> {
    const LIMIT: u64 = 1024 * 1024 * 1024;
    let f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let n = io::copy(&mut f.take(LIMIT.saturating_add(1)), &mut h)?;
    if n > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "image too large",
        ));
    }
    Ok(h.finalize().into())
}

/// A cached image hash: path, length, modification time, SHA-256.
type CachedHash = (PathBuf, u64, Option<SystemTime>, [u8; 32]);

/// Identifies clients by their image (and caches the image hash by size and modification
/// time, so a changed file is hashed again).
#[derive(Debug)]
pub struct Verifier {
    allowed: Vec<AllowedImage>,
    cache: Mutex<Vec<CachedHash>>,
}

impl Verifier {
    /// A verifier for these images. The hash cache is primed now: each image is hashed again
    /// between two `stat`s, and an image whose size and modification time did not change during
    /// the hash and whose content is the allowed one is cached, so the first connection of a
    /// client does not hash a large image under the client's I/O deadline. An image that
    /// changed in between, or differs from its allowed hash, is not cached (it is hashed again,
    /// and refused, when it connects).
    #[must_use]
    pub fn new(allowed: Vec<AllowedImage>) -> Self {
        let mut cache = Vec::new();
        for a in &allowed {
            let stamp = |p: &Path| {
                std::fs::metadata(p)
                    .ok()
                    .map(|m| (m.len(), m.modified().ok()))
            };
            let before = stamp(&a.path);
            let hash = file_sha256(&a.path).ok();
            let after = stamp(&a.path);
            if let (Some((len, modified)), Some(h)) = (before, hash)
                && after == before
                && h == a.sha256
                && !cache.iter().any(|(p, ..): &CachedHash| *p == a.path)
            {
                cache.push((a.path.clone(), len, modified, h));
            }
        }
        Self {
            allowed,
            cache: Mutex::new(cache),
        }
    }

    /// The allowed images.
    #[must_use]
    pub fn allowed(&self) -> &[AllowedImage] {
        &self.allowed
    }

    fn hash_cached(&self, path: &Path) -> io::Result<[u8; 32]> {
        let meta = std::fs::metadata(path)?;
        let (len, modified) = (meta.len(), meta.modified().ok());
        if let Ok(cache) = self.cache.lock()
            && let Some((_, _, _, h)) = cache
                .iter()
                .find(|(p, l, m, _)| p == path && *l == len && *m == modified)
        {
            return Ok(*h);
        }
        let h = file_sha256(path)?;
        if let Ok(mut cache) = self.cache.lock() {
            cache.retain(|(p, ..)| p != path);
            cache.push((path.to_path_buf(), len, modified, h));
        }
        Ok(h)
    }

    /// Verifies a peer: its image must be an allowed path with the content it had at start.
    ///
    /// # Errors
    /// [`Denied::UnknownImage`] or [`Denied::ImageChanged`].
    pub fn verify(&self, peer: PeerInfo) -> Result<ClientIdentity, Denied> {
        let Some(allowed) = self
            .allowed
            .iter()
            .find(|a| same_image(&peer.image, &a.path))
        else {
            return Err(Denied::UnknownImage(peer.image));
        };
        match self.hash_cached(&peer.image) {
            Ok(h) if h == allowed.sha256 => Ok(ClientIdentity {
                role: allowed.role,
                peer,
            }),
            _ => Err(Denied::ImageChanged(peer.image)),
        }
    }
}

/// The table decides by role and administrator alone. What depends on the service's state is
/// decided there: `scan_control` only by the job's owner or an administrator, and
/// `scan_status` without paths for anyone else (audit A-3, D-291).
///
/// The authorization table: read verbs for every verified client; administrative verbs only
/// for an administrator using the CLI (or the watchdog); alarm reports only from the watchdog.
///
/// # Errors
/// [`Denied::Verb`].
pub fn authorize(request: &Request, client: &ClientIdentity) -> Result<(), Denied> {
    let admin = client.peer.admin;
    let ok = match request {
        Request::Status
        | Request::Ping
        | Request::Alarms { .. }
        | Request::Findings { .. }
        | Request::Finding { .. }
        | Request::Vault
        | Request::Activity
        | Request::ScanStatus
        | Request::Settings
        | Request::Posture
        | Request::ShadowCopies => true,
        // Interactive clients (the app, the CLI) for the user's own actions: looking at a
        // finding, moving a found file into the vault, scanning as themselves (Phase 12 WP E,
        // D-308).
        Request::ReviewFinding { .. }
        | Request::QuarantineFinding { .. }
        | Request::ScanStart { .. }
        | Request::ScanControl { .. }
        // Reading the whole event log or the system disk costs work: interactive clients only
        // (Phase 12 WP F, D-314, D-315).
        | Request::VerifyLog
        | Request::BootStatus
        // A memory scan costs the scanner's per-minute budget and reveals only a verdict
        // (D-319).
        | Request::ScanMemory { .. } => {
            matches!(client.role, ClientRole::Cli | ClientRole::Agent)
        }
        // Restoring or deleting a vault entry and trusting a file weaken protection:
        // administrator CLI only (the app asks through a UAC prompt).
        Request::VaultRestore { .. }
        | Request::VaultDelete { .. }
        | Request::TrustFinding { .. }
        | Request::SetSwitch { .. }
        | Request::BootBaseline => admin && matches!(client.role, ClientRole::Cli),
        Request::CheckIntegrity
        | Request::AuthoriseStop { .. }
        | Request::ApplyUpdate { .. }
        | Request::SetConfig { .. } => admin && matches!(client.role, ClientRole::Cli),
        Request::ReportAlarm { .. } => admin && client.role == ClientRole::Watchdog,
    };
    if ok {
        Ok(())
    } else {
        Err(Denied::Verb {
            verb: request.verb(),
            role: client.role,
            admin,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(image: &Path, admin: bool) -> PeerInfo {
        PeerInfo {
            pid: 1,
            image: image.to_path_buf(),
            user: "u".into(),
            admin,
            session: None,
        }
    }

    #[test]
    fn images_are_verified_by_path_and_content() {
        let d = tempfile::tempdir().unwrap();
        let cli = d.path().join("av-cli");
        let other = d.path().join("other");
        std::fs::write(&cli, b"cli v1").unwrap();
        std::fs::write(&other, b"cli v1").unwrap();
        let v = Verifier::new(vec![AllowedImage {
            role: ClientRole::Cli,
            path: cli.clone(),
            sha256: file_sha256(&cli).unwrap(),
        }]);
        assert_eq!(v.verify(peer(&cli, true)).unwrap().role, ClientRole::Cli);
        // Same content at another path (a copy of the CLI elsewhere): refused.
        assert_eq!(
            v.verify(peer(&other, true)).unwrap_err(),
            Denied::UnknownImage(other.clone())
        );
        // Replaced binary at the allowed path.
        std::fs::write(&cli, b"cli evil, longer").unwrap();
        assert_eq!(
            v.verify(peer(&cli, true)).unwrap_err(),
            Denied::ImageChanged(cli.clone())
        );
    }

    #[test]
    fn the_hash_cache_is_primed_only_with_the_allowed_content() {
        let d = tempfile::tempdir().unwrap();
        let cli = d.path().join("av-cli");
        std::fs::write(&cli, b"cli v1").unwrap();
        let allowed = AllowedImage {
            role: ClientRole::Cli,
            path: cli.clone(),
            sha256: file_sha256(&cli).unwrap(),
        };
        let v = Verifier::new(vec![allowed.clone()]);
        assert_eq!(v.cache.lock().unwrap().len(), 1, "primed at start");
        assert_eq!(v.verify(peer(&cli, true)).unwrap().role, ClientRole::Cli);
        // The image changed (same length) after its allowed hash was taken and before the
        // verifier was built: nothing is cached for it, and it is refused.
        std::fs::write(&cli, b"cli v2").unwrap();
        let v = Verifier::new(vec![allowed]);
        assert!(v.cache.lock().unwrap().is_empty());
        assert_eq!(
            v.verify(peer(&cli, true)).unwrap_err(),
            Denied::ImageChanged(cli.clone())
        );
    }

    #[test]
    fn authorization_table() {
        let id = |role, admin| ClientIdentity {
            peer: peer(Path::new("/x"), admin),
            role,
        };
        let read = [
            Request::Status,
            Request::Ping,
            Request::Alarms { since: 0, max: 1 },
        ];
        let admin_verbs = [
            Request::CheckIntegrity,
            Request::AuthoriseStop { reason: "r".into() },
            Request::ApplyUpdate { dir: "/u".into() },
        ];
        let report = Request::ReportAlarm {
            kind: "k".into(),
            detail: "d".into(),
        };
        // Phase 12 WP E (D-308).
        let app_read = [
            Request::Findings {
                before: None,
                max: 1,
            },
            Request::Finding { id: 1 },
            Request::Vault,
            Request::Activity,
            Request::ScanStatus,
            Request::Settings,
            Request::Posture,
            Request::ShadowCopies,
        ];
        let interactive = [
            Request::ReviewFinding { id: 1 },
            Request::QuarantineFinding { id: 1 },
            Request::ScanStart {
                kind: crate::app::ScanKind::Quick,
                path: None,
            },
            Request::ScanControl {
                action: crate::app::ScanAction::Stop,
            },
            Request::VerifyLog,
            Request::BootStatus,
            Request::ScanMemory { pid: 7 },
        ];
        let weakening = [
            Request::VaultRestore { id: "a".into() },
            Request::VaultDelete { id: "a".into() },
            Request::TrustFinding { id: 1 },
            Request::SetConfig { text: "x".into() },
            Request::SetSwitch {
                switch: crate::app::Switch::Respond,
                on: false,
            },
            Request::BootBaseline,
        ];
        for role in [ClientRole::Cli, ClientRole::Agent, ClientRole::Watchdog] {
            for admin in [false, true] {
                for r in &read {
                    authorize(r, &id(role, admin)).unwrap();
                }
                for r in &app_read {
                    authorize(r, &id(role, admin)).unwrap();
                }
                for r in &interactive {
                    assert_eq!(
                        authorize(r, &id(role, admin)).is_ok(),
                        role != ClientRole::Watchdog,
                        "{} {role:?} {admin}",
                        r.verb()
                    );
                }
                for r in &weakening {
                    assert_eq!(
                        authorize(r, &id(role, admin)).is_ok(),
                        admin && role == ClientRole::Cli,
                        "{} {role:?} {admin}",
                        r.verb()
                    );
                }
                for r in &admin_verbs {
                    assert_eq!(
                        authorize(r, &id(role, admin)).is_ok(),
                        admin && role == ClientRole::Cli,
                        "{} {role:?} {admin}",
                        r.verb()
                    );
                }
                assert_eq!(
                    authorize(&report, &id(role, admin)).is_ok(),
                    admin && role == ClientRole::Watchdog
                );
            }
        }
    }
}
