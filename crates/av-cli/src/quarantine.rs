//! `av-cli quarantine …`: explicit, user-initiated quarantine operations (the scanner itself is
//! passive and never quarantines on its own).
//!
//! `add` scans the file first and passes the SHA-256 of the scanned bytes to the store as the
//! expected content, so a file modified or swapped between scan and quarantine is refused (TOCTOU,
//! T-47). All paths shown to the user go through [`crate::display_safe`].

use std::io::Read;
use std::path::{Path, PathBuf};

use av_core::Verdict;
use av_quarantine::{QuarantineOutcome, QuarantineRequest, Store};
use av_scan::engine::{Engine, ObjectReport, Origin};
use av_scan::hashdb::parse_sha256_hex;

/// Environment variable that overrides the default store location.
pub const STORE_ENV: &str = "AV_QUARANTINE_DIR";

/// Default store directory for the current user: `%LOCALAPPDATA%\av\quarantine` on Windows,
/// `$XDG_DATA_HOME/av/quarantine` or `~/.local/share/av/quarantine` elsewhere. The
/// `AV_QUARANTINE_DIR` environment variable overrides it. (The SYSTEM service gets an
/// ACL-protected store in Phase 9.)
#[must_use]
pub fn default_store_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(STORE_ENV) {
        return Some(PathBuf::from(dir));
    }
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    }?;
    Some(base.join("av").join("quarantine"))
}

/// Opens (creating if needed) the store at `dir`, or the default location.
///
/// # Errors
/// No default location, or the store cannot be opened safely.
pub fn open_store(dir: Option<&Path>) -> Result<Store, String> {
    let dir = match dir {
        Some(d) => d.to_path_buf(),
        None => default_store_dir()
            .ok_or_else(|| "no quarantine store location; pass --store".to_string())?,
    };
    // Create missing parents (not the store itself — Store::open creates and verifies it).
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    Store::open(&dir).map_err(|e| format!("cannot open quarantine store {}: {e}", dir.display()))
}

/// Options for [`add`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AddOptions {
    /// Quarantine even if the engine finds the file clean.
    pub allow_clean: bool,
    /// Override the never-touch list (Windows directory).
    pub force_system: bool,
}

/// Result of [`add`].
#[derive(Debug)]
pub struct AddResult {
    /// The scan report the decision was based on.
    pub report: ObjectReport,
    /// The store outcome.
    pub outcome: QuarantineOutcome,
}

/// Scans `path` (opened without following links) and quarantines it.
///
/// # Errors
/// The file cannot be opened safely or read, it is clean and `allow_clean` is not set, or the
/// store refuses (link, hash mismatch, never-touch, size …).
pub fn add(
    engine: &Engine,
    store: &Store,
    path: &Path,
    opts: AddOptions,
) -> Result<AddResult, String> {
    let shown = crate::display_safe(&path.display().to_string());
    let safe =
        av_fs::open_file_no_follow(path, false).map_err(|e| format!("refusing {shown}: {e}"))?;
    let max = engine.config().limits.max_file_size;
    let mut data = Vec::new();
    safe.file()
        .take(max.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if data.len() as u64 > max {
        return Err(format!(
            "{shown} is larger than the scan limit; not quarantined"
        ));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = path.parent().map(|p| p.to_string_lossy().into_owned());
    let mut scanner = engine.scanner();
    let origin = Origin {
        path: Some(path),
        file: Some(safe.file()),
        parent_dir: parent.as_deref(),
    };
    let report = engine.scan_bytes(&mut scanner, &name, &data, origin);
    drop(safe);

    if report.verdict == Verdict::Clean && !opts.allow_clean {
        return Err(format!(
            "{shown} is clean according to the engine; pass --allow-clean to quarantine it anyway"
        ));
    }
    let expected = parse_sha256_hex(&report.sha256)
        .ok_or_else(|| "internal error: invalid SHA-256 in the scan report".to_string())?;
    let mut reasons = Vec::new();
    report.walk(&mut |p, node| {
        if !node.reasons.is_empty() {
            reasons.push(format!("{}: {}", p.join(" / "), node.reasons.join(", ")));
        }
    });
    let request = QuarantineRequest {
        expected_sha256: Some(expected),
        reason: if reasons.is_empty() {
            "user request".to_string()
        } else {
            reasons.join("; ")
        },
        verdict: Some(format!("{:?}", report.verdict).to_lowercase()),
        force: opts.force_system,
    };
    let outcome = store
        .quarantine(path, &request)
        .map_err(|e| format!("quarantine of {shown} failed: {e}"))?;
    Ok(AddResult { report, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EngineOptions, build_engine};

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("av-cli-q-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn quarantine_restore_round_trip_for_eicar() {
        let d = temp_dir("roundtrip");
        let file = d.join("eicar.com");
        std::fs::write(&file, av_testkit::eicar()).unwrap();
        let engine = build_engine(&EngineOptions::default()).unwrap();
        let store = open_store(Some(&d.join("store"))).unwrap();

        let res = add(&engine, &store, &file, AddOptions::default()).unwrap();
        assert_eq!(res.report.verdict, Verdict::Malicious);
        assert!(
            res.outcome.original_deleted,
            "{:?}",
            res.outcome.delete_error
        );
        assert!(!file.exists());
        assert_eq!(store.list().unwrap().len(), 1);

        let restored = store.restore(&res.outcome.id, None).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), av_testkit::eicar());
        store.purge(&res.outcome.id).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(
            store.audit_log().unwrap().len() >= 3,
            "quarantine, restore, purge logged"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clean_files_need_allow_clean() {
        let d = temp_dir("clean");
        let file = d.join("notes.txt");
        std::fs::write(&file, b"hello").unwrap();
        let engine = build_engine(&EngineOptions::default()).unwrap();
        let store = open_store(Some(&d.join("store"))).unwrap();
        let err = add(&engine, &store, &file, AddOptions::default()).unwrap_err();
        assert!(err.contains("--allow-clean"));
        assert!(file.exists(), "a refused file must stay in place");
        let opts = AddOptions {
            allow_clean: true,
            ..AddOptions::default()
        };
        assert!(add(&engine, &store, &file, opts).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_protected_file_is_refused() {
        let d = temp_dir("link");
        let protected = d.join("protected.bin");
        std::fs::write(&protected, av_testkit::eicar()).unwrap();
        let link = d.join("link.com");
        std::os::unix::fs::symlink(&protected, &link).unwrap();
        let engine = build_engine(&EngineOptions::default()).unwrap();
        let store = open_store(Some(&d.join("store"))).unwrap();
        let err = add(&engine, &store, &link, AddOptions::default()).unwrap_err();
        assert!(err.starts_with("refusing"), "{err}");
        assert_eq!(std::fs::read(&protected).unwrap(), av_testkit::eicar());
        let _ = std::fs::remove_dir_all(&d);
    }
}
