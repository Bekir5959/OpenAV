// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli quarantine …`: explicit, user-initiated quarantine operations (the scanner itself is
//! passive and never quarantines on its own).
//!
//! `add` scans the file first and passes the SHA-256 of the scanned bytes to the store as the
//! expected content, so a file modified or swapped between scan and quarantine is refused (TOCTOU,
//! T-47). All paths shown to the user go through [`crate::display_safe`].
//!
//! The scan is [`Engine::scan_file`], like `av-cli scan`: a padded PE above the scan limit is
//! trimmed and hashed as a whole in a streaming pass (D-57, D-58). A file whose hash covers
//! only part of it ([`ObjectReport::hashed_bytes`]) is refused, never quarantined partially. The
//! store itself still reads the whole file into memory and refuses files above its own limit
//! (512 MiB by default, D-39) with an error.

use std::path::{Path, PathBuf};

use av_core::Verdict;
use av_quarantine::{QuarantineOutcome, QuarantineRequest, Store};
use av_scan::engine::{Engine, ObjectReport};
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
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = path.parent().map(|p| p.to_string_lossy().into_owned());
    let mut scanner = engine.scanner();
    // The same streamed scan as `av-cli scan` (D-57): a padded file larger than the scan limit
    // is trimmed and hashed as a whole without being held in memory (audit finding M-3).
    let report = engine
        .scan_file(
            &mut scanner,
            &name,
            safe.file(),
            Some(path),
            parent.as_deref(),
        )
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    drop(safe);
    // The store compares the file with the scanned SHA-256; a hash of only part of the file
    // (a prefix of a file above the scan limit, or an interrupted streaming hash) is never
    // used to quarantine anything.
    if let Some(hashed) = report.hashed_bytes {
        return Err(format!(
            "{shown} could not be scanned completely (only the first {hashed} bytes were \
             hashed: larger than the scan limit, or the scan was interrupted); not quarantined"
        ));
    }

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

    /// M-3: a padded file that `scan` flags (larger than the scan limit, trimmed) can be
    /// quarantined; a file that could only be scanned partially is refused and left in place.
    #[test]
    fn bloated_file_above_the_scan_limit_is_quarantined() {
        let d = temp_dir("bloated");
        let engine = build_engine(&EngineOptions {
            limits: av_core::ScanLimits {
                max_file_size: 1024 * 1024,
                ..av_core::ScanLimits::default()
            },
            ..EngineOptions::default()
        })
        .unwrap();
        let store = open_store(Some(&d.join("store"))).unwrap();

        let file = d.join("bloated.exe");
        let mut content = av_testkit::pe(&av_testkit::eicar());
        let len = 10 * 1024 * 1024;
        {
            let f = std::fs::File::create(&file).unwrap();
            std::io::Write::write_all(&mut &f, &content).unwrap();
            f.set_len(len).unwrap();
        }
        let res = add(&engine, &store, &file, AddOptions::default()).unwrap();
        assert_eq!(res.report.verdict, Verdict::Malicious);
        assert!(res.report.trim.is_some());
        assert_eq!(res.outcome.metadata.size, len);
        assert!(!file.exists());
        let restored = store.restore(&res.outcome.id, None).unwrap();
        content.resize(usize::try_from(len).unwrap(), 0);
        assert_eq!(std::fs::read(&restored).unwrap(), content);

        // Above the limit and not padded: only a prefix is scanned, so it is refused.
        let big = d.join("big.bin");
        let mut data = av_testkit::eicar();
        data.extend((0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8));
        std::fs::write(&big, &data).unwrap();
        let opts = AddOptions {
            allow_clean: true,
            ..AddOptions::default()
        };
        let err = add(&engine, &store, &big, opts).unwrap_err();
        assert!(err.contains("could not be scanned completely"), "{err}");
        assert!(big.exists(), "a refused file must stay in place");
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
