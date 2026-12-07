// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The engine of a definition set (D-169, D-170).
//!
//! The set directory was verified by the service (signed manifest, every artefact's SHA-256,
//! D-166); here its manifest only says which file plays which role. The compiled-in rules,
//! lists and models stay the base: a set adds YARA rules, supplies the hash databases and lists,
//! and replaces the bundled ML models together with their thresholds.

use std::io::Read;
use std::path::Path;

use av_cli::{EngineOptions, build_engine_with_ml};
use av_scan::engine::Engine;
use av_scan::ml::{MlModels, Thresholds};
use av_update::manifest::{ArtefactKind, SignedManifest};
use av_update::source::MANIFEST_FILE;
use serde::Deserialize;

/// Largest thresholds file.
const MAX_THRESHOLDS_LEN: u64 = 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThresholdsText {
    high_main: f64,
    high_monotone: f64,
    medium_main: f64,
}

/// Parses an `ml-thresholds` artefact (TOML: `high_main`, `high_monotone`, `medium_main`,
/// finite margins).
///
/// # Errors
/// Malformed TOML, unknown keys, non-finite values.
pub fn parse_thresholds(text: &str) -> Result<Thresholds, String> {
    if text.len() > 4096 {
        return Err("thresholds file too large".into());
    }
    let t: ThresholdsText = toml::from_str(text).map_err(|e| format!("thresholds: {e}"))?;
    let out = Thresholds {
        high_main: t.high_main,
        high_monotone: t.high_monotone,
        medium_main: t.medium_main,
    };
    if ![out.high_main, out.high_monotone, out.medium_main]
        .iter()
        .all(|v| v.is_finite())
    {
        return Err("thresholds must be finite".into());
    }
    Ok(out)
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > limit {
        return Err(format!("{}: too large", path.display()));
    }
    Ok(buf)
}

/// The engine for the definition set in `set` (`None`: the compiled-in definitions only);
/// `exec` selects the fast execute-time profile of the driver dispatcher
/// (`av_cli::EngineOptions::exec_profile`).
///
/// # Errors
/// An unreadable manifest, a rule that does not compile, a database, list or model the loaders
/// reject.
pub fn build_engine(set: Option<&Path>, exec: bool) -> Result<Engine, String> {
    let Some(dir) = set else {
        return av_cli::build_engine(&EngineOptions {
            exec_profile: exec,
            ..EngineOptions::default()
        });
    };
    let manifest = SignedManifest::parse(&read_bounded(
        &dir.join(MANIFEST_FILE),
        u64::try_from(av_update::manifest::MAX_MANIFEST_LEN).unwrap_or(u64::MAX),
    )?)
    .map_err(|e| format!("set manifest: {e}"))?
    .manifest;
    let path_of = |kind: ArtefactKind| {
        manifest
            .artefacts
            .iter()
            .find(|a| a.kind == kind)
            .map(|a| dir.join(&a.name))
    };
    let mut opts = EngineOptions {
        exec_profile: exec,
        ..EngineOptions::default()
    };
    if manifest
        .artefacts
        .iter()
        .any(|a| a.kind == ArtefactKind::Yara)
    {
        opts.rule_dirs.push(dir.to_path_buf());
    }
    opts.hashdb = path_of(ArtefactKind::HashDb);
    opts.clean_hashdb = path_of(ArtefactKind::CleanHashDb);
    opts.signers = path_of(ArtefactKind::Signers);
    opts.fuzzy_families = path_of(ArtefactKind::FuzzyFamilies);
    opts.icon_references = path_of(ArtefactKind::IconReferences);
    let ml = match (
        path_of(ArtefactKind::MlMain),
        path_of(ArtefactKind::MlMonotone),
        path_of(ArtefactKind::MlThresholds),
    ) {
        (Some(main), Some(monotone), Some(thresholds)) => {
            let limit = 256 * 1024 * 1024;
            let text = String::from_utf8(read_bounded(&thresholds, MAX_THRESHOLDS_LEN)?)
                .map_err(|_| "thresholds file is not UTF-8".to_string())?;
            Some(
                MlModels::from_bytes(
                    &read_bounded(&main, limit)?,
                    &read_bounded(&monotone, limit)?,
                    parse_thresholds(&text)?,
                )
                .map_err(|e| format!("set ML models: {e}"))?,
            )
        }
        (None, None, None) => None,
        _ => return Err("ML models and thresholds must be delivered together".into()),
    };
    build_engine_with_ml(&opts, ml)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_parse_strictly() {
        let t =
            parse_thresholds("high_main = 4.0\nhigh_monotone = 1.5\nmedium_main = 2.5\n").unwrap();
        assert_eq!(t.high_main, 4.0);
        assert!(parse_thresholds("high_main = 4.0\n").is_err());
        assert!(
            parse_thresholds("high_main = 4.0\nhigh_monotone = 1.5\nmedium_main = 2.5\nx = 1\n")
                .is_err()
        );
        assert!(
            parse_thresholds("high_main = nan\nhigh_monotone = 1.5\nmedium_main = 2.5\n").is_err()
        );
    }

    /// Phase 9.5 WP C: the exec profile still decides by hash, YARA and ML; it has no
    /// emulation stage.
    #[test]
    fn exec_profile_builds_and_detects() {
        let e = build_engine(None, true).unwrap();
        assert!(e.config().emulation.is_none());
        assert!(
            build_engine(None, false)
                .unwrap()
                .config()
                .emulation
                .is_some()
        );
        let mut scanner = e.scanner();
        let origin = av_scan::engine::Origin {
            path: None,
            file: None,
            parent_dir: None,
        };
        let r = e.scan_bytes(&mut scanner, "eicar.com", &av_testkit::eicar(), origin);
        assert_eq!(r.verdict, av_core::Verdict::Malicious);
    }

    /// Phase 12 WP E1: the summary explains the deciding object with the engine's own result.
    #[test]
    fn reports_explain_the_deciding_object() {
        let e = build_engine(None, true).unwrap();
        let mut scanner = e.scanner();
        let origin = || av_scan::engine::Origin {
            path: None,
            file: None,
            parent_dir: None,
        };
        let r = e.scan_bytes(&mut scanner, "eicar.com", &av_testkit::eicar(), origin());
        let w = crate::report::WorkerReport::from_report(&r);
        w.validate().unwrap();
        let x = w.explanation.as_ref().expect("explained");
        assert_eq!(x.verdict, av_core::Verdict::Malicious);
        assert_eq!(x.score, r.score);
        assert!(!x.breakdown.decisive.is_empty(), "{x:?}");
        assert!(x.signals.iter().any(|s| s.id == x.breakdown.decisive[0]));
        assert_eq!(x.breakdown.malicious_threshold, 100);
        let clean = e.scan_bytes(&mut scanner, "hello.txt", b"hello", origin());
        assert!(
            crate::report::WorkerReport::from_report(&clean)
                .explanation
                .is_none()
        );
    }

    #[test]
    fn compiled_in_definitions_build() {
        let e = build_engine(None, false).unwrap();
        assert_ne!(e.definitions_fingerprint(), [0; 32]);
    }
}
