//! Scan engine: combines all layers into a per-object report tree.
//!
//! For every object (the top-level file and every archive entry, recursively):
//! hash DB → file type + extension check → name tricks → YARA-X → PE analysis (PE/MZ) →
//! container walk (recursion with a shared [`Budget`]). Each object gets its own
//! [`av_core::decide`] result; a container's verdict is the worst of its own verdict and its
//! children's verdicts (never the sum), and scan completeness is reported separately as
//! [`ScanStatus`] (D-21).
//!
//! The engine is `Send + Sync`; YARA scanners are per thread ([`Engine::scanner`]).

use std::path::Path;
use std::time::Duration;

use av_core::{
    Budget, Policy, PolicyError, ScanLimits, ScanStatus, Signal, Verdict, decide, limit_signal,
};
use serde::Serialize;

use crate::archive::{self, Flow};
use crate::filetype::{self, FileType};
use crate::hashdb::{HashDb, sha256, to_hex};
use crate::yara::{RuleSet, YaraScanner};
use crate::{names, pe};

/// Engine configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    /// Scan limits (shared budget per top-level file).
    pub limits: ScanLimits,
    /// Decision policy.
    pub policy: Policy,
    /// Timeout for one YARA scan of one object.
    pub yara_timeout: Duration,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            limits: ScanLimits::default(),
            policy: Policy::default(),
            yara_timeout: Duration::from_secs(10),
        }
    }
}

/// Report for one scanned object (file or archive entry).
#[derive(Debug, Clone, Serialize)]
pub struct ObjectReport {
    /// Object name (file name or archive entry name).
    pub name: String,
    /// Size in bytes of the content that was scanned.
    pub size: u64,
    /// SHA-256 of the scanned content (lower-case hex).
    pub sha256: String,
    /// Detected file type.
    pub file_type: FileType,
    /// Worst verdict of this object and all of its children.
    pub verdict: Verdict,
    /// Risk score of this object's own signals.
    pub score: i32,
    /// Signal IDs that determined this object's own decision.
    pub reasons: Vec<String>,
    /// This object's own signals.
    pub signals: Vec<Signal>,
    /// Scan completeness of this object (children report their own).
    pub status: ScanStatus,
    /// Archive entries, recursively.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ObjectReport>,
}

impl ObjectReport {
    /// Visits this object and all descendants depth-first with their container path.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&[&'a str], &'a ObjectReport)) {
        fn inner<'a>(
            node: &'a ObjectReport,
            path: &mut Vec<&'a str>,
            f: &mut dyn FnMut(&[&'a str], &'a ObjectReport),
        ) {
            path.push(node.name.as_str());
            f(path, node);
            for c in &node.children {
                inner(c, path, f);
            }
            path.pop();
        }
        inner(self, &mut Vec::new(), f);
    }

    /// Whether this object or any descendant was not fully scanned.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        !self.status.is_complete() || self.children.iter().any(ObjectReport::incomplete)
    }
}

/// Where an object came from (only known for top-level files).
#[derive(Debug, Clone, Copy, Default)]
pub struct Origin<'a> {
    /// Path on disk (RAR containers can only be opened by path).
    pub path: Option<&'a Path>,
    /// The open handle the scanned bytes were read from. The OS signature check uses this
    /// handle instead of re-opening `path`, so a file swapped between read and check cannot
    /// borrow another file's signature (TOCTOU).
    pub file: Option<&'a std::fs::File>,
    /// Parent directory (for name-masquerade checks).
    pub parent_dir: Option<&'a str>,
}

/// The scan engine.
#[derive(Debug, Clone)]
pub struct Engine {
    rules: RuleSet,
    hashdb: HashDb,
    config: EngineConfig,
}

impl Engine {
    /// Creates an engine.
    ///
    /// # Errors
    /// If the policy is invalid.
    pub fn new(config: EngineConfig, rules: RuleSet, hashdb: HashDb) -> Result<Self, PolicyError> {
        config.policy.validate()?;
        Ok(Self {
            rules,
            hashdb,
            config,
        })
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// The rule set.
    #[must_use]
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// The hash database.
    #[must_use]
    pub fn hashdb(&self) -> &HashDb {
        &self.hashdb
    }

    /// Creates a per-thread YARA scanner; reuse it for many files.
    #[must_use]
    pub fn scanner(&self) -> YaraScanner<'_> {
        self.rules.scanner()
    }

    /// Scans in-memory content as one top-level object with a fresh budget.
    ///
    /// If `data` is longer than `max_file_size`, only the prefix is scanned and the status is
    /// `Partial` (the size limit is operational, not evidence).
    pub fn scan_bytes(
        &self,
        scanner: &mut YaraScanner<'_>,
        name: &str,
        data: &[u8],
        origin: Origin<'_>,
    ) -> ObjectReport {
        let mut budget = Budget::new(self.config.limits.clone());
        let max = usize::try_from(self.config.limits.max_file_size).unwrap_or(usize::MAX);
        let (content, truncated) = match data.get(..max) {
            Some(prefix) if data.len() > max => (prefix, true),
            _ => (data, false),
        };
        let mut report = self.scan_object(scanner, &mut budget, name, content, 0, origin);
        if truncated {
            report.status = report.status.with_partial(format!(
                "file larger than max_file_size ({} bytes); only the prefix was scanned",
                self.config.limits.max_file_size
            ));
        }
        report
    }

    fn scan_object(
        &self,
        scanner: &mut YaraScanner<'_>,
        budget: &mut Budget,
        name: &str,
        data: &[u8],
        depth: u32,
        origin: Origin<'_>,
    ) -> ObjectReport {
        let digest = sha256(data);
        let file_type = filetype::detect(data);
        let mut signals: Vec<Signal> = Vec::new();
        let mut status = ScanStatus::Complete;

        if let Some(s) = self.hashdb.check(&digest) {
            signals.push(s);
        }
        signals.extend(filetype::ext_mismatch(name, file_type));
        signals.extend(names::check_name(name, origin.parent_dir));

        if budget.check_deadline().is_err() {
            status = status.with_partial("deadline reached before YARA scan");
        } else {
            let timeout = budget
                .remaining_time()
                .map_or(self.config.yara_timeout, |left| {
                    left.min(self.config.yara_timeout)
                });
            let (yara_signals, yara_status) = scanner.scan(data, timeout);
            signals.extend(yara_signals);
            status = status.merge(yara_status);
        }

        if matches!(file_type, FileType::Pe | FileType::Mz) {
            let report = pe::analyze_pe(data, &self.config.limits);
            signals.extend(report.signals);
            status = status.merge(component_status("PE analysis", report.status));
            // Embedded Authenticode (pure Rust) everywhere; the OS trust decision only for
            // files on disk on Windows. Pure checks never produce Benign signals.
            let info = av_sig::inspect_embedded(data);
            if !info.present
                && let Some(err) = info.parse_error.as_deref()
                && err != "not a PE image"
            {
                status = status.with_partial(format!("signature: {err}"));
            }
            let trust = match os_trust(origin.file) {
                Ok(t) => t,
                Err(e) => {
                    status = status.with_partial(format!("signature: {e}"));
                    None
                }
            };
            if let Some(av_sig::OsTrust::Error { hresult }) = &trust {
                status = status.with_partial(format!(
                    "signature: OS trust check failed (HRESULT 0x{:08X})",
                    hresult.cast_unsigned()
                ));
            }
            signals.extend(av_sig::to_signals(&info, trust.as_ref()));
        }

        let mut children = Vec::new();
        if file_type.is_container() {
            let child_depth = depth.saturating_add(1);
            match budget.check_depth(child_depth) {
                Err(hit) => {
                    signals.extend(limit_signal(hit));
                    status = status.with_partial(format!("not extracted: {hit}"));
                }
                Ok(()) => {
                    let outcome = archive::walk(
                        file_type,
                        data,
                        origin.path,
                        budget,
                        &mut |meta, read, b| {
                            let read_status = read.status();
                            let child_name = gzip_inner_name(name, &meta.name);
                            let mut child = self.scan_object(
                                scanner,
                                b,
                                child_name.as_deref().unwrap_or(&meta.name),
                                &read.data,
                                child_depth,
                                Origin::default(),
                            );
                            child.status = child.status.merge(read_status);
                            children.push(child);
                            Flow::Continue
                        },
                    );
                    signals.extend(outcome.signals);
                    status = status.merge(component_status("archive", outcome.status));
                }
            }
        }

        let decision = decide(&signals, &self.config.policy);
        let verdict = children
            .iter()
            .map(|c| c.verdict)
            .fold(decision.verdict, Verdict::max);
        ObjectReport {
            name: name.to_string(),
            size: data.len() as u64,
            sha256: to_hex(&digest),
            file_type,
            verdict,
            score: decision.score,
            reasons: decision.reasons,
            signals,
            status,
            children,
        }
    }
}

/// Windows trust decision (WinVerifyTrust + catalogs) on the handle the bytes were read from.
/// `Ok(None)`: no handle (archive entry or in-memory scan).
#[cfg(windows)]
fn os_trust(file: Option<&std::fs::File>) -> Result<Option<av_sig::OsTrust>, String> {
    let Some(file) = file else { return Ok(None) };
    let path = av_fs::final_path(file).map_err(|e| format!("cannot resolve handle path: {e}"))?;
    Ok(Some(av_sig::verify_os(file, &path).into()))
}

/// No OS trust provider outside Windows.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn os_trust(_file: Option<&std::fs::File>) -> Result<Option<av_sig::OsTrust>, String> {
    Ok(None)
}

/// A gzip member without a stored file name is reported by the walker as `<gzip>`; name it
/// after the container instead (`x.gz` → `x`, `x.tgz` → `x.tar`) so reports and name checks see
/// a meaningful inner name.
fn gzip_inner_name(container: &str, entry: &str) -> Option<String> {
    if entry != "<gzip>" {
        return None;
    }
    let lower = container.to_ascii_lowercase();
    let stem_len = |suffix: &str| {
        lower
            .ends_with(suffix)
            .then(|| container.len().saturating_sub(suffix.len()))
    };
    if let Some(n) = stem_len(".tgz") {
        return container.get(..n).map(|stem| format!("{stem}.tar"));
    }
    stem_len(".gz")
        .and_then(|n| container.get(..n))
        .filter(|stem| !stem.is_empty())
        .map(str::to_string)
}

/// A component that could not analyze an object at all leaves the object itself only
/// partially scanned (hash and YARA still ran), so `Unscanned` is downgraded to `Partial`
/// with the component name prefixed to every reason.
fn component_status(component: &str, status: ScanStatus) -> ScanStatus {
    match status {
        ScanStatus::Complete => ScanStatus::Complete,
        ScanStatus::Partial { reasons } | ScanStatus::Unscanned { reasons } => {
            ScanStatus::Partial {
                reasons: reasons
                    .into_iter()
                    .map(|r| format!("{component}: {r}"))
                    .collect(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashdb::sha256;

    fn engine() -> Engine {
        Engine::new(
            EngineConfig::default(),
            RuleSet::builtin().unwrap(),
            HashDb::new(),
        )
        .unwrap()
    }

    fn scan(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
        let mut sc = e.scanner();
        e.scan_bytes(&mut sc, name, data, Origin::default())
    }

    #[test]
    fn eicar_plain_is_malicious() {
        let r = scan(&engine(), "eicar.com", &av_testkit::eicar());
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.reasons, vec!["EICAR_TEST_FILE".to_string()]);
        assert!(r.status.is_complete());
    }

    #[test]
    fn clean_text_is_clean() {
        let r = scan(&engine(), "notes.txt", b"just some notes");
        assert_eq!(r.verdict, Verdict::Clean);
        assert!(r.signals.is_empty());
    }

    #[test]
    fn hash_db_match_is_decisive() {
        let data = b"some sample bytes";
        let mut db = HashDb::new();
        db.insert(sha256(data), "Test.Sample");
        let e = Engine::new(EngineConfig::default(), RuleSet::builtin().unwrap(), db).unwrap();
        let r = scan(&e, "x.bin", data);
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.reasons, vec![crate::hashdb::HASH_SHA256.to_string()]);
    }

    #[test]
    fn oversized_file_is_partial_not_unscanned() {
        let mut cfg = EngineConfig::default();
        cfg.limits.max_file_size = 16;
        let e = Engine::new(cfg, RuleSet::builtin().unwrap(), HashDb::new()).unwrap();
        let r = scan(&e, "big.bin", &[0u8; 64]);
        assert_eq!(r.size, 16);
        assert!(matches!(r.status, ScanStatus::Partial { .. }));
    }

    #[test]
    fn invalid_policy_is_rejected() {
        let mut cfg = EngineConfig::default();
        cfg.policy.suspicious_threshold = 0;
        assert!(Engine::new(cfg, RuleSet::builtin().unwrap(), HashDb::new()).is_err());
    }

    #[test]
    fn engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
    }

    #[test]
    fn gzip_inner_names() {
        assert_eq!(
            gzip_inner_name("eicar.com.gz", "<gzip>").as_deref(),
            Some("eicar.com")
        );
        assert_eq!(gzip_inner_name("A.TGZ", "<gzip>").as_deref(), Some("A.tar"));
        assert_eq!(gzip_inner_name("x.gz", "stored-name").as_deref(), None);
        assert_eq!(gzip_inner_name(".gz", "<gzip>").as_deref(), None);
        assert_eq!(gzip_inner_name("noext", "<gzip>").as_deref(), None);
    }

    #[test]
    fn component_status_downgrades_unscanned() {
        let s = component_status("PE analysis", ScanStatus::unscanned("boom"));
        assert_eq!(
            s,
            ScanStatus::Partial {
                reasons: vec!["PE analysis: boom".into()]
            }
        );
        assert!(component_status("x", ScanStatus::Complete).is_complete());
    }
}
