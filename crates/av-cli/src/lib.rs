// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Command-line scanner: builds the engine, walks the given paths (never following symlinks or
//! junctions), scans every file — and on Windows every NTFS alternate data stream — on a pool of
//! worker threads, and produces per-file records plus a summary.
//!
//! The binary (`main.rs`) only parses arguments and prints.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use av_core::{Reputation, ScanLimits, ScanStatus, Verdict};
use av_scan::archive::RarWorker;
use av_scan::capa::CapaRules;
use av_scan::emu::EmuWorker;
use av_scan::engine::{EmulationConfig, Engine, EngineConfig, ObjectReport};
use av_scan::hashdb::{DbKind, HashDb, to_hex};
use av_scan::ml::MlModels;
use av_scan::yara::{RuleSet, builtin_sources, load_dir};
use av_sig::SignerList;
use serde::Serialize;

pub mod behave;
pub mod boot;
pub mod driver;
pub mod fuzzy;
pub mod hashdb;
pub mod memscan;
pub mod net;
pub mod quarantine;
pub mod ransom;
pub mod recover;
pub mod remote;
pub mod service;
pub mod volume;
pub mod watch;
pub mod wsb;

/// JSON report schema version.
///
/// Schema 2 is not released yet (D-61, D-62): it is defined by the state of the report at the
/// end of Phase 1.5 — every Phase 1.5 work package may still add fields to it (additively) —
/// and it is frozen at the first release. Any change after that bumps the version.
pub const SCHEMA_VERSION: u32 = 2;

/// Options that build the engine.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Include the built-in rule pack.
    pub builtin_rules: bool,
    /// Extra rule directories.
    pub rule_dirs: Vec<PathBuf>,
    /// Optional hash database file (text or `AVHASHDB` v2 of kind `malicious`, D-72).
    pub hashdb: Option<PathBuf>,
    /// Optional clean-hash list (text, or `AVHASHDB` v2 of kind `clean`): listed objects are
    /// reported as `Known` (reputation only, never a verdict change; D-64, D-72).
    pub clean_hashdb: Option<PathBuf>,
    /// Optional signer list file merged into the bundled list (`docs/RULES.md` §4, D-64).
    pub signers: Option<PathBuf>,
    /// Optional TLSH family list merged into the bundled one (`docs/RULES.md` §6, D-75).
    pub fuzzy_families: Option<PathBuf>,
    /// Optional icon reference set merged into the bundled one (`docs/RULES.md` §7, D-78).
    pub icon_references: Option<PathBuf>,
    /// Scan limits.
    pub limits: ScanLimits,
    /// The fast execute-time profile of the driver dispatcher (Phase 9.5 WP C): hashes,
    /// signers, YARA and ML; no emulation, capability rules, fuzzy families or icon matching
    /// (the deep scan follows as a late result).
    pub exec_profile: bool,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            builtin_rules: true,
            rule_dirs: Vec::new(),
            hashdb: None,
            clean_hashdb: None,
            signers: None,
            fuzzy_families: None,
            icon_references: None,
            limits: ScanLimits::default(),
            exec_profile: false,
        }
    }
}

/// Opens a hash database file for `slot` (`what` names it in errors): the format is detected
/// by its magic, a v2 file is fully validated and must have the slot's kind (D-72). A file
/// that was given explicitly but lists nothing is refused (audit finding L-4, D-93): an empty
/// or comment-only list is almost always a broken download or the wrong file, and scanning
/// with it would silently drop every hash verdict or every clean-hash reputation.
fn load_hashdb(path: &Path, slot: DbKind, what: &str) -> Result<HashDb, String> {
    let db = HashDb::open(path, slot).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    if db.is_empty() {
        return Err(format!(
            "{what} {}: contains no entries; refusing to scan with an empty list",
            path.display()
        ));
    }
    Ok(db)
}

/// The bundled signer list plus the optional list file. A list file larger than
/// [`av_sig::MAX_SIGNER_LIST_BYTES`] is refused before it is read completely.
fn load_signers(extra: Option<&Path>) -> Result<SignerList, String> {
    let mut list = SignerList::bundled().map_err(|e| format!("bundled {e}"))?;
    if let Some(path) = extra {
        let mut text = String::new();
        let limit = u64::try_from(av_sig::MAX_SIGNER_LIST_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        std::io::Read::read_to_string(
            &mut std::io::Read::take(
                File::open(path)
                    .map_err(|e| format!("cannot read signer list {}: {e}", path.display()))?,
                limit,
            ),
            &mut text,
        )
        .map_err(|e| format!("cannot read signer list {}: {e}", path.display()))?;
        let other = SignerList::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        list.merge(other)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(list)
}

/// Builds the engine from options.
///
/// # Errors
/// Rule compile/validation errors, a rule directory without rule files, an empty rule set,
/// an unreadable or malformed hash database, clean-hash list, signer list, TLSH family list
/// or icon reference set, an invalid policy.
pub fn build_engine(opts: &EngineOptions) -> Result<Engine, String> {
    build_engine_with_ml(opts, None)
}

/// As [`build_engine`], with the static ML models (and their thresholds) delivered by a signed
/// definition set instead of the bundled ones (Phase 9, D-170); `None` uses the bundled models.
///
/// # Errors
/// As [`build_engine`].
pub fn build_engine_with_ml(opts: &EngineOptions, ml: Option<MlModels>) -> Result<Engine, String> {
    let mut sources = if opts.builtin_rules {
        builtin_sources()
    } else {
        Vec::new()
    };
    for dir in &opts.rule_dirs {
        let found = load_dir(dir).map_err(|e| e.to_string())?;
        // A mistyped directory must not silently disable YARA.
        if found.is_empty() {
            return Err(format!("no *.yar / *.yara rule files in {}", dir.display()));
        }
        sources.extend(found);
    }
    // The built-in set alone is compiled once per process (RuleSet::builtin).
    let rules = if opts.builtin_rules && opts.rule_dirs.is_empty() {
        RuleSet::builtin()
    } else {
        RuleSet::compile(&sources)
    }
    .map_err(|e| e.to_string())?;
    if rules.is_empty() {
        return Err("the rule set is empty; refusing to scan without YARA rules".to_string());
    }
    let hashdb = match &opts.hashdb {
        None => HashDb::new(),
        Some(p) => load_hashdb(p, DbKind::Malicious, "hash database")?,
    };
    let clean = match &opts.clean_hashdb {
        None => HashDb::new(),
        Some(p) => load_hashdb(p, DbKind::Clean, "clean-hash list")?,
    };
    let mut config = EngineConfig {
        limits: opts.limits.clone(),
        signers: load_signers(opts.signers.as_deref())?,
        // RAR containers go to `av-rar-worker` next to this executable, never one found on PATH
        // (D-80); without it they are reported as not scanned.
        rar_worker: RarWorker::beside_current_exe(),
        // The emulator worker is likewise `av-emu-worker` next to this executable, never one on
        // PATH (D-103, D-108). The emulation stage runs with its default cap and limits
        // (D-110); without the worker, or off Windows, packed-looking PEs are reported as
        // incomplete, never silently complete.
        emu_worker: EmuWorker::beside_current_exe(),
        emulation: Some(EmulationConfig::default()),
        fuzzy_families: fuzzy::load_fuzzy_families(opts.fuzzy_families.as_deref())?,
        icon_references: fuzzy::load_icon_references(opts.icon_references.as_deref())?,
        // The vendored capa-rules (D-114): `Info` signals that explain what a PE does. Rules
        // the matcher cannot evaluate exactly are listed by `av-cli rules check rules/`.
        capabilities: CapaRules::bundled(),
        // The committed static ML models with their calibrated thresholds (D-130..D-132): a
        // model that does not load fails the engine construction, never a silently missing vote.
        ml: Some(match ml {
            Some(models) => models,
            None => MlModels::bundled().map_err(|e| format!("bundled {e}"))?,
        }),
        ..EngineConfig::default()
    };
    if opts.exec_profile {
        config.emulation = None;
        config.capabilities = EngineConfig::default().capabilities;
        config.fuzzy_families = EngineConfig::default().fuzzy_families;
        config.icon_references = EngineConfig::default().icon_references;
    }
    // The OS trust provider is never replaced here (D-64, decision §6.7).
    Engine::new(config, rules, hashdb)
        .map(|engine| engine.with_clean_hashdb(clean))
        .map_err(|e| e.to_string())
}

fn has_ext(dir: &Path, exts: &[&str]) -> bool {
    std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().any(|e| {
            e.file_type().is_ok_and(|t| t.is_file())
                && e.path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| exts.iter().any(|w| x.eq_ignore_ascii_case(w)))
        })
    })
}

/// `av-cli rules check DIR`: validates every rule file found in `DIR`.
///
/// - `*.yar` / `*.yara` directly in `DIR` (or in `DIR/yara`) are compiled with full meta
///   validation, as for a scan.
/// - `*.toml` behaviour rules directly in `DIR` (or in `DIR/behavior`) are loaded and validated
///   (`av_behavior::RuleSet::load_dir`: mandatory `attack`, `false_positives`, tests, …).
/// - capa rules (`*.yml`, recursively) in `DIR/capa` are loaded with the capability matcher
///   (D-114): one `OK: …` line with the counts per scope, then one `SKIP <path>: <name>:
///   <reason>` line per rule that is not matched (unsupported features, call arguments,
///   dependencies, invalid rules) and a count per reason. Skipped capa rules are not an error:
///   upstream rules may use features the matcher does not have.
///
/// Returns one `OK: …` line per validated rule directory.
///
/// # Errors
/// The first invalid rule file, or no rule files at all.
pub fn check_rules(dir: &Path) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut yara_dirs = Vec::new();
    let mut behavior_dirs = Vec::new();
    for d in [dir.to_path_buf(), dir.join("yara")] {
        if has_ext(&d, &["yar", "yara"]) {
            yara_dirs.push(d);
        }
    }
    for d in [dir.to_path_buf(), dir.join("behavior")] {
        if has_ext(&d, &["toml"]) {
            behavior_dirs.push(d);
        }
    }
    let capa_dir = dir.join("capa");
    let capa_dir = capa_dir.is_dir().then_some(capa_dir);
    if yara_dirs.is_empty() && behavior_dirs.is_empty() && capa_dir.is_none() {
        return Err(format!(
            "no *.yar / *.yara rule files, no behaviour rule files (*.toml) and no capa rule \
             directory (capa/) in {}",
            dir.display()
        ));
    }
    if !yara_dirs.is_empty() {
        let opts = EngineOptions {
            builtin_rules: false,
            rule_dirs: yara_dirs,
            ..EngineOptions::default()
        };
        let engine = build_engine(&opts)?;
        lines.push(format!("OK: {} rules", engine.rules().len()));
    }
    for d in behavior_dirs {
        let set = av_behavior::RuleSet::load_dir(&d).map_err(|e| e.to_string())?;
        lines.push(format!(
            "OK: {} behavior rules in {}",
            set.len(),
            d.display()
        ));
    }
    if let Some(d) = capa_dir {
        let set = CapaRules::load_dir(&d)?;
        lines.extend(capa_report_lines(&set, &d));
    }
    Ok(lines)
}

/// The load report of a capa rule set (D-114): counts, every skipped rule with its first
/// reason, the number of skipped rules per reason, and the notes about the set as a whole.
#[must_use]
pub fn capa_report_lines(set: &CapaRules, dir: &Path) -> Vec<String> {
    let r = set.report();
    let mut lines = vec![format!(
        "OK: {} capa rules in {}: {} matched (file scope {}, call scope {}, span of calls \
         scope {}), {} skipped",
        r.files,
        dir.display(),
        r.supported,
        r.file_scope,
        r.call_scope,
        r.span_scope,
        r.skipped.len()
    )];
    for s in &r.skipped {
        lines.push(format!(
            "SKIP {}: {}: {}",
            s.path,
            s.name.as_deref().unwrap_or("-"),
            s.reason
        ));
    }
    for (category, n) in r.skipped_by_category() {
        lines.push(format!("SKIPPED {n:>4} {category}"));
    }
    for note in &r.notes {
        lines.push(format!("NOTE {note}"));
    }
    lines
}

/// One thing to scan: a regular file found while walking the inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Path on disk.
    pub path: PathBuf,
}

/// Result for one scanned file or stream.
#[derive(Debug, Clone, Serialize)]
pub struct FileRecord {
    /// Record type for JSON Lines output (`"file"`).
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Display path (`path:stream` for alternate data streams).
    pub path: String,
    /// Scan report (absent if the file could not be read at all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<ObjectReport>,
    /// Error that prevented the scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Wall-clock time in milliseconds.
    pub duration_ms: u64,
}

impl FileRecord {
    /// Verdict of the record (`None` if the file could not be scanned).
    #[must_use]
    pub fn verdict(&self) -> Option<Verdict> {
        self.report.as_ref().map(|r| r.verdict)
    }
}

/// Run summary.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// Record type (`"summary"`).
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Report schema version.
    pub schema: u32,
    /// Scanner version.
    pub engine_version: &'static str,
    /// SHA-256 over all rule sources.
    pub rules_fingerprint: String,
    /// Number of rules.
    pub rules: usize,
    /// Number of hash database entries.
    pub hashdb_entries: usize,
    /// Number of clean-hash list entries (D-64).
    pub clean_hashdb_entries: usize,
    /// Number of signer list entries (bundled + `--signers`, D-64).
    pub signer_entries: usize,
    /// Number of TLSH family list entries (bundled + `--fuzzy-families`, D-75).
    pub fuzzy_family_entries: usize,
    /// Number of icon reference entries (bundled + `--icon-references`, D-78).
    pub icon_reference_entries: usize,
    /// Number of capability rules the matcher evaluates (bundled capa-rules, D-114).
    pub capability_rules: usize,
    /// SHA-256 of the static ML models (main, monotone) the `Ml` stage runs (D-130); empty when
    /// the stage is off.
    pub ml_models: Vec<String>,
    /// Limits used.
    pub limits: ScanLimits,
    /// Records (files + streams).
    pub scanned: u64,
    /// Clean **and completely scanned** records (incomplete clean records are not counted here).
    pub clean: u64,
    /// Suspicious records.
    pub suspicious: u64,
    /// Malicious records.
    pub malicious: u64,
    /// Scanned records whose top-level object is `Known` (H-2, D-64; any verdict).
    pub known: u64,
    /// Scanned records whose top-level object is `Unknown` (any verdict).
    pub unknown: u64,
    /// Records with an incomplete scan (Partial/Unscanned somewhere in the tree).
    pub incomplete: u64,
    /// Records that could not be scanned at all, plus walk and output errors.
    pub errors: u64,
    /// Symlinks, junctions and special files inside the scanned trees that were not followed.
    pub skipped: u64,
}

impl Summary {
    pub(crate) fn new(engine: &Engine) -> Self {
        Self {
            kind: "summary",
            schema: SCHEMA_VERSION,
            engine_version: env!("CARGO_PKG_VERSION"),
            rules_fingerprint: engine.rules().fingerprint().to_string(),
            rules: engine.rules().len(),
            hashdb_entries: engine.hashdb().len(),
            clean_hashdb_entries: engine.clean_hashdb().len(),
            signer_entries: engine.config().signers.len(),
            fuzzy_family_entries: engine.config().fuzzy_families.len(),
            icon_reference_entries: engine.config().icon_references.len(),
            capability_rules: engine.config().capabilities.len(),
            ml_models: engine.config().ml.as_ref().map_or_else(Vec::new, |m| {
                vec![to_hex(&m.main().sha256()), to_hex(&m.monotone().sha256())]
            }),
            limits: engine.config().limits.clone(),
            scanned: 0,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            known: 0,
            unknown: 0,
            incomplete: 0,
            errors: 0,
            skipped: 0,
        }
    }

    pub(crate) fn add(&mut self, r: &FileRecord) {
        match &r.report {
            None => self.errors = self.errors.saturating_add(1),
            Some(rep) => {
                self.scanned = self.scanned.saturating_add(1);
                match rep.reputation {
                    Reputation::Known => self.known = self.known.saturating_add(1),
                    Reputation::Unknown => self.unknown = self.unknown.saturating_add(1),
                }
                let incomplete = rep.incomplete();
                if incomplete {
                    self.incomplete = self.incomplete.saturating_add(1);
                }
                match rep.verdict {
                    Verdict::Clean if !incomplete => self.clean = self.clean.saturating_add(1),
                    Verdict::Clean => {}
                    Verdict::Suspicious => self.suspicious = self.suspicious.saturating_add(1),
                    Verdict::Malicious => self.malicious = self.malicious.saturating_add(1),
                }
            }
        }
    }

    /// Records an output (write/serialization) failure: the report is incomplete.
    pub fn add_output_error(&mut self) {
        self.errors = self.errors.saturating_add(1);
    }

    /// Process exit code: 2 if anything is malicious, else 1 if suspicious, else 3 if anything
    /// could not be scanned completely (errors or incomplete scans — "could not analyze" must
    /// never look clean, D-21), else 0.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.malicious > 0 {
            2
        } else if self.suspicious > 0 {
            1
        } else if self.errors > 0 || self.incomplete > 0 {
            3
        } else {
            0
        }
    }
}

/// Result of [`collect_targets`].
#[derive(Debug, Default)]
pub struct Collected {
    /// Regular files to scan.
    pub targets: Vec<Target>,
    /// Walk errors and inputs that cannot be scanned (e.g. an input that is a symlink).
    pub errors: Vec<FileRecord>,
    /// Symlinks, junctions, other reparse points (Windows) and special files inside the trees
    /// that were not followed.
    pub skipped: u64,
}

/// Walks the inputs. Symlinks and junctions are never followed — not even when given as an
/// input (a scanner that follows links can be steered outside the requested tree). An input that
/// is not a regular file or directory becomes an error record; links inside a tree are counted
/// as skipped.
///
/// On Windows every input is resolved once (as typed, Win32 semantics) and walked through its
/// verbatim `\\?\` form ([`av_fs::verbatim_path`]), so the target paths carry the exact on-disk
/// names: a file called `evil.exe.` or `name ` is scanned itself, not its dot-less neighbour
/// (THREAT_MODEL T-68). Records show the readable form ([`av_fs::display_path`]), which is
/// absolute on Windows.
///
/// On Windows every entry inside a tree whose attributes carry `FILE_ATTRIBUTE_REPARSE_POINT` is
/// skipped as a link, also when it is not a symlink or junction (for example a Microsoft Store
/// app-execution alias under `WindowsApps`, which cannot be opened at all, OS error 1920): the
/// safe open refuses every reparse point anyway ([`av_fs::open_file_no_follow`]), so scanning
/// it could only produce an error record. The attributes come from the directory listing; the
/// entry is not opened.
#[must_use]
pub fn collect_targets(inputs: &[PathBuf]) -> Collected {
    let mut out = Collected::default();
    for input in inputs {
        let mut walker = walkdir::WalkDir::new(av_fs::verbatim_path(input))
            .follow_links(false)
            .follow_root_links(false)
            .into_iter();
        while let Some(entry) = walker.next() {
            match entry {
                Ok(e) if e.depth() > 0 && is_reparse_point(&e) => {
                    if e.file_type().is_dir() {
                        walker.skip_current_dir();
                    }
                    out.skipped = out.skipped.saturating_add(1);
                }
                Ok(e) if e.file_type().is_file() => out.targets.push(Target {
                    path: e.into_path(),
                }),
                Ok(e) if e.file_type().is_dir() => {}
                Ok(e) if e.depth() == 0 => out.errors.push(error_record(
                    av_fs::display_path(e.path()),
                    "not a regular file or directory (symlinks and junctions are not followed)"
                        .to_string(),
                )),
                Ok(_) => out.skipped = out.skipped.saturating_add(1),
                Err(e) => out.errors.push(error_record(
                    e.path()
                        .map_or_else(|| input.display().to_string(), av_fs::display_path),
                    e.to_string(),
                )),
            }
        }
    }
    out
}

/// Whether a listed entry is a reparse point of any kind (Windows; never elsewhere: Unix links
/// are already reported as such by the file type).
fn is_reparse_point(entry: &walkdir::DirEntry) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        /// `FILE_ATTRIBUTE_REPARSE_POINT`.
        const REPARSE_POINT: u32 = 0x400;
        // walkdir keeps the attributes of the directory listing for entries below the root.
        entry
            .metadata()
            .is_ok_and(|m| m.file_attributes() & REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        false
    }
}

fn error_record(path: String, error: String) -> FileRecord {
    FileRecord {
        kind: "file",
        path,
        report: None,
        error: Some(error),
        duration_ms: 0,
    }
}

/// Opens `path` for scanning. The engine reads through this handle ([`Engine::scan_file`]: at
/// most `max_file_size` bytes are held in memory; a larger padded PE is measured from its end,
/// D-57), and later checks (OS signature trust) use the same object.
///
/// With `no_follow`, the file is opened with [`av_fs::open_file_no_follow`]: no component of the
/// path may be a symlink, junction or other reparse point. The real-time watcher uses this
/// because its paths come from change events that an attacker can race; the on-demand scan
/// already refuses links while walking.
///
/// With `expect` (which implies `no_follow`), the opened object must also have this identity:
/// the caller was told which file is meant, not only where it was.
fn open_for_scan(
    path: &Path,
    no_follow: bool,
    expect: Option<av_fs::FileId>,
) -> std::io::Result<File> {
    if no_follow || expect.is_some() {
        let opened = av_fs::open_file_no_follow(path, false)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if expect.is_some_and(|id| id != opened.id()) {
            return Err(std::io::Error::other(IDENTITY_MISMATCH));
        }
        opened.file().try_clone()
    } else {
        File::open(path)
    }
}

/// The error of a scan whose file is not the one the requester identified.
pub(crate) const IDENTITY_MISMATCH: &str =
    "the file at the path is not the file that was requested (file id mismatch)";

fn scan_path(
    engine: &Engine,
    scanner: &mut av_scan::yara::YaraScanner<'_>,
    path: &Path,
    display: String,
    is_stream: bool,
    no_follow: bool,
    expect: Option<av_fs::FileId>,
) -> FileRecord {
    let started = Instant::now();
    let name = if is_stream {
        display.rsplit(':').next().unwrap_or_default().to_string()
    } else {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let parent = path.parent().map(|p| p.to_string_lossy().into_owned());
    let scanned = open_for_scan(path, no_follow && !is_stream, expect)
        .and_then(|file| engine.scan_file(scanner, &name, &file, Some(path), parent.as_deref()));
    let record = match scanned {
        Err(e) => error_record(display, e.to_string()),
        Ok(report) => FileRecord {
            kind: "file",
            path: display,
            report: Some(report),
            error: None,
            duration_ms: 0,
        },
    };
    FileRecord {
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        ..record
    }
}

pub(crate) fn scan_target(
    engine: &Engine,
    scanner: &mut av_scan::yara::YaraScanner<'_>,
    target: &Target,
    out: &mpsc::Sender<FileRecord>,
    no_follow: bool,
) {
    let display = av_fs::display_path(&target.path);
    // A closed receiver means the consumer is gone; nothing useful left to do.
    let _ = out.send(scan_path(
        engine,
        scanner,
        &target.path,
        display.clone(),
        false,
        no_follow,
        None,
    ));
    // The main stream was opened without following links; streams are listed and opened by
    // path. In watch mode refuse a path that is (now) a link, which narrows the swap window
    // (T-62; handle-relative stream access is a Phase 9 item).
    if no_follow && std::fs::symlink_metadata(&target.path).is_ok_and(|m| !m.file_type().is_file())
    {
        let _ = out.send(error_record(
            format!("{display}:*"),
            "path is no longer a regular file; streams not scanned".to_string(),
        ));
        return;
    }
    match av_fs::streams::alternate_streams(&target.path) {
        Ok(list) => {
            if list.truncated {
                let _ = out.send(error_record(
                    format!("{display}:*"),
                    format!(
                        "more than {} alternate data streams; the rest were not scanned",
                        av_fs::streams::MAX_STREAMS
                    ),
                ));
            }
            // Absolute base path: a relative `a:stream` would mean "drive A:". An absolute path
            // holds exact on-disk names and must not be normalised again (T-68).
            let base = if target.path.is_absolute() {
                av_fs::verbatim_exact(&target.path)
            } else {
                std::path::absolute(&target.path).unwrap_or_else(|_| target.path.clone())
            };
            let base_display = av_fs::display_path(&base);
            for s in list.streams {
                let stream_display = format!("{base_display}:{}", s.name);
                let mut stream_path = base.clone().into_os_string();
                stream_path.push(":");
                stream_path.push(&s.name);
                let stream_path = PathBuf::from(stream_path);
                let _ = out.send(scan_path(
                    engine,
                    scanner,
                    &stream_path,
                    stream_display,
                    true,
                    no_follow,
                    None,
                ));
            }
        }
        Err(e) => {
            let _ = out.send(error_record(
                format!("{display}:*"),
                format!("cannot list streams: {e}"),
            ));
        }
    }
}

/// Scans all collected targets on `threads` workers (each with its own YARA scanner) and streams
/// records to `on_record` on the calling thread as they complete. Returns the summary.
pub fn run_scan(
    engine: &Engine,
    collected: &Collected,
    threads: usize,
    on_record: &mut dyn FnMut(&FileRecord),
) -> Summary {
    let mut summary = Summary::new(engine);
    summary.skipped = collected.skipped;
    for r in &collected.errors {
        summary.add(r);
        on_record(r);
    }
    let targets = collected.targets.as_slice();
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<FileRecord>();
    std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            let tx = tx.clone();
            let next = &next;
            scope.spawn(move || {
                let mut scanner = engine.scanner();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(target) = targets.get(i) else { break };
                    scan_target(engine, &mut scanner, target, &tx, false);
                }
            });
        }
        drop(tx);
        for record in rx {
            summary.add(&record);
            on_record(&record);
        }
    });
    summary
}

/// Makes untrusted names safe to print on a terminal: control characters and Unicode
/// bidirectional/invisible formatting characters (RTLO etc.) are shown as `\u{XXXX}`, so a name
/// like `invoice<U+202E>exe.pdf` cannot visually disguise itself in our own output.
#[must_use]
pub fn display_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let dangerous = c.is_control()
            || matches!(c,
                '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}');
        if dangerous {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Human-readable label for a record, or `None` if it should not be printed (clean and
/// complete, unless `verbose`).
#[must_use]
pub fn label(record: &FileRecord, verbose: bool) -> Option<&'static str> {
    match (record.verdict(), &record.error) {
        (Some(Verdict::Malicious), _) => Some("MALICIOUS "),
        (Some(Verdict::Suspicious), _) => Some("SUSPICIOUS"),
        (None, _) => Some("ERROR     "),
        _ if record.report.as_ref().is_some_and(ObjectReport::incomplete) => Some("PARTIAL   "),
        _ if verbose => Some("clean     "),
        _ => None,
    }
}

/// The reputation part of a human label (D-64): `unknown` or `known: <basis>`; `None` for a
/// record without a report.
#[must_use]
pub fn reputation_text(record: &FileRecord) -> Option<String> {
    record.report.as_ref().map(|r| match r.reputation_basis {
        Some(basis) => format!("known: {}", basis.as_str()),
        None => r.reputation.as_str().to_owned(),
    })
}

/// The skipped-stages part of a human label (H-1, D-84): `skipped fuzzy, icon, emulation,
/// capabilities (clean_hash)` when the allow-only early exit skipped stages of the top-level object; `None`
/// otherwise.
#[must_use]
pub fn skipped_text(record: &FileRecord) -> Option<String> {
    let report = record.report.as_ref()?;
    let first = report.skipped_stages.first()?;
    let stages: Vec<&str> = report
        .skipped_stages
        .iter()
        .map(|s| s.stage.as_str())
        .collect();
    Some(format!(
        "skipped {} ({})",
        stages.join(", "),
        first.allow.as_str()
    ))
}

/// Lines describing why a record is not clean: one line per object in the tree that has its own
/// non-clean decision or an incomplete status, with the container path.
#[must_use]
pub fn explain(record: &FileRecord) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(e) = &record.error {
        lines.push(format!("error: {}", display_safe(e)));
    }
    if let Some(rep) = &record.report {
        rep.walk(&mut |path, node| {
            let own_flag = !node.reasons.is_empty() && node.score > 0
                || node
                    .signals
                    .iter()
                    .any(|s| s.direction == av_core::Direction::Malicious);
            let location = display_safe(&path.join(" / "));
            if own_flag {
                lines.push(format!(
                    "{location}: score {} [{}]",
                    node.score,
                    node.reasons.join(", ")
                ));
            }
            if let ScanStatus::Partial { reasons } | ScanStatus::Unscanned { reasons } =
                &node.status
            {
                lines.push(format!(
                    "{location}: incomplete ({})",
                    display_safe(&reasons.join("; "))
                ));
            }
        });
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("av-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// D-108: both worker programs come from next to this executable, never from PATH; the
    /// emulation stage is on with its default cap and limits (D-110).
    #[test]
    fn workers_are_located_beside_the_executable() {
        let engine = build_engine(&EngineOptions::default()).unwrap();
        assert_eq!(engine.config().emulation, Some(EmulationConfig::default()));
        // D-114: the bundled capability rules are on.
        assert_eq!(engine.config().capabilities, CapaRules::bundled());
        assert!(!engine.config().capabilities.is_empty());
        assert_eq!(engine.config().emu_worker, EmuWorker::beside_current_exe());
        assert_eq!(engine.config().rar_worker, RarWorker::beside_current_exe());
        assert!(matches!(
            &engine.config().emu_worker,
            EmuWorker::Program(path) if path.is_absolute()
        ));
    }

    fn scan_dir(dir: &Path) -> (Summary, Vec<FileRecord>) {
        let engine = build_engine(&EngineOptions::default()).unwrap();
        let collected = collect_targets(&[dir.to_path_buf()]);
        let mut records = Vec::new();
        let s = run_scan(&engine, &collected, 2, &mut |r| records.push(r.clone()));
        (s, records)
    }

    /// T-68: a file whose name ends in a dot or a space (created through a verbatim path) is
    /// scanned itself — found by the directory walk and given directly as a verbatim input —
    /// and never confused with its dot-less clean neighbour.
    #[cfg(windows)]
    #[test]
    fn names_ending_in_a_dot_or_space_are_scanned_themselves() {
        let typed = temp_dir("t68");
        let d = av_fs::verbatim_path(&typed);
        assert!(d.as_os_str().to_string_lossy().starts_with(r"\\?\"));
        std::fs::write(d.join("evil.exe"), b"hello").unwrap();
        std::fs::write(d.join("evil.exe."), av_testkit::eicar()).unwrap();
        std::fs::write(d.join("name "), av_testkit::eicar()).unwrap();

        let verdict_by_name = |records: &[FileRecord]| {
            records
                .iter()
                .map(|r| {
                    let name = r.path.rsplit('\\').next().unwrap().to_string();
                    assert!(!r.path.starts_with(r"\\?\"), "report shows {}", r.path);
                    (name, r.verdict())
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        // The directory as a user types it.
        let (s, records) = scan_dir(&typed);
        assert_eq!(
            verdict_by_name(&records),
            [
                ("evil.exe".to_string(), Some(Verdict::Clean)),
                ("evil.exe.".to_string(), Some(Verdict::Malicious)),
                ("name ".to_string(), Some(Verdict::Malicious)),
            ]
            .into_iter()
            .collect()
        );
        assert_eq!((s.scanned, s.malicious, s.errors), (3, 2, 0));

        // Each file given directly as a verbatim input.
        for name in ["evil.exe.", "name "] {
            let (s, records) = scan_dir(&d.join(name));
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].verdict(), Some(Verdict::Malicious), "{name:?}");
            assert!(records[0].path.ends_with(&format!(r"\{name}")));
            assert_eq!((s.malicious, s.errors), (1, 0));
        }
        // Typed without the prefix, Win32 semantics apply: the trailing dot is not part of the
        // name, so this is the clean neighbour.
        let (_, records) = scan_dir(&typed.join("evil.exe."));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].verdict(), Some(Verdict::Clean));
        assert!(records[0].path.ends_with(r"\evil.exe"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn finds_eicar_plain_and_in_zip_and_skips_clean() {
        let d = temp_dir("basic");
        std::fs::write(d.join("eicar.com"), av_testkit::eicar()).unwrap();
        std::fs::write(d.join("clean.txt"), b"hello").unwrap();
        std::fs::write(
            d.join("a.zip"),
            av_testkit::zip(&[("x/eicar.com", &av_testkit::eicar())]),
        )
        .unwrap();
        let (s, records) = scan_dir(&d);
        assert_eq!(s.scanned, 3);
        assert_eq!(s.clean, 1);
        assert_eq!(
            s.malicious, 2,
            "plain and zipped EICAR must both be malicious"
        );
        assert_eq!(s.exit_code(), 2);
        let plain = records
            .iter()
            .find(|r| r.path.ends_with("eicar.com"))
            .unwrap();
        assert_eq!(plain.verdict(), Some(Verdict::Malicious));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let d = temp_dir("links");
        let outside = temp_dir("links-outside");
        std::fs::write(outside.join("eicar.com"), av_testkit::eicar()).unwrap();
        std::os::unix::fs::symlink(&outside, d.join("link")).unwrap();
        let (s, _) = scan_dir(&d);
        assert_eq!(s.scanned, 0);
        assert_eq!(s.skipped, 1);
        // A symlink given directly as input is an error, not silently "clean".
        let (s, records) = scan_dir(&d.join("link"));
        assert_eq!(s.scanned, 0);
        assert_eq!(s.errors, 1);
        assert_eq!(s.exit_code(), 3);
        assert!(
            records[0]
                .error
                .as_deref()
                .unwrap()
                .contains("not followed")
        );
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn missing_input_is_an_error_record() {
        let (s, records) = scan_dir(Path::new("/definitely/not/here/av-cli"));
        assert_eq!(s.errors, 1);
        assert_eq!(s.exit_code(), 3);
        assert!(records[0].error.is_some());
    }

    #[test]
    fn incomplete_scans_are_not_clean_and_exit_3() {
        let d = temp_dir("incomplete");
        // Truncated gzip: the container cannot be fully decompressed.
        let mut gz = av_testkit::gzip(&vec![b'a'; 100_000]);
        gz.truncate(gz.len() / 2);
        std::fs::write(d.join("broken.gz"), gz).unwrap();
        let (s, records) = scan_dir(&d);
        assert_eq!(s.scanned, 1);
        assert_eq!(s.incomplete, 1);
        assert_eq!(
            s.clean, 0,
            "an incomplete scan must not be counted as clean"
        );
        assert_eq!(s.exit_code(), 3);
        assert_eq!(label(&records[0], false), Some("PARTIAL   "));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rules_check_covers_yara_and_behavior() {
        let repo_rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        // The repository's rule tree: YARA, the behaviour pack and the vendored capa-rules
        // (D-114: one OK line, one SKIP line per rule the matcher does not evaluate, one
        // SKIPPED count per reason).
        let lines = check_rules(&repo_rules).unwrap();
        let capa = CapaRules::load_dir(&repo_rules.join("capa")).unwrap();
        assert_eq!(
            capa,
            CapaRules::bundled(),
            "rules/capa is what is compiled in"
        );
        let report = capa.report();
        assert_eq!(
            lines.len(),
            3 + report.skipped.len() + report.skipped_by_category().len(),
            "{lines:?}"
        );
        assert!(lines[0].starts_with("OK: ") && lines[0].ends_with(" rules"));
        assert!(lines[1].starts_with("OK: 12 behavior rules"), "{lines:?}");
        assert!(
            lines[2].starts_with("OK: 663 capa rules in "),
            "{}",
            lines[2]
        );
        assert!(
            lines[2].ends_with(
                ": 273 matched (file scope 118, call scope 80, span of calls scope 75), 390 \
                 skipped"
            ),
            "{}",
            lines[2]
        );
        assert_eq!(lines.iter().filter(|l| l.starts_with("SKIP ")).count(), 390);
        assert!(
            lines.contains(&"SKIPPED   21 feature mnemonic".to_owned()),
            "{lines:?}"
        );
        // A YARA-only directory behaves as before.
        let lines = check_rules(&repo_rules.join("yara")).unwrap();
        assert_eq!(lines.len(), 1);
        let lines = check_rules(&repo_rules.join("behavior")).unwrap();
        assert_eq!(lines.len(), 1);

        let d = temp_dir("rulescheck");
        assert!(check_rules(&d).unwrap_err().contains("no *.yar"));
        // A capa directory alone is checked; an empty one is an error.
        std::fs::create_dir_all(d.join("capa")).unwrap();
        assert!(check_rules(&d).unwrap_err().contains("no *.yml"));
        std::fs::write(
            d.join("capa").join("r.yml"),
            "rule:\n  meta:\n    name: x\n    authors: [a]\n    scopes:\n      static: file\n      \
             dynamic: file\n  features:\n    - mnemonic: xor\n",
        )
        .unwrap();
        let lines = check_rules(&d).unwrap();
        assert_eq!(
            lines,
            vec![
                format!(
                    "OK: 1 capa rules in {}: 0 matched (file scope 0, call scope 0, span of calls \
                     scope 0), 1 skipped",
                    d.join("capa").display()
                ),
                "SKIP r.yml: -: invalid rule: feature mnemonic not supported for scopes static \
                 file, dynamic file"
                    .to_owned(),
                "SKIPPED    1 invalid".to_owned(),
            ]
        );
        std::fs::remove_dir_all(d.join("capa")).unwrap();
        let good = std::fs::read_to_string(
            repo_rules
                .join("behavior")
                .join("B-0002_shadow_copy_delete.toml"),
        )
        .unwrap()
        // A Windows checkout may have CRLF line endings; the edits below match on "\n" and
        // must really change the rule (asserted), or this test would check nothing.
        .replace("\r\n", "\n");
        std::fs::write(d.join("r.toml"), &good).unwrap();
        assert_eq!(check_rules(&d).unwrap().len(), 1);
        // A behaviour rule without ATT&CK tags or without tests is rejected.
        let no_attack = good.replace("attack = [\"T1490\"]\n", "");
        assert_ne!(no_attack, good, "the attack line must have been removed");
        std::fs::write(d.join("r.toml"), &no_attack).unwrap();
        assert!(check_rules(&d).unwrap_err().contains("attack"));
        let start = good.find("[rule.tests]").unwrap();
        std::fs::write(d.join("r.toml"), &good[..start]).unwrap();
        assert!(check_rules(&d).unwrap_err().contains("tests"));
        // A bad YARA file next to good behaviour rules still fails.
        std::fs::write(d.join("r.toml"), &good).unwrap();
        std::fs::write(d.join("bad.yar"), "rule x { condition: true }").unwrap();
        assert!(check_rules(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn exit_code_precedence() {
        let engine = build_engine(&EngineOptions::default()).unwrap();
        let mut s = Summary::new(&engine);
        assert_eq!(s.exit_code(), 0);
        s.incomplete = 1;
        assert_eq!(s.exit_code(), 3);
        s.suspicious = 1;
        assert_eq!(s.exit_code(), 1);
        s.malicious = 1;
        assert_eq!(s.exit_code(), 2);
        let mut s = Summary::new(&engine);
        s.add_output_error();
        assert_eq!(s.exit_code(), 3);
    }

    #[test]
    fn labels() {
        let clean = FileRecord {
            kind: "file",
            path: "x".into(),
            report: None,
            error: Some("boom".into()),
            duration_ms: 0,
        };
        assert_eq!(label(&clean, false), Some("ERROR     "));
        assert_eq!(reputation_text(&clean), None);
    }

    #[test]
    fn json_lines_are_valid_json() {
        let d = temp_dir("json");
        std::fs::write(d.join("eicar.com"), av_testkit::eicar()).unwrap();
        let (s, records) = scan_dir(&d);
        let line = serde_json::to_string(&records[0]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "file");
        assert_eq!(v["report"]["verdict"], "malicious");
        let sv: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(sv["schema"], SCHEMA_VERSION);
        assert_eq!(sv["rules_fingerprint"].as_str().unwrap().len(), 64);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Report schema 2 (D-55, D-57): carved children carry `carved`, a padded file carries
    /// `trim`; a padded PE larger than `max_file_size` is read through its handle and detected;
    /// the exit code is unchanged (2 = malicious).
    #[test]
    fn schema_2_reports_carved_objects_and_trimmed_padding() {
        let d = temp_dir("schema2");
        let mut f = File::create(d.join("bloated.exe")).unwrap();
        std::io::Write::write_all(&mut f, &av_testkit::pe(&av_testkit::eicar())).unwrap();
        f.set_len(10 * 1024 * 1024).unwrap();
        drop(f);
        let opts = EngineOptions {
            limits: ScanLimits {
                max_file_size: 1024 * 1024,
                ..ScanLimits::default()
            },
            ..EngineOptions::default()
        };
        let engine = build_engine(&opts).unwrap();
        let collected = collect_targets(std::slice::from_ref(&d));
        let mut records = Vec::new();
        let s = run_scan(&engine, &collected, 1, &mut |r| records.push(r.clone()));
        assert_eq!(SCHEMA_VERSION, 2);
        assert_eq!((s.scanned, s.malicious, s.incomplete), (1, 1, 0));
        assert_eq!(s.exit_code(), 2);
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&records[0]).unwrap()).unwrap();
        let report = &v["report"];
        assert_eq!(report["size"], 10 * 1024 * 1024);
        assert_eq!(report["trim"]["byte"], 0);
        assert_eq!(report["trim"]["content_size"], 0x400 + 68);
        assert!(
            report.get("carved").is_none(),
            "top-level object is not carved"
        );
        let trimmed = &report["children"][0];
        assert_eq!(trimmed["name"], "<trimmed>");
        assert_eq!(trimmed["carved"]["kind"], "trimmed");
        let overlay = &trimmed["children"][0];
        assert_eq!(overlay["name"], "<overlay:0x400>");
        assert_eq!(overlay["carved"]["kind"], "overlay");
        assert_eq!(overlay["carved"]["offset"], 0x400);
        assert_eq!(overlay["carved"]["length"], 68);
        assert_eq!(overlay["reasons"][0], "EICAR_TEST_FILE");
        assert!(
            report.get("hashed_bytes").is_none(),
            "the streaming hash covers the whole file"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Report schema 2 additions of D-58: `slack` / `certificate` carved kinds with their child
    /// names, and `hashed_bytes` on a prefix scan.
    #[test]
    fn schema_2_reports_slack_certificate_and_partial_hashes() {
        let d = temp_dir("schema2-d58");
        let mut slack = av_testkit::pe(&av_testkit::eicar());
        let raw = u32::try_from(slack.len() - av_testkit::PE_SECTION_RAW).unwrap();
        av_testkit::pe_set_raw_size(&mut slack, raw);
        std::fs::write(d.join("a-slack.exe"), &slack).unwrap();
        let (cert, range) = av_testkit::pe_with_cert_table(b"", &[0x5A; 64], b"");
        std::fs::write(d.join("b-cert.exe"), &cert).unwrap();
        let mut big = av_testkit::pe(b"");
        big.extend((0..5000u32).map(|i| (i % 251) as u8));
        std::fs::write(d.join("c-big.exe"), &big).unwrap();
        let opts = EngineOptions {
            limits: ScanLimits {
                max_file_size: 4096,
                ..ScanLimits::default()
            },
            ..EngineOptions::default()
        };
        let engine = build_engine(&opts).unwrap();
        let collected = collect_targets(std::slice::from_ref(&d));
        let mut records = Vec::new();
        let _ = run_scan(&engine, &collected, 1, &mut |r| records.push(r.clone()));
        records.sort_by(|a, b| a.path.cmp(&b.path));
        let json: Vec<serde_json::Value> = records
            .iter()
            .map(|r| serde_json::from_str(&serde_json::to_string(r).unwrap()).unwrap())
            .collect();

        let child = &json[0]["report"]["children"][0];
        assert_eq!(child["name"], "<slack:0x400>");
        assert_eq!(child["carved"]["kind"], "slack");
        assert_eq!(child["reasons"][0], "EICAR_TEST_FILE");

        let child = &json[1]["report"]["children"][0];
        assert_eq!(child["name"], format!("<cert:0x{:X}>", range.start));
        assert_eq!(child["carved"]["kind"], "certificate");

        let report = &json[2]["report"];
        assert_eq!(report["hashed_bytes"], 4096);
        assert_eq!(report["size"], 4096);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Report schema 2 additions of D-59/D-60 (additive; schema number and exit codes
    /// unchanged): `stats` on the top-level object, `duplicate_of` and `duplicate_of_index`
    /// (D-62) on a duplicate, `file_offset` on objects with a position in the file, `evidence`
    /// on signals.
    #[test]
    fn schema_2_reports_duplicates_stats_and_evidence() {
        let d = temp_dir("schema2-wpb");
        let eicar = av_testkit::eicar();
        std::fs::write(
            d.join("a.zip"),
            av_testkit::zip(&[("one.com", &eicar), ("two.com", &eicar)]),
        )
        .unwrap();
        std::fs::write(d.join("b.com"), &eicar).unwrap();
        let (s, mut records) = scan_dir(&d);
        assert_eq!(SCHEMA_VERSION, 2);
        assert_eq!((s.scanned, s.malicious), (2, 2));
        assert_eq!(s.exit_code(), 2);
        records.sort_by(|a, b| a.path.cmp(&b.path));
        let json: Vec<serde_json::Value> = records
            .iter()
            .map(|r| serde_json::from_str(&serde_json::to_string(r).unwrap()).unwrap())
            .collect();

        let zip = &json[0]["report"];
        assert_eq!(zip["stats"]["yara_scans"], 2);
        assert_eq!(zip["stats"]["nested_yara_scans"], 1);
        assert_eq!(zip["stats"]["duplicates"], 1);
        assert_eq!(zip["stats"]["dedup_rescans"], 0);
        assert_eq!(zip["stats"]["dedup_uncached"], 0);
        assert_eq!(zip["file_offset"], 0);
        let (one, two) = (&zip["children"][0], &zip["children"][1]);
        assert!(one.get("duplicate_of").is_none());
        assert!(
            one.get("file_offset").is_none(),
            "archive members have no file offset"
        );
        assert!(
            one.get("stats").is_none(),
            "stats only on the top-level object"
        );
        assert_eq!(two["duplicate_of"], serde_json::json!(["a.zip", "one.com"]));
        assert_eq!(two["duplicate_of_index"], 1);
        assert!(one.get("duplicate_of_index").is_none());
        assert_eq!(two["verdict"], "malicious");
        assert!(two.get("children").is_none());

        let bare = &json[1]["report"];
        let ev = &bare["signals"][0]["evidence"];
        assert_eq!(
            *ev,
            serde_json::json!([{"offset": 0, "length": 68, "pattern_id": "$eicar"}])
        );
        assert!(bare["signals"][0].get("evidence_truncated").is_none());
        assert_eq!(bare["stats"]["duplicates"], 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Report schema 2 additions of D-64 (additive; schema number and exit codes unchanged):
    /// `reputation` / `reputation_basis` on every object, `known` / `unknown`,
    /// `clean_hashdb_entries` and `signer_entries` in the summary; the signer list and the
    /// clean-hash list are loaded from files; a block-listed synthetic signer is Malicious
    /// (exit code 2) and a clean-listed file is Known.
    #[test]
    fn schema_2_reports_reputation_and_signer_lists() {
        use av_testkit::authenticode::{self as testpe, Bits, SignerSpec};
        let d = temp_dir("schema2-wpc");
        let data = d.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let spec = SignerSpec::default();
        let (pe, _) = testpe::pe_authenticode(Bits::Pe64, &spec);
        std::fs::write(data.join("a-stolen.exe"), &pe).unwrap();
        std::fs::write(data.join("b-known.txt"), b"clean and listed").unwrap();
        std::fs::write(data.join("c-plain.txt"), b"clean, not listed").unwrap();
        let signers = d.join("signers.toml");
        std::fs::write(
            &signers,
            format!(
                "schema = 1\n[[signer]]\nid = \"SL-TEST\"\ncategory = \"revoked-malicious\"\n\
                 sha256 = \"{}\"\nreason = \"test certificate\"\n",
                spec.thumbprint_hex()
            ),
        )
        .unwrap();
        let clean = d.join("clean.txt");
        std::fs::write(
            &clean,
            format!(
                "{}  listed\n",
                av_scan::hashdb::to_hex(&av_scan::hashdb::sha256(b"clean and listed"))
            ),
        )
        .unwrap();
        let opts = EngineOptions {
            signers: Some(signers.clone()),
            clean_hashdb: Some(clean.clone()),
            ..EngineOptions::default()
        };
        let engine = build_engine(&opts).unwrap();
        let collected = collect_targets(std::slice::from_ref(&data));
        let mut records = Vec::new();
        let s = run_scan(&engine, &collected, 1, &mut |r| records.push(r.clone()));
        assert_eq!(SCHEMA_VERSION, 2);
        assert_eq!((s.scanned, s.malicious, s.clean), (3, 1, 2));
        assert_eq!((s.known, s.unknown), (1, 2));
        assert_eq!((s.clean_hashdb_entries, s.signer_entries), (1, 1));
        assert_eq!(s.exit_code(), 2);
        records.sort_by(|a, b| a.path.cmp(&b.path));
        let json: Vec<serde_json::Value> = records
            .iter()
            .map(|r| serde_json::from_str(&serde_json::to_string(r).unwrap()).unwrap())
            .collect();
        let stolen = &json[0]["report"];
        assert_eq!(stolen["verdict"], "malicious");
        assert_eq!(
            stolen["reasons"],
            serde_json::json!(["SIG-SIGNER-BLOCKLIST"])
        );
        assert_eq!(stolen["reputation"], "unknown");
        assert!(stolen.get("reputation_basis").is_none());
        let block = stolen["signals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "SIG-SIGNER-BLOCKLIST")
            .unwrap();
        assert_eq!(block["source"], "signer_list");
        assert_eq!(json[1]["report"]["reputation"], "known");
        assert_eq!(json[1]["report"]["reputation_basis"], "clean_hash");
        assert_eq!(json[2]["report"]["reputation"], "unknown");
        assert_eq!(
            reputation_text(&records[1]).as_deref(),
            Some("known: clean_hash")
        );
        assert_eq!(reputation_text(&records[2]).as_deref(), Some("unknown"));
        let sv: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(
            (sv["known"].as_u64(), sv["unknown"].as_u64()),
            (Some(1), Some(2))
        );
        assert_eq!(sv["signer_entries"], 1);

        // Bad list files fail the engine build; the bundled list alone is the default.
        std::fs::write(&signers, "schema = 1\nsurprise = true\n").unwrap();
        assert!(build_engine(&opts).unwrap_err().contains("signers.toml"));
        std::fs::write(&signers, " ".repeat(av_sig::MAX_SIGNER_LIST_BYTES + 1)).unwrap();
        assert!(build_engine(&opts).unwrap_err().contains("larger than"));
        std::fs::write(&clean, "not a hash\n").unwrap();
        let opts = EngineOptions {
            clean_hashdb: Some(clean),
            ..EngineOptions::default()
        };
        assert!(build_engine(&opts).unwrap_err().contains("clean.txt"));
        let missing = EngineOptions {
            signers: Some(d.join("missing.toml")),
            ..EngineOptions::default()
        };
        assert!(
            build_engine(&missing)
                .unwrap_err()
                .contains("cannot read signer list")
        );
        let engine = build_engine(&EngineOptions::default()).unwrap();
        assert_eq!(
            engine.config().signers.len(),
            SignerList::bundled().unwrap().len()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Phase 7 WP D (D-130): `av-cli` runs the committed ML models (summary `ml_models`), every
    /// native PE gets its margins in the JSON report (`ml`), and an `ML-MALWARE-*` signal is
    /// reported with its source, score and reason and explained in the human output. To reach a
    /// band on a harmless fixture, the second engine uses the same models with test thresholds.
    #[test]
    fn json_report_shows_ml_results() {
        let d = temp_dir("ml-report");
        std::fs::write(d.join("tool.exe"), av_testkit::pe(b"")).unwrap();
        std::fs::write(d.join("notes.txt"), b"plain text").unwrap();
        let engine = build_engine(&EngineOptions::default()).unwrap();
        let bundled = MlModels::bundled().unwrap();
        assert_eq!(engine.config().ml.as_ref(), Some(&bundled));
        let collected = collect_targets(std::slice::from_ref(&d));
        let mut records = Vec::new();
        let summary = run_scan(&engine, &collected, 1, &mut |r| records.push(r.clone()));
        let sv = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            sv["ml_models"],
            serde_json::json!([
                "f88fab6735efb4004fc28c8eddb551dce2dfbc471d4f00d17b404da51efaaf2b",
                "e2ffb89ee5547e2cc30e09366800d29ada516ba8c19e9e0d707e48e644b58c2b"
            ])
        );
        records.sort_by(|a, b| a.path.cmp(&b.path));
        let json: Vec<serde_json::Value> = records
            .iter()
            .map(|r| serde_json::to_value(r).unwrap())
            .collect();
        assert!(json[0]["report"].get("ml").is_none(), "{}", json[0]);
        assert!(
            json[1]["report"]["ml"]["main_margin"].is_f64(),
            "{}",
            json[1]
        );
        assert!(json[1]["report"]["ml"]["monotone_margin"].is_f64());

        let flag_all = av_scan::ml::Thresholds {
            high_main: -1.0e9,
            high_monotone: -1.0e9,
            medium_main: -1.0e9,
        };
        let models = MlModels::from_bytes(
            av_scan::ml::MAIN_MODEL,
            av_scan::ml::MONOTONE_MODEL,
            flag_all,
        )
        .unwrap();
        let flagging = Engine::new(
            EngineConfig {
                ml: Some(models),
                ..engine.config().clone()
            },
            engine.rules().clone(),
            HashDb::new(),
        )
        .unwrap();
        let mut records = Vec::new();
        let summary = run_scan(&flagging, &collected, 1, &mut |r| records.push(r.clone()));
        assert_eq!((summary.suspicious, summary.exit_code()), (1, 1));
        let exe = records
            .iter()
            .find(|r| r.path.ends_with("tool.exe"))
            .unwrap();
        let v = serde_json::to_value(exe).unwrap();
        assert_eq!(v["report"]["verdict"], "suspicious");
        assert_eq!(v["report"]["ml"]["band"], "high");
        let signal = v["report"]["signals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == av_scan::ml::ML_MALWARE_HIGH_ID)
            .unwrap_or_else(|| panic!("no ML signal: {v}"));
        assert_eq!(signal["source"], "ml");
        assert_eq!(signal["score"], 40);
        assert!(signal["reason"].as_str().unwrap().contains("main margin"));
        assert!(
            explain(exe)
                .iter()
                .any(|l| l.contains(av_scan::ml::ML_MALWARE_HIGH_ID)),
            "{:?}",
            explain(exe)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Report schema 2 addition of D-84 (additive; schema number and exit codes unchanged):
    /// `skipped_stages` on an allow-listed PE (clean-hash list from a file), absent on every
    /// other object; the human label names the skipped stages briefly.
    #[test]
    fn schema_2_reports_skipped_stages() {
        let d = temp_dir("schema2-h1");
        let data = d.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let exe = av_testkit::pe(b"");
        std::fs::write(data.join("a-listed.exe"), &exe).unwrap();
        std::fs::write(data.join("b-unlisted.exe"), av_testkit::pe(b"other")).unwrap();
        std::fs::write(data.join("c-listed.txt"), b"listed text").unwrap();
        let clean = d.join("clean.txt");
        std::fs::write(
            &clean,
            format!(
                "{}  listed exe\n{}  listed text\n",
                av_scan::hashdb::to_hex(&av_scan::hashdb::sha256(&exe)),
                av_scan::hashdb::to_hex(&av_scan::hashdb::sha256(b"listed text"))
            ),
        )
        .unwrap();
        let engine = build_engine(&EngineOptions {
            clean_hashdb: Some(clean),
            ..EngineOptions::default()
        })
        .unwrap();
        let collected = collect_targets(std::slice::from_ref(&data));
        let mut records = Vec::new();
        let s = run_scan(&engine, &collected, 1, &mut |r| records.push(r.clone()));
        assert_eq!(SCHEMA_VERSION, 2);
        assert_eq!((s.scanned, s.clean, s.known), (3, 3, 2));
        assert_eq!(s.exit_code(), 0);
        records.sort_by(|a, b| a.path.cmp(&b.path));
        let json: Vec<serde_json::Value> = records
            .iter()
            .map(|r| serde_json::to_value(r).unwrap())
            .collect();
        assert_eq!(
            json[0]["report"]["skipped_stages"],
            serde_json::json!([
                {"stage": "fuzzy", "allow": "clean_hash"},
                {"stage": "icon", "allow": "clean_hash"},
                {"stage": "ml", "allow": "clean_hash"},
                {"stage": "emulation", "allow": "clean_hash"},
                {"stage": "capabilities", "allow": "clean_hash"}
            ])
        );
        assert!(json[0]["report"].get("tlsh").is_none());
        // Phase 7 WP D (D-130): the skipped ML stage leaves no ML result; the unlisted PE has one.
        assert!(json[0]["report"].get("ml").is_none());
        assert!(json[1]["report"].get("skipped_stages").is_none());
        assert!(json[1]["report"].get("tlsh").is_some());
        assert!(json[1]["report"]["ml"]["main_margin"].is_f64());
        // A listed non-PE object has no skippable stage: nothing to record.
        assert!(json[2]["report"].get("skipped_stages").is_none());
        assert_eq!(
            skipped_text(&records[0]).as_deref(),
            Some("skipped fuzzy, icon, ml, emulation, capabilities (clean_hash)")
        );
        assert_eq!(skipped_text(&records[1]), None);
        assert_eq!(skipped_text(&records[2]), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn explain_lists_reasons() {
        let d = temp_dir("explain");
        std::fs::write(d.join("eicar.com"), av_testkit::eicar()).unwrap();
        let (_, records) = scan_dir(&d);
        let lines = explain(&records[0]);
        assert!(
            lines.iter().any(|l| l.contains("EICAR_TEST_FILE")),
            "{lines:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// D-72/D-73: `--hashdb` / `--clean-hashdb` take v2 files of their own kind only; a listed
    /// file is Malicious through a v2 database and the summary counts its records.
    #[test]
    fn v2_hash_databases_are_detected_and_kind_checked() {
        let d = temp_dir("hashdbv2");
        let listed = b"harmless bytes listed in a v2 database";
        std::fs::write(d.join("listed.bin"), listed).unwrap();
        std::fs::write(
            d.join("list.txt"),
            format!(
                "{} Test.V2\n",
                av_scan::hashdb::to_hex(&av_scan::hashdb::sha256(listed))
            ),
        )
        .unwrap();
        let db_dir = temp_dir("hashdbv2-db");
        let bad = db_dir.join("bad.avhashdb");
        let clean = db_dir.join("clean.avhashdb");
        hashdb::build(&[d.join("list.txt")], &bad, DbKind::Malicious, 1).unwrap();
        hashdb::build(&[d.join("list.txt")], &clean, DbKind::Clean, 1).unwrap();
        std::fs::remove_file(d.join("list.txt")).unwrap();
        let engine = build_engine(&EngineOptions {
            hashdb: Some(bad.clone()),
            clean_hashdb: Some(clean.clone()),
            ..EngineOptions::default()
        })
        .unwrap();
        let collected = collect_targets(std::slice::from_ref(&d));
        let mut records = Vec::new();
        let s = run_scan(&engine, &collected, 1, &mut |r| records.push(r.clone()));
        assert_eq!((s.hashdb_entries, s.clean_hashdb_entries), (1, 1));
        assert_eq!(s.malicious, 1);
        assert_eq!(s.known, 1);
        let report = records[0].report.as_ref().unwrap();
        assert!(
            report
                .signals
                .iter()
                .any(|s| s.id == av_scan::hashdb::HASH_SHA256 && s.reason.contains("Test.V2"))
        );
        // Each file in the other slot is refused at start-up.
        for (hashdb, clean_hashdb) in [(Some(clean.clone()), None), (None, Some(bad.clone()))] {
            let err = build_engine(&EngineOptions {
                hashdb,
                clean_hashdb,
                ..EngineOptions::default()
            })
            .unwrap_err();
            assert!(err.contains("cannot be used"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&db_dir);
    }

    #[test]
    fn bad_hashdb_and_bad_rules_fail_engine_build() {
        let d = temp_dir("badcfg");
        std::fs::write(d.join("db.txt"), "not a hash\n").unwrap();
        let opts = EngineOptions {
            hashdb: Some(d.join("db.txt")),
            ..EngineOptions::default()
        };
        assert!(build_engine(&opts).is_err());
        std::fs::write(d.join("bad.yar"), "rule x { condition: true }").unwrap();
        let opts = EngineOptions {
            rule_dirs: vec![d.clone()],
            ..EngineOptions::default()
        };
        assert!(build_engine(&opts).unwrap_err().contains("missing"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L-4 (D-93): an explicitly given hash database or clean-hash list that is empty, a
    /// truncated v2 file, or lists nothing (comments only) fails the engine build instead of
    /// scanning without it.
    #[test]
    fn empty_or_truncated_hash_lists_fail_engine_build() {
        let d = temp_dir("emptydb");
        std::fs::write(d.join("empty.txt"), "").unwrap();
        std::fs::write(d.join("cut.avhashdb"), "AVHASH").unwrap();
        std::fs::write(d.join("comments.txt"), "# nothing yet\n").unwrap();
        for (file, needle) in [
            ("empty.txt", "is empty"),
            ("cut.avhashdb", "truncated hash database v2"),
            ("comments.txt", "contains no entries"),
        ] {
            for clean in [false, true] {
                let path = Some(d.join(file));
                let opts = if clean {
                    EngineOptions {
                        clean_hashdb: path,
                        ..EngineOptions::default()
                    }
                } else {
                    EngineOptions {
                        hashdb: path,
                        ..EngineOptions::default()
                    }
                };
                let err = build_engine(&opts).unwrap_err();
                assert!(err.contains(needle), "{file} clean={clean}: {err}");
                let what = if clean {
                    "clean-hash list"
                } else {
                    "hash database"
                };
                assert!(err.starts_with(what), "{err}");
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_rule_dir_and_empty_rule_set_are_errors() {
        let d = temp_dir("emptyrules");
        let opts = EngineOptions {
            rule_dirs: vec![d.clone()],
            ..EngineOptions::default()
        };
        assert!(build_engine(&opts).unwrap_err().contains("no *.yar"));
        let opts = EngineOptions {
            builtin_rules: false,
            ..EngineOptions::default()
        };
        assert!(build_engine(&opts).unwrap_err().contains("empty"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn display_safe_escapes_bidi_and_control() {
        assert_eq!(display_safe("a\u{202E}b"), "a\\u{202E}b");
        assert_eq!(display_safe("x\ny\u{1b}[31m"), "x\\u{000A}y\\u{001B}[31m");
        assert_eq!(display_safe("normal-ğüş.txt"), "normal-ğüş.txt");
    }

    /// False-positive calibration (Phase 1 acceptance, D-22): scans the directory in
    /// `AV_FP_CORPUS` (e.g. `C:\Windows\System32`) with the full engine and requires 0 Malicious
    /// and every Suspicious SHA-256 to be listed in `tests/fp_allowlist.txt`. Prints a histogram
    /// of signal IDs, how many files were emulated (D-110; the worker program of the same
    /// profile must be built), the file-infector candidates (D-117) and the distribution of the
    /// static ML margins over every scored PE object with the objects in each band (D-133; the
    /// model is on, as in every `av-cli` scan). Fails (does not skip) when the variable or
    /// directory is missing.
    #[test]
    #[ignore = "needs AV_FP_CORPUS (run on Windows against System32)"]
    fn fp_corpus_calibration() {
        let dir = std::env::var_os("AV_FP_CORPUS").expect("set AV_FP_CORPUS to a directory");
        let dir = PathBuf::from(dir);
        assert!(dir.is_dir(), "AV_FP_CORPUS is not a directory");
        let allow: std::collections::BTreeSet<String> = include_str!("../tests/fp_allowlist.txt")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                l.split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_lowercase()
            })
            .collect();
        // D-110: the emulation stage runs with the default cap and limits through the worker
        // program built in this profile (`cargo build -p av-emu-worker --release` before the
        // step); a missing program fails the run instead of making every packed file Partial.
        let worker = EmuWorker::Program(av_testkit::emu::emu_worker_program());
        let engine = build_engine(&EngineOptions::default())
            .unwrap()
            .with_emu_worker(worker.clone());
        let collected = collect_targets(&[dir]);
        let mut histogram = std::collections::BTreeMap::<String, u64>::new();
        let mut unexpected = Vec::new();
        // For the review of each run (D-22): which files could not be read or were scanned only
        // in part, and which carry signals worth a look even below the Suspicious threshold.
        const NOTABLE: [&str; 7] = [
            "SIG-INVALID",
            "SIG-HASH-MISMATCH",
            av_scan::names::DOUBLE_EXT_ID,
            av_scan::names::LOOKALIKE_ID,
            av_scan::names::BIDI_CONTROL_ID,
            av_scan::names::PADDED_EXT_ID,
            av_scan::names::SYSTEM_MASQUERADE_ID,
        ];
        let mut not_scanned = Vec::new();
        let mut notable = Vec::new();
        // D-64: every signer-list hit and the Known/Unknown histogram (by basis) of the
        // top-level objects, for the review of each run. Reputation never changes a verdict.
        let mut signer_hits = Vec::new();
        // D-75, D-78: every fuzzy-hash and icon hit (the bundled lists ship empty, so 0/0 must
        // hold; a later list change is reviewed with this output).
        let mut fuzzy_icon_hits = Vec::new();
        let mut reputation = std::collections::BTreeMap::<String, u64>::new();
        // D-84: the stages the allow-only early exit skipped, per stage and allow source (no
        // clean-hash list in this pass, and while the bundled signer list has no `trusted`
        // entry this must stay empty), and the completely hashed, completely scanned top-level
        // PE/MZ objects for the pass with allow lists below.
        let mut skipped = std::collections::BTreeMap::<String, u64>::new();
        let mut first_pass = std::collections::BTreeMap::<String, (String, Verdict)>::new();
        // D-110: every top-level file whose scan started an emulation, with the emulation
        // signals and dump verdicts of its tree, for the review of each run.
        let mut emulated = Vec::new();
        let mut emulations = 0u64;
        // D-117: the file-infector candidates of every top-level PE (structural: entry point in
        // the last section or a host rel32 branch into it, unpacked-looking host; emulated only
        // with `Unknown` reputation), for the review of each run.
        let mut infector = Vec::new();
        // D-133: the static ML margins (main, monotone) of every scored native PE object, the
        // native PE objects without a score (.NET, skipped, stopped) and every object in a band.
        let mut ml_scores: Vec<(f64, f64, String)> = Vec::new();
        let mut ml_unscored = std::collections::BTreeMap::<String, u64>::new();
        let summary = run_scan(&engine, &collected, 4, &mut |r| {
            if let Some(rep) = &r.report
                && rep.file_type == av_scan::filetype::FileType::Pe
                && let Ok(bytes) = std::fs::read(&r.path)
            {
                let scan = av_scan::pe::infector::find_candidates(&bytes, &mut || true);
                if !scan.candidates.is_empty() || scan.incomplete.is_some() {
                    let found: Vec<String> =
                        scan.candidates.iter().map(|c| scan.describe(c)).collect();
                    infector.push(format!(
                        "{} ({}; {:?}): {}{}",
                        r.path,
                        rep.reputation.as_str(),
                        rep.verdict,
                        found.join("; "),
                        scan.incomplete
                            .map(|why| format!(" [{why}]"))
                            .unwrap_or_default()
                    ));
                }
            }
            if let Some(text) = reputation_text(r) {
                *reputation.entry(text).or_default() += 1;
            }
            if let Some(rep) = &r.report {
                rep.walk(&mut |path, n| {
                    if n.file_type != av_scan::filetype::FileType::Pe {
                        return;
                    }
                    let signed: Vec<&str> = n
                        .signals
                        .iter()
                        .filter(|s| s.id.starts_with("SIG-"))
                        .map(|s| s.id.as_str())
                        .collect();
                    match n.ml {
                        Some(ml) => ml_scores.push((
                            ml.main_margin,
                            ml.monotone_margin,
                            format!(
                                "{} [{:?}, score {}, {}]",
                                path.join(" / "),
                                n.verdict,
                                n.score,
                                signed.join(" ")
                            ),
                        )),
                        None => {
                            let why = if n.signals.iter().any(|s| s.id == av_scan::pe::DOTNET_ID) {
                                ".NET (not applicable)"
                            } else if n
                                .skipped_stages
                                .iter()
                                .any(|s| s.stage == av_scan::engine::Stage::Ml)
                            {
                                "skipped by the early exit"
                            } else if n.hashed_bytes.is_some() || n.duplicate_of.is_some() {
                                "prefix or duplicate"
                            } else {
                                "not scored (see the incomplete list)"
                            };
                            *ml_unscored.entry(why.to_owned()).or_default() += 1;
                        }
                    }
                });
                count_skipped(rep, &mut skipped);
                let started = rep.stats.as_ref().map_or(0, |s| s.emulations);
                if started > 0 {
                    emulations += started;
                    let mut facts = Vec::new();
                    rep.walk(&mut |path, n| {
                        for s in n.signals.iter().filter(|s| {
                            s.id.starts_with("EMU-") || s.id == av_scan::emu::VIRUS_SELF_DECRYPT_ID
                        }) {
                            facts.push(format!("{} {}", s.id, path.join(" / ")));
                        }
                        if n.name.starts_with("<emu-dump:") {
                            facts.push(format!("{:?} {}", n.verdict, path.join(" / ")));
                        }
                    });
                    emulated.push(format!("{} ({started}): {}", r.path, facts.join("; ")));
                }
                if matches!(
                    rep.file_type,
                    av_scan::filetype::FileType::Pe | av_scan::filetype::FileType::Mz
                ) && rep.hashed_bytes.is_none()
                    && !rep.incomplete()
                {
                    first_pass.insert(r.path.clone(), (rep.sha256.clone(), rep.verdict));
                }
            }
            if let Some(e) = &r.error {
                not_scanned.push(format!("error      {}: {e}", r.path));
            }
            if let Some(rep) = &r.report {
                rep.walk(&mut |path, n| {
                    for s in &n.signals {
                        *histogram.entry(s.id.clone()).or_default() += 1;
                        if s.id.starts_with("SIG-SIGNER-") {
                            signer_hits.push(format!(
                                "{:<28} {} ({})",
                                s.id,
                                path.join(" / "),
                                s.reason
                            ));
                        }
                        if s.id.starts_with("FUZZY-") || s.id.starts_with("PE-ICON-") {
                            fuzzy_icon_hits.push(format!(
                                "{:<20} {} ({})",
                                s.id,
                                path.join(" / "),
                                s.reason
                            ));
                        }
                        if NOTABLE.contains(&s.id.as_str()) {
                            notable.push(format!(
                                "{:<18} {} ({})",
                                s.id,
                                path.join(" / "),
                                s.reason
                            ));
                        }
                    }
                    if let ScanStatus::Partial { reasons } | ScanStatus::Unscanned { reasons } =
                        &n.status
                    {
                        not_scanned.push(format!(
                            "incomplete {}: {}",
                            path.join(" / "),
                            reasons.join("; ")
                        ));
                    }
                });
                if rep.verdict != Verdict::Clean && !allow.contains(&rep.sha256) {
                    unexpected.push(format!("{:?} {} {}", rep.verdict, rep.sha256, r.path));
                }
            }
        });
        println!("summary: {summary:?}");
        for (id, n) in &histogram {
            println!("{n:>8}  {id}");
        }
        println!("not scanned or incomplete ({}):", not_scanned.len());
        for line in &not_scanned {
            println!("  {line}");
        }
        println!("notable signals below the threshold ({}):", notable.len());
        for line in &notable {
            println!("  {line}");
        }
        println!(
            "signer list ({} entries) hits ({}):",
            engine.config().signers.len(),
            signer_hits.len()
        );
        for line in &signer_hits {
            println!("  {line}");
        }
        println!(
            "fuzzy-hash ({} families) and icon ({} references) hits ({}):",
            engine.config().fuzzy_families.len(),
            engine.config().icon_references.len(),
            fuzzy_icon_hits.len()
        );
        for line in &fuzzy_icon_hits {
            println!("  {line}");
        }
        println!(
            "reputation of top-level objects (known {} / unknown {}):",
            summary.known, summary.unknown
        );
        for (basis, n) in &reputation {
            println!("{n:>8}  {basis}");
        }
        print_skipped("without allow lists", &skipped);
        println!(
            "emulation: {} files emulated, {emulations} emulations (cap {:?} per file):",
            emulated.len(),
            engine.config().emulation.map(|c| c.max_per_scan)
        );
        for line in &emulated {
            println!("  {line}");
        }
        println!("file-infector candidates ({} files):", infector.len());
        for line in &infector {
            println!("  {line}");
        }
        // D-114: the most frequent capability matches (all `Info`, 0 points) and how many
        // objects carry at least one, for the review of each run before any capability is
        // ever scored.
        let mut capabilities: Vec<(&String, &u64)> = histogram
            .iter()
            .filter(|(id, _)| id.starts_with(av_scan::capa::CAPA_ID_PREFIX))
            .collect();
        capabilities.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        println!(
            "capability rules ({} matched by the engine): {} distinct matches, {} in total; most \
             frequent:",
            engine.config().capabilities.len(),
            capabilities.len(),
            capabilities.iter().map(|(_, n)| **n).sum::<u64>()
        );
        for (id, n) in capabilities.iter().take(40) {
            println!("{n:>8}  {id}");
        }
        print_ml_distribution(&engine, &mut ml_scores, &ml_unscored);
        assert!(summary.scanned > 0, "no files scanned");
        assert_eq!(
            summary.malicious, 0,
            "malicious detections: {unexpected:#?}"
        );
        assert!(unexpected.is_empty(), "not in allow-list: {unexpected:#?}");

        // Design §2.9 (D-84): the same PE/MZ files again, with every one of them on a
        // clean-hash list, so the early exit skips the fuzzy and icon stages wherever its gate
        // passes. Verdicts must be identical (a skip can only drop results of skipped stages,
        // and the bundled family list and icon set are empty); files that changed between the
        // passes or were not scanned completely in both are not compared.
        let mut list = String::new();
        for (sha, _) in first_pass.values() {
            list.push_str(sha);
            list.push_str("  calibration\n");
        }
        let allow_engine = build_engine(&EngineOptions::default())
            .unwrap()
            .with_emu_worker(worker)
            .with_clean_hashdb(HashDb::parse(&list).unwrap());
        let pe_targets = Collected {
            targets: collected
                .targets
                .iter()
                .filter(|t| first_pass.contains_key(&av_fs::display_path(&t.path)))
                .cloned()
                .collect(),
            ..Collected::default()
        };
        let mut skipped_with = std::collections::BTreeMap::<String, u64>::new();
        let mut differ = Vec::new();
        let mut compared = 0u64;
        let mut compared_paths = std::collections::BTreeSet::new();
        let with = run_scan(&allow_engine, &pe_targets, 4, &mut |r| {
            let Some(rep) = &r.report else { return };
            count_skipped(rep, &mut skipped_with);
            if let Some((sha, verdict)) = first_pass.get(&r.path)
                && *sha == rep.sha256
                && !rep.incomplete()
            {
                compared += 1;
                compared_paths.insert(r.path.clone());
                if *verdict != rep.verdict {
                    differ.push(format!("{verdict:?} -> {:?} {}", rep.verdict, r.path));
                }
            }
        });
        println!(
            "with a clean-hash list of {} top-level PE/MZ objects: {with:?}; {compared} compared",
            first_pass.len()
        );
        print_skipped("with allow lists", &skipped_with);
        if engine
            .config()
            .signers
            .count(av_sig::SignerCategory::Trusted)
            == 0
        {
            assert!(
                skipped.is_empty(),
                "stages skipped without any allow list: {skipped:?}"
            );
        }
        assert_eq!(with.malicious, 0);
        assert!(
            differ.is_empty(),
            "verdicts changed by the early exit: {differ:#?}"
        );
        // Audit finding L-3 (D-93): the second pass must not pass vacuously. Every completely
        // scanned top-level PE/MZ file of the first pass is compared again (a file that changed
        // between the passes or was incomplete in the second fails the run, listed here), and
        // with every one of them on the clean-hash list the early exit must have skipped stages.
        let uncompared: Vec<&String> = first_pass
            .keys()
            .filter(|path| !compared_paths.contains(*path))
            .collect();
        assert!(compared > 0, "the second pass compared no file");
        assert_eq!(
            compared,
            first_pass.len() as u64,
            "files of the first pass not compared in the second: {uncompared:#?}"
        );
        assert!(
            !skipped_with.is_empty(),
            "{compared} files compared with a clean-hash list, but the early exit skipped nothing"
        );
    }

    /// Adds the skipped stages of `report` and its descendants to `histogram` (D-84).
    fn count_skipped(
        report: &ObjectReport,
        histogram: &mut std::collections::BTreeMap<String, u64>,
    ) {
        report.walk(&mut |_, n| {
            for s in &n.skipped_stages {
                let n = histogram
                    .entry(format!("{} ({})", s.stage.as_str(), s.allow.as_str()))
                    .or_default();
                *n = n.saturating_add(1);
            }
        });
    }

    /// D-133: count, quantiles (nearest rank) and maximum of both ML margins, the objects at or
    /// above each threshold, every object in a band and the 20 highest main margins.
    fn print_ml_distribution(
        engine: &Engine,
        scores: &mut [(f64, f64, String)],
        unscored: &std::collections::BTreeMap<String, u64>,
    ) {
        let Some(models) = engine.config().ml.as_ref() else {
            println!("static ML: off");
            return;
        };
        let t = models.thresholds();
        println!(
            "static ML: {} native PE objects scored (main {}, monotone {}); thresholds: high \
             main >= {} and monotone >= {}, medium main >= {}",
            scores.len(),
            to_hex(&models.main().sha256()),
            to_hex(&models.monotone().sha256()),
            t.high_main,
            t.high_monotone,
            t.medium_main
        );
        for (why, n) in unscored {
            println!("{n:>8}  native PE objects without a score: {why}");
        }
        let quantiles = |values: &mut Vec<f64>| -> String {
            values.sort_by(f64::total_cmp);
            let len = values.len();
            let at = |q: f64| {
                // q is in [0, 1], so the rank is in 0..=len (no truncation, no sign).
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let rank = (q * len as f64).ceil() as usize;
                values
                    .get(rank.clamp(1, len.max(1)).saturating_sub(1))
                    .copied()
                    .unwrap_or(f64::NAN)
            };
            format!(
                "p50 {:.4}, p90 {:.4}, p99 {:.4}, p99.9 {:.4}, max {:.4}",
                at(0.5),
                at(0.9),
                at(0.99),
                at(0.999),
                values.last().copied().unwrap_or(f64::NAN)
            )
        };
        let mut main: Vec<f64> = scores.iter().map(|s| s.0).collect();
        let mut monotone: Vec<f64> = scores.iter().map(|s| s.1).collect();
        println!("  main margin:     {}", quantiles(&mut main));
        println!("  monotone margin: {}", quantiles(&mut monotone));
        let count =
            |f: &dyn Fn(&(f64, f64, String)) -> bool| scores.iter().filter(|s| f(s)).count();
        println!(
            "  main >= medium {}, main >= high {}, monotone >= high {}; band high {}, band \
             medium {}",
            count(&|s| s.0 >= t.medium_main),
            count(&|s| s.0 >= t.high_main),
            count(&|s| s.1 >= t.high_monotone),
            count(&|s| av_scan::ml::classify(s.0, s.1, t) == Some(av_scan::ml::MlBand::High)),
            count(&|s| av_scan::ml::classify(s.0, s.1, t) == Some(av_scan::ml::MlBand::Medium))
        );
        scores.sort_by(|a, b| b.0.total_cmp(&a.0));
        println!("  highest main margins (and every object in a band):");
        for (i, (m, mono, what)) in scores.iter().enumerate() {
            let band = av_scan::ml::classify(*m, *mono, t);
            if i >= 20 && band.is_none() {
                break;
            }
            println!("    {m:>8.4} {mono:>8.4} {band:?} {what}");
        }
    }

    fn print_skipped(pass: &str, histogram: &std::collections::BTreeMap<String, u64>) {
        println!(
            "stages skipped by the early exit, {pass} ({}):",
            histogram.values().sum::<u64>()
        );
        for (stage, n) in histogram {
            println!("{n:>8}  {stage}");
        }
    }
}
