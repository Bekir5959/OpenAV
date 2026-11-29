//! Scan engine: combines all layers into a per-object report tree.
//!
//! For every object (the top-level file, every archive entry and every carved object,
//! recursively): hash DB → file type + extension check → name tricks → trailing-padding check
//! (PE/MZ) → YARA-X → PE analysis (PE/MZ) → overlay carving (PE) → container walk (recursion
//! with a shared [`Budget`]). Each object gets its own [`av_core::decide`] result; a container's
//! verdict is the worst of its own verdict and its children's verdicts (never the sum), and scan
//! completeness is reported separately as [`ScanStatus`] (D-21).
//!
//! **Overlay carving** (D-55, refined by D-58). The bytes of a PE that the loader does not map
//! are scanned as child objects ([`pe::PeLayout::carve_regions`]): the data after the image
//! (`<overlay:0xOFFSET>`, certificate table cut out, both sides of it kept), section raw data
//! beyond the mapped size (`<slack:0xOFFSET>`) and the parts of the certificate table that do not
//! parse as `WIN_CERTIFICATE` entries with a DER blob (`<cert:0xOFFSET>`; a malformed table is
//! carved whole and makes the object `Partial`). Embedded PEs and archives found by their magic
//! bytes inside the first [`CarveLimits::search_window`] bytes of each region become further
//! children `<overlay:0xOFFSET>` ([`ObjectReport::carved`] says what was carved). Offsets are
//! relative to the parent object. Each embedded object is carved to its own end
//! ([`carve::RegionCarver`]: a zip to the end of its directory, a tar to its end-of-archive
//! blocks, a PE to the end of its image, …), and a candidate inside an object that is already
//! carved is not carved again. Every carved child counts against the depth budget and against
//! [`CarveLimits::max_objects`] / [`CarveLimits::max_bytes`], which are shared by the whole
//! top-level file; a cap or the deadline that stops carving makes the object `Partial` with the
//! reason. A recognised installer / SFX payload (D-56) only drops the overlay-entropy
//! heuristic; carving is the same for every PE.
//!
//! **Padding removal** (D-57, refined by D-58). A PE/MZ object whose bytes end in more than
//! [`CarveLimits::min_padding`] bytes of one repeated value **outside its mapped image** gets
//! [`pe::BLOAT_ID`], records the trim in [`ObjectReport::trim`], and its content without the
//! padding is scanned as the child `<trimmed>`. The padded object itself is only hashed and
//! name-checked: apart from the content, its bytes are the verified run of one value. A prefix
//! of a larger object is never trimmed. [`Engine::scan_file`] finds such padding in files larger
//! than `max_file_size` by reading backwards from the end in bounded chunks, so a bloated file is
//! scanned without ever being held in memory.
//!
//! **Incomplete hashes.** When `sha256` does not cover the whole object (only a prefix of a file
//! larger than `max_file_size` was read, or a streaming hash was cut short), the report says so
//! in [`ObjectReport::hashed_bytes`] and the hash database is not consulted for that object.
//!
//! The engine is `Send + Sync`; YARA scanners are per thread ([`Engine::scanner`]).

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use av_core::{
    Budget, Policy, PolicyError, ScanLimits, ScanStatus, Signal, Verdict, decide, limit_signal,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::archive::{self, Flow};
use crate::carve::{self, CarveKind, CarveLimits, Carved, PaddingTrim, RegionCarver, TrailingRun};
use crate::filetype::{self, FileType};
use crate::hashdb::{HashDb, Sha256Digest, sha256, to_hex};
use crate::yara::{RuleSet, YaraScanner};
use crate::{names, pe};

/// Name of the child object that holds a PE's content without its trailing padding.
pub const TRIMMED_NAME: &str = "<trimmed>";

/// Leading bytes read from a large file to learn its type and its PE headers before the
/// padding check.
const HEAD_LEN: u64 = 128 * 1024;
/// Read size of the forward pass over a padded file.
const READ_CHUNK: usize = 1024 * 1024;

/// Name of a carved object at `offset` inside its parent: `<overlay:0x1A2B>`.
#[must_use]
pub fn overlay_name(offset: usize) -> String {
    format!("<overlay:0x{offset:X}>")
}

/// Name of a carved child: `<slack:0x…>` for section slack, `<cert:0x…>` for unverified
/// certificate-table bytes, `<overlay:0x…>` for overlay regions and embedded objects.
#[must_use]
pub fn carved_name(kind: CarveKind, offset: usize) -> String {
    match kind {
        CarveKind::Slack => format!("<slack:0x{offset:X}>"),
        CarveKind::Certificate => format!("<cert:0x{offset:X}>"),
        _ => overlay_name(offset),
    }
}

/// Engine configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    /// Scan limits (shared budget per top-level file).
    pub limits: ScanLimits,
    /// Decision policy.
    pub policy: Policy,
    /// Timeout for one YARA scan of one object.
    pub yara_timeout: Duration,
    /// Overlay carving and padding removal limits (D-55, D-57).
    pub carve: CarveLimits,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            limits: ScanLimits::default(),
            policy: Policy::default(),
            yara_timeout: Duration::from_secs(10),
            carve: CarveLimits::default(),
        }
    }
}

/// Report for one scanned object (file, archive entry or carved object).
#[derive(Debug, Clone, Serialize)]
pub struct ObjectReport {
    /// Object name (file name, archive entry name, `<overlay:0x…>`, `<slack:0x…>`,
    /// `<cert:0x…>` or `<trimmed>`).
    pub name: String,
    /// Size in bytes of the content that was scanned; for a padded object whose content is the
    /// `<trimmed>` child, the size of the whole object.
    pub size: u64,
    /// SHA-256 of the scanned content (lower-case hex); for a padded object, of the whole
    /// object (a padded file is hashed in a streaming pass). When it covers only a prefix,
    /// [`ObjectReport::hashed_bytes`] is set.
    pub sha256: String,
    /// Set when `sha256` covers only the first `hashed_bytes` bytes of the object (a prefix
    /// scan of a file larger than `max_file_size`, or a streaming hash cut short by the
    /// deadline, an I/O error or a file that changed while it was read). `sha256` is then not
    /// the object's hash and the hash database was not consulted. Report schema 2 (D-58).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashed_bytes: Option<u64>,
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
    /// How this object was carved out of its parent (absent for top-level files and archive
    /// entries). Report schema 2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carved: Option<Carved>,
    /// Trailing padding removed from this object; its content is the `<trimmed>` child.
    /// Report schema 2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trim: Option<PaddingTrim>,
    /// Archive entries and carved objects, recursively.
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

/// Carving counters of one top-level file, shared across the recursion like the [`Budget`].
#[derive(Debug, Default)]
struct CarveState {
    objects: u32,
    bytes: u64,
}

/// Mutable state of one top-level scan, handed down the recursion.
struct Walk<'w, 'r> {
    scanner: &'w mut YaraScanner<'r>,
    budget: &'w mut Budget,
    carve: &'w mut CarveState,
}

/// How much of an object [`Engine::scan_object`] sees and may do.
#[derive(Debug, Clone, Copy)]
struct Scope {
    /// The bytes are the whole object: padding may be trimmed and the hash database consulted.
    /// `false` for a prefix of a larger object (audit finding M-1).
    whole: bool,
    /// Walk the object as a container if its type is one. `false` for a region object whose
    /// leading archive is carved as its own child ([`carve::Head`]).
    walk_container: bool,
}

impl Scope {
    const WHOLE: Self = Self {
        whole: true,
        walk_container: true,
    };
    const PREFIX: Self = Self {
        whole: false,
        walk_container: true,
    };
}

/// One object's own findings while it is being scanned.
struct Node<'n> {
    name: &'n str,
    size: u64,
    digest: Sha256Digest,
    hashed_bytes: Option<u64>,
    file_type: FileType,
    signals: Vec<Signal>,
    status: ScanStatus,
    children: Vec<ObjectReport>,
}

impl Node<'_> {
    fn partial(&mut self, reason: String) {
        let status = std::mem::replace(&mut self.status, ScanStatus::Complete);
        self.status = status.with_partial(reason);
    }
}

/// Result of the padding check of a large file.
enum Padded {
    /// The file was trimmed and scanned.
    Report(Box<ObjectReport>),
    /// Not trimmed; the status says why if the check itself was incomplete.
    NotTrimmed(ScanStatus),
}

/// What the forward pass over a padded file produced.
struct PaddedRead {
    /// The content without the padding, at most `max_file_size` bytes.
    content: Vec<u8>,
    /// SHA-256 of the bytes read.
    digest: Sha256Digest,
    /// Bytes hashed, when that is not exactly the whole, unchanged file.
    hashed_bytes: Option<u64>,
    status: ScanStatus,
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
    /// `Partial` (the size limit is operational, not evidence) — unless `data` is a PE whose
    /// content fits after its trailing padding is removed (D-57): then the whole object is
    /// scanned that way.
    pub fn scan_bytes(
        &self,
        scanner: &mut YaraScanner<'_>,
        name: &str,
        data: &[u8],
        origin: Origin<'_>,
    ) -> ObjectReport {
        let mut budget = Budget::new(self.config.limits.clone());
        let mut carve = CarveState::default();
        let mut walk = Walk {
            scanner,
            budget: &mut budget,
            carve: &mut carve,
        };
        let max = usize::try_from(self.config.limits.max_file_size).unwrap_or(usize::MAX);
        let trim_fits = || {
            self.padding(data, filetype::detect(data))
                .is_some_and(|run| (data.len() as u64).saturating_sub(run.len) <= max as u64)
        };
        if data.len() <= max || trim_fits() {
            return self.scan_object(&mut walk, name, data, 0, origin, Scope::WHOLE);
        }
        let prefix = data.get(..max).unwrap_or(data);
        self.scan_prefix(&mut walk, name, prefix, origin)
    }

    /// Scans a file through its open handle with a fresh budget.
    ///
    /// Files up to `max_file_size` are read completely and scanned like [`Engine::scan_bytes`].
    /// For a larger PE/MZ file the trailing padding is measured by reading **backwards** from the
    /// end in bounded chunks ([`carve::trailing_run_reader`]); if the file ends in more than
    /// [`CarveLimits::min_padding`] bytes of one value outside its mapped image, a forward pass
    /// hashes the whole file, verifies the padding again and keeps only the content (at most
    /// `max_file_size` bytes), which is scanned as `<trimmed>` (D-57). Otherwise the first
    /// `max_file_size` bytes are scanned and the status is `Partial`, as before. The handle is
    /// also used for the OS signature check (`file` in [`Origin`]).
    ///
    /// A handle that is not a regular file (a pipe, a character device) cannot seek: it is read
    /// forward from its current position, without the padding check (audit finding P-3).
    ///
    /// # Errors
    /// I/O errors while reading the file. Problems of the padding check (I/O errors, deadline,
    /// a file that changes between the passes) only add `Partial` reasons (D-57, D-58).
    pub fn scan_file(
        &self,
        scanner: &mut YaraScanner<'_>,
        name: &str,
        file: &File,
        path: Option<&Path>,
        parent_dir: Option<&str>,
    ) -> io::Result<ObjectReport> {
        let origin = Origin {
            path,
            file: Some(file),
            parent_dir,
        };
        let cap = self.config.limits.max_file_size;
        let meta = file.metadata()?;
        let mut reader = file;
        let mut note = ScanStatus::Complete;
        if meta.is_file() {
            let len = meta.len();
            if len > cap {
                match self.scan_padded_file(scanner, name, &mut reader, len, origin) {
                    Padded::Report(report) => return Ok(*report),
                    Padded::NotTrimmed(status) => note = status,
                }
            }
            reader.seek(SeekFrom::Start(0))?;
        }
        let mut data = Vec::new();
        reader
            .by_ref()
            .take(cap.saturating_add(1))
            .read_to_end(&mut data)?;
        let max = usize::try_from(cap).unwrap_or(usize::MAX);
        let mut report = match data.get(..max) {
            // Only a prefix of the file is in memory: never trim it as if it were the whole file.
            Some(prefix) if data.len() > max => {
                let mut budget = Budget::new(self.config.limits.clone());
                let mut carve = CarveState::default();
                let mut walk = Walk {
                    scanner,
                    budget: &mut budget,
                    carve: &mut carve,
                };
                self.scan_prefix(&mut walk, name, prefix, origin)
            }
            _ => self.scan_bytes(scanner, name, &data, origin),
        };
        report.status = report.status.merge(note);
        Ok(report)
    }

    /// Scans the first `max_file_size` bytes of a larger object (`Partial`). The prefix is
    /// never trimmed and never looked up in the hash database.
    fn scan_prefix(
        &self,
        walk: &mut Walk<'_, '_>,
        name: &str,
        prefix: &[u8],
        origin: Origin<'_>,
    ) -> ObjectReport {
        let mut report = self.scan_object(walk, name, prefix, 0, origin, Scope::PREFIX);
        report.status = report.status.with_partial(format!(
            "file larger than max_file_size ({} bytes); only the prefix was scanned",
            self.config.limits.max_file_size
        ));
        report
    }

    /// Padding check of a file larger than `max_file_size` (see [`Engine::scan_file`]). Never
    /// fails: a problem of the check itself is a `Partial` reason.
    fn scan_padded_file(
        &self,
        scanner: &mut YaraScanner<'_>,
        name: &str,
        reader: &mut &File,
        len: u64,
        origin: Origin<'_>,
    ) -> Padded {
        let failed = |e: io::Error| {
            Padded::NotTrimmed(ScanStatus::partial(format!(
                "trailing padding check failed: {e}"
            )))
        };
        let mut head = Vec::new();
        if let Err(e) = reader
            .seek(SeekFrom::Start(0))
            .and_then(|_| reader.by_ref().take(HEAD_LEN).read_to_end(&mut head))
        {
            return failed(e);
        }
        let file_type = filetype::detect(&head);
        if !is_executable(file_type) {
            return Padded::NotTrimmed(ScanStatus::Complete);
        }
        let limits = &self.config.carve;
        let mut budget = Budget::new(self.config.limits.clone());
        let scan = match carve::trailing_run_reader(reader, len, limits.max_padding_scan, &budget) {
            Ok(scan) => scan,
            Err(e) => return failed(e),
        };
        if let Some(why) = scan.stopped {
            // The run did not end inside the verified part: its length is only a lower bound.
            return Padded::NotTrimmed(ScanStatus::partial(format!(
                "trailing padding of at least {} bytes was not removed: {why}",
                scan.run.map_or(0, |r| r.len)
            )));
        }
        // Only padding outside the mapped image counts (audit finding M-2).
        let image_end = pe::mapped_image_end(&head).unwrap_or(0);
        let Some(run) = scan
            .run
            .map(|r| TrailingRun {
                byte: r.byte,
                len: r.len.min(len.saturating_sub(image_end)),
            })
            .filter(|r| r.len > limits.min_padding)
        else {
            return Padded::NotTrimmed(ScanStatus::Complete);
        };
        let content_size = len.saturating_sub(run.len);
        let read = self.read_padded(reader, len, content_size, run, &budget);
        let signals = self.identity_signals(
            name,
            &read.digest,
            file_type,
            origin,
            read.hashed_bytes.is_none(),
        );
        let node = Node {
            name,
            size: len,
            digest: read.digest,
            hashed_bytes: read.hashed_bytes,
            file_type,
            signals,
            status: read.status,
            children: Vec::new(),
        };
        let mut carve = CarveState::default();
        let mut walk = Walk {
            scanner,
            budget: &mut budget,
            carve: &mut carve,
        };
        Padded::Report(Box::new(self.scan_trimmed(
            &mut walk,
            node,
            &read.content,
            content_size,
            run,
            0,
        )))
    }

    /// Forward pass over a padded file: hashes every byte, keeps the content (at most
    /// `max_file_size` bytes) and checks that the padding still is one repeated value. The
    /// deadline, an I/O error or a changed file end the pass with a `Partial` reason and a hash
    /// marked as incomplete (audit findings L-2, L-3).
    fn read_padded<R: Read + Seek>(
        &self,
        reader: &mut R,
        len: u64,
        content_size: u64,
        run: TrailingRun,
        budget: &Budget,
    ) -> PaddedRead {
        let keep = content_size.min(self.config.limits.max_file_size);
        let mut content = Vec::with_capacity(usize::try_from(keep).unwrap_or(0));
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; READ_CHUNK];
        let mut pos: u64 = 0;
        let mut status = ScanStatus::Complete;
        let mut changed = false;
        let mut cut_short = false;
        if let Err(e) = reader.seek(SeekFrom::Start(0)) {
            return PaddedRead {
                content,
                digest: hasher.finalize().into(),
                hashed_bytes: Some(0),
                status: ScanStatus::partial(format!(
                    "the padded file could not be read again: {e}"
                )),
            };
        }
        loop {
            if let Err(hit) = budget.check_deadline() {
                status = status.with_partial(format!(
                    "{hit} exceeded while hashing the padded file; the SHA-256 covers only the \
                     first {pos} bytes"
                ));
                cut_short = true;
                break;
            }
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    status = status.with_partial(format!(
                        "read error after {pos} bytes of the padded file: {e}; the SHA-256 \
                         covers only those bytes"
                    ));
                    cut_short = true;
                    break;
                }
            };
            let part = buf.get(..n).unwrap_or_default();
            hasher.update(part);
            let wanted = usize::try_from(keep.saturating_sub(pos)).unwrap_or(usize::MAX);
            content.extend_from_slice(part.get(..wanted.min(n)).unwrap_or_default());
            let pad_from = usize::try_from(content_size.saturating_sub(pos)).unwrap_or(usize::MAX);
            if let Some(pad) = part.get(pad_from..)
                && !carve::is_uniform(pad, run.byte)
            {
                changed = true;
            }
            pos = pos.saturating_add(n as u64);
        }
        if !cut_short && pos != len {
            changed = true;
        }
        if changed {
            status = status.with_partial(
                "the file changed while it was scanned; its padding could not be verified",
            );
        }
        PaddedRead {
            content,
            digest: hasher.finalize().into(),
            hashed_bytes: (cut_short || changed).then_some(pos),
            status,
        }
    }

    /// The trailing padding [`Engine::scan_object`] removes from `data`, if any: the run of one
    /// byte value at the end, counted only outside the mapped image (audit finding M-2).
    fn padding(&self, data: &[u8], file_type: FileType) -> Option<TrailingRun> {
        let min = self.config.carve.min_padding;
        if !is_executable(file_type) || data.len() as u64 <= min {
            return None;
        }
        let outside = (data.len() as u64).saturating_sub(pe::mapped_image_end(data).unwrap_or(0));
        carve::trailing_run(data)
            .map(|run| TrailingRun {
                byte: run.byte,
                len: run.len.min(outside),
            })
            .filter(|run| run.len > min)
    }

    /// Hash DB (when `lookup`), extension and name checks: everything that does not look inside
    /// the content.
    fn identity_signals(
        &self,
        name: &str,
        digest: &Sha256Digest,
        file_type: FileType,
        origin: Origin<'_>,
        lookup: bool,
    ) -> Vec<Signal> {
        let mut signals = Vec::new();
        if lookup {
            signals.extend(self.hashdb.check(digest));
        }
        signals.extend(filetype::ext_mismatch(name, file_type));
        signals.extend(names::check_name(name, origin.parent_dir));
        signals
    }

    fn scan_object(
        &self,
        walk: &mut Walk<'_, '_>,
        name: &str,
        data: &[u8],
        depth: u32,
        origin: Origin<'_>,
        scope: Scope,
    ) -> ObjectReport {
        let digest = sha256(data);
        let file_type = filetype::detect(data);
        let signals = self.identity_signals(name, &digest, file_type, origin, scope.whole);
        let mut node = Node {
            name,
            size: data.len() as u64,
            digest,
            hashed_bytes: (!scope.whole).then_some(data.len() as u64),
            file_type,
            signals,
            status: ScanStatus::Complete,
            children: Vec::new(),
        };

        if scope.whole
            && let Some(run) = self.padding(data, file_type)
        {
            let content_size = (data.len() as u64).saturating_sub(run.len);
            let content = data
                .get(..usize::try_from(content_size).unwrap_or(0))
                .unwrap_or_default();
            return self.scan_trimmed(walk, node, content, content_size, run, depth);
        }

        if walk.budget.check_deadline().is_err() {
            node.partial("deadline reached before YARA scan".to_owned());
        } else {
            let timeout = walk
                .budget
                .remaining_time()
                .map_or(self.config.yara_timeout, |left| {
                    left.min(self.config.yara_timeout)
                });
            let (yara_signals, yara_status) = walk.scanner.scan(data, timeout);
            node.signals.extend(yara_signals);
            node.status = node.status.merge(yara_status);
        }

        if is_executable(file_type) {
            let (report, layout) = pe::analyze_pe_layout(data, &self.config.limits);
            let mut pe_signals = report.signals;
            // D-56: a recognised installer payload only loses the overlay-shape heuristic.
            let installer = report
                .facts
                .as_ref()
                .and_then(|facts| facts.overlay.clone())
                .and_then(|overlay| data.get(overlay))
                .and_then(pe::recognise_installer);
            if let Some(installer) = installer {
                pe_signals.retain(|s| s.id != pe::OVERLAY_HIGH_ENTROPY_ID);
                pe_signals.push(pe::installer_signal(installer));
            }
            node.signals.extend(pe_signals);
            node.status = node
                .status
                .merge(component_status("PE analysis", report.status));
            self.check_signature(data, origin, &mut node);
            if let Some(layout) = layout {
                if let Some(why) = &layout.cert_malformed {
                    node.partial(format!(
                        "certificate table is malformed ({why}); its bytes are scanned as \
                         <cert:0x…> data"
                    ));
                }
                let slack = layout.slack_len();
                if slack > 0 {
                    node.signals.push(pe::slack_signal(slack));
                }
                self.carve_regions(walk, data, &layout.carve_regions(), depth, &mut node);
            }
        }

        if scope.walk_container && file_type.is_container() {
            self.walk_container(walk, data, depth, origin, &mut node);
        }

        self.finish(node)
    }

    /// Embedded Authenticode (pure Rust) everywhere; the OS trust decision only for files on
    /// disk on Windows. Pure checks never produce Benign signals.
    fn check_signature(&self, data: &[u8], origin: Origin<'_>, node: &mut Node<'_>) {
        let info = av_sig::inspect_embedded(data);
        if !info.present
            && let Some(err) = info.parse_error.as_deref()
            && err != "not a PE image"
        {
            node.partial(format!("signature: {err}"));
        }
        let trust = match os_trust(origin.file) {
            Ok(t) => t,
            Err(e) => {
                node.partial(format!("signature: {e}"));
                None
            }
        };
        if let Some(av_sig::OsTrust::Error { hresult }) = &trust {
            node.partial(format!(
                "signature: OS trust check failed (HRESULT 0x{:08X})",
                hresult.cast_unsigned()
            ));
        }
        node.signals
            .extend(av_sig::to_signals(&info, trust.as_ref()));
    }

    fn walk_container(
        &self,
        walk: &mut Walk<'_, '_>,
        data: &[u8],
        depth: u32,
        origin: Origin<'_>,
        node: &mut Node<'_>,
    ) {
        let child_depth = depth.saturating_add(1);
        if let Err(hit) = walk.budget.check_depth(child_depth) {
            node.signals.extend(limit_signal(hit));
            node.partial(format!("not extracted: {hit}"));
            return;
        }
        let parent_name = node.name;
        let mut children = Vec::new();
        let outcome = archive::walk(
            node.file_type,
            data,
            origin.path,
            &mut *walk.budget,
            &mut |meta, read, b| {
                let read_status = read.status();
                let child_name = gzip_inner_name(parent_name, &meta.name);
                let mut inner = Walk {
                    scanner: &mut *walk.scanner,
                    budget: b,
                    carve: &mut *walk.carve,
                };
                let mut child = self.scan_object(
                    &mut inner,
                    child_name.as_deref().unwrap_or(&meta.name),
                    &read.data,
                    child_depth,
                    Origin::default(),
                    Scope::WHOLE,
                );
                child.status = child.status.merge(read_status);
                children.push(child);
                Flow::Continue
            },
        );
        node.children.extend(children);
        node.signals.extend(outcome.signals);
        let status = std::mem::replace(&mut node.status, ScanStatus::Complete);
        node.status = status.merge(component_status("archive", outcome.status));
    }

    /// Scans the content of a padded object as its `<trimmed>` child (D-57). `node` describes
    /// the whole object; `content` holds at most `max_file_size` bytes of the `content_size`
    /// bytes before the padding.
    fn scan_trimmed(
        &self,
        walk: &mut Walk<'_, '_>,
        mut node: Node<'_>,
        content: &[u8],
        content_size: u64,
        run: TrailingRun,
        depth: u32,
    ) -> ObjectReport {
        node.signals.push(pe::bloat_signal(run.byte, run.len));
        let child_depth = depth.saturating_add(1);
        match walk.budget.check_depth(child_depth) {
            Err(hit) => {
                node.signals.extend(limit_signal(hit));
                node.partial(format!("content without the padding not scanned: {hit}"));
            }
            Ok(()) => {
                let whole = content.len() as u64 >= content_size;
                let scope = if whole { Scope::WHOLE } else { Scope::PREFIX };
                let mut child = self.scan_object(
                    walk,
                    TRIMMED_NAME,
                    content,
                    child_depth,
                    Origin::default(),
                    scope,
                );
                child.carved = Some(Carved {
                    kind: CarveKind::Trimmed,
                    offset: 0,
                    length: content.len() as u64,
                });
                if !whole {
                    child.status = child.status.with_partial(format!(
                        "content without the padding ({content_size} bytes) is larger than \
                         max_file_size; only the first {} bytes were scanned",
                        content.len()
                    ));
                }
                node.children.push(child);
            }
        }
        let mut report = self.finish(node);
        report.trim = Some(PaddingTrim {
            byte: run.byte,
            length: run.len,
            content_size,
        });
        report
    }

    /// Carves the regions of a PE (overlay, slack, unverified certificate bytes) and the
    /// embedded objects inside them (D-55, D-58).
    fn carve_regions(
        &self,
        walk: &mut Walk<'_, '_>,
        data: &[u8],
        regions: &[(CarveKind, Range<usize>)],
        depth: u32,
        node: &mut Node<'_>,
    ) {
        if regions.is_empty() {
            return;
        }
        let child_depth = depth.saturating_add(1);
        if let Err(hit) = walk.budget.check_depth(child_depth) {
            node.signals.extend(limit_signal(hit));
            node.partial(format!("overlay not carved: {hit}"));
            return;
        }
        let window = usize::try_from(self.config.carve.search_window).unwrap_or(usize::MAX);
        for (kind, region) in regions {
            let Some(bytes) = data.get(region.clone()) else {
                continue;
            };
            let mut plan = RegionCarver::new(
                bytes,
                region.start,
                window,
                self.config.limits.max_entry_size,
            );
            let head = plan.head(walk.budget);
            if !self.carve_one(
                walk,
                *kind,
                region.start,
                bytes,
                child_depth,
                head.walk_container,
                node,
            ) {
                return;
            }
            if !head.done && bytes.len() > window {
                node.partial(format!(
                    "{} at offset 0x{:X}: embedded objects were searched only in the first \
                     {window} of {} bytes",
                    kind.as_str(),
                    region.start,
                    bytes.len()
                ));
            }
            let mut next = head.child;
            while let Some(planned) = next.take().or_else(|| plan.next_object(walk.budget)) {
                let object = bytes.get(planned.range.clone()).unwrap_or_default();
                let offset = region.start.saturating_add(planned.range.start);
                if !self.carve_one(walk, planned.kind, offset, object, child_depth, true, node) {
                    return;
                }
            }
            for note in plan.notes() {
                node.partial(format!(
                    "{} at offset 0x{:X}: {note}",
                    kind.as_str(),
                    region.start
                ));
            }
        }
    }

    /// Scans one carved object as a child of `node`. Returns `false` (with a status reason)
    /// when a carving cap or the deadline stops carving for this object.
    #[allow(clippy::too_many_arguments)]
    fn carve_one(
        &self,
        walk: &mut Walk<'_, '_>,
        kind: CarveKind,
        offset: usize,
        bytes: &[u8],
        depth: u32,
        walk_container: bool,
        node: &mut Node<'_>,
    ) -> bool {
        let limits = &self.config.carve;
        let len = bytes.len() as u64;
        let stop = if walk.carve.objects >= limits.max_objects {
            Some(format!(
                "limit of {} carved objects per file reached",
                limits.max_objects
            ))
        } else if walk.carve.bytes.saturating_add(len) > limits.max_bytes {
            Some(format!(
                "limit of {} carved bytes per file reached",
                limits.max_bytes
            ))
        } else {
            walk.budget
                .check_deadline()
                .err()
                .map(|hit| format!("{hit} exceeded"))
        };
        if let Some(why) = stop {
            node.partial(format!(
                "overlay carving stopped at offset 0x{offset:X} ({}): {why}; this and later \
                 objects were not carved",
                kind.as_str()
            ));
            return false;
        }
        walk.carve.objects = walk.carve.objects.saturating_add(1);
        walk.carve.bytes = walk.carve.bytes.saturating_add(len);
        let name = carved_name(kind, offset);
        let scope = Scope {
            whole: true,
            walk_container,
        };
        let mut child = self.scan_object(walk, &name, bytes, depth, Origin::default(), scope);
        child.carved = Some(Carved {
            kind,
            offset: offset as u64,
            length: len,
        });
        node.children.push(child);
        true
    }

    /// Decides `node` and turns it into a report.
    fn finish(&self, node: Node<'_>) -> ObjectReport {
        let decision = decide(&node.signals, &self.config.policy);
        let verdict = node
            .children
            .iter()
            .map(|c| c.verdict)
            .fold(decision.verdict, Verdict::max);
        ObjectReport {
            name: node.name.to_string(),
            size: node.size,
            sha256: to_hex(&node.digest),
            hashed_bytes: node.hashed_bytes,
            file_type: node.file_type,
            verdict,
            score: decision.score,
            reasons: decision.reasons,
            signals: node.signals,
            status: node.status,
            carved: None,
            trim: None,
            children: node.children,
        }
    }
}

/// PE analysis, signature checks, carving and padding removal apply to these types.
const fn is_executable(file_type: FileType) -> bool {
    matches!(file_type, FileType::Pe | FileType::Mz)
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

    /// A reader that fails once `fail_at` bytes have been read.
    struct FailingReader {
        data: Vec<u8>,
        pos: usize,
        fail_at: usize,
    }

    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    impl Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(io::Error::other("device went away"));
            }
            let n = buf
                .len()
                .min(self.fail_at - self.pos)
                .min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl Seek for FailingReader {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(at) = to else {
                return Err(io::Error::other("only absolute seeks"));
            };
            self.pos = usize::try_from(at).unwrap();
            Ok(at)
        }
    }

    const MIB: usize = 1024 * 1024;

    #[allow(clippy::arithmetic_side_effects)]
    fn padded_fixture() -> (Vec<u8>, u64, TrailingRun) {
        let mut data = av_testkit::pe(&av_testkit::eicar());
        let content = data.len() as u64;
        data.resize(data.len() + 2 * MIB, 0);
        let run = TrailingRun {
            byte: 0,
            len: 2 * MIB as u64,
        };
        (data, content, run)
    }

    /// L-3: an I/O error in the forward pass is a Partial reason with an incomplete hash, not
    /// an error of the whole scan.
    #[test]
    fn forward_pass_io_error_is_partial_with_an_incomplete_hash() {
        let e = engine();
        let (data, content, run) = padded_fixture();
        let len = data.len() as u64;
        let mut reader = FailingReader {
            data,
            pos: 0,
            fail_at: MIB,
        };
        let budget = Budget::new(ScanLimits::default());
        let read = e.read_padded(&mut reader, len, content, run, &budget);
        assert_eq!(read.hashed_bytes, Some(MIB as u64));
        assert!(
            read.status.reasons().join(" ").contains("read error after"),
            "{:?}",
            read.status
        );
        assert_eq!(read.content.len() as u64, content, "content was read first");
    }

    /// L-2: a deadline in the forward pass marks the hash as incomplete.
    #[test]
    fn forward_pass_deadline_marks_the_hash_incomplete() {
        let e = engine();
        let (data, content, run) = padded_fixture();
        let len = data.len() as u64;
        let budget = Budget::new(ScanLimits {
            max_duration: Duration::ZERO,
            ..ScanLimits::default()
        });
        std::thread::sleep(Duration::from_millis(2));
        let read = e.read_padded(&mut io::Cursor::new(data), len, content, run, &budget);
        assert_eq!(read.hashed_bytes, Some(0));
        assert!(!read.status.is_complete());
        // A complete pass is not marked.
        let (data, content, run) = padded_fixture();
        let budget = Budget::new(ScanLimits::default());
        let read = e.read_padded(&mut io::Cursor::new(data), len, content, run, &budget);
        assert_eq!(read.hashed_bytes, None);
        assert!(read.status.is_complete(), "{:?}", read.status);
    }

    /// L-2 / M-1: an incomplete hash is never looked up in the hash database.
    #[test]
    fn prefix_hash_is_not_looked_up() {
        let data = [7u8; 64];
        let mut db = HashDb::new();
        db.insert(sha256(&data[..16]), "Test.Prefix");
        let mut cfg = EngineConfig::default();
        cfg.limits.max_file_size = 16;
        let e = Engine::new(cfg, RuleSet::builtin().unwrap(), db).unwrap();
        let r = scan(&e, "big.bin", &data);
        assert_eq!(r.hashed_bytes, Some(16));
        assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.signals);
        assert!(r.signals.is_empty());
        // The same bytes as a whole object are looked up.
        let r = scan(&e, "small.bin", &data[..16]);
        assert_eq!(r.hashed_bytes, None);
        assert_eq!(r.verdict, Verdict::Malicious);
    }

    /// P-3: a handle that cannot seek (a pipe) is read forward without the padding check.
    #[cfg(unix)]
    #[test]
    fn pipe_handles_are_read_forward() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        let e = engine();
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&av_testkit::eicar()).unwrap();
        drop(writer);
        let file = File::from(OwnedFd::from(reader));
        let mut sc = e.scanner();
        let r = e
            .scan_file(&mut sc, "eicar.com", &file, None, None)
            .unwrap();
        assert_eq!(r.verdict, Verdict::Malicious);
        assert!(r.status.is_complete(), "{:?}", r.status);

        // More than max_file_size bytes through a pipe: prefix scan, Partial.
        let mut cfg = EngineConfig::default();
        cfg.limits.max_file_size = 16;
        let e = Engine::new(cfg, RuleSet::builtin().unwrap(), HashDb::new()).unwrap();
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(&[1u8; 64]).unwrap();
        drop(writer);
        let file = File::from(OwnedFd::from(reader));
        let mut sc = e.scanner();
        let r = e.scan_file(&mut sc, "x.bin", &file, None, None).unwrap();
        assert_eq!(r.hashed_bytes, Some(16));
        assert!(matches!(r.status, ScanStatus::Partial { .. }));
    }

    #[test]
    fn carved_names() {
        assert_eq!(carved_name(CarveKind::Slack, 0x400), "<slack:0x400>");
        assert_eq!(carved_name(CarveKind::Certificate, 0x10), "<cert:0x10>");
        assert_eq!(carved_name(CarveKind::Zip, 0xAB), "<overlay:0xAB>");
        assert_eq!(carved_name(CarveKind::Overlay, 0xAB), "<overlay:0xAB>");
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
