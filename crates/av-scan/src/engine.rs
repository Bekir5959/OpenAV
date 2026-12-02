// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Scan engine: combines all layers into a per-object report tree.
//!
//! For every object (the top-level file, every archive entry and every carved object,
//! recursively): hash DB → file type + extension check → name tricks → trailing-padding check
//! (PE/MZ) → YARA-X → PE analysis (PE/MZ) → overlay carving (PE) → container walk (recursion
//! with a shared [`Budget`]) → early-exit gate → TLSH fuzzy hash (PE/MZ) → icon pHash (PE/MZ)
//! → static ML (whole native PE objects, when configured) → emulation (packed-looking PE/MZ or
//! file-infector candidates with `Unknown` reputation, when configured) → capability rules
//! (whole native PE objects, when configured).
//! Each object gets its own [`av_core::decide`] result; a container's verdict is the worst of
//! its own verdict and its children's verdicts (never the sum), and scan completeness is reported
//! separately as [`ScanStatus`] (D-21).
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
//! **Identical objects are scanned once** (H-10, D-59, refined by D-62). Within one top-level
//! scan, the result of every archive member, carved object and `<trimmed>` child whose bytes
//! are the whole object is remembered under its SHA-256, whether its container walk was enabled
//! and the member name it would give a nameless gzip member (`x.gz` → `x`, `x.tgz` → `x.tar` — the only
//! child name derived from the parent's name). A later object with the same key skips the
//! content stages (YARA, PE analysis, signature, carving, padding removal, container walk): it
//! gets its own identity signals (hash DB, extension, name checks — they depend on the name), a
//! copy of the first object's content signals, the first object's status (and a `Partial`
//! reason when the first object's descendants were not all scanned completely), the worst
//! verdict of the first object's children, and [`ObjectReport::duplicate_of`] /
//! [`ObjectReport::duplicate_of_index`] referencing the first object compactly (bounded path,
//! position in the report); it has no children of its own.
//!
//! The cache is a performance optimisation only: a duplicate reports the same verdict, signals
//! and completeness as a fresh scan of the copy would. So the copy is **charged to the budget**
//! with what the first object's walk consumed (archive entries, unpacked bytes, carved
//! objects and bytes), and the result is reused only when that charge fits and the depth the
//! first walk needed still fits below the depth limit at the copy's depth (an incomplete result
//! also only at the same or a greater depth); otherwise the copy is scanned again
//! ([`ScanStats::dedup_rescans`]) and hits the limit exactly where a scan without the cache
//! would. Only time-dependent outcomes (the deadline, YARA timeouts) can differ. The cache holds
//! no object bytes and is bounded ([`DedupLimits`]); a result that does not fit is not stored
//! and counted ([`ScanStats::dedup_uncached`]). The top-level object is never taken from the
//! cache.
//!
//! **Evidence** (H-11, D-60). YARA signals carry the byte ranges of their matches and PE
//! heuristics the ranges of the sections, overlay, slack or padding they are about
//! ([`av_core::Evidence`]), at most [`av_core::MAX_EVIDENCE_PER_SIGNAL`] per signal and
//! [`av_core::MAX_EVIDENCE_PER_OBJECT`] per object (dropped entries are counted). Offsets are
//! relative to the object; [`ObjectReport::file_offset`] gives the object's own start inside
//! the top-level file when it has one, so `file_offset + offset` is the absolute position.
//!
//! **Signatures and reputation** (H-2, H-5, D-64). Every PE/MZ object's embedded Authenticode
//! signature is inspected in pure Rust; a top-level file read through a handle additionally
//! gets the OS trust decision from the engine's [`TrustProvider`] (default:
//! [`OsTrustProvider`], WinVerifyTrust + catalogs on Windows, nothing elsewhere). Both are
//! matched against [`EngineConfig::signers`] (`SIG-SIGNER-*` signals). Every object also gets
//! a [`Reputation`] ([`ObjectReport::reputation`]): `Known` when its whole-object SHA-256 is in
//! the clean-hash list ([`Engine::with_clean_hashdb`]) or when the OS verified its signature
//! and the signer is not on a `pua` / `revoked-malicious` list; otherwise `Unknown`. A `pua` /
//! `revoked-malicious` entry that applies to any of the object's signatures always means
//! `Unknown`, even with a clean-hash hit (D-66). Reputation
//! never changes a verdict and is not a signal; it is an identity property, so a duplicate
//! (D-59) computes its own from its digest (children never have an OS trust decision).
//!
//! **Hash databases** (H-6, D-72, D-73). Whole objects are looked up in the malicious hash
//! database and the clean-hash list, each either a text list held in memory or an `AVHASHDB` v2
//! file read with positioned reads ([`crate::hashdb`]). A read failure of a v2 file never counts
//! as a miss: the object becomes `Partial` ("hash database read failed" / "clean-hash list read
//! failed"), gets no hash signal and no `clean_hash` reputation, and its result is not
//! remembered for later identical objects (D-59).
//!
//! **Fuzzy hash and icon** (H-8, D-75..D-78). Two content stages run last, after the container
//! walk, for every whole PE/MZ object (not for a prefix of a larger file), each in its own
//! stage function so that a later allow-only early exit (H-1) can skip them:
//! `Engine::stage_fuzzy` computes the TLSH digest of objects of
//! [`fuzzy::TLSH_MIN_SIZE`] … [`fuzzy::TLSH_MAX_SIZE`] bytes ([`ObjectReport::tlsh`]) and
//! matches it against [`EngineConfig::fuzzy_families`] (`FUZZY-TLSH-*`, source `Fuzzy`);
//! `Engine::stage_icon` hashes the main icon ([`ObjectReport::icon_phash`]) and matches it
//! against [`EngineConfig::icon_references`] (`PE-ICON-MASQUERADE`, non-DLL images only). An
//! object without a usable icon gets no hash and no signal and stays `Complete` (icons are
//! optional content, [`crate::icon`]); only a deadline that stops a stage before it runs makes
//! the object `Partial`. Both results are content results: a duplicate (D-59) takes them over.
//!
//! **Cost-ordered stages and the allow-only early exit** (H-1, D-84..D-87). The stages run in
//! the fixed order of [`Stage`]; hash, file type, names, YARA, PE, signature, carving and the
//! container walk are never skippable. Once per whole PE/MZ object, after the container walk and
//! before the first skippable stage (`Fuzzy`, `Icon`, `Ml`, `Emulation`, then `Capabilities`), a
//! gate decides whether those stages run: it passes only with an [`AllowSource`] (a whole-object
//! clean-hash hit, or an OS-verified `trusted` signer) **and** no Malicious/Suspicious signal so
//! far, a `Complete` status, Clean and completely scanned children and no `pua` /
//! `revoked-malicious` signer. Then the skippable stages are recorded in
//! [`ObjectReport::skipped_stages`] instead of being run. The gate never changes the status,
//! never removes a signal and never adds a Benign one; an allow never passes from a parent to a
//! child (each child is gated on its own digest), and a prefix scan is never allow-listed. A
//! duplicate (D-59) reuses a remembered result only when its own identity signals give the same
//! gate outcome, otherwise it is scanned again ([`ScanStats::dedup_rescans`]).
//! [`Engine::definitions_fingerprint`] identifies everything a report depends on besides the
//! bytes, so caches of results (`av-rt`) can tell results made with other lists apart.
//!
//! **Static ML** (Phase 7 WP D, D-130..D-132). When [`EngineConfig::ml`] holds models (`av-cli`
//! loads the committed ones, [`MlModels::bundled`]), every whole native, non-.NET PE object
//! that the early exit did not stop is scored by the main and the monotone model on its
//! EMBER2024 v3 feature vector ([`crate::ml`]); the margins are reported in
//! [`ObjectReport::ml`], and `ML-MALWARE-HIGH` (40 points, the monotone model must agree) or
//! `ML-MALWARE-MEDIUM` (15) is emitted when a calibrated threshold is reached (source `Ml`,
//! capped at 60, never decisive: ML alone is at most `Suspicious`). Feature extraction runs
//! under the scan [`Budget`]; a deadline or limit makes the object `Partial` with the reason
//! (no score, no signal). ML results are content results: a duplicate (D-59) takes them over.
//!
//! **Emulation** (Phase 6.5 WP C, D-110, D-111). When [`EngineConfig::emulation`] is set, a whole
//! PE/MZ object that passed the gate's checks without being allow-listed, carries a packing
//! indication of the PE analysis and has `Unknown` reputation is emulated in the separate worker
//! ([`crate::emu`]), at most [`EmulationConfig::max_per_scan`] times per top-level file. Every
//! dump becomes the child `<emu-dump:0xADDR>` ([`emu_dump_name`]), scanned by the full pipeline
//! but never emulated again (nor anything below it). `EMU-WX-EXEC` (source `Emulation`, Info)
//! marks write → execute; `EMU-UNPACKED-CLEAN` (Info), when every dump scanned clean, caps the
//! packer indicators at [`emu::UNPACKED_CLEAN_PACKER_CAP`] points — only when every emulation
//! of the object ended by itself (D-246) or handed over to the program it unpacked
//! ([`emu::EmuOutcome::handed_over`], D-253). A candidate that cannot be
//! emulated (cap, deadline, no PE emulation on this host, worker missing, budget, unsupported)
//! is `Partial` with the reason. Emulation results are content results: a duplicate (D-59) takes
//! them over and is charged its emulations under the cap.
//!
//! **File infectors** (Phase 6.5 WP E, H-13, D-117, D-118). A whole PE object with `Unknown`
//! reputation whose host code does not look packed and whose last section is reached from the
//! entry point or from a host `call`/`jmp rel32` ([`pe::infector`]) is emulated from each such
//! candidate (at most four, under the same per-file cap, with
//! [`EmulationConfig::infector_limits`]); when a candidate run executes memory it wrote itself,
//! `VIRUS-SELF-DECRYPT` (source `Emulation`, Suspicious, 40 points) is emitted and the decrypted
//! body is scanned as an `<emu-dump:0x…>` child. Candidate runs never replace the entry-point
//! run of an object with a packing indication: unless a candidate is the entry point or one
//! self-decrypted, that run follows them, with one emulation of the cap kept for it (D-246).
//!
//! **Capability rules** (Phase 6.5 WP D, D-114..D-116). When [`EngineConfig::capabilities`] holds
//! rules (`av-cli` loads the vendored capa-rules, [`CapaRules::bundled`]), every whole native PE
//! object that the early exit did not stop is matched against them last: the `file` scope over its
//! static facts and strings, the `call` and `span of calls` scopes over the API trace of its
//! emulation, when one ran ([`crate::capa`]). Every match is an `Info` signal `CAPA-<slug>`
//! (source `Capability`, 0 points); a limit of [`EngineConfig::capability_limits`] or the deadline
//! makes the object `Partial`; .NET images and non-PE objects are not matched. Capability results
//! are content results (a duplicate takes them over).
//!
//! The engine is `Send + Sync`; YARA scanners are per thread ([`Engine::scanner`]).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use av_core::{
    Budget, Direction, Evidence, LimitHit, MAX_EVIDENCE_PER_OBJECT, Policy, PolicyError,
    Reputation, ReputationBasis, ScanLimits, ScanStatus, Signal, SignalSource, Verdict,
    cap_object_evidence, decide, limit_signal,
};
use av_sig::{OsTrust, SignerList};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::archive::{self, Flow};
use crate::capa::{CapaLimits, CapaRules};
use crate::carve::{self, CarveKind, CarveLimits, Carved, PaddingTrim, RegionCarver, TrailingRun};
use crate::emu::{self, EmuBudget, EmuEvent, EmuLimits, EmuRequest, EmuWorker};
use crate::filetype::{self, FileType};
use crate::fuzzy::{self, FamilyList, TlshDigest};
use crate::hashdb::{HashDb, Lookup, Sha256Digest, sha256, to_hex};
use crate::icon::{self, IconReferences};
use crate::ml::{MlModels, MlScore};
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

/// Name of the child object that holds the emulation dump taken at emulated address
/// `address`: `<emu-dump:0x401000>` (D-110).
#[must_use]
pub fn emu_dump_name(address: u64) -> String {
    format!("<emu-dump:0x{address:X}>")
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
    /// Bounds of the cache of identical objects (H-10, D-59).
    pub dedup: DedupLimits,
    /// Signer list matched against every signature (H-5, D-64). The default is **empty**;
    /// embedders load [`SignerList::bundled`] (and optionally merge a list file), as `av-cli`
    /// does.
    pub signers: SignerList,
    /// Where the separate RAR worker program comes from (D-80). The default is
    /// `av-rar-worker` next to the running executable; it is never searched on `PATH`.
    pub rar_worker: archive::RarWorker,
    /// Where the separate emulator worker program comes from (D-103, D-108). The default is
    /// `av-emu-worker` next to the running executable; it is never searched on `PATH`. Used by
    /// the emulation stage (Phase 6.5 WP C, D-110).
    pub emu_worker: EmuWorker,
    /// The emulation stage (D-110): `None` — the default — turns it off (nothing is emulated
    /// and nothing is reported); embedders that ship the worker program set
    /// `Some(EmulationConfig::default())`, as `av-cli` does.
    pub emulation: Option<EmulationConfig>,
    /// TLSH family list (H-8, D-75). The default is **empty**; embedders load
    /// [`FamilyList::bundled`] (and optionally merge a list file), as `av-cli` does.
    pub fuzzy_families: FamilyList,
    /// Icon reference set (H-8, D-78). The default is **empty**; embedders load
    /// [`IconReferences::bundled`] (and optionally merge a set file), as `av-cli` does.
    pub icon_references: IconReferences,
    /// Capability rules (Phase 6.5 WP D, D-114). The default is **empty** (the stage does
    /// nothing); embedders load [`CapaRules::bundled`], as `av-cli` does.
    pub capabilities: CapaRules,
    /// Per-object limits of the capability stage (D-114).
    pub capability_limits: CapaLimits,
    /// The static ML stage (Phase 7 WP D, D-130): `None` — the default — turns it off (nothing
    /// is scored and nothing is reported); embedders load [`MlModels::bundled`] (a model that
    /// does not load is their construction error), as `av-cli` does.
    pub ml: Option<MlModels>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            limits: ScanLimits::default(),
            policy: Policy::default(),
            yara_timeout: Duration::from_secs(10),
            carve: CarveLimits::default(),
            dedup: DedupLimits::default(),
            signers: SignerList::new(),
            rar_worker: archive::RarWorker::default(),
            emu_worker: EmuWorker::default(),
            emulation: None,
            fuzzy_families: FamilyList::new(),
            icon_references: IconReferences::new(),
            capabilities: CapaRules::new(),
            capability_limits: CapaLimits::default(),
            ml: None,
        }
    }
}

/// Configuration of the emulation stage (Phase 6.5 WP C, D-110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmulationConfig {
    /// Most emulations per top-level scan (every object of the file together; default 4). An
    /// object that should be emulated after the cap is reached is `Partial` ("emulation not
    /// run: limit of … emulations per scan reached"). 0 turns the stage off like
    /// [`EngineConfig::emulation`] `None`.
    pub max_per_scan: u32,
    /// Limits of one emulation, enforced by the worker and re-checked by the client
    /// ([`crate::emu`]). The wall-clock limit is further lowered so that the emulation and the
    /// client's grace period [`emu::EMU_GRACE`] end before the top-level scan deadline.
    pub limits: EmuLimits,
    /// Limits of one emulation from a file-infector candidate (Phase 6.5 WP E, D-118): tight,
    /// because the appended decryptor runs first (defaults: 5,000,000 instructions, 2,000 ms;
    /// memory, dumps and trace as [`EmulationConfig::limits`]). Lowered before the deadline
    /// like those.
    pub infector_limits: EmuLimits,
}

impl Default for EmulationConfig {
    fn default() -> Self {
        let limits = EmuLimits {
            max_instructions: 50_000_000,
            max_wall_ms: 3_000,
            max_memory: 512 * 1024 * 1024,
            max_dumps: 16,
            max_dump_bytes: 32 * 1024 * 1024,
            max_trace: 4096,
        };
        Self {
            max_per_scan: 4,
            limits,
            infector_limits: EmuLimits {
                max_instructions: 5_000_000,
                max_wall_ms: 2_000,
                ..limits
            },
        }
    }
}

/// Source of the operating system's trust decision for a top-level file read through a handle
/// (D-64, project decision §6.7). Public as an **embedder and test seam**: tests on platforms
/// without an OS trust provider inject a decision with [`Engine::with_trust_provider`];
/// `av-cli` never replaces the default ([`OsTrustProvider`]).
///
/// It is called only for objects that have a handle ([`Origin::file`]), never for archive
/// members or carved objects, from the scanning thread; it must not modify the file.
pub trait TrustProvider: Send + Sync {
    /// The trust decision for the file behind `file`. `Ok(None)`: no decision is available
    /// (no OS provider on this platform). `Err`: the check could not be made (reported as a
    /// `Partial` reason, never as evidence).
    ///
    /// # Errors
    /// When the check itself fails.
    fn verify(&self, file: &File) -> Result<Option<OsTrust>, String>;
}

/// The default [`TrustProvider`]: WinVerifyTrust + catalogs on Windows (`av_sig::verify_os`
/// on the handle and its final path), no decision elsewhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsTrustProvider;

impl TrustProvider for OsTrustProvider {
    fn verify(&self, file: &File) -> Result<Option<OsTrust>, String> {
        os_trust(file)
    }
}

/// The engine's trust provider (a manual `Debug` for the trait object).
#[derive(Clone)]
struct TrustSeam(Arc<dyn TrustProvider>);

impl std::fmt::Debug for TrustSeam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustProvider")
    }
}

/// Bounds of the per-scan cache of identical objects (H-10, D-59, D-62). The cache holds
/// results (signals, status, a bounded path of the first object), never object bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedupLimits {
    /// Most distinct objects remembered per top-level scan. 0 disables the cache: nothing is
    /// looked up, remembered or counted (every object is scanned).
    pub max_entries: usize,
    /// Most bytes of remembered results per top-level scan. The estimate is conservative: it
    /// counts the capacity of every stored string and vector plus a per-allocation overhead,
    /// and every entry three times its inline size for the hash table's spare capacity.
    pub max_bytes: usize,
}

impl Default for DedupLimits {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Counters of one top-level scan (report schema 2, D-59, D-62). Only the top-level report
/// carries them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanStats {
    /// All YARA scans that were run: one per object whose content was scanned, the top-level
    /// object and every container included (a zip of 1,000 identical members costs 2: the zip
    /// and its first member).
    pub yara_scans: u64,
    /// The part of `yara_scans` spent on objects below the top level (archive members, carved
    /// objects, `<trimmed>` children): 1 for the zip of 1,000 identical members.
    pub nested_yara_scans: u64,
    /// Objects whose content results were taken from an identical earlier object
    /// ([`ObjectReport::duplicate_of`]).
    pub duplicates: u64,
    /// Copies of a remembered object scanned again because the remembered result could not
    /// stand in for them: it was incomplete and the copy is higher up in the tree, the depth
    /// its walk needed does not fit below the depth limit at the copy's depth, or the budget
    /// left is smaller than what its walk consumed.
    pub dedup_rescans: u64,
    /// Results that were not remembered because they did not fit into [`DedupLimits`]. The
    /// object was scanned normally; when an earlier result for the same content is already
    /// remembered, that one stays in use, otherwise later copies are scanned normally too.
    pub dedup_uncached: u64,
    /// Emulations started in this scan (D-110): at most [`EmulationConfig::max_per_scan`]; a
    /// duplicate (D-59) takes over the first object's emulation results without emulating
    /// again.
    pub emulations: u64,
}

/// The engine's detection stages in their fixed cost order (H-1, D-84). Every object runs the
/// applicable stages in this order; only the stages for which [`Stage::skippable`] holds may be
/// skipped by the allow-only early exit, and only after every never-skippable stage has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Hash database and clean-hash lookups (whole objects only). Never skippable.
    Hash,
    /// File type detection and the extension check. Never skippable.
    FileType,
    /// Name tricks (double extension, bidi controls, look-alikes, …). Never skippable.
    Names,
    /// YARA-X. Never skippable.
    Yara,
    /// PE analysis and padding removal (PE/MZ). Never skippable.
    Pe,
    /// Authenticode inspection and the signer list (PE/MZ). Never skippable.
    Signature,
    /// Overlay, slack and certificate-table carving (PE). Never skippable in Phase 1.5: a
    /// trusted signature does not make appended data safe (D-58), and the clean list is
    /// unsigned until Phase 9 (design §2.6).
    Carve,
    /// The container walk (archives). Never skippable in Phase 1.5 (as `Carve`).
    Container,
    /// TLSH fuzzy hash and family match (whole PE/MZ objects, D-75). Skippable.
    Fuzzy,
    /// Main-icon pHash and the masquerade check (whole PE/MZ objects, D-78). Skippable.
    Icon,
    /// The static ML vote: main and monotone model on the EMBER2024 v3 features of whole native
    /// PE objects (Phase 7 WP D, D-130). Skippable.
    Ml,
    /// Emulation of packed-looking whole PE/MZ objects with `Unknown` reputation in the
    /// separate worker; dumps are scanned as `<emu-dump:0x…>` children (Phase 6.5 WP C,
    /// D-110). Skippable.
    Emulation,
    /// Capability rules (capa-rules) over the static facts of whole native PE objects and the
    /// emulation trace, when one ran (Phase 6.5 WP D, D-114). Skippable.
    Capabilities,
}

impl Stage {
    /// Every stage, in the fixed order.
    pub const ALL: [Self; 13] = [
        Self::Hash,
        Self::FileType,
        Self::Names,
        Self::Yara,
        Self::Pe,
        Self::Signature,
        Self::Carve,
        Self::Container,
        Self::Fuzzy,
        Self::Icon,
        Self::Ml,
        Self::Emulation,
        Self::Capabilities,
    ];

    /// The skippable stages that exist today, in order: what an allow-listed whole PE/MZ
    /// object skips.
    pub const SKIPPABLE_NOW: [Self; 5] = [
        Self::Fuzzy,
        Self::Icon,
        Self::Ml,
        Self::Emulation,
        Self::Capabilities,
    ];

    /// Whether the allow-only early exit may skip this stage. Hash, file type, names, YARA,
    /// PE, signature, carving and the container walk never are.
    #[must_use]
    pub const fn skippable(self) -> bool {
        matches!(
            self,
            Self::Fuzzy | Self::Icon | Self::Ml | Self::Emulation | Self::Capabilities
        )
    }

    /// The report spelling (`fuzzy`, `icon`, …).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::FileType => "file_type",
            Self::Names => "names",
            Self::Yara => "yara",
            Self::Pe => "pe",
            Self::Signature => "signature",
            Self::Carve => "carve",
            Self::Container => "container",
            Self::Fuzzy => "fuzzy",
            Self::Icon => "icon",
            Self::Ml => "ml",
            Self::Emulation => "emulation",
            Self::Capabilities => "capabilities",
        }
    }
}

/// Why skippable stages were skipped (H-1, D-84): the object's allow source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowSource {
    /// The whole-object SHA-256 is in the clean-hash list (never for a prefix scan).
    CleanHash,
    /// The OS verified the signature and its signer is on the `trusted` list
    /// (`SIG-SIGNER-TRUSTED`); top-level files read through a handle only.
    TrustedSigner,
}

impl AllowSource {
    /// The report spelling (`clean_hash`, `trusted_signer`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CleanHash => "clean_hash",
            Self::TrustedSigner => "trusted_signer",
        }
    }
}

/// One stage the allow-only early exit skipped ([`ObjectReport::skipped_stages`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct SkippedStage {
    /// The skipped stage.
    pub stage: Stage,
    /// The allow source that permitted it.
    pub allow: AllowSource,
}

/// What an allow-listed object skips through a clean-hash hit: every skippable stage that
/// exists today.
const SKIPPED_BY_CLEAN_HASH: [SkippedStage; 5] = skipped_now(AllowSource::CleanHash);

/// [`Stage::SKIPPABLE_NOW`] skipped by `allow`.
const fn skipped_now(allow: AllowSource) -> [SkippedStage; 5] {
    [
        SkippedStage {
            stage: Stage::Fuzzy,
            allow,
        },
        SkippedStage {
            stage: Stage::Icon,
            allow,
        },
        SkippedStage {
            stage: Stage::Ml,
            allow,
        },
        SkippedStage {
            stage: Stage::Emulation,
            allow,
        },
        SkippedStage {
            stage: Stage::Capabilities,
            allow,
        },
    ]
}

/// Whether `signal` points towards harm (Malicious or Suspicious direction), whatever its score.
fn is_harmful(signal: &Signal) -> bool {
    matches!(
        signal.direction,
        Direction::Malicious | Direction::Suspicious
    )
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
    /// Start of this object inside the top-level file, when its bytes are one contiguous range
    /// of that file: 0 for the top-level object, the sum of the `carved.offset` chain for
    /// carved and `<trimmed>` objects. Absent for archive members and everything below them
    /// (decompressed bytes have no file offset). The absolute file position of an evidence
    /// entry is `file_offset + evidence.offset`. Report schema 2 (D-60).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    /// Names (from the top-level object down) of the first object in this scan with the same
    /// content, bounded (D-62): at most [`DUPLICATE_PATH_NAMES`] names — a longer path keeps
    /// its first name, a `…` element and its last two names — each cut to
    /// [`DUPLICATE_NAME_BYTES`] bytes with a trailing `…`. Set on a duplicate: its content
    /// stages were not run again, its content signals, status and children's worst verdict are
    /// the first object's, and its children are listed only under the first object, which
    /// [`ObjectReport::duplicate_of_index`] identifies exactly. Report schema 2 (D-59).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<Vec<String>>,
    /// Position of the first object with the same content in a depth-first pre-order walk of
    /// the report ([`ObjectReport::walk`] order, top-level object = 0; see
    /// [`ObjectReport::object_at`]). Set together with `duplicate_of`. Report schema 2 (D-62).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate_of_index: Option<u64>,
    /// Counters of the whole scan; top-level object only. Report schema 2 (D-59).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<ScanStats>,
    /// Whether this object is known (H-2, D-64): its own property, not folded from its
    /// children, and independent of the verdict. Report schema 2.
    pub reputation: Reputation,
    /// Why the object is `Known` (absent when `Unknown`). Report schema 2 (D-64).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reputation_basis: Option<ReputationBasis>,
    /// A `pua` / `revoked-malicious` signer-list entry applies to a certificate of this
    /// object's signatures ([`av_sig::SignerOutcome::flagged`]); such an object is never
    /// `Known`, not even through a clean-hash hit (D-66). Kept so that a duplicate (D-59)
    /// reports what a fresh scan would; not serialized (the `SIG-SIGNER-*` signals say it).
    #[serde(skip)]
    signer_flagged: bool,
    /// TLSH digest (`T1` + 70 hex digits) of a whole PE/MZ object of
    /// [`fuzzy::TLSH_MIN_SIZE`] … [`fuzzy::TLSH_MAX_SIZE`] bytes with enough variation; absent
    /// otherwise. Report schema 2 (D-75).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tlsh: Option<String>,
    /// pHash of the main icon (16 hex digits) of a whole PE object with a decodable,
    /// non-flat icon; absent otherwise. Report schema 2 (D-77).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_phash: Option<String>,
    /// Margins of the static ML models and the band reached, for a whole native, non-.NET PE
    /// object that the ML stage scored ([`crate::ml`], D-130); absent otherwise (stage off,
    /// skipped by the early exit, not applicable, or stopped — then the status says why).
    /// Report schema 2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ml: Option<MlScore>,
    /// Skippable stages that the allow-only early exit skipped for this object, with the allow
    /// source that permitted it (H-1, D-84); empty — and absent from the JSON — when nothing
    /// was skipped. Only a whole PE/MZ object with an allow source, no Malicious/Suspicious
    /// signal, a complete status, completely scanned Clean children and no `pua` /
    /// `revoked-malicious` signer skips anything. A skip never changes the status, never
    /// removes a signal and never adds a Benign one. Report schema 2.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_stages: Vec<SkippedStage>,
    /// The content part of the early-exit gate held for this object (D-84): a skippable stage
    /// applied, no content signal pointed towards harm, the status was complete, the children
    /// were Clean and complete, and no listed signer applied. Kept so that a duplicate (D-59)
    /// decides the skip exactly as a fresh scan would; not serialized.
    #[serde(skip)]
    content_gate: bool,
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

    /// The object at position `index` of a depth-first pre-order walk ([`ObjectReport::walk`]
    /// order; this object = 0) — what [`ObjectReport::duplicate_of_index`] refers to.
    #[must_use]
    pub fn object_at(&self, index: u64) -> Option<&ObjectReport> {
        let mut left = index;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if left == 0 {
                return Some(node);
            }
            left = left.saturating_sub(1);
            stack.extend(node.children.iter().rev());
        }
        None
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

/// Most names in [`ObjectReport::duplicate_of`] (D-62).
pub const DUPLICATE_PATH_NAMES: usize = 4;
/// Longest name in [`ObjectReport::duplicate_of`], in bytes before the `…` marker (D-62).
pub const DUPLICATE_NAME_BYTES: usize = 64;
/// Marker of a cut name and of left-out names in [`ObjectReport::duplicate_of`].
const ELLIPSIS: &str = "…";
/// Name the gzip walker gives a member without a stored file name.
const GZIP_UNNAMED: &str = "<gzip>";

/// Bounded copy of a path for [`ObjectReport::duplicate_of`] (D-62): every report of a
/// duplicate carries it, so it must not grow with attacker-chosen name lengths or depth.
fn bounded_path(path: &[String]) -> Vec<String> {
    let cut = |name: &String| {
        if name.len() <= DUPLICATE_NAME_BYTES {
            return name.clone();
        }
        let mut end = DUPLICATE_NAME_BYTES;
        while !name.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        format!("{}{ELLIPSIS}", name.get(..end).unwrap_or_default())
    };
    if path.len() <= DUPLICATE_PATH_NAMES {
        return path.iter().map(cut).collect();
    }
    let tail = path
        .len()
        .saturating_sub(DUPLICATE_PATH_NAMES.saturating_sub(2));
    path.first()
        .map(cut)
        .into_iter()
        .chain(std::iter::once(ELLIPSIS.to_owned()))
        .chain(path.get(tail..).unwrap_or_default().iter().map(cut))
        .collect()
}

/// Budget an object's walk consumed below it (D-62): what a duplicate is charged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Usage {
    entries: u64,
    unpacked: u64,
    carved_objects: u32,
    carved_bytes: u64,
    /// Emulations charged against [`EmulationConfig::max_per_scan`] (D-110).
    emulations: u32,
}

impl Usage {
    fn now(budget: &Budget, state: &ScanState) -> Self {
        Self {
            entries: budget.entries(),
            unpacked: budget.unpacked(),
            carved_objects: state.carve.objects,
            carved_bytes: state.carve.bytes,
            emulations: state.emulations,
        }
    }

    fn since(self, before: Self) -> Self {
        Self {
            entries: self.entries.saturating_sub(before.entries),
            unpacked: self.unpacked.saturating_sub(before.unpacked),
            carved_objects: self.carved_objects.saturating_sub(before.carved_objects),
            carved_bytes: self.carved_bytes.saturating_sub(before.carved_bytes),
            emulations: self.emulations.saturating_sub(before.emulations),
        }
    }
}

/// What [`Engine::remember`] records about a freshly scanned object besides its report.
#[derive(Debug, Clone, Copy)]
struct Measured {
    index: u64,
    depth: u32,
    /// Levels below the object that its walk passed the depth check for.
    reach: u32,
    usage: Usage,
}

/// Key of the cache of identical objects: everything a content result depends on besides the
/// budget (D-59, D-62).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    /// SHA-256 of the object's bytes.
    digest: Sha256Digest,
    /// Whether the object's container walk was enabled (a region object whose leading archive
    /// is carved separately is scanned without it, [`Scope::walk_container`]).
    walk_container: bool,
    /// The name a nameless gzip member of this object gets ([`gzip_inner_name`] of the object's
    /// own name): the only child name derived from the parent's name, so copies under names
    /// that derive different member names never share a result (audit finding M-1).
    derived_name: Option<String>,
    /// Whether the object may be emulated ([`Scope::emulate`]): an object inside an emulation
    /// dump never is (D-110), so its result differs from a copy outside one.
    emulate: bool,
}

impl DedupKey {
    fn new(digest: Sha256Digest, walk_container: bool, name: &str, emulate: bool) -> Self {
        Self {
            digest,
            walk_container,
            derived_name: gzip_inner_name(name, GZIP_UNNAMED),
            emulate,
        }
    }
}

/// What a duplicate takes over from the first object with the same content (D-59).
#[derive(Debug)]
struct CachedResult {
    /// Position of the first object in the report ([`ObjectReport::duplicate_of_index`]).
    index: u64,
    /// Bounded names of the first object, from the top-level object down ([`bounded_path`]).
    path: Vec<String>,
    /// Depth at which the first object was scanned.
    depth: u32,
    /// How many levels below the first object its walk passed the depth check (0: none).
    reach: u32,
    /// Budget the first object's walk consumed below it.
    usage: Usage,
    /// The first object's signals without its identity signals (hash DB, extension, names).
    content_signals: Vec<Signal>,
    /// The first object's own status.
    status: ScanStatus,
    /// Whether any descendant of the first object was not completely scanned.
    subtree_incomplete: bool,
    /// Worst verdict of the first object's children.
    children_verdict: Verdict,
    trim: Option<PaddingTrim>,
    /// The first object's signer-list flag ([`ObjectReport::signer_flagged`], D-66).
    signer_flagged: bool,
    /// The first object's TLSH digest and icon pHash (content results, D-75, D-77).
    tlsh: Option<String>,
    icon_phash: Option<String>,
    /// The first object's ML result (a content result, D-130).
    ml: Option<MlScore>,
    /// The stages the first object skipped (H-1, D-84); empty when nothing was skipped.
    skipped_stages: Vec<SkippedStage>,
    /// The content part of the first object's early-exit gate ([`ObjectReport::content_gate`]).
    content_gate: bool,
    /// Estimated memory held by this entry.
    cost: usize,
}

/// Per heap allocation overhead assumed by the cache's cost estimate (allocator header and
/// rounding).
const ALLOC_OVERHEAD: usize = 16;
/// Inline slots of the hash table counted per entry: the table keeps at least 1/8 of its
/// buckets free and doubles when it grows, so it can hold up to ~2.3 buckets per entry.
const TABLE_SLOTS_PER_ENTRY: usize = 3;

impl CachedResult {
    /// Whether the result can stand in for a copy at `depth`, with the budget as it is now,
    /// such that the copy's report is what a fresh scan of it would give (D-62):
    /// - an incomplete result only at the same or a greater depth (a copy higher up may get
    ///   further, because the depth budget is the only one that grows back);
    /// - the deepest depth check the first walk passed must still pass at the copy's depth
    ///   (otherwise the fresh scan would hit `LIMIT-DEPTH` where the first one did not);
    /// - the budget the first walk consumed must still fit (otherwise the fresh scan would hit
    ///   an entry, byte or carving limit where the first one did not), and so must the
    ///   emulations it ran under the per-scan cap (D-110). All of these counters only grow, so
    ///   a charge that fits means every limit check of the fresh walk would have passed or
    ///   failed exactly as in the first walk.
    fn reusable_at(
        &self,
        depth: u32,
        budget: &Budget,
        state: &ScanState,
        limits: &CarveLimits,
        max_emulations: u32,
    ) -> bool {
        let carve = &state.carve;
        let complete = self.status.is_complete() && !self.subtree_incomplete;
        let fits_carving = carve
            .objects
            .checked_add(self.usage.carved_objects)
            .is_some_and(|n| n <= limits.max_objects)
            && carve
                .bytes
                .checked_add(self.usage.carved_bytes)
                .is_some_and(|n| n <= limits.max_bytes);
        let fits_budget = budget
            .entries()
            .checked_add(self.usage.entries)
            .is_some_and(|n| n <= budget.limits().max_entries)
            && budget
                .unpacked()
                .checked_add(self.usage.unpacked)
                .is_some_and(|n| n <= budget.limits().max_total_unpacked);
        let fits_emulations = state
            .emulations
            .checked_add(self.usage.emulations)
            .is_some_and(|n| n <= max_emulations);
        (complete || depth >= self.depth)
            && budget.check_depth(depth.saturating_add(self.reach)).is_ok()
            && fits_carving
            && fits_budget
            && fits_emulations
    }

    /// Whether a fresh scan of a copy with the identity results `identity` would skip exactly
    /// the stages the first object skipped (H-1, D-84). The gate's content part (signals,
    /// status, children, signer flag) is the first object's; its identity part is per copy:
    /// the copy's own name and hash signals must point towards no harm, and its allow source
    /// must hold. Children never have an OS trust decision, so a copy's only possible allow
    /// source is its own clean-hash hit — the same digest gives the same answer, but a harmful
    /// name on the copy (or on the first object only) changes the outcome. When the outcomes
    /// differ the copy is scanned again (`dedup_rescans`), so the cache never changes a report.
    fn skip_agrees(&self, identity: &Identity) -> bool {
        let copy_skips = self.content_gate
            && !self.signer_flagged
            && identity.clean_hash
            && !identity.signals.iter().any(is_harmful);
        let expected: &[SkippedStage] = if copy_skips {
            &SKIPPED_BY_CLEAN_HASH
        } else {
            &[]
        };
        self.skipped_stages == expected
    }

    /// Conservative estimate of the memory an entry holds (no object bytes): every string and
    /// vector by its capacity plus [`ALLOC_OVERHEAD`], the entry and its key inline
    /// [`TABLE_SLOTS_PER_ENTRY`] times (audit finding L-7).
    fn estimate(key: &DedupKey, path: &[String], signals: &[Signal], status: &ScanStatus) -> usize {
        let string = |s: &String| s.capacity().saturating_add(ALLOC_OVERHEAD);
        let strings = |v: &[String]| {
            v.iter()
                .map(|s| string(s).saturating_add(size_of::<String>()))
                .fold(ALLOC_OVERHEAD, usize::saturating_add)
        };
        let signal_cost = |s: &Signal| {
            let evidence = s
                .evidence
                .iter()
                .map(|e| {
                    size_of::<Evidence>()
                        .saturating_add(e.pattern_id.as_ref().map_or(0, string))
                        .saturating_add(e.label.as_ref().map_or(0, string))
                })
                .fold(ALLOC_OVERHEAD, usize::saturating_add);
            size_of::<Signal>()
                .saturating_add(string(&s.id))
                .saturating_add(string(&s.reason))
                .saturating_add(strings(&s.attack))
                .saturating_add(strings(&s.path))
                .saturating_add(evidence)
        };
        size_of::<Self>()
            .saturating_add(size_of::<DedupKey>())
            .saturating_add(1)
            .saturating_mul(TABLE_SLOTS_PER_ENTRY)
            .saturating_add(key.derived_name.as_ref().map_or(0, string))
            .saturating_add(strings(path))
            .saturating_add(strings(status.reasons()))
            .saturating_add(
                signals
                    .iter()
                    .map(signal_cost)
                    .fold(ALLOC_OVERHEAD, usize::saturating_add),
            )
    }
}

/// The bounded cache of identical objects of one top-level scan (D-59).
#[derive(Debug)]
struct DedupCache {
    limits: DedupLimits,
    entries: HashMap<DedupKey, CachedResult>,
    bytes: usize,
}

impl DedupCache {
    fn new(limits: DedupLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            bytes: 0,
        }
    }

    /// Whether the cache is in use at all (`max_entries` > 0).
    fn enabled(&self) -> bool {
        self.limits.max_entries > 0
    }

    /// Stores `entry` for `key`. An earlier result for the same key (the copy was scanned again,
    /// [`CachedResult::reusable_at`]) is replaced only by a result from a shallower depth,
    /// which can stand in for more copies; otherwise the earlier one stays. Returns `false`,
    /// storing nothing, when the entry does not fit into the limits (the earlier result, if
    /// any, then stays).
    fn insert(&mut self, key: DedupKey, entry: CachedResult) -> Inserted {
        let old = self.entries.get(&key).map(|e| (e.cost, e.depth));
        if old.is_some_and(|(_, depth)| entry.depth >= depth) {
            return Inserted::KeptEarlier;
        }
        let old_cost = old.map_or(0, |(cost, _)| cost);
        let count = self
            .entries
            .len()
            .saturating_add(usize::from(old.is_none()));
        let bytes = self
            .bytes
            .saturating_sub(old_cost)
            .saturating_add(entry.cost);
        if count > self.limits.max_entries || bytes > self.limits.max_bytes {
            return Inserted::DidNotFit;
        }
        self.bytes = bytes;
        self.entries.insert(key, entry);
        Inserted::Stored
    }
}

/// Outcome of [`DedupCache::insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inserted {
    Stored,
    /// An earlier result for the same key from the same or a shallower depth stays.
    KeptEarlier,
    /// The entry does not fit into [`DedupLimits`] (counted in `dedup_uncached`).
    DidNotFit,
}

/// Mutable state of one top-level scan besides the budget, shared across the recursion.
#[derive(Debug)]
struct ScanState {
    carve: CarveState,
    dedup: DedupCache,
    stats: ScanStats,
    /// Names of the objects being scanned, from the top-level object down to the current one.
    path: Vec<String>,
    /// Objects started so far: the next object's position in the report's pre-order walk
    /// ([`ObjectReport::duplicate_of_index`]).
    objects: u64,
    /// Deepest depth check passed so far inside the object being measured (D-62).
    reach: u32,
    /// Emulations charged against [`EmulationConfig::max_per_scan`]: those started plus those
    /// a duplicate took over (D-110, D-62).
    emulations: u32,
}

impl ScanState {
    fn new(limits: DedupLimits) -> Self {
        Self {
            carve: CarveState::default(),
            dedup: DedupCache::new(limits),
            stats: ScanStats::default(),
            path: Vec::new(),
            objects: 0,
            reach: 0,
            emulations: 0,
        }
    }
}

/// Mutable state of one top-level scan, handed down the recursion.
struct Walk<'w, 'r> {
    scanner: &'w mut YaraScanner<'r>,
    budget: &'w mut Budget,
    state: &'w mut ScanState,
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
    /// Start of the object inside the top-level file ([`ObjectReport::file_offset`]).
    file_offset: Option<u64>,
    /// The emulation stage may run for this object: `false` for an emulation dump and
    /// everything below it, which are never emulated again (D-110).
    emulate: bool,
}

impl Scope {
    /// A top-level object.
    const TOP: Self = Self {
        whole: true,
        walk_container: true,
        file_offset: Some(0),
        emulate: true,
    };
    /// The first `max_file_size` bytes of a larger top-level object.
    const PREFIX: Self = Self {
        whole: false,
        walk_container: true,
        file_offset: Some(0),
        emulate: true,
    };
}

/// What the identity checks ([`Engine::identity`]) found for one object.
struct Identity {
    signals: Vec<Signal>,
    /// The whole-object SHA-256 is in the clean-hash list (D-64).
    clean_hash: bool,
    /// Hash-database read failures: `Partial` reasons for this object (D-72).
    failures: Vec<String>,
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
    file_offset: Option<u64>,
    /// The whole-object SHA-256 is in the clean-hash list (D-64).
    clean_hash: bool,
    /// The signature's part of the reputation ([`av_sig::SignatureOutcome::reputation_basis`]).
    signature_basis: Option<ReputationBasis>,
    /// A `pua` / `revoked-malicious` entry applies to a certificate of the object's signatures
    /// ([`av_sig::SignerOutcome::flagged`]).
    signer_flagged: bool,
    /// TLSH digest ([`Engine::stage_fuzzy`]).
    tlsh: Option<String>,
    /// Main icon pHash ([`Engine::stage_icon`]).
    icon_phash: Option<String>,
    /// ML margins and band ([`Engine::stage_ml`]).
    ml: Option<MlScore>,
    /// Number of identity signals at the start of `signals` (the rest are content signals).
    identity_len: usize,
    /// The content part of the early-exit gate held ([`ObjectReport::content_gate`]).
    content_gate: bool,
    /// Stages skipped by the early exit ([`ObjectReport::skipped_stages`]).
    skipped_stages: Vec<SkippedStage>,
    /// The emulation stage may run for this object and its children ([`Scope::emulate`]).
    emulate: bool,
    /// API names of the emulation trace when the emulation stage ran for this object (fed to
    /// the dynamic capability rules, D-114).
    emu_trace: Option<Vec<String>>,
}

/// Reputation from a clean-hash hit or the signature's basis (D-64). A flagged signer
/// (`pua` / `revoked-malicious`, on any of the object's signatures) always means `Unknown`: a
/// clean-hash hit does not restore trust in such an object (D-66).
fn reputation_of(
    clean_hash: bool,
    signature_basis: Option<ReputationBasis>,
    signer_flagged: bool,
) -> (Reputation, Option<ReputationBasis>) {
    let basis = if signer_flagged {
        None
    } else if clean_hash {
        Some(ReputationBasis::CleanHash)
    } else {
        signature_basis
    };
    (Reputation::from_basis(basis), basis)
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
    /// Clean-hash list (reputation only, never a signal; D-64).
    clean: HashDb,
    trust: TrustSeam,
    config: EngineConfig,
    /// [`Engine::definitions_fingerprint`], computed on first use (reset when the clean-hash
    /// list is replaced).
    definitions: OnceLock<[u8; 32]>,
}

impl Engine {
    /// Creates an engine with an empty clean-hash list and the OS trust provider.
    ///
    /// # Errors
    /// If the policy is invalid.
    pub fn new(config: EngineConfig, rules: RuleSet, hashdb: HashDb) -> Result<Self, PolicyError> {
        config.policy.validate()?;
        Ok(Self {
            rules,
            hashdb,
            clean: HashDb::new(),
            trust: TrustSeam(Arc::new(OsTrustProvider)),
            config,
            definitions: OnceLock::new(),
        })
    }

    /// Uses `clean` as the clean-hash list (text format, or a v2 database of kind `clean`,
    /// D-72): an object whose whole-object SHA-256 is listed gets [`Reputation::Known`] with
    /// basis `clean_hash`. It never changes a verdict or adds a signal (D-64). A v2 database of
    /// kind `malicious` given here fails every lookup, so every whole object reports `Partial`
    /// (never silently ignored); [`HashDb::open`] with [`crate::hashdb::DbKind::Clean`] refuses
    /// such a file up front.
    #[must_use]
    pub fn with_clean_hashdb(mut self, clean: HashDb) -> Self {
        self.clean = clean;
        self.definitions = OnceLock::new();
        self
    }

    /// Replaces the OS trust provider (embedder/test seam, see [`TrustProvider`]).
    #[must_use]
    pub fn with_trust_provider(mut self, provider: Arc<dyn TrustProvider>) -> Self {
        self.trust = TrustSeam(provider);
        self
    }

    /// Replaces the emulator worker location ([`EngineConfig::emu_worker`]; embedder seam —
    /// the Phase 9 sandbox launcher — and tests that use a worker built elsewhere). Like the
    /// RAR worker location it is not part of [`Engine::definitions_fingerprint`]: an
    /// unavailable worker only yields incomplete results.
    #[must_use]
    pub fn with_emu_worker(mut self, worker: EmuWorker) -> Self {
        self.config.emu_worker = worker;
        self
    }

    /// In-process identity of everything besides the scanned bytes that a report depends on
    /// (D-86): SHA-256 over the fingerprints of the rule pack ([`RuleSet::fingerprint`]), the
    /// malicious hash database and the clean-hash list ([`HashDb::fingerprint`]), the signer
    /// list ([`SignerList::fingerprint`]), the TLSH family list ([`FamilyList::fingerprint`]),
    /// the icon reference set ([`IconReferences::fingerprint`]), the capability rules
    /// ([`CapaRules::fingerprint`]), the ML models with their thresholds
    /// ([`MlModels::fingerprint`], D-130) and the decision policy, scan,
    /// carving, YARA and emulation limits. Two engines with the same value give the same report for the
    /// same bytes (time limits aside), with the same stages skipped; any list, database or
    /// policy change gives a different value. A verdict cache keys its entries with it, so an
    /// entry made before an update — possibly with stages skipped that the new lists would run —
    /// is never served afterwards (`av-rt`, `ScanTarget::definitions`). Not covered: the
    /// [`TrustProvider`] (an embedder that replaces it must also drop its caches) and the RAR
    /// and emulator worker locations (a missing worker only produces incomplete results, which
    /// are not cached; an embedder that swaps in another working emulator worker must drop its
    /// caches too). Computed once per engine; never stored on disk.
    #[must_use]
    pub fn definitions_fingerprint(&self) -> [u8; 32] {
        *self.definitions.get_or_init(|| {
            let config = &self.config;
            let mut h = Sha256::new();
            let mut part = |bytes: &[u8]| {
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(bytes);
            };
            part(b"av-scan engine definitions v1");
            part(self.rules.fingerprint().as_bytes());
            part(&self.hashdb.fingerprint());
            part(&self.clean.fingerprint());
            part(&config.signers.fingerprint());
            part(&config.fuzzy_families.fingerprint());
            part(&config.icon_references.fingerprint());
            part(&config.capabilities.fingerprint());
            match &config.ml {
                Some(models) => part(&models.fingerprint()),
                None => part(b"ml off"),
            }
            part(
                format!(
                    "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
                    config.policy,
                    config.limits,
                    config.carve,
                    config.yara_timeout,
                    config.emulation,
                    config.capability_limits
                )
                .as_bytes(),
            );
            h.finalize().into()
        })
    }

    /// The clean-hash list.
    #[must_use]
    pub fn clean_hashdb(&self) -> &HashDb {
        &self.clean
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
        let mut state = ScanState::new(self.config.dedup);
        let mut walk = Walk {
            scanner,
            budget: &mut budget,
            state: &mut state,
        };
        let max = usize::try_from(self.config.limits.max_file_size).unwrap_or(usize::MAX);
        let trim_fits = || {
            self.padding(data, filetype::detect(data))
                .is_some_and(|run| (data.len() as u64).saturating_sub(run.len) <= max as u64)
        };
        let mut report = if data.len() <= max || trim_fits() {
            self.scan_object(&mut walk, name, data, 0, origin, Scope::TOP)
        } else {
            let prefix = data.get(..max).unwrap_or(data);
            self.scan_prefix(&mut walk, name, prefix, origin)
        };
        report.stats = Some(state.stats);
        report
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
                let mut state = ScanState::new(self.config.dedup);
                let mut walk = Walk {
                    scanner,
                    budget: &mut budget,
                    state: &mut state,
                };
                let mut report = self.scan_prefix(&mut walk, name, prefix, origin);
                report.stats = Some(state.stats);
                report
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
        let whole = read.hashed_bytes.is_none();
        let identity = self.identity(name, &read.digest, file_type, origin, whole);
        let node = Node {
            name,
            size: len,
            digest: read.digest,
            hashed_bytes: read.hashed_bytes,
            file_type,
            signals: identity.signals,
            status: identity
                .failures
                .into_iter()
                .fold(read.status, ScanStatus::with_partial),
            children: Vec::new(),
            file_offset: Some(0),
            clean_hash: identity.clean_hash,
            signature_basis: None,
            signer_flagged: false,
            tlsh: None,
            icon_phash: None,
            ml: None,
            identity_len: 0,
            content_gate: false,
            skipped_stages: Vec::new(),
            emulate: true,
            emu_trace: None,
        };
        // H-1 (D-88): the padded file's own signature, before the trim (see
        // `Engine::scan_content`). The file is not in memory: the embedded signature is
        // inspected through the bounded reader path (headers, the certificate table entries by
        // offset, a chunked digest pass stopped by the deadline); the OS decision uses the
        // handle.
        let mut node = node;
        let info = {
            let mut keep_going = || budget.check_deadline().map_err(|hit| hit.to_string());
            av_sig::inspect_embedded_reader(reader, len, &mut keep_going)
        };
        self.signature_stage(info, origin, &mut node);
        let mut state = ScanState::new(self.config.dedup);
        state.path.push(name.to_owned());
        // The padded file itself is object 0 of the report; `<trimmed>` is 1.
        state.objects = 1;
        let mut walk = Walk {
            scanner,
            budget: &mut budget,
            state: &mut state,
        };
        let mut report = self.scan_trimmed(&mut walk, node, &read.content, content_size, run, 0);
        report.stats = Some(state.stats);
        Padded::Report(Box::new(report))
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

    /// Hash DB and clean-hash lookups (when `lookup`, i.e. for whole objects), extension and
    /// name checks: everything that does not look inside the content. A database read failure
    /// is returned in [`Identity::failures`] (the object becomes `Partial`, D-72), never treated
    /// as a miss.
    fn identity(
        &self,
        name: &str,
        digest: &Sha256Digest,
        file_type: FileType,
        origin: Origin<'_>,
        lookup: bool,
    ) -> Identity {
        let mut signals = Vec::new();
        let mut failures = Vec::new();
        let mut clean_hash = false;
        if lookup {
            match self.hashdb.lookup(digest) {
                Lookup::Hit(signal) => signals.push(signal),
                Lookup::Miss => {}
                Lookup::Error(e) => failures.push(e),
            }
            match self.clean.lookup_clean(digest) {
                Ok(listed) => clean_hash = listed,
                Err(e) => failures.push(e),
            }
        }
        signals.extend(filetype::ext_mismatch(name, file_type));
        signals.extend(names::check_name(name, origin.parent_dir));
        Identity {
            signals,
            clean_hash,
            failures,
        }
    }

    /// Scans one object (and its children). Keeps [`ScanState::path`] in step with the
    /// recursion.
    fn scan_object(
        &self,
        walk: &mut Walk<'_, '_>,
        name: &str,
        data: &[u8],
        depth: u32,
        origin: Origin<'_>,
        scope: Scope,
    ) -> ObjectReport {
        walk.state.path.push(name.to_owned());
        let index = walk.state.objects;
        walk.state.objects = walk.state.objects.saturating_add(1);
        let report = self.scan_object_at(walk, name, data, depth, origin, scope, index);
        walk.state.path.pop();
        report
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_object_at(
        &self,
        walk: &mut Walk<'_, '_>,
        name: &str,
        data: &[u8],
        depth: u32,
        origin: Origin<'_>,
        scope: Scope,
        index: u64,
    ) -> ObjectReport {
        let digest = sha256(data);
        let file_type = filetype::detect(data);
        let identity = self.identity(name, &digest, file_type, origin, scope.whole);
        let identity_len = identity.signals.len();
        // D-59: only whole objects below the top level take part (children carry no origin, so
        // their content results depend on their bytes and the key's derived name alone). An
        // object whose own database lookup failed is not remembered: its status carries that
        // failure, which belongs to this copy only (D-72).
        let key = (depth > 0
            && scope.whole
            && walk.state.dedup.enabled()
            && identity.failures.is_empty())
        .then(|| DedupKey::new(digest, scope.walk_container, name, scope.emulate));
        let state = &mut *walk.state;
        if let Some(key) = &key
            && let Some(first) = state.dedup.entries.get(key)
        {
            // H-1 (D-84): the copy's own identity decides its early exit; a remembered result
            // stands in only when the copy would skip exactly the same stages.
            if first.reusable_at(
                depth,
                walk.budget,
                state,
                &self.config.carve,
                self.config.emulation.map_or(0, |c| c.max_per_scan),
            ) && first.skip_agrees(&identity)
                && walk
                    .budget
                    .try_charge(first.usage.entries, first.usage.unpacked)
            {
                // D-62: the copy costs what the first object's walk cost.
                state.carve.objects = state
                    .carve
                    .objects
                    .saturating_add(first.usage.carved_objects);
                state.carve.bytes = state.carve.bytes.saturating_add(first.usage.carved_bytes);
                state.emulations = state.emulations.saturating_add(first.usage.emulations);
                state.reach = state.reach.max(depth.saturating_add(first.reach));
                state.stats.duplicates = state.stats.duplicates.saturating_add(1);
                return self.duplicate(
                    name,
                    data.len() as u64,
                    digest,
                    file_type,
                    identity,
                    first,
                    scope,
                );
            }
            state.stats.dedup_rescans = state.stats.dedup_rescans.saturating_add(1);
        }
        let outer_reach = std::mem::replace(&mut walk.state.reach, depth);
        let before = Usage::now(walk.budget, walk.state);
        let report = self.scan_content(
            walk, name, data, depth, origin, scope, digest, file_type, identity,
        );
        let usage = Usage::now(walk.budget, walk.state).since(before);
        let reach = walk.state.reach;
        walk.state.reach = outer_reach.max(reach);
        if let Some(key) = key {
            let measured = Measured {
                index,
                depth,
                reach: reach.saturating_sub(depth),
                usage,
            };
            self.remember(walk.state, key, measured, &report, identity_len);
        }
        report
    }

    /// Passes the depth check for a child at `depth` and records how deep the walk got
    /// ([`ScanState::reach`], D-62).
    fn check_child_depth(walk: &mut Walk<'_, '_>, depth: u32) -> Result<(), LimitHit> {
        walk.budget.check_depth(depth)?;
        walk.state.reach = walk.state.reach.max(depth);
        Ok(())
    }

    /// The report of a duplicate (D-59): its own identity signals plus the first object's
    /// content results.
    #[allow(clippy::too_many_arguments)]
    fn duplicate(
        &self,
        name: &str,
        size: u64,
        digest: Sha256Digest,
        file_type: FileType,
        identity: Identity,
        first: &CachedResult,
        scope: Scope,
    ) -> ObjectReport {
        let Identity {
            mut signals,
            clean_hash,
            failures,
        } = identity;
        signals.extend(first.content_signals.iter().cloned());
        // Reputation is an identity property (D-64): a child never has an OS trust decision, so
        // only its own clean-hash lookup and the first object's signer-list result (which
        // depends on the bytes alone) count, exactly as a fresh scan of the copy would (D-66).
        let (reputation, reputation_basis) = reputation_of(clean_hash, None, first.signer_flagged);
        let decision = decide(&signals, &self.config.policy);
        // The copy's own database lookup failures (D-72) come first.
        let mut status = failures
            .into_iter()
            .fold(first.status.clone(), ScanStatus::with_partial);
        if first.subtree_incomplete {
            status = status.with_partial(format!(
                "identical to object #{} ({}), whose contents were not completely scanned",
                first.index,
                first.path.join(" / ")
            ));
        }
        ObjectReport {
            name: name.to_string(),
            size,
            sha256: to_hex(&digest),
            hashed_bytes: None,
            file_type,
            verdict: decision.verdict.max(first.children_verdict),
            score: decision.score,
            reasons: decision.reasons,
            signals,
            status,
            carved: None,
            trim: first.trim,
            file_offset: scope.file_offset,
            duplicate_of: Some(first.path.clone()),
            duplicate_of_index: Some(first.index),
            stats: None,
            reputation,
            reputation_basis,
            signer_flagged: first.signer_flagged,
            tlsh: first.tlsh.clone(),
            icon_phash: first.icon_phash.clone(),
            ml: first.ml,
            // Equal to what a fresh scan of the copy gives ([`CachedResult::skip_agrees`]).
            skipped_stages: first.skipped_stages.clone(),
            content_gate: first.content_gate,
            children: Vec::new(),
        }
    }

    /// Remembers the content results of `report` for later identical objects; counts a result
    /// that does not fit into the cache.
    fn remember(
        &self,
        state: &mut ScanState,
        key: DedupKey,
        measured: Measured,
        report: &ObjectReport,
        identity_len: usize,
    ) {
        let content_signals = report
            .signals
            .get(identity_len..)
            .unwrap_or_default()
            .to_vec();
        let path = bounded_path(&state.path);
        let text_cost = |s: &Option<String>| {
            s.as_ref()
                .map_or(0, |s| s.capacity().saturating_add(ALLOC_OVERHEAD))
        };
        let cost = CachedResult::estimate(&key, &path, &content_signals, &report.status)
            .saturating_add(text_cost(&report.tlsh))
            .saturating_add(text_cost(&report.icon_phash))
            .saturating_add(if report.skipped_stages.is_empty() {
                0
            } else {
                size_of::<SkippedStage>()
                    .saturating_mul(report.skipped_stages.capacity())
                    .saturating_add(ALLOC_OVERHEAD)
            });
        let entry = CachedResult {
            index: measured.index,
            path,
            depth: measured.depth,
            reach: measured.reach,
            usage: measured.usage,
            content_signals,
            status: report.status.clone(),
            subtree_incomplete: report.children.iter().any(ObjectReport::incomplete),
            children_verdict: report
                .children
                .iter()
                .map(|c| c.verdict)
                .fold(Verdict::Clean, Verdict::max),
            trim: report.trim,
            signer_flagged: report.signer_flagged,
            tlsh: report.tlsh.clone(),
            icon_phash: report.icon_phash.clone(),
            ml: report.ml,
            skipped_stages: report.skipped_stages.clone(),
            content_gate: report.content_gate,
            cost,
        };
        if state.dedup.insert(key, entry) == Inserted::DidNotFit {
            state.stats.dedup_uncached = state.stats.dedup_uncached.saturating_add(1);
        }
    }

    /// The content stages of one object: padding removal, YARA, PE analysis, signature,
    /// carving, the container walk, the TLSH and the icon stage.
    #[allow(clippy::too_many_arguments)]
    fn scan_content(
        &self,
        walk: &mut Walk<'_, '_>,
        name: &str,
        data: &[u8],
        depth: u32,
        origin: Origin<'_>,
        scope: Scope,
        digest: Sha256Digest,
        file_type: FileType,
        identity: Identity,
    ) -> ObjectReport {
        let identity_len = identity.signals.len();
        let mut node = Node {
            name,
            size: data.len() as u64,
            digest,
            hashed_bytes: (!scope.whole).then_some(data.len() as u64),
            file_type,
            signals: identity.signals,
            status: identity
                .failures
                .into_iter()
                .fold(ScanStatus::Complete, ScanStatus::with_partial),
            children: Vec::new(),
            file_offset: scope.file_offset,
            clean_hash: identity.clean_hash,
            signature_basis: None,
            signer_flagged: false,
            tlsh: None,
            icon_phash: None,
            ml: None,
            identity_len,
            content_gate: false,
            skipped_stages: Vec::new(),
            emulate: scope.emulate,
            emu_trace: None,
        };

        if scope.whole
            && let Some(run) = self.padding(data, file_type)
        {
            // H-1 (D-88): the signature belongs to the padded object itself. Padding inside
            // the certificate table keeps the signature binding the whole object but cuts the
            // table off the `<trimmed>` content, so the signer list (and the OS decision) must
            // see the object as it is, before the trim.
            let info = Self::inspect_signature(data, walk.budget);
            self.signature_stage(info, origin, &mut node);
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
            let stats = &mut walk.state.stats;
            stats.yara_scans = stats.yara_scans.saturating_add(1);
            if depth > 0 {
                stats.nested_yara_scans = stats.nested_yara_scans.saturating_add(1);
            }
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
            let info = Self::inspect_signature(data, walk.budget);
            self.signature_stage(info, origin, &mut node);
            if let Some(layout) = layout {
                if let Some(why) = &layout.cert_malformed {
                    node.partial(format!(
                        "certificate table is malformed ({why}); its bytes are scanned as \
                         <cert:0x…> data"
                    ));
                }
                let slack = layout.slack_len();
                if slack > 0 {
                    node.signals.push(pe::slack_signal(slack).with_evidence(
                        layout.slack.iter().map(|r| pe::range_evidence(r, "slack")),
                    ));
                }
                self.carve_regions(walk, data, &layout.carve_regions(), depth, &mut node);
            }
        }

        if scope.walk_container && file_type.is_container() {
            self.walk_container(walk, data, depth, origin, &mut node);
        }

        // H-8 (D-75..D-78): the last, skippable content stages; whole objects only (a prefix
        // of a larger file has neither its real digest nor necessarily its resources). H-1
        // (D-84): the allow-only early exit is decided once, here, after every never-skippable
        // stage (carving and the container walk included) and before the first skippable one.
        if scope.whole && is_executable(file_type) {
            match early_exit(&mut node) {
                Some(allow) => node.skipped_stages = skipped_now(allow).to_vec(),
                None => {
                    self.stage_fuzzy(walk, data, &mut node);
                    self.stage_icon(walk, data, &mut node);
                    self.stage_ml(walk, data, &mut node);
                    self.stage_emulation(walk, data, depth, &mut node);
                    self.stage_capabilities(walk, data, &mut node);
                }
            }
        }

        self.finish(node)
    }

    /// TLSH stage (D-75): the digest of a PE/MZ object of [`fuzzy::TLSH_MIN_SIZE`] …
    /// [`fuzzy::TLSH_MAX_SIZE`] bytes and its best family match (`FUZZY-TLSH-NEAR` /
    /// `FUZZY-TLSH-FAR`). An object outside the size range or without enough variation simply
    /// has no digest (documented bounds, not a failed scan); a deadline that stops the stage
    /// before it runs, or a failure of the TLSH library (a caught panic, D-93), makes the object
    /// `Partial`.
    fn stage_fuzzy(&self, walk: &Walk<'_, '_>, data: &[u8], node: &mut Node<'_>) {
        if !(fuzzy::TLSH_MIN_SIZE..=fuzzy::TLSH_MAX_SIZE).contains(&data.len()) {
            return;
        }
        if let Err(hit) = walk.budget.check_deadline() {
            node.partial(format!("{hit} exceeded before the TLSH check"));
            return;
        }
        let digest = match TlshDigest::compute_checked(data) {
            fuzzy::TlshOutcome::Digest(digest) => digest,
            fuzzy::TlshOutcome::NoDigest => return,
            fuzzy::TlshOutcome::Failed => {
                // L-5 (D-93): never silent — the family list was not consulted.
                node.partial(
                    "TLSH computation failed (internal error in the TLSH library); the object \
                     was not compared with the fuzzy-hash family list"
                        .to_owned(),
                );
                return;
            }
        };
        if let Some(found) = self.config.fuzzy_families.best_match(&digest) {
            node.signals.push(found.signal());
        }
        node.tlsh = Some(digest.as_str().to_owned());
    }

    /// Icon stage (D-76..D-78): the main icon's pHash and `PE-ICON-MASQUERADE` for a non-DLL
    /// image whose icon matches a reference. No usable icon → no hash, no signal, still
    /// `Complete` (icons are optional content); a deadline that stops the stage before it runs
    /// makes the object `Partial`.
    fn stage_icon(&self, walk: &Walk<'_, '_>, data: &[u8], node: &mut Node<'_>) {
        if let Err(hit) = walk.budget.check_deadline() {
            node.partial(format!("{hit} exceeded before the icon check"));
            return;
        }
        let scan = icon::scan_icon(data);
        if let Ok(hash) = scan.phash {
            node.icon_phash = Some(icon::phash_hex(hash));
        }
        node.signals
            .extend(icon::icon_signal(&scan, &self.config.icon_references));
    }

    /// Static ML stage (Phase 7 WP D, D-130..D-132): both models of [`EngineConfig::ml`] on the
    /// EMBER2024 v3 feature vector of a whole native PE object ([`MlModels::score`]); the margins
    /// go into [`ObjectReport::ml`] and the band's signal, if any, into the signals. A .NET image
    /// (`PE-DOTNET`: a file type the models were not trained on) or a DOS `MZ` object gets
    /// nothing and stays complete (the stage does not apply); a deadline before the stage, or
    /// a limit or deadline hit during the extraction, makes the object `Partial` with the reason
    /// and leaves it without a score.
    fn stage_ml(&self, walk: &Walk<'_, '_>, data: &[u8], node: &mut Node<'_>) {
        let Some(models) = &self.config.ml else {
            return;
        };
        if node.file_type != FileType::Pe
            || node
                .signals
                .iter()
                .any(|s| s.source == SignalSource::Pe && s.id == pe::DOTNET_ID)
        {
            return;
        }
        if let Err(hit) = walk.budget.check_deadline() {
            node.partial(format!("{hit} exceeded before the ML stage"));
            return;
        }
        match models.score(data, walk.budget) {
            Ok(score) => {
                node.signals.extend(score.signal(models.thresholds()));
                node.ml = Some(score);
            }
            Err(e) => node.partial(format!("ML stage not completed: {e}")),
        }
    }

    /// Emulation stage (Phase 6.5 WP C, D-110; WP E, D-118). Runs, in cost order, only for an
    /// object that may be emulated ([`Scope::emulate`]: never an emulation dump or anything
    /// below one) and has [`Reputation::Unknown`]; the caller only calls it for whole PE/MZ
    /// objects the early-exit gate did not stop. Such an object is emulated
    ///
    /// - from each of its **file-infector candidates** ([`pe::infector::find_candidates`]: the
    ///   entry point in the last section, or a host `call`/`jmp rel32` into it, in a host that
    ///   does not look packed), in the order found, with [`EmulationConfig::infector_limits`]
    ///   (a candidate at the entry point of an object with a packing indication stands in for
    ///   the entry-point run below and gets [`EmulationConfig::limits`]), until one
    ///   self-decrypts; and
    /// - once from its entry point when the PE analysis found a packing indication
    ///   ([`packing_indicated`]), with [`EmulationConfig::limits`], unless a candidate is the
    ///   entry point or a candidate run self-decrypted. Candidate runs never replace this run
    ///   (D-246): of the emulations the object may still start, the last one is kept for it
    ///   when at least two are left, and when none is left the object is `Partial` ("entry
    ///   point not emulated: …").
    ///
    /// Every run counts against [`EmulationConfig::max_per_scan`]. An object that should be
    /// emulated but cannot be — the per-scan cap is reached, too little time is left before the
    /// scan deadline, PE emulation is not available on this host, the worker is missing or
    /// fails, a budget runs out, something is unsupported, the candidate search was cut — is
    /// `Partial` with the reason, never silently skipped.
    ///
    /// Facts become signals here: `EMU-WX-EXEC` when the entry-point run reached memory the
    /// sample wrote, `VIRUS-SELF-DECRYPT` when a candidate run did; every dump becomes the
    /// child `<emu-dump:0xADDR>` (charged to the per-file budget as one entry and its bytes, D-247)
    /// scanned by the full pipeline (without emulation), and when every dump scanned `Clean`
    /// and complete (and none was cut by the dump budgets) `EMU-UNPACKED-CLEAN` is reported; it
    /// caps the PE packer indicators ([`cap_packer_signals`]; never `VIRUS-SELF-DECRYPT`) only
    /// when every run that was due ran and either ended by itself or handed over to the
    /// program it unpacked ([`emu::EmuOutcome::handed_over`]: it stopped only at an
    /// unimplemented API called from a dump that is at least as large as the object, D-253) —
    /// an emulation cut by a budget or a fault, stopped at an unsupported API anywhere else,
    /// or a candidate search that was cut, lowers nothing (D-246).
    fn stage_emulation(
        &self,
        walk: &mut Walk<'_, '_>,
        data: &[u8],
        depth: u32,
        node: &mut Node<'_>,
    ) {
        let Some(config) = &self.config.emulation else {
            return;
        };
        if !node.emulate || config.max_per_scan == 0 {
            return;
        }
        let (reputation, _) =
            reputation_of(node.clean_hash, node.signature_basis, node.signer_flagged);
        if reputation != Reputation::Unknown {
            return;
        }
        let infector = if node.file_type == FileType::Pe {
            let budget = &*walk.budget;
            pe::infector::find_candidates(data, &mut || budget.check_deadline().is_ok())
        } else {
            pe::infector::InfectorScan::default()
        };
        if let Some(why) = &infector.incomplete {
            node.partial(why.clone());
        }
        let packed = packing_indicated(&node.signals);
        if infector.candidates.is_empty() && !packed {
            return;
        }
        // The entry-point run is owed whenever the PE analysis found a packing indication and
        // no candidate run starts at the entry point (D-246): candidate runs never replace it.
        let entry_owed = packed
            && !infector
                .candidates
                .iter()
                .any(|c| c.hook == pe::infector::Hook::EntryPoint);
        let mut runs: Vec<Option<&pe::infector::Candidate>> =
            infector.candidates.iter().map(Some).collect();
        if entry_owed {
            runs.push(None);
        }
        if matches!(self.config.emu_worker, EmuWorker::Program(_)) && !PE_EMULATION_HOST {
            node.partial(EMULATION_PLATFORM_REASON.to_owned());
            return;
        }
        // Of the emulations this object may still start, the last one is kept for the owed
        // entry-point run when there are at least two (with one left the first candidate takes
        // it and the entry point is reported as not emulated).
        let available = config.max_per_scan.saturating_sub(walk.state.emulations);
        let mut candidate_runs_left = if entry_owed && available >= 2 {
            available.saturating_sub(1)
        } else {
            available
        };
        let mut dumps: Vec<emu::EmuDump> = Vec::new();
        let mut dumps_cut = false;
        // Whether every run that was due ran and ended by itself (D-246) or handed over to
        // the program it unpacked (D-253): only then may clean dumps lower the packer
        // indicators. A candidate search that was cut may have missed a run that was due.
        let mut emulation_complete = infector.incomplete.is_none();
        let mut handed_over = false;
        for candidate in runs {
            let label = candidate.map(|c| infector.describe(c));
            let prefix = candidate.map_or_else(String::new, |c| {
                format!("infector candidate 0x{:X}: ", c.rva)
            });
            if walk.state.emulations >= config.max_per_scan {
                emulation_complete = false;
                node.partial(if candidate.is_none() && !infector.candidates.is_empty() {
                    format!(
                        "entry point not emulated: the infector candidate runs used the limit \
                         of {} emulations per scan",
                        config.max_per_scan
                    )
                } else {
                    format!(
                        "{prefix}emulation not run: limit of {} emulations per scan reached",
                        config.max_per_scan
                    )
                });
                continue;
            }
            if candidate.is_some() {
                if candidate_runs_left == 0 {
                    emulation_complete = false;
                    node.partial(format!(
                        "{prefix}emulation not run: limit of {} emulations per scan reached \
                         (one emulation is kept for the entry point)",
                        config.max_per_scan
                    ));
                    continue;
                }
                candidate_runs_left = candidate_runs_left.saturating_sub(1);
            }
            // A candidate at the entry point of an object with a packing indication is also
            // the entry-point run that indication owes: it gets that run's limits.
            let stands_in =
                packed && candidate.is_some_and(|c| c.hook == pe::infector::Hook::EntryPoint);
            let configured = if candidate.is_some() && !stands_in {
                config.infector_limits
            } else {
                config.limits
            };
            let limits = match emulation_limits(configured, walk.budget) {
                Ok(limits) => limits,
                Err(why) => {
                    emulation_complete = false;
                    node.partial(format!("{prefix}emulation not run: {why}"));
                    continue;
                }
            };
            walk.state.emulations = walk.state.emulations.saturating_add(1);
            walk.state.stats.emulations = walk.state.stats.emulations.saturating_add(1);
            let request = EmuRequest {
                kind: emu::SampleKind::Image,
                arch: emu::Arch::Auto,
                limits,
                start_rva: candidate.map(|c| c.rva),
            };
            let outcome = emu::emulate(&self.config.emu_worker, data, &request);
            if !outcome.is_complete() {
                // A run that stopped only because the program it unpacked called an API the
                // emulator does not implement has shown the unpacking (D-253); the object
                // stays `Partial` with the reason either way.
                if outcome.handed_over(data.len()) {
                    handed_over = true;
                } else {
                    emulation_complete = false;
                }
            }
            for reason in outcome.status.reasons() {
                node.partial(format!("{prefix}{reason}"));
            }
            dumps_cut |= outcome.events.iter().any(|e| {
                matches!(
                    e,
                    EmuEvent::BudgetExhausted(EmuBudget::Dumps | EmuBudget::DumpBytes)
                )
            });
            let mut wx = outcome.write_execute();
            let self_written = wx
                .next()
                .map(|(first, _)| (first, wx.count().saturating_add(1)));
            // The trace for the capability rules: the entry-point run, or the first candidate
            // run (replaced by the one that self-decrypted).
            if node.emu_trace.is_none() || self_written.is_some() {
                node.emu_trace = Some(outcome.trace.iter().map(|c| c.name.clone()).collect());
            }
            match (self_written, &label) {
                (Some((first, regions)), None) => {
                    node.signals.push(emu::wx_exec_signal(regions, first));
                }
                (Some((first, regions)), Some(hook)) => {
                    node.signals
                        .push(emu::virus_self_decrypt_signal(hook, regions, first));
                }
                (None, _) => {}
            }
            for dump in outcome.dumps {
                if dumps.iter().any(|d| d.address == dump.address) {
                    // Same name as a dump of an earlier run: not scanned twice under one name.
                    emulation_complete = false;
                    node.partial(format!(
                        "{prefix}emulation dump at 0x{:X} not scanned: an earlier run dumped \
                         the same address",
                        dump.address
                    ));
                    continue;
                }
                dumps.push(dump);
            }
            if self_written.is_some() && candidate.is_some() {
                // The first candidate that self-decrypts ends the search: the remaining
                // candidates are skipped, and so is an owed entry-point run.
                break;
            }
        }
        if dumps.is_empty() {
            return;
        }
        let child_depth = depth.saturating_add(1);
        if let Err(hit) = Self::check_child_depth(walk, child_depth) {
            node.signals.extend(limit_signal(hit));
            node.partial(format!("emulation dumps not scanned: {hit}"));
            return;
        }
        let scope = Scope {
            whole: true,
            walk_container: true,
            file_offset: None,
            emulate: false,
        };
        let mut all_clean = !dumps_cut;
        for dump in &dumps {
            let name = emu_dump_name(dump.address);
            // A dump is new content like an archive member: one entry and its bytes of the
            // per-file budget (D-247).
            let len = u64::try_from(dump.data.len()).unwrap_or(u64::MAX);
            let charged = walk
                .budget
                .charge_entry()
                .and_then(|()| walk.budget.charge_bytes(len));
            if let Err(hit) = charged {
                // No limit signal: what the emulator produced is not the file's own content,
                // and an emulation that could not be judged never raises a verdict (D-112).
                node.partial(format!("emulation dumps from {name} on not scanned: {hit}"));
                all_clean = false;
                break;
            }
            let child = self.scan_object(
                walk,
                &name,
                &dump.data,
                child_depth,
                Origin::default(),
                scope,
            );
            all_clean &= child.verdict == Verdict::Clean && !child.incomplete();
            node.children.push(child);
        }
        if all_clean {
            // Clean dumps lower the packer indicators only when every run that was due ran and
            // ended by itself or handed over to the program it unpacked: a run cut by a
            // budget or a fault, or stopped at an unsupported API anywhere else, may have
            // stopped before the real payload was written (D-246, D-253).
            let unpacking = match (emulation_complete, handed_over) {
                (false, _) => emu::Unpacking::Incomplete,
                (true, true) => emu::Unpacking::HandedOver,
                (true, false) => emu::Unpacking::Complete,
            };
            node.signals
                .push(emu::unpacked_clean_signal(dumps.len(), unpacking));
            if unpacking.caps_packer_indicators() {
                cap_packer_signals(&mut node.signals);
            }
        }
    }

    /// Capability stage (Phase 6.5 WP D, D-114): the capa rules of [`EngineConfig::capabilities`]
    /// over the static facts of a whole native PE object and, when the emulation stage ran for
    /// it, over its API trace. Every match is an `Info` signal `CAPA-<slug>` (source
    /// `Capability`). A .NET image or an object that does not parse as a PE gets nothing and
    /// stays complete (the stage does not apply); a limit or the deadline makes the object
    /// `Partial` with the reason.
    fn stage_capabilities(&self, walk: &Walk<'_, '_>, data: &[u8], node: &mut Node<'_>) {
        let rules = &self.config.capabilities;
        if rules.is_empty() || node.file_type != FileType::Pe {
            return;
        }
        if let Err(hit) = walk.budget.check_deadline() {
            node.partial(format!("{hit} exceeded before the capability rules"));
            return;
        }
        let trace = node.emu_trace.take();
        let budget = &*walk.budget;
        let mut keep_going = || budget.check_deadline().is_ok();
        let outcome = rules.scan(
            data,
            trace.as_deref(),
            &self.config.capability_limits,
            &mut keep_going,
        );
        node.signals.extend(outcome.signals);
        if let Some(why) = outcome.incomplete {
            node.partial(why);
        }
    }

    /// The pure inspection of the embedded signature of `data`: in memory, or — for an object
    /// larger than [`av_sig::MAX_INSPECT_SIZE`] (a padded object handed to
    /// [`Engine::scan_bytes`]) — through the bounded reader path, stopped by the deadline
    /// (D-88).
    fn inspect_signature(data: &[u8], budget: &Budget) -> av_sig::SigInfo {
        if data.len() <= av_sig::MAX_INSPECT_SIZE {
            return av_sig::inspect_embedded(data);
        }
        let mut cursor = io::Cursor::new(data);
        let mut keep_going = || budget.check_deadline().map_err(|hit| hit.to_string());
        av_sig::inspect_embedded_reader(&mut cursor, data.len() as u64, &mut keep_going)
    }

    /// Embedded Authenticode (pure Rust, `info`) everywhere; the OS trust decision (the
    /// engine's [`TrustProvider`]) only for objects read through a handle. Pure checks never
    /// produce Benign signals or a reputation. The signer list is applied to both (D-64). An
    /// inspection that stopped early ([`av_sig::SigInfo::incomplete`]) makes the object
    /// `Partial` (D-88).
    fn signature_stage(&self, info: av_sig::SigInfo, origin: Origin<'_>, node: &mut Node<'_>) {
        if let Some(why) = info.incomplete.as_deref() {
            node.partial(format!("signature: {why}"));
        }
        if !info.present
            && let Some(err) = info.parse_error.as_deref()
            && err != "not a PE image"
        {
            node.partial(format!("signature: {err}"));
        }
        let verified = origin
            .file
            .map_or(Ok(None), |file| self.trust.0.verify(file));
        let trust = match verified {
            Ok(t) => t,
            Err(e) => {
                node.partial(format!("signature: {e}"));
                None
            }
        };
        if let Some(OsTrust::Error { hresult }) = &trust {
            node.partial(format!(
                "signature: OS trust check failed (HRESULT 0x{:08X})",
                hresult.cast_unsigned()
            ));
        }
        let outcome = av_sig::signature_signals(&info, trust.as_ref(), &self.config.signers);
        node.signals.extend(outcome.signals);
        node.signature_basis = outcome.reputation_basis;
        node.signer_flagged = outcome.signer.flagged;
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
        if let Err(hit) = Self::check_child_depth(walk, child_depth) {
            node.signals.extend(limit_signal(hit));
            node.partial(format!("not extracted: {hit}"));
            return;
        }
        let parent_name = node.name;
        let emulate = node.emulate;
        let mut children = Vec::new();
        let outcome = archive::walk_with(
            node.file_type,
            data,
            origin.path,
            &mut *walk.budget,
            &self.config.rar_worker,
            &mut |meta, read, b| {
                let read_status = read.status();
                // The only child name derived from the parent's name; [`DedupKey`] includes it,
                // so a cached result never carries another copy's derived names (M-1).
                let child_name = gzip_inner_name(parent_name, &meta.name);
                let mut inner = Walk {
                    scanner: &mut *walk.scanner,
                    budget: b,
                    state: &mut *walk.state,
                };
                // An archive member: decompressed, so without a file offset.
                let scope = Scope {
                    whole: true,
                    walk_container: true,
                    file_offset: None,
                    emulate,
                };
                let mut child = self.scan_object(
                    &mut inner,
                    child_name.as_deref().unwrap_or(&meta.name),
                    &read.data,
                    child_depth,
                    Origin::default(),
                    scope,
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
        node.signals.push(
            pe::bloat_signal(run.byte, run.len).with_evidence([Evidence::range(
                content_size,
                run.len,
                "padding",
            )]),
        );
        let child_depth = depth.saturating_add(1);
        match Self::check_child_depth(walk, child_depth) {
            Err(hit) => {
                node.signals.extend(limit_signal(hit));
                node.partial(format!("content without the padding not scanned: {hit}"));
            }
            Ok(()) => {
                let whole = content.len() as u64 >= content_size;
                let scope = Scope {
                    whole,
                    walk_container: true,
                    file_offset: node.file_offset,
                    emulate: node.emulate,
                };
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
                // The `<trimmed>` child is this object's own content. The padded object's own
                // signature was checked before the trim (D-88); the child's check covers
                // padding outside the certificate table, where the child is the originally
                // signed image. A flagged signer on either keeps the padded object from being
                // `Known` through its clean-hash hit too (D-66). Nothing else is folded from
                // children.
                node.signer_flagged |= child.signer_flagged;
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
        if let Err(hit) = Self::check_child_depth(walk, child_depth) {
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
        let carve = &mut walk.state.carve;
        let stop = if carve.objects >= limits.max_objects {
            Some(format!(
                "limit of {} carved objects per file reached",
                limits.max_objects
            ))
        } else if carve.bytes.saturating_add(len) > limits.max_bytes {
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
        let carve = &mut walk.state.carve;
        carve.objects = carve.objects.saturating_add(1);
        carve.bytes = carve.bytes.saturating_add(len);
        let name = carved_name(kind, offset);
        let scope = Scope {
            whole: true,
            walk_container,
            file_offset: node
                .file_offset
                .and_then(|base| base.checked_add(offset as u64)),
            emulate: node.emulate,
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

    /// Decides `node` and turns it into a report (evidence capped per object, D-60).
    fn finish(&self, mut node: Node<'_>) -> ObjectReport {
        cap_object_evidence(&mut node.signals, MAX_EVIDENCE_PER_OBJECT);
        let decision = decide(&node.signals, &self.config.policy);
        let verdict = node
            .children
            .iter()
            .map(|c| c.verdict)
            .fold(decision.verdict, Verdict::max);
        let (reputation, reputation_basis) =
            reputation_of(node.clean_hash, node.signature_basis, node.signer_flagged);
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
            file_offset: node.file_offset,
            duplicate_of: None,
            duplicate_of_index: None,
            stats: None,
            reputation,
            reputation_basis,
            signer_flagged: node.signer_flagged,
            tlsh: node.tlsh,
            icon_phash: node.icon_phash,
            ml: node.ml,
            skipped_stages: node.skipped_stages,
            content_gate: node.content_gate,
            children: node.children,
        }
    }
}

/// The allow-only early exit (H-1, D-84), evaluated once per whole PE/MZ object after the
/// container walk and before the first skippable stage. Records the gate's content part in
/// `node` (for the duplicate cache) and returns the allow source when the whole gate passes:
///
/// 1. an allow source is present — the whole-object digest is in the clean-hash list
///    ([`AllowSource::CleanHash`], never for a prefix), or the OS verified the signature of a
///    `trusted` signer ([`AllowSource::TrustedSigner`]: `OsTrust::Signed` basis plus
///    `SIG-SIGNER-TRUSTED`); a clean-hash hit is named first when both hold;
/// 2. no signal so far points towards harm: the sum of the Malicious/Suspicious-direction
///    scores is 0 before caps and benign reduction — stricter, no such signal exists at all, so
///    a zero-score decisive signal cannot slip through;
/// 3. the status so far is `Complete`;
/// 4. every child is Clean — and, stricter than the design, completely scanned;
/// 5. no `pua` / `revoked-malicious` signer-list entry applies to any of the object's
///    signatures (D-66, P-VK-1 (a)).
///
/// Never changes the status or a signal; an allow never comes from a parent (every child has
/// its own digest, and children have no OS trust decision).
fn early_exit(node: &mut Node<'_>) -> Option<AllowSource> {
    let content = node.signals.get(node.identity_len..).unwrap_or_default();
    node.content_gate = node.status.is_complete()
        && !node.signer_flagged
        && !content.iter().any(is_harmful)
        && node
            .children
            .iter()
            .all(|c| c.verdict == Verdict::Clean && !c.incomplete());
    let identity = node.signals.get(..node.identity_len).unwrap_or_default();
    if !node.content_gate || identity.iter().any(is_harmful) {
        return None;
    }
    if node.clean_hash && node.hashed_bytes.is_none() {
        return Some(AllowSource::CleanHash);
    }
    let trusted_signer = node.signature_basis == Some(ReputationBasis::TrustedSigner)
        && node
            .signals
            .iter()
            .any(|s| s.id == av_sig::SIG_SIGNER_TRUSTED);
    trusted_signer.then_some(AllowSource::TrustedSigner)
}

/// Whether PE images can be emulated by the worker program on this host: the worker loads
/// them with the host's own Windows DLLs, so only on Windows (D-107 (d)).
const PE_EMULATION_HOST: bool = cfg!(windows);

/// `Partial` reason of a packed-looking PE on a host without PE emulation (D-110).
pub const EMULATION_PLATFORM_REASON: &str =
    "emulation unavailable on this platform: PE images are emulated only on Windows";

/// The PE indicators that make an object a candidate for emulation (D-110): a packer section
/// name, high-entropy code, a writable and executable section, an entry point outside the
/// code.
const PACKING_INDICATORS: [&str; 4] = [
    pe::PACKER_SECTION_ID,
    pe::HIGH_ENTROPY_CODE_ID,
    pe::WX_SECTION_ID,
    pe::ENTRY_OUTSIDE_ID,
];

/// Whether the PE analysis found a packing indication ([`PACKING_INDICATORS`]).
fn packing_indicated(signals: &[Signal]) -> bool {
    signals
        .iter()
        .any(|s| s.source == SignalSource::Pe && PACKING_INDICATORS.contains(&s.id.as_str()))
}

/// Caps the PE packer indicators ([`PACKING_INDICATORS`] and [`pe::FEW_IMPORTS_ID`]) at
/// [`emu::UNPACKED_CLEAN_PACKER_CAP`] points together, in signal order, once
/// `EMU-UNPACKED-CLEAN` applies (H-14, D-110). A lowered signal keeps its direction, evidence
/// and ID and says why in its reason; no signal of another source is touched.
fn cap_packer_signals(signals: &mut [Signal]) {
    let mut left = i32::from(emu::UNPACKED_CLEAN_PACKER_CAP);
    for s in signals.iter_mut().filter(|s| {
        s.source == SignalSource::Pe
            && (PACKING_INDICATORS.contains(&s.id.as_str()) || s.id == pe::FEW_IMPORTS_ID)
            && is_harmful(s)
    }) {
        let keep = s.score.clamp(0, left);
        left = left.saturating_sub(keep);
        if keep < s.score {
            s.reason = format!(
                "{} (counted {keep} of {} points: {} applies)",
                s.reason,
                s.score,
                emu::EMU_UNPACKED_CLEAN_ID
            );
            s.score = keep;
        }
    }
}

/// The limits of one emulation: the configured ones, with the wall clock lowered so that the
/// emulation plus the client's grace period end before the scan deadline. `Err` (a `Partial`
/// reason) when the deadline has passed or is too close for any emulation.
fn emulation_limits(configured: EmuLimits, budget: &Budget) -> Result<EmuLimits, String> {
    budget
        .check_deadline()
        .map_err(|hit| format!("{hit} exceeded"))?;
    let Some(left) = budget.remaining_time() else {
        return Ok(configured);
    };
    let usable = left.saturating_sub(emu::EMU_GRACE);
    let ms = u64::try_from(usable.as_millis()).unwrap_or(u64::MAX);
    if ms == 0 {
        return Err(format!(
            "less than {} s left before the scan deadline",
            emu::EMU_GRACE.as_secs()
        ));
    }
    Ok(EmuLimits {
        max_wall_ms: configured.max_wall_ms.min(ms),
        ..configured
    })
}

/// PE analysis, signature checks, carving and padding removal apply to these types.
const fn is_executable(file_type: FileType) -> bool {
    matches!(file_type, FileType::Pe | FileType::Mz)
}

/// Windows trust decision (WinVerifyTrust + catalogs) on the handle the bytes were read from.
#[cfg(windows)]
fn os_trust(file: &File) -> Result<Option<OsTrust>, String> {
    let path = av_fs::final_path(file).map_err(|e| format!("cannot resolve handle path: {e}"))?;
    Ok(Some(av_sig::verify_os(file, &path).into()))
}

/// No OS trust provider outside Windows.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn os_trust(_file: &File) -> Result<Option<OsTrust>, String> {
    Ok(None)
}

/// A gzip member without a stored file name is reported by the walker as `<gzip>`; name it
/// after the container instead (`x.gz` → `x`, `x.tgz` → `x.tar`) so reports and name checks see
/// a meaningful inner name.
fn gzip_inner_name(container: &str, entry: &str) -> Option<String> {
    if entry != GZIP_UNNAMED {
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

    /// D-108: the emulator worker defaults to the program next to the executable.
    #[test]
    fn emu_worker_defaults_beside_the_executable() {
        assert_eq!(
            EngineConfig::default().emu_worker,
            crate::emu::EmuWorker::beside_current_exe()
        );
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

    /// L-5 (D-93): a failure of the TLSH library (a caught panic, injected through the test
    /// hook) makes the object `Partial` with a reason instead of silently dropping the
    /// fuzzy-hash comparison; nothing else changes.
    #[test]
    fn tlsh_library_failure_is_partial() {
        let e = engine();
        let overlay: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes()[0])
            .collect();
        let data = av_testkit::pe(&overlay);
        let control = scan(&e, "tool.exe", &data);
        assert!(control.tlsh.is_some(), "the fixture has a digest");
        assert!(control.status.is_complete(), "{:?}", control.status);
        fuzzy::panic_next_computation();
        let r = scan(&e, "tool.exe", &data);
        assert_eq!(r.tlsh, None);
        assert!(
            r.status
                .reasons()
                .iter()
                .any(|why| why.contains("TLSH computation failed")),
            "{:?}",
            r.status
        );
        assert!(matches!(r.status, ScanStatus::Partial { .. }));
        assert_eq!((r.verdict, r.score), (control.verdict, control.score));
        // The hook fired once: the next scan is complete again.
        assert!(scan(&e, "tool.exe", &data).status.is_complete());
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

    /// H-1: `duplicate_of` is bounded in names and bytes per name, whatever the path.
    #[test]
    fn bounded_path_limits_names_and_lengths() {
        let p = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(bounded_path(&p(&["a", "b"])), p(&["a", "b"]));
        assert_eq!(
            bounded_path(&p(&["a", "b", "c", "d", "e", "f"])),
            p(&["a", "…", "e", "f"])
        );
        let long = "x".repeat(DUPLICATE_NAME_BYTES * 100);
        let out = bounded_path(&[long.clone(), long]);
        assert_eq!(out[0], format!("{}…", "x".repeat(DUPLICATE_NAME_BYTES)));
        // A multi-byte character at the cut is never split.
        let wide = format!("{}é", "y".repeat(DUPLICATE_NAME_BYTES - 1));
        assert_eq!(
            bounded_path(&[wide]),
            p(&[&format!("{}…", "y".repeat(DUPLICATE_NAME_BYTES - 1))])
        );
        let deep: Vec<String> = (0..1000).map(|_| "z".repeat(1000)).collect();
        let out = bounded_path(&deep);
        assert_eq!(out.len(), DUPLICATE_PATH_NAMES);
        let bytes: usize = out.iter().map(String::len).sum();
        assert!(bytes <= DUPLICATE_PATH_NAMES * (DUPLICATE_NAME_BYTES + ELLIPSIS.len()));
    }

    /// `object_at` follows the report's pre-order (`walk` order).
    #[test]
    fn object_at_is_the_walk_order() {
        let x = av_testkit::zip(&[("eicar.com", &av_testkit::eicar())]);
        let data = av_testkit::zip(&[("x.zip", &x), ("y.txt", b"y".as_slice())]);
        let r = scan(&engine(), "top.zip", &data);
        let mut order = Vec::new();
        r.walk(&mut |_, n| order.push(n.name.clone()));
        assert_eq!(order, ["top.zip", "x.zip", "eicar.com", "y.txt"]);
        for (i, name) in order.iter().enumerate() {
            assert_eq!(&r.object_at(i as u64).unwrap().name, name);
        }
        assert!(r.object_at(order.len() as u64).is_none());
    }

    /// L-7: the cost estimate counts capacities, allocation overhead and table slack.
    #[test]
    fn cache_cost_estimate_is_conservative() {
        let key = DedupKey::new([0u8; 32], true, "a.gz", true);
        let mut big = String::with_capacity(4096);
        big.push('p');
        let path = vec![big];
        let base = CachedResult::estimate(&key, &[], &[], &ScanStatus::Complete);
        assert!(
            base >= TABLE_SLOTS_PER_ENTRY * (size_of::<CachedResult>() + size_of::<DedupKey>()),
            "{base}"
        );
        let with_path = CachedResult::estimate(&key, &path, &[], &ScanStatus::Complete);
        assert!(
            with_path >= base + 4096 + ALLOC_OVERHEAD,
            "{with_path} vs {base}"
        );
    }
}
