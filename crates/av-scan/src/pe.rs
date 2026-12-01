// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! PE structural analysis (goblin + our own sanity checks).
//!
//! CONTRACT (Phase 1, frozen): the signatures of `PeFacts`, `PeReport` and `analyze_pe` do not
//! change. Signal ID prefix: `PE-`.
//!
//! Rules: no single PE heuristic reaches the `Suspicious` threshold (40) on its own (source cap
//! 35, see `av_core::Policy`). Traits common in legitimate Microsoft binaries (TLS callbacks,
//! .NET, compressed resources, few imports, reproducible-build timestamps) are `Info` or no
//! signal at all. The certificate table is not counted as overlay.
//!
//! | ID | Direction | Score | ATT&CK | Meaning |
//! |---|---|---|---|---|
//! | [`WX_SECTION_ID`] | Suspicious | 20 | — | writable + executable section |
//! | [`ENTRY_OUTSIDE_ID`] | Suspicious | 20 | — | entry point outside every section or in writable data |
//! | [`PACKER_SECTION_ID`] | Suspicious | 25 | T1027.002 | section name of a known packer/protector |
//! | [`HIGH_ENTROPY_CODE_ID`] | Suspicious | 15 | T1027.002 | executable section entropy > 7.2 |
//! | [`FEW_IMPORTS_ID`] | Suspicious | 10 | T1027.002 | < 3 imports together with one of the two above |
//! | [`OVERLAY_HIGH_ENTROPY_ID`] | Suspicious | 10 | — | overlay ≥ 64 KiB with entropy > 7.6 |
//! | [`MALFORMED_ID`] | Suspicious | 15 | — | claims to be a PE but cannot be parsed |
//! | [`DOTNET_ID`], [`TLS_CALLBACKS_ID`], [`OVERLAY_ID`] | Info | 0 | — | facts for the report |
//!
//! Emitted by the [`engine`](crate::engine) through the helpers below (Phase 1.5 WP A); the
//! output of [`analyze_pe`] itself is unchanged:
//!
//! | ID | Direction | Score | ATT&CK | Meaning |
//! |---|---|---|---|---|
//! | [`BLOAT_ID`] | Suspicious | 10 | T1027.001 | content ends in > 8 MiB of one repeated byte value outside the mapped image; rescanned as `<trimmed>` ([`bloat_signal`], D-57, D-58) |
//! | [`INSTALLER_ID`] | Info | 0 | — | overlay recognised as a 7-Zip SFX, WinRAR SFX, Inno Setup or NSIS payload; [`OVERLAY_HIGH_ENTROPY_ID`] is then dropped, the payload is still carved and scanned ([`recognise_installer`], D-56) |
//! | [`SLACK_ID`] | Info | 0 | — | section raw data beyond the mapped size; carved as `<slack:0x…>` ([`slack_signal`], D-58) |
//! | [`crate::icon::ICON_MASQUERADE_ID`] | Suspicious | 25 | T1036.008 | the main icon of a non-DLL image is within Hamming distance 6 of an icon reference ([`crate::icon`], D-76–D-78) |
//!
//! [`analyze_pe_layout`] additionally returns what the engine carves as child objects
//! ([`PeLayout::carve_regions`]): the overlay regions (certificate table cut out, both sides
//! kept, D-55), section slack and the certificate-table bytes that are not a validated
//! `WIN_CERTIFICATE` / DER chain (D-58). [`image_extent`] bounds an embedded PE found inside an
//! overlay; [`mapped_image_end`] bounds padding removal to the bytes outside the mapped image.
//!
//! Parser of untrusted input: covered by the `pe_analyze`, `overlay_carve` and `engine_carve` fuzz
//! targets.
//!
//! [`resources`] is the bounded resource walker that finds the main icon for the icon pHash
//! check (H-8, D-76; [`crate::icon`] emits `PE-ICON-MASQUERADE` with this module's `PE-`
//! prefix); goblin's own resource parsing stays disabled.
//!
//! [`infector`] finds file-infector candidates (H-13, Phase 6.5 WP E, D-117): an entry point in the
//! last section or a host `call`/`jmp rel32` into it, in an image whose host code does not look
//! packed; the engine emulates from those addresses.

pub mod bounds;
pub mod infector;
pub mod resources;

use std::borrow::Cow;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::carve::CarveKind;
use av_core::{Entropy, Evidence, ScanLimits, ScanStatus, Signal, SignalSource};
use goblin::options::ParseMode;
use goblin::pe::PE;
use goblin::pe::options::ParseOptions;
use serde::{Deserialize, Serialize};

/// A section is both writable and executable.
pub const WX_SECTION_ID: &str = "PE-WX-SECTION";
/// The entry point is outside every section, or inside a writable non-code section.
pub const ENTRY_OUTSIDE_ID: &str = "PE-ENTRY-OUTSIDE";
/// A section carries the name of a known packer/protector.
pub const PACKER_SECTION_ID: &str = "PE-PACKER-SECTION";
/// An executable section has very high entropy (compressed/encrypted code).
pub const HIGH_ENTROPY_CODE_ID: &str = "PE-HIGH-ENTROPY-CODE";
/// Almost no imports, together with a packer section or high-entropy code.
pub const FEW_IMPORTS_ID: &str = "PE-FEW-IMPORTS";
/// Large, high-entropy overlay (certificate table excluded).
pub const OVERLAY_HIGH_ENTROPY_ID: &str = "PE-OVERLAY-HIGH-ENTROPY";
/// The file claims to be a PE but cannot be parsed.
pub const MALFORMED_ID: &str = "PE-MALFORMED";
/// Info: CLR header present.
pub const DOTNET_ID: &str = "PE-DOTNET";
/// Info: TLS callbacks present.
pub const TLS_CALLBACKS_ID: &str = "PE-TLS-CALLBACKS";
/// Info: data after the last section (certificate table excluded).
pub const OVERLAY_ID: &str = "PE-OVERLAY";
/// The content ends in a long run of one repeated byte value (binary padding, T1027.001).
pub const BLOAT_ID: &str = "PE-BLOAT";
/// Info: the overlay is the payload of a known installer / self-extractor stub.
pub const INSTALLER_ID: &str = "PE-INSTALLER";
/// Info: section raw data beyond what the loader maps (slack); carved as `<slack:0x…>`.
pub const SLACK_ID: &str = "PE-SECTION-SLACK";

const SCN_CNT_CODE: u32 = 0x0000_0020;
const SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;
const SUBSYSTEM_NATIVE: u16 = 1;

/// The Windows loader rejects images with more sections; more are not analyzed.
const MAX_SECTIONS: usize = 96;
/// Executable sections smaller than this are not judged by entropy.
const MIN_ENTROPY_LEN: usize = 512;
pub(crate) const CODE_ENTROPY_THRESHOLD: Entropy = Entropy::threshold(7.2);
const OVERLAY_ENTROPY_THRESHOLD: Entropy = Entropy::threshold(7.6);
const OVERLAY_ENTROPY_MIN_LEN: usize = 64 * 1024;
const FEW_IMPORTS_BELOW: usize = 3;

/// Section names left behind by packers and protectors (lower-case).
const PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", "upx2", "upx3", ".aspack", ".adata", ".mpress1", ".mpress2", ".petite",
    ".nsp0", ".nsp1", ".nsp2", ".vmp0", ".vmp1", ".vmp2", ".themida", ".winlice", ".enigma1",
    ".enigma2", "pec1", "pec2", "pec2to", ".rlpack", ".perplex",
];

/// PE facts consumed by other layers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFacts {
    /// 64-bit?
    pub is_64: bool,
    /// DLL?
    pub is_dll: bool,
    /// Driver (native subsystem)?
    pub is_driver: bool,
    /// .NET (CLR header) present?
    pub is_dotnet: bool,
    /// Certificate table (Authenticode) present?
    pub has_cert_table: bool,
    /// Overlay range excluding the certificate table (if any).
    pub overlay: Option<Range<usize>>,
    /// Number of sections.
    pub sections: usize,
    /// Number of imported functions.
    pub imports: usize,
    /// Name of the section containing the entry point.
    pub entry_section: Option<String>,
}

/// PE analysis result.
#[derive(Debug, Clone)]
pub struct PeReport {
    /// Signals.
    pub signals: Vec<Signal>,
    /// Facts (`None` if parsing failed).
    pub facts: Option<PeFacts>,
    /// Whether the PE could be analyzed: `Unscanned` if parsing failed or panicked (caught),
    /// `Partial` if some structures were skipped (limits, malformed tables). Never `Complete`
    /// unless the whole structure was analyzed — "not analyzed" must not look like "clean".
    pub status: ScanStatus,
}

/// One section header, copied out of goblin.
#[derive(Debug)]
struct Section {
    name: String,
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
    characteristics: u32,
}

impl Section {
    const fn has(&self, flag: u32) -> bool {
        self.characteristics & flag != 0
    }

    /// Does the mapped section contain `rva`?
    fn contains_rva(&self, rva: u32) -> bool {
        let start = u64::from(self.virtual_address);
        let size = u64::from(self.virtual_size.max(self.raw_size));
        let rva = u64::from(rva);
        rva >= start && rva < start.saturating_add(size)
    }
}

/// Everything we need from goblin, as owned data (nothing borrowed leaves `catch_unwind`).
#[derive(Debug)]
struct Parsed {
    is_64: bool,
    is_dll: bool,
    subsystem: u16,
    entry: u32,
    size_of_headers: u32,
    file_alignment: u32,
    size_of_image: u32,
    total_sections: usize,
    sections: Vec<Section>,
    /// `None` when the import table was not parsed.
    imports: Option<usize>,
    has_clr: bool,
    /// File offset and size of the certificate table.
    cert_table: Option<(u32, u32)>,
    tls_callbacks: bool,
}

/// How much of the image goblin is asked to parse.
#[derive(Debug, Clone, Copy)]
enum Depth {
    /// Strict mode, every table we use.
    Full,
    /// Recover from malformed tables where goblin can.
    Permissive,
    /// Permissive, and the import table is skipped.
    NoImports,
}

/// An image as goblin is given it: its import and export tables checked against the bounds
/// of [`bounds`] once for every parse of the object (D-248, D-251).
struct Source<'a> {
    /// The image; a copy without the export directory when the export table is over its
    /// bound ([`bounds::without_exports`]).
    data: Cow<'a, [u8]>,
    /// Why the import table must not be parsed (only checked when `imports` was asked for).
    imports_over: Option<String>,
    /// Why the export table was left out.
    exports_over: Option<String>,
}

impl<'a> Source<'a> {
    /// Checks the tables of `data`; `imports`: whether a parse with the import table will be
    /// asked for (otherwise that table is not walked).
    fn new(data: &'a [u8], imports: bool) -> Self {
        let table_bounds = bounds::check(data, imports);
        let stripped = table_bounds
            .exports
            .as_ref()
            .and_then(|_| bounds::without_exports(data));
        Self {
            data: stripped.map_or(Cow::Borrowed(data), Cow::Owned),
            imports_over: table_bounds.imports,
            exports_over: table_bounds.exports,
        }
    }
}

/// Runs goblin inside `catch_unwind`; a panic is reported as an error.
fn parse(source: &Source<'_>, depth: Depth) -> Result<Parsed, String> {
    // `&[u8]` is unwind-safe; the wrapper only silences the closure-capture check.
    catch_unwind(AssertUnwindSafe(|| parse_inner(source, depth)))
        .unwrap_or_else(|_| Err("the PE parser panicked".to_owned()))
}

fn parse_inner(source: &Source<'_>, depth: Depth) -> Result<Parsed, String> {
    let mut opts = ParseOptions::default();
    // Certificates are located through the security data directory only; resources are not
    // needed (and resource trees are a classic parser-stress vector).
    opts.parse_attribute_certificates = false;
    opts.parse_resources = false;
    opts.parse_imports = !matches!(depth, Depth::NoImports);
    opts.parse_mode = match depth {
        Depth::Full => ParseMode::Strict,
        Depth::Permissive | Depth::NoImports => ParseMode::Permissive,
    };
    // goblin's import and export walks are unbounded: checked first (D-248). An export table
    // over its bound is not in `source.data` any more; an image whose export directory could
    // not be taken out is not given to goblin.
    if opts.parse_imports
        && let Some(why) = &source.imports_over
    {
        return Err(format!("{why}; not parsed"));
    }
    if let (Some(why), Cow::Borrowed(_)) = (&source.exports_over, &source.data) {
        return Err(format!("{why}; not parsed"));
    }
    let data: &[u8] = &source.data;
    let pe = PE::parse_with_opts(data, &opts).map_err(|e| truncate(&e.to_string()))?;
    let optional = pe
        .header
        .optional_header
        .as_ref()
        .ok_or_else(|| "no optional header".to_owned())?;
    let dirs = &optional.data_directories;
    let sections = pe
        .sections
        .iter()
        .take(MAX_SECTIONS)
        .map(|s| Section {
            name: section_name(s),
            virtual_address: s.virtual_address,
            virtual_size: s.virtual_size,
            raw_offset: s.pointer_to_raw_data,
            raw_size: s.size_of_raw_data,
            characteristics: s.characteristics,
        })
        .collect();
    Ok(Parsed {
        is_64: pe.is_64,
        is_dll: pe.is_lib,
        subsystem: optional.windows_fields.subsystem,
        entry: pe.entry,
        size_of_headers: optional.windows_fields.size_of_headers,
        file_alignment: optional.windows_fields.file_alignment,
        size_of_image: optional.windows_fields.size_of_image,
        total_sections: pe.sections.len(),
        sections,
        imports: opts.parse_imports.then_some(pe.imports.len()),
        has_clr: dirs
            .get_clr_runtime_header()
            .is_some_and(|d| d.virtual_address != 0 && d.size != 0),
        cert_table: dirs
            .get_certificate_table()
            .filter(|d| d.virtual_address != 0 && d.size != 0)
            .map(|d| (d.virtual_address, d.size)),
        tls_callbacks: pe
            .tls_data
            .as_ref()
            .is_some_and(|t| !t.callbacks.is_empty()),
    })
}

/// Printable, bounded section name.
fn section_name(section: &goblin::pe::section_table::SectionTable) -> String {
    let raw = section.name().map_or_else(
        |_| String::from_utf8_lossy(&section.name).into_owned(),
        str::to_owned,
    );
    raw.trim_end_matches('\0')
        .chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Bounds a parser message (it may quote attacker-controlled data).
fn truncate(message: &str) -> String {
    message
        .chars()
        .take(200)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `MZ` + in-bounds `e_lfanew` pointing at `PE\0\0`: the file claims to be a PE image.
fn claims_pe(data: &[u8]) -> bool {
    let lfanew = data
        .get(0x3c..0x40)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)
        .and_then(|v| usize::try_from(v).ok());
    data.starts_with(b"MZ")
        && lfanew
            .and_then(|off| data.get(off..off.checked_add(4)?))
            .is_some_and(|sig| sig == b"PE\0\0")
}

/// Shannon entropy in bits per byte, through the one shared unit type ([`Entropy`], D-137).
fn entropy(bytes: &[u8]) -> Entropy {
    Entropy::of(bytes)
}

/// Bounds-checked sub-slice `[offset, offset + size)`, clamped to the end of `data`.
fn clamped(data: &[u8], offset: usize, size: usize) -> &[u8] {
    let end = offset.saturating_add(size).min(data.len());
    data.get(offset..end).unwrap_or_default()
}

fn to_usize(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// Evidence (D-60): the raw data range of section `s`, clamped to `data` like [`clamped`].
fn section_evidence(data: &[u8], s: &Section) -> Evidence {
    let start = to_usize(s.raw_offset).min(data.len());
    let end = start.saturating_add(to_usize(s.raw_size)).min(data.len());
    Evidence::range(
        start as u64,
        end.saturating_sub(start) as u64,
        &format!("section {}", s.name),
    )
}

/// Evidence (D-60): a byte range of the object with a label (`overlay`, `slack`, `padding`).
#[must_use]
pub fn range_evidence(range: &Range<usize>, label: &str) -> Evidence {
    Evidence::range(range.start as u64, range.len() as u64, label)
}

/// Overlay range: from the end of the last section's raw data to the end of the file, with the
/// certificate table cut out. Pushes a reason to `partial` for out-of-bounds structures.
fn overlay_range(data: &[u8], parsed: &Parsed, partial: &mut Vec<String>) -> Option<Range<usize>> {
    let len = data.len();
    let mut end = to_usize(parsed.size_of_headers).min(len);
    let mut truncated = false;
    for s in parsed.sections.iter().filter(|s| s.raw_size > 0) {
        let section_end = to_usize(s.raw_offset).saturating_add(to_usize(s.raw_size));
        if section_end > len {
            truncated = true;
        }
        end = end.max(section_end.min(len));
    }
    if truncated {
        partial.push("section data extends beyond the end of the file".to_owned());
    }
    let mut overlay = end..len;
    if let Some((offset, size)) = parsed.cert_table {
        let cert_start = to_usize(offset);
        let cert_end = cert_start.saturating_add(to_usize(size));
        if cert_end > len {
            partial.push("certificate table extends beyond the end of the file".to_owned());
        } else if cert_start >= end {
            // The certificate table normally closes the file. Data may sit before it (installer
            // payloads) or after it (appended later); report the larger part.
            let before = end..cert_start;
            let after = cert_end..len;
            overlay = if after.len() > before.len() {
                after
            } else {
                before
            };
        }
        // A certificate table inside section data is not overlay: nothing to cut out.
    }
    (!overlay.is_empty()).then_some(overlay)
}

/// Builds facts and signals from the parsed headers.
fn evaluate(data: &[u8], parsed: &Parsed, partial: &mut Vec<String>) -> (PeFacts, Vec<Signal>) {
    let mut signals = Vec::new();
    let is_driver = parsed.subsystem == SUBSYSTEM_NATIVE;

    if parsed.total_sections > parsed.sections.len() {
        partial.push(format!(
            "{} sections, only the first {MAX_SECTIONS} were analyzed",
            parsed.total_sections
        ));
    }

    // Writable + executable. Drivers routinely ship a discardable RWX `INIT` section.
    let wx: Vec<&Section> = parsed
        .sections
        .iter()
        .filter(|s| s.has(SCN_MEM_WRITE) && s.has(SCN_MEM_EXECUTE))
        .filter(|s| !(is_driver && s.has(SCN_MEM_DISCARDABLE)))
        .collect();
    if let Some(first) = wx.first() {
        signals.push(
            Signal::suspicious(
                SignalSource::Pe,
                60,
                20,
                WX_SECTION_ID,
                format!(
                    "{} writable and executable section(s), e.g. {:?}",
                    wx.len(),
                    first.name
                ),
            )
            .with_evidence(wx.iter().map(|s| section_evidence(data, s))),
        );
    }

    // Entry point. Zero means "no entry point" (resource-only DLLs, some drivers).
    let mut entry_section = None;
    if parsed.entry != 0 {
        match parsed
            .sections
            .iter()
            .find(|s| s.contains_rva(parsed.entry))
        {
            Some(s) => {
                entry_section = Some(s.name.clone());
                if s.has(SCN_MEM_WRITE) && !s.has(SCN_MEM_EXECUTE) && !s.has(SCN_CNT_CODE) {
                    signals.push(
                        Signal::suspicious(
                            SignalSource::Pe,
                            60,
                            20,
                            ENTRY_OUTSIDE_ID,
                            format!("entry point is in the writable data section {:?}", s.name),
                        )
                        .with_evidence([section_evidence(data, s)]),
                    );
                }
            }
            None => signals.push(Signal::suspicious(
                SignalSource::Pe,
                60,
                20,
                ENTRY_OUTSIDE_ID,
                format!("entry point {:#x} is outside every section", parsed.entry),
            )),
        }
    }

    // Packer section names.
    let packer = parsed
        .sections
        .iter()
        .find(|s| PACKER_SECTIONS.contains(&s.name.to_ascii_lowercase().as_str()));
    if let Some(s) = packer {
        signals.push(
            Signal::suspicious(
                SignalSource::Pe,
                80,
                25,
                PACKER_SECTION_ID,
                format!("section name {:?} belongs to a known packer", s.name),
            )
            .with_attack(["T1027.002"])
            .with_evidence([section_evidence(data, s)]),
        );
    }

    // Entropy of executable sections. The byte budget bounds the work when hostile headers make
    // many sections overlap the same data.
    let mut entropy_budget = data.len();
    let mut budget_hit = false;
    let mut high_entropy: Option<(&Section, Entropy)> = None;
    for s in parsed
        .sections
        .iter()
        .filter(|s| s.has(SCN_MEM_EXECUTE) || s.has(SCN_CNT_CODE))
    {
        let raw = clamped(data, to_usize(s.raw_offset), to_usize(s.raw_size));
        if raw.len() < MIN_ENTROPY_LEN {
            continue;
        }
        let Some(rest) = entropy_budget.checked_sub(raw.len()) else {
            budget_hit = true;
            continue;
        };
        entropy_budget = rest;
        let e = entropy(raw);
        if e > CODE_ENTROPY_THRESHOLD && high_entropy.is_none_or(|(_, best)| e > best) {
            high_entropy = Some((s, e));
        }
    }
    if budget_hit {
        partial
            .push("overlapping executable sections; entropy was not computed for all".to_owned());
    }
    if let Some((section, e)) = high_entropy {
        signals.push(
            Signal::suspicious(
                SignalSource::Pe,
                60,
                15,
                HIGH_ENTROPY_CODE_ID,
                format!(
                    "executable section {:?} has entropy {:.2} (packed or encrypted code)",
                    section.name,
                    e.bits()
                ),
            )
            .with_attack(["T1027.002"])
            .with_evidence([section_evidence(data, section)]),
        );
    }

    // Few imports only count together with another packing indicator.
    if let Some(imports) = parsed.imports
        && imports < FEW_IMPORTS_BELOW
        && (packer.is_some() || high_entropy.is_some())
    {
        signals.push(
            Signal::suspicious(
                SignalSource::Pe,
                50,
                10,
                FEW_IMPORTS_ID,
                format!("only {imports} imported function(s) in a packed-looking image"),
            )
            .with_attack(["T1027.002"]),
        );
    }

    // Overlay.
    let overlay = overlay_range(data, parsed, partial);
    if let Some(range) = &overlay {
        let bytes = data.get(range.clone()).unwrap_or_default();
        signals.push(
            Signal::info(
                SignalSource::Pe,
                OVERLAY_ID,
                format!("{} bytes of overlay after the last section", bytes.len()),
            )
            .with_evidence([range_evidence(range, "overlay")]),
        );
        if bytes.len() >= OVERLAY_ENTROPY_MIN_LEN {
            let e = entropy(bytes);
            if e > OVERLAY_ENTROPY_THRESHOLD {
                signals.push(
                    Signal::suspicious(
                        SignalSource::Pe,
                        40,
                        10,
                        OVERLAY_HIGH_ENTROPY_ID,
                        format!("{} byte overlay with entropy {:.2}", bytes.len(), e.bits()),
                    )
                    .with_evidence([range_evidence(range, "overlay")]),
                );
            }
        }
    }

    if parsed.has_clr {
        signals.push(Signal::info(
            SignalSource::Pe,
            DOTNET_ID,
            ".NET (CLR) image",
        ));
    }
    if parsed.tls_callbacks {
        signals.push(Signal::info(
            SignalSource::Pe,
            TLS_CALLBACKS_ID,
            "TLS callbacks run before the entry point",
        ));
    }

    let facts = PeFacts {
        is_64: parsed.is_64,
        is_dll: parsed.is_dll,
        is_driver,
        is_dotnet: parsed.has_clr,
        has_cert_table: parsed.cert_table.is_some(),
        overlay,
        sections: parsed.total_sections,
        imports: parsed.imports.unwrap_or(0),
        entry_section,
    };
    (facts, signals)
}

/// Analyzes PE bytes. Never panics on any input: goblin runs inside `catch_unwind` and all of
/// our own arithmetic is checked.
///
/// Only the first `limits.max_file_size` bytes are looked at. Status:
/// * `Complete` — strict parse succeeded and every structure we rely on is inside the file;
/// * `Partial` — facts are present but something was skipped: the file was cut at the size
///   limit, goblin needed its permissive mode (malformed tables), the import table could not
///   be parsed, section data or the certificate table lie outside the file, or there are more
///   than 96 sections;
/// * `Unscanned` — no facts. If the file nevertheless claims to be a PE (`MZ` + `PE\0\0`),
///   [`MALFORMED_ID`] (Suspicious, 15) is emitted.
///
/// See the module documentation for the signal table.
#[must_use]
pub fn analyze_pe(data: &[u8], limits: &ScanLimits) -> PeReport {
    analyze_pe_layout(data, limits).0
}

/// Where the image ends and which bytes lie outside it, from the parsed headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeLayout {
    /// End of the headers and of the last section's raw data (clamped to the analyzed bytes).
    pub image_end: usize,
    /// The certificate table, if it lies completely inside the analyzed bytes.
    pub cert_table: Option<Range<usize>>,
    /// Data outside the image with the certificate table cut out: up to two non-empty,
    /// ascending, disjoint ranges (before and after the certificate table). Unlike
    /// [`PeFacts::overlay`], which reports only the larger side, both sides are kept.
    pub regions: Vec<Range<usize>>,
    /// Section slack (D-58, audit finding H-1): raw data of a section beyond what the loader
    /// maps (`SizeOfRawData` larger than `VirtualSize` rounded up to `FileAlignment`, or than
    /// the room left in `SizeOfImage`), minus the headers, every section's mapped data and the
    /// certificate table. Non-empty, ascending, disjoint, inside `..image_end`.
    pub slack: Vec<Range<usize>>,
    /// Parts of the certificate table that lie outside the mapped image and are **not**
    /// covered by a validated `WIN_CERTIFICATE` chain with a DER blob (D-58, audit finding
    /// H-2): the whole table when it is malformed, otherwise the non-zero bytes after a DER
    /// blob inside an entry (CVE-2013-3900 style). Non-empty, ascending, disjoint, inside
    /// `cert_table`.
    pub cert_unverified: Vec<Range<usize>>,
    /// Why the certificate table is malformed, if it is.
    pub cert_malformed: Option<String>,
}

impl PeLayout {
    /// Every region the engine carves, ascending: overlay regions ([`CarveKind::Overlay`]),
    /// section slack ([`CarveKind::Slack`]) and unverified certificate bytes
    /// ([`CarveKind::Certificate`]).
    #[must_use]
    pub fn carve_regions(&self) -> Vec<(CarveKind, Range<usize>)> {
        let mut all: Vec<(CarveKind, Range<usize>)> = self
            .regions
            .iter()
            .map(|r| (CarveKind::Overlay, r.clone()))
            .chain(self.slack.iter().map(|r| (CarveKind::Slack, r.clone())))
            .chain(
                self.cert_unverified
                    .iter()
                    .map(|r| (CarveKind::Certificate, r.clone())),
            )
            .collect();
        all.sort_by_key(|(_, r)| (r.start, r.end));
        all
    }

    /// Total number of slack bytes.
    #[must_use]
    pub fn slack_len(&self) -> usize {
        self.slack.iter().map(|r| r.len()).sum()
    }
}

/// [`analyze_pe`] plus the [`PeLayout`] (`None` exactly when the facts are `None`). The report
/// is identical to the one [`analyze_pe`] returns; the layout covers the same analyzed bytes
/// (at most `limits.max_file_size`).
#[must_use]
pub fn analyze_pe_layout(data: &[u8], limits: &ScanLimits) -> (PeReport, Option<PeLayout>) {
    let cap = usize::try_from(limits.max_file_size).unwrap_or(usize::MAX);
    let full_len = data.len();
    let data = data.get(..cap).unwrap_or(data);
    let mut partial = Vec::new();
    if data.len() < full_len {
        partial.push(format!(
            "file is larger than the size limit; first {cap} bytes analyzed"
        ));
    }

    let source = Source::new(data, true);
    let mut attempt = parse(&source, Depth::Full);
    if let Err(strict_error) = &attempt {
        let strict_error = strict_error.clone();
        attempt = parse(&source, Depth::Permissive).inspect(|_| {
            partial.push(format!("malformed PE tables ({strict_error})"));
        });
        if attempt.is_err() {
            attempt = parse(&source, Depth::NoImports).inspect(|_| {
                partial.push(format!("import table could not be parsed ({strict_error})"));
            });
        }
        // Keep the strict-mode message: it names the first problem.
        attempt = attempt.map_err(|_| strict_error);
    }

    let parsed = match attempt {
        Ok(parsed) => parsed,
        Err(error) => {
            let mut signals = Vec::new();
            if claims_pe(data) {
                signals.push(Signal::suspicious(
                    SignalSource::Pe,
                    60,
                    15,
                    MALFORMED_ID,
                    format!("file has a PE signature but cannot be parsed: {error}"),
                ));
            }
            let report = PeReport {
                signals,
                facts: None,
                status: ScanStatus::unscanned(format!("PE parse error: {error}")),
            };
            return (report, None);
        }
    };

    if let Some(why) = &source.exports_over {
        // Everything else of the image is analyzed (D-251).
        partial.push(format!("export table not parsed: {why}"));
    }
    let (facts, signals) = evaluate(data, &parsed, &mut partial);
    let status = partial
        .into_iter()
        .fold(ScanStatus::Complete, ScanStatus::with_partial);
    let report = PeReport {
        signals,
        facts: Some(facts),
        status,
    };
    (report, Some(layout(data, &parsed)))
}

/// End of the headers and of the last section's raw data, clamped to `data` (the same end
/// [`overlay_range`] uses).
fn image_end_of(data: &[u8], parsed: &Parsed) -> usize {
    let len = data.len();
    parsed
        .sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| {
            to_usize(s.raw_offset)
                .saturating_add(to_usize(s.raw_size))
                .min(len)
        })
        .fold(to_usize(parsed.size_of_headers).min(len), usize::max)
}

/// The certificate table's range, if it lies completely inside `data`.
fn cert_range(data: &[u8], parsed: &Parsed) -> Option<Range<usize>> {
    let (offset, size) = parsed.cert_table?;
    let start = to_usize(offset);
    let end = start.checked_add(to_usize(size))?;
    (end <= data.len()).then_some(start..end)
}

/// Raw bytes of a section that the loader maps: `SizeOfRawData`, capped by `VirtualSize`
/// rounded up to `FileAlignment` (when `VirtualSize` is set; the loader uses the raw size
/// otherwise) and by the room left in `SizeOfImage` above the section's address. An invalid
/// `FileAlignment` (not a power of two up to 64 KiB) counts as 512.
fn mapped_raw_len(
    raw_size: u32,
    virtual_size: u32,
    virtual_address: u32,
    file_alignment: u32,
    size_of_image: u32,
) -> u64 {
    let align = if file_alignment.is_power_of_two() && file_alignment <= 0x1_0000 {
        u64::from(file_alignment)
    } else {
        0x200
    };
    let mut len = u64::from(raw_size);
    if virtual_size != 0 {
        len = len.min(
            u64::from(virtual_size)
                .div_ceil(align)
                .saturating_mul(align),
        );
    }
    if size_of_image != 0 {
        len = len.min(u64::from(size_of_image.saturating_sub(virtual_address)));
    }
    len
}

/// Sorted, merged, non-empty ranges.
fn normalize(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.retain(|r| !r.is_empty());
    ranges.sort_by_key(|r| r.start);
    let mut out: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match out.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => out.push(r),
        }
    }
    out
}

/// `ranges` minus every range in `cut` (result normalized).
fn subtract(ranges: &[Range<usize>], cut: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut pieces: Vec<Range<usize>> = ranges.to_vec();
    for c in cut.iter().filter(|c| !c.is_empty()) {
        pieces = pieces
            .into_iter()
            .flat_map(|r| [r.start..r.end.min(c.start), r.start.max(c.end)..r.end])
            .filter(|r| !r.is_empty())
            .collect();
    }
    normalize(pieces)
}

/// Intersection of two range sets (result normalized).
fn intersect(a: &[Range<usize>], b: &[Range<usize>]) -> Vec<Range<usize>> {
    normalize(
        a.iter()
            .flat_map(|x| {
                b.iter()
                    .map(move |y| x.start.max(y.start)..x.end.min(y.end))
            })
            .collect(),
    )
}

/// A validated certificate table: entry headers plus DER blobs, and non-zero leftovers.
type CertChain = (Vec<Range<usize>>, Vec<Range<usize>>);

/// Most `WIN_CERTIFICATE` entries followed in one table.
const MAX_CERT_ENTRIES: usize = 64;

/// Total length (header + content) of the DER element at the start of `body`, which must be a
/// `SEQUENCE` with a definite length that fits in `body`.
fn der_len(body: &[u8]) -> Option<usize> {
    if body.first() != Some(&0x30) {
        return None;
    }
    let first = *body.get(1)?;
    let (header, content) = match first {
        0..=0x7f => (2, usize::from(first)),
        0x81..=0x84 => {
            let n = usize::from(first & 0x7f);
            let bytes = body.get(2..2usize.checked_add(n)?)?;
            let value = bytes.iter().try_fold(0usize, |v, &b| {
                v.checked_mul(256)?.checked_add(usize::from(b))
            })?;
            (2usize.checked_add(n)?, value)
        }
        // Indefinite (BER) or oversized length forms are not DER.
        _ => return None,
    };
    let total = header.checked_add(content)?;
    (total <= body.len()).then_some(total)
}

/// Validates the certificate table `table` as a chain of `WIN_CERTIFICATE` entries (each
/// `dwLength` ≥ 8 inside the table, entries 8-byte aligned, revision 1.0/2.0, type
/// `WIN_CERT_TYPE_PKCS_SIGNED_DATA` holding a DER `SEQUENCE`). Returns the byte ranges of the
/// entry headers plus DER blobs (what the signature check parses) and the leftover ranges
/// inside entries that hold a non-zero byte, or why the table is malformed.
fn cert_entries(data: &[u8], table: Range<usize>) -> Result<CertChain, String> {
    let mut verified = Vec::new();
    let mut leftover = Vec::new();
    let mut at = table.start;
    for _ in 0..MAX_CERT_ENTRIES {
        if at >= table.end {
            return Ok((verified, leftover));
        }
        let rest = data.get(at..table.end).unwrap_or_default();
        if rest.len() < 8 {
            return if rest.iter().all(|&b| b == 0) {
                Ok((verified, leftover))
            } else {
                Err(format!("{} stray bytes at the end", rest.len()))
            };
        }
        let length = le_u32(rest, 0).map_or(0, to_usize);
        let revision = le_u16(rest, 4).unwrap_or(0);
        let kind = le_u16(rest, 6).unwrap_or(0);
        if length < 8 || length > rest.len() {
            return Err(format!(
                "entry at offset 0x{at:X} has length {length} outside the table"
            ));
        }
        if !matches!(revision, 0x0100 | 0x0200) || kind != 2 {
            return Err(format!(
                "entry at offset 0x{at:X} is not PKCS#7 signed data (revision 0x{revision:04X}, \
                 type {kind})"
            ));
        }
        let body = rest.get(8..length).unwrap_or_default();
        let Some(der) = der_len(body) else {
            return Err(format!(
                "entry at offset 0x{at:X} does not hold a DER-encoded signature"
            ));
        };
        let blob_end = at.saturating_add(8).saturating_add(der);
        verified.push(at..blob_end);
        let next = at
            .saturating_add(length.checked_next_multiple_of(8).unwrap_or(usize::MAX))
            .min(table.end);
        if data
            .get(blob_end..next)
            .is_some_and(|b| b.iter().any(|&x| x != 0))
        {
            leftover.push(blob_end..next);
        }
        at = next;
    }
    Err(format!("more than {MAX_CERT_ENTRIES} entries"))
}

fn layout(data: &[u8], parsed: &Parsed) -> PeLayout {
    let len = data.len();
    let image_end = image_end_of(data, parsed);
    let cert_table = cert_range(data, parsed);
    let cut: Vec<Range<usize>> = cert_table.iter().cloned().collect();

    // Section slack: raw data beyond the mapped size, minus everything that is mapped.
    let mut mapped: Vec<Range<usize>> = Vec::with_capacity(parsed.sections.len().saturating_add(1));
    mapped.push(0..to_usize(parsed.size_of_headers).min(len));
    let mut excess = Vec::new();
    for s in parsed.sections.iter().filter(|s| s.raw_size > 0) {
        let start = to_usize(s.raw_offset).min(len);
        let raw_end = to_usize(s.raw_offset)
            .saturating_add(to_usize(s.raw_size))
            .min(len);
        let mapped_len = mapped_raw_len(
            s.raw_size,
            s.virtual_size,
            s.virtual_address,
            parsed.file_alignment,
            parsed.size_of_image,
        );
        let mapped_end = to_usize(s.raw_offset)
            .saturating_add(usize::try_from(mapped_len).unwrap_or(usize::MAX))
            .min(raw_end);
        mapped.push(start..mapped_end);
        excess.push(mapped_end..raw_end);
    }
    let slack_raw = subtract(&normalize(excess), &normalize(mapped));
    let outside = image_end..len;

    let (cert_unverified, cert_malformed) = match &cert_table {
        None => (Vec::new(), None),
        Some(table) => {
            let (unverified, malformed) = match cert_entries(data, table.clone()) {
                Ok((_, leftover)) => (leftover, None),
                Err(why) => (vec![table.clone()], Some(why)),
            };
            let carvable: Vec<Range<usize>> = std::iter::once(outside.clone())
                .chain(slack_raw.iter().cloned())
                .collect();
            (
                intersect(&normalize(unverified), &normalize(carvable)),
                malformed,
            )
        }
    };
    PeLayout {
        image_end,
        cert_table,
        regions: subtract(&[outside], &cut),
        slack: subtract(&slack_raw, &cut),
        cert_unverified,
        cert_malformed,
    }
}

fn le_u16(d: &[u8], at: usize) -> Option<u16> {
    let b = d.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?))
}

fn le_u32(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

/// End of the **mapped** image (headers and every section's mapped raw data, see
/// [`PeLayout::slack`]), read directly from the headers in `head` — the first bytes of a file;
/// no section data is needed. `None` when `head` does not start with complete PE headers.
/// Used to keep padding removal (D-57) out of the image (audit finding M-2).
#[must_use]
pub fn mapped_image_end(head: &[u8]) -> Option<u64> {
    if !head.starts_with(b"MZ") {
        return None;
    }
    let lfanew = to_usize(le_u32(head, 0x3c)?);
    if head.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = lfanew.checked_add(4)?;
    let count = usize::from(le_u16(head, coff.checked_add(2)?)?).min(MAX_SECTIONS);
    let optional_size = usize::from(le_u16(head, coff.checked_add(16)?)?);
    let opt = coff.checked_add(20)?;
    if !matches!(le_u16(head, opt)?, 0x10b | 0x20b) {
        return None;
    }
    let file_alignment = le_u32(head, opt.checked_add(36)?)?;
    let size_of_image = le_u32(head, opt.checked_add(56)?)?;
    let size_of_headers = le_u32(head, opt.checked_add(60)?)?;
    let table = opt.checked_add(optional_size)?;
    let mut end = u64::from(size_of_headers);
    for i in 0..count {
        let s = table.checked_add(i.checked_mul(40)?)?;
        let virtual_size = le_u32(head, s.checked_add(8)?)?;
        let virtual_address = le_u32(head, s.checked_add(12)?)?;
        let raw_size = le_u32(head, s.checked_add(16)?)?;
        let raw_offset = le_u32(head, s.checked_add(20)?)?;
        if raw_size == 0 {
            continue;
        }
        let mapped = mapped_raw_len(
            raw_size,
            virtual_size,
            virtual_address,
            file_alignment,
            size_of_image,
        );
        end = end.max(u64::from(raw_offset).saturating_add(mapped));
    }
    Some(end)
}

/// Length of the PE image that starts at `data[0]`: the end of its headers and section raw data,
/// extended to the end of its certificate table when that lies inside `data` after the
/// sections. `None` if `data` cannot be parsed as a PE (goblin in permissive mode, imports not
/// parsed). Never more than `data.len()`, never zero for non-empty `data`.
#[must_use]
pub fn image_extent(data: &[u8]) -> Option<usize> {
    let parsed = parse(&Source::new(data, false), Depth::NoImports).ok()?;
    let end = image_end_of(data, &parsed);
    let end = match cert_range(data, &parsed) {
        Some(cert) if cert.start >= end => cert.end,
        _ => end,
    };
    Some(end.max(1).min(data.len()))
}

/// Known installer / self-extractor payloads recognised in an overlay (D-56).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Installer {
    /// 7-Zip SFX: the overlay starts with a 7z signature, or with the `;!@Install@!UTF-8!`
    /// configuration block followed (after `;!@InstallEnd@!`, within 64 KiB) by a 7z signature.
    SevenZipSfx,
    /// WinRAR SFX: the overlay starts with a RAR 4 or RAR 5 signature.
    WinRarSfx,
    /// Inno Setup: the overlay starts with the setup-data identifier `Inno Setup Setup Data (`.
    InnoSetup,
    /// NSIS: a `firstheader` (`0xDEADBEEF` + `NullsoftInst` after the 4-byte flags field) at a
    /// 512-byte aligned offset in the first 64 KiB of the overlay.
    Nsis,
}

impl Installer {
    /// Human-readable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SevenZipSfx => "7-Zip SFX",
            Self::WinRarSfx => "WinRAR SFX",
            Self::InnoSetup => "Inno Setup",
            Self::Nsis => "NSIS",
        }
    }
}

const SEVEN_ZIP_SIG: &[u8] = b"7z\xbc\xaf\x27\x1c";
const SFX_CONFIG_START: &[u8] = b";!@Install@!UTF-8!";
const SFX_CONFIG_END: &[u8] = b";!@InstallEnd@!";
/// The configuration block and the 7z signature after it must lie in this many leading bytes.
const SFX_CONFIG_MAX: usize = 64 * 1024;
const INNO_SETUP_ID: &[u8] = b"Inno Setup Setup Data (";
const NSIS_FIRST_HEADER: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const NSIS_SEARCH: usize = 64 * 1024;

/// Position of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Recognises the payload of a known installer or self-extractor stub by its markers in the
/// overlay bytes (see [`Installer`] for the exact markers). Only markers are checked; the stub
/// code and any certificate are not (there is no signer list yet, WP C).
///
/// The engine uses the result **only** to drop the overlay-shape heuristic
/// [`OVERLAY_HIGH_ENTROPY_ID`] (a compressed installer payload is high-entropy by design); the
/// overlay is carved and scanned exactly as for any other PE.
#[must_use]
pub fn recognise_installer(overlay: &[u8]) -> Option<Installer> {
    if overlay.starts_with(SEVEN_ZIP_SIG) {
        return Some(Installer::SevenZipSfx);
    }
    if overlay.starts_with(SFX_CONFIG_START) {
        let head = overlay.get(..SFX_CONFIG_MAX).unwrap_or(overlay);
        let archive_follows = find(head, SFX_CONFIG_END)
            .and_then(|at| head.get(at.saturating_add(SFX_CONFIG_END.len())..))
            .and_then(|rest| find(rest, SEVEN_ZIP_SIG))
            .is_some();
        if archive_follows {
            return Some(Installer::SevenZipSfx);
        }
    }
    if overlay.starts_with(b"Rar!\x1a\x07\x00") || overlay.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Some(Installer::WinRarSfx);
    }
    if overlay.starts_with(INNO_SETUP_ID) {
        return Some(Installer::InnoSetup);
    }
    let nsis = (0..NSIS_SEARCH).step_by(512).any(|at| {
        let start = at.saturating_add(4);
        overlay
            .get(start..start.saturating_add(NSIS_FIRST_HEADER.len()))
            .is_some_and(|marker| marker == NSIS_FIRST_HEADER)
    });
    nsis.then_some(Installer::Nsis)
}

/// [`INSTALLER_ID`] (Info) for a recognised installer payload.
#[must_use]
pub fn installer_signal(installer: Installer) -> Signal {
    Signal::info(
        SignalSource::Pe,
        INSTALLER_ID,
        format!(
            "overlay is a {} payload; overlay-shape heuristics skipped, payload still scanned",
            installer.name()
        ),
    )
}

/// [`SLACK_ID`] (Info, 0): `len` bytes of section raw data lie beyond what the loader maps and
/// are carved and scanned as `<slack:0x…>` children (D-58). Info only: no calibration data yet
/// shows how often legitimate linkers leave slack.
#[must_use]
pub fn slack_signal(len: usize) -> Signal {
    Signal::info(
        SignalSource::Pe,
        SLACK_ID,
        format!("{len} bytes of section raw data beyond the mapped size are scanned as slack"),
    )
}

/// [`BLOAT_ID`] (Suspicious, confidence 40, score 10, T1027.001): the content ended in `len`
/// bytes of `byte`, which were removed before the content was scanned again. Stays below the
/// `Suspicious` threshold on its own (and under the PE source cap of 35).
#[must_use]
pub fn bloat_signal(byte: u8, len: u64) -> Signal {
    Signal::suspicious(
        SignalSource::Pe,
        40,
        10,
        BLOAT_ID,
        format!("{len} bytes of trailing padding (byte 0x{byte:02X}) removed before scanning"),
    )
    .with_attack(["T1027.001"])
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_core::{Direction, Policy, Verdict, decide};

    use super::*;

    const CODE: u32 = 0x6000_0020; // CNT_CODE | MEM_EXECUTE | MEM_READ
    const DATA: u32 = 0xC000_0040; // INITIALIZED_DATA | MEM_READ | MEM_WRITE
    const RDATA: u32 = 0x4000_0040; // INITIALIZED_DATA | MEM_READ
    const FILE_ALIGN: usize = 0x200;
    const SECTION_ALIGN: u32 = 0x1000;
    const LFANEW: usize = 0x80;

    /// Minimal PE image builder for tests (headers, sections, optional import table, TLS
    /// directory, CLR directory, overlay and certificate table). Not a general-purpose writer.
    #[derive(Clone)]
    struct TestPe {
        is_64: bool,
        dll: bool,
        subsystem: u16,
        /// Entry point RVA; `None` = start of the first section.
        entry: Option<u32>,
        sections: Vec<(String, Vec<u8>, u32)>,
        /// Number of functions imported from one DLL (0 = no import table).
        imports: usize,
        tls_callback: bool,
        clr: bool,
        overlay: Vec<u8>,
        cert: Option<Vec<u8>>,
        trailer: Vec<u8>,
    }

    /// Where the builder put things.
    struct Layout {
        bytes: Vec<u8>,
        sections_end: usize,
        cert: Option<Range<usize>>,
    }

    impl TestPe {
        fn new(is_64: bool) -> Self {
            Self {
                is_64,
                dll: false,
                subsystem: 3,
                entry: None,
                sections: vec![
                    (".text".into(), code_bytes(0x600), CODE),
                    (".data".into(), vec![0u8; 0x200], DATA),
                ],
                imports: 4,
                tls_callback: false,
                clr: false,
                overlay: Vec::new(),
                cert: None,
                trailer: Vec::new(),
            }
        }

        fn build(&self) -> Vec<u8> {
            self.layout().bytes
        }

        fn layout(&self) -> Layout {
            let image_base: u64 = if self.is_64 { 0x1_4000_0000 } else { 0x40_0000 };
            let ptr = if self.is_64 { 8usize } else { 4 };
            let mut sections = self.sections.clone();
            let mut dirs = [(0u32, 0u32); 16];

            if self.imports > 0 {
                let base = next_rva(&sections);
                let n = self.imports;
                let thunks = (n + 1) * ptr;
                let ilt = 40;
                let iat = ilt + thunks;
                let dll_name = iat + thunks;
                let names = dll_name + 16;
                let mut d = vec![0u8; names + n * 16];
                put32(&mut d, 0, base + ilt as u32);
                put32(&mut d, 12, base + dll_name as u32);
                put32(&mut d, 16, base + iat as u32);
                d[dll_name..dll_name + 12].copy_from_slice(b"KERNEL32.dll");
                for i in 0..n {
                    let hint_name = names + i * 16;
                    let text = format!("Function{i:03}");
                    d[hint_name + 2..hint_name + 2 + text.len()].copy_from_slice(text.as_bytes());
                    let rva = u64::from(base) + hint_name as u64;
                    for table in [ilt, iat] {
                        d[table + i * ptr..table + (i + 1) * ptr]
                            .copy_from_slice(&rva.to_le_bytes()[..ptr]);
                    }
                }
                dirs[1] = (base, 40);
                sections.push((".idata".into(), d, DATA));
            }

            if self.tls_callback {
                let base = next_rva(&sections);
                let va = |off: usize| image_base + u64::from(base) + off as u64;
                let mut d = vec![0u8; 0x80];
                // Directory at 0, raw data 0x40..0x48, index at 0x48, callbacks at 0x50.
                let fields = [va(0x40), va(0x48), va(0x48), va(0x50)];
                for (i, f) in fields.iter().enumerate() {
                    d[i * ptr..(i + 1) * ptr].copy_from_slice(&f.to_le_bytes()[..ptr]);
                }
                let callback = image_base + u64::from(SECTION_ALIGN);
                d[0x50..0x50 + ptr].copy_from_slice(&callback.to_le_bytes()[..ptr]);
                dirs[9] = (base, if self.is_64 { 40 } else { 24 });
                sections.push((".tls".into(), d, DATA));
            }

            if self.clr {
                let base = next_rva(&sections);
                let mut d = vec![0u8; 0x100];
                put32(&mut d, 0, 72); // cb
                d[4..8].copy_from_slice(&[2, 0, 5, 0]); // runtime version 2.5
                put32(&mut d, 8, base + 0x60); // metadata RVA
                put32(&mut d, 12, 0x20); // metadata size
                put32(&mut d, 16, 1); // COMIMAGE_FLAGS_ILONLY
                d[0x60..0x64].copy_from_slice(b"BSJB");
                dirs[14] = (base, 72);
                sections.push((".cormeta".into(), d, RDATA));
            }

            let opt_size = if self.is_64 { 240usize } else { 224 };
            let headers_len = LFANEW + 4 + 20 + opt_size + sections.len() * 40;
            let headers_size = align(headers_len, FILE_ALIGN);

            // Raw layout of the sections.
            let mut raw_offsets = Vec::new();
            let mut offset = headers_size;
            for (_, data, _) in &sections {
                raw_offsets.push(offset);
                offset += align(data.len(), FILE_ALIGN);
            }
            let sections_end = offset;
            let cert_range = self.cert.as_ref().map(|c| {
                let start = sections_end + self.overlay.len();
                start..start + c.len()
            });
            if let Some(r) = &cert_range {
                dirs[4] = (r.start as u32, r.len() as u32);
            }

            let mut out = vec![0u8; headers_size];
            out[..2].copy_from_slice(b"MZ");
            put32(&mut out, 0x3c, LFANEW as u32);
            out[LFANEW..LFANEW + 4].copy_from_slice(b"PE\0\0");
            let coff = LFANEW + 4;
            put16(&mut out, coff, if self.is_64 { 0x8664 } else { 0x014c });
            put16(&mut out, coff + 2, sections.len() as u16);
            put16(&mut out, coff + 16, opt_size as u16);
            let mut characteristics = 0x0002u16; // EXECUTABLE_IMAGE
            characteristics |= if self.is_64 { 0x0020 } else { 0x0100 };
            if self.dll {
                characteristics |= 0x2000;
            }
            put16(&mut out, coff + 18, characteristics);

            let opt = coff + 20;
            put16(&mut out, opt, if self.is_64 { 0x20b } else { 0x10b });
            out[opt + 2] = 14; // linker version
            put32(&mut out, opt + 4, 0x600); // size of code
            put32(&mut out, opt + 16, self.entry.unwrap_or(SECTION_ALIGN));
            put32(&mut out, opt + 20, SECTION_ALIGN); // base of code
            let win = if self.is_64 {
                out[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
                opt + 32
            } else {
                put32(&mut out, opt + 24, SECTION_ALIGN * 2); // base of data
                put32(&mut out, opt + 28, image_base as u32);
                opt + 32
            };
            put32(&mut out, win, SECTION_ALIGN);
            put32(&mut out, win + 4, FILE_ALIGN as u32);
            put16(&mut out, win + 8, 6); // OS version
            put16(&mut out, win + 16, 6); // subsystem version
            put32(&mut out, win + 24, next_rva(&sections)); // size of image
            put32(&mut out, win + 28, headers_size as u32);
            put16(&mut out, win + 36, self.subsystem);
            put16(&mut out, win + 38, 0x8160); // dll characteristics
            // Stack/heap reserve+commit: 4 pointer-sized fields, then loader flags and count.
            let after_sizes = win + 40 + 4 * ptr;
            put32(&mut out, after_sizes + 4, 16); // number of data directories
            let dir_table = after_sizes + 8;
            assert_eq!(dir_table + 16 * 8, opt + opt_size);
            for (i, (rva, size)) in dirs.iter().enumerate() {
                put32(&mut out, dir_table + i * 8, *rva);
                put32(&mut out, dir_table + i * 8 + 4, *size);
            }

            let table = opt + opt_size;
            for (i, (name, data, flags)) in sections.iter().enumerate() {
                let h = table + i * 40;
                out[h..h + name.len()].copy_from_slice(name.as_bytes());
                put32(&mut out, h + 8, data.len() as u32);
                put32(&mut out, h + 12, next_rva(&sections[..i]));
                put32(&mut out, h + 16, align(data.len(), FILE_ALIGN) as u32);
                put32(&mut out, h + 20, raw_offsets[i] as u32);
                put32(&mut out, h + 36, *flags);
            }
            for (_, data, _) in &sections {
                out.extend_from_slice(data);
                out.resize(align(out.len(), FILE_ALIGN), 0);
            }
            assert_eq!(out.len(), sections_end);
            out.extend_from_slice(&self.overlay);
            if let Some(c) = &self.cert {
                out.extend_from_slice(c);
            }
            out.extend_from_slice(&self.trailer);
            Layout {
                bytes: out,
                sections_end,
                cert: cert_range,
            }
        }
    }

    /// RVA of a section placed after `sections` (the first section starts at `SECTION_ALIGN`).
    fn next_rva(sections: &[(String, Vec<u8>, u32)]) -> u32 {
        sections.iter().fold(SECTION_ALIGN, |rva, (_, data, _)| {
            rva + align(data.len().max(1), SECTION_ALIGN as usize) as u32
        })
    }

    fn put16(buf: &mut [u8], at: usize, v: u16) {
        buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(buf: &mut [u8], at: usize, v: u32) {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn align(v: usize, to: usize) -> usize {
        v.div_ceil(to) * to
    }

    /// Low-entropy filler that looks vaguely like code.
    fn code_bytes(len: usize) -> Vec<u8> {
        [0x55u8, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3, 0x90]
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    /// Deterministic high-entropy bytes (xorshift64*).
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect()
    }

    /// A fake `WIN_CERTIFICATE` blob (never parsed by `analyze_pe`).
    fn fake_cert(len: usize) -> Vec<u8> {
        let mut c = noise(len, 77);
        c[..4].copy_from_slice(&(len as u32).to_le_bytes());
        c[4..8].copy_from_slice(&[0x00, 0x02, 0x02, 0x00]);
        c
    }

    fn analyze(data: &[u8]) -> PeReport {
        analyze_pe(data, &ScanLimits::default())
    }

    fn ids(report: &PeReport) -> Vec<&str> {
        report.signals.iter().map(|s| s.id.as_str()).collect()
    }

    fn suspicious_ids(report: &PeReport) -> Vec<&str> {
        report
            .signals
            .iter()
            .filter(|s| s.direction != Direction::Info)
            .map(|s| s.id.as_str())
            .collect()
    }

    fn signal<'a>(report: &'a PeReport, id: &str) -> &'a Signal {
        report
            .signals
            .iter()
            .find(|s| s.id == id)
            .unwrap_or_else(|| panic!("no {id} in {:?}", ids(report)))
    }

    #[test]
    fn entropy_values() {
        assert!(entropy(&[]).bits().abs() < f64::EPSILON);
        assert!(entropy(&[7u8; 4096]).bits().abs() < f64::EPSILON);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((entropy(&all).bits() - 8.0).abs() < 1e-9);
        assert!(entropy(&noise(64 * 1024, 1)).bits() > 7.9);
        assert!(entropy(&code_bytes(4096)).bits() < 3.5);
        // The thresholds are in the same unit (D-137).
        assert_eq!(Entropy::new(7.2), Some(CODE_ENTROPY_THRESHOLD));
        assert_eq!(Entropy::new(7.6), Some(OVERLAY_ENTROPY_THRESHOLD));
    }

    #[test]
    fn minimal_pe32_and_pe32_plus_are_complete_and_quiet() {
        for is_64 in [false, true] {
            let report = analyze(&TestPe::new(is_64).build());
            assert!(report.status.is_complete(), "{:?}", report.status);
            assert_eq!(
                report.facts,
                Some(PeFacts {
                    is_64,
                    is_dll: false,
                    is_driver: false,
                    is_dotnet: false,
                    has_cert_table: false,
                    overlay: None,
                    sections: 3,
                    imports: 4,
                    entry_section: Some(".text".into()),
                })
            );
            assert!(report.signals.is_empty(), "{:?}", ids(&report));
        }
    }

    #[test]
    fn dll_driver_and_resource_only_facts() {
        for is_64 in [false, true] {
            // Resource-only DLL: no entry point, no imports, one data section. Must be quiet.
            let mut pe = TestPe::new(is_64);
            pe.dll = true;
            pe.entry = Some(0);
            pe.imports = 0;
            pe.sections = vec![(".rsrc".into(), noise(0x4000, 3), RDATA)];
            let report = analyze(&pe.build());
            assert!(report.status.is_complete(), "{:?}", report.status);
            let facts = report.facts.clone().unwrap();
            assert!(facts.is_dll && !facts.is_driver);
            assert_eq!((facts.sections, facts.imports), (1, 0));
            assert_eq!(facts.entry_section, None);
            assert!(report.signals.is_empty(), "{:?}", ids(&report));

            // Driver with the usual discardable RWX INIT section: no W+X signal.
            let mut pe = TestPe::new(is_64);
            pe.subsystem = SUBSYSTEM_NATIVE;
            pe.sections
                .push(("INIT".into(), code_bytes(0x200), 0xE200_0020));
            let report = analyze(&pe.build());
            assert!(report.facts.clone().unwrap().is_driver);
            assert!(report.signals.is_empty(), "{:?}", ids(&report));
        }
    }

    #[test]
    fn few_imports_alone_is_not_a_signal() {
        let mut pe = TestPe::new(true);
        pe.imports = 1;
        let report = analyze(&pe.build());
        assert_eq!(report.facts.clone().unwrap().imports, 1);
        assert!(report.signals.is_empty(), "{:?}", ids(&report));
    }

    #[test]
    fn wx_section() {
        for is_64 in [false, true] {
            let mut pe = TestPe::new(is_64);
            pe.sections
                .push((".wx".into(), code_bytes(0x200), 0xE000_0020));
            let report = analyze(&pe.build());
            assert!(report.status.is_complete());
            assert_eq!(suspicious_ids(&report), [WX_SECTION_ID]);
            let s = signal(&report, WX_SECTION_ID);
            assert_eq!(
                (s.direction, s.score, s.source),
                (Direction::Suspicious, 20, SignalSource::Pe)
            );
        }
        // The INIT exemption is for drivers only.
        let mut pe = TestPe::new(true);
        pe.sections
            .push(("INIT".into(), code_bytes(0x200), 0xE200_0020));
        assert_eq!(suspicious_ids(&analyze(&pe.build())), [WX_SECTION_ID]);
    }

    /// D-60: section heuristics point at the section's raw data, overlay heuristics at the
    /// overlay; never at bytes outside the image.
    #[test]
    fn heuristics_carry_section_and_overlay_ranges() {
        let mut pe = TestPe::new(false);
        let wx_bytes = noise(0x400, 9);
        pe.sections
            .push((".wx".into(), wx_bytes.clone(), 0xE000_0020));
        pe.overlay = noise(OVERLAY_ENTROPY_MIN_LEN, 4);
        let layout = pe.layout();
        let report = analyze(&layout.bytes);
        let at = |e: &Evidence| {
            let start = e.offset as usize;
            &layout.bytes[start..start + e.length as usize]
        };
        let wx = &signal(&report, WX_SECTION_ID).evidence;
        assert_eq!(wx.len(), 1);
        assert_eq!(wx[0].label.as_deref(), Some("section .wx"));
        assert_eq!(at(&wx[0]), &wx_bytes[..]);
        let entropy = &signal(&report, HIGH_ENTROPY_CODE_ID).evidence;
        assert_eq!(entropy, wx, "the high-entropy section is the same section");
        let overlay = layout.sections_end..layout.bytes.len();
        for id in [OVERLAY_ID, OVERLAY_HIGH_ENTROPY_ID] {
            assert_eq!(
                signal(&report, id).evidence,
                vec![range_evidence(&overlay, "overlay")],
                "{id}"
            );
        }
    }

    /// L-5: a section label carries the attacker-chosen header name only as printable ASCII
    /// (bidi and control characters escaped), within the label bound.
    #[test]
    fn section_labels_are_printable_ascii() {
        let mut pe = TestPe::new(false);
        // 8 header bytes: '.', U+202E (3 bytes), 'w', 'x', BEL, ESC.
        pe.sections.push((
            ".\u{202E}wx\u{7}\u{1b}".into(),
            noise(0x400, 9),
            0xE000_0020,
        ));
        let report = analyze(&pe.build());
        let label = signal(&report, WX_SECTION_ID).evidence[0]
            .label
            .clone()
            .unwrap();
        assert!(label.starts_with("section .\\u{202e}wx"), "{label}");
        assert!(label.bytes().all(|b| (b' '..=b'~').contains(&b)), "{label}");
        assert!(label.len() <= av_core::MAX_EVIDENCE_LABEL);
    }

    #[test]
    fn packer_section_and_few_imports() {
        let mut pe = TestPe::new(false);
        pe.sections = vec![
            ("UPX0".into(), code_bytes(0x400), CODE),
            ("UPX1".into(), code_bytes(0x400), CODE),
        ];
        let report = analyze(&pe.build());
        assert_eq!(suspicious_ids(&report), [PACKER_SECTION_ID]);
        let s = signal(&report, PACKER_SECTION_ID);
        assert_eq!(
            (s.score, s.attack.as_slice()),
            (25, &["T1027.002".to_owned()][..])
        );
        assert_eq!(
            report.facts.clone().unwrap().entry_section.as_deref(),
            Some("UPX0")
        );

        pe.imports = 2;
        let report = analyze(&pe.build());
        assert_eq!(suspicious_ids(&report), [PACKER_SECTION_ID, FEW_IMPORTS_ID]);
        assert_eq!(signal(&report, FEW_IMPORTS_ID).score, 10);

        for name in [
            ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".petite", ".nsp0", ".vmp0", ".vmp1",
        ] {
            let mut pe = TestPe::new(true);
            pe.sections.push((name.into(), vec![0u8; 0x200], RDATA));
            assert_eq!(
                suspicious_ids(&analyze(&pe.build())),
                [PACKER_SECTION_ID],
                "{name}"
            );
        }
    }

    #[test]
    fn high_entropy_code() {
        let mut pe = TestPe::new(true);
        pe.sections = vec![(".text".into(), noise(0x4000, 9), CODE)];
        let report = analyze(&pe.build());
        assert_eq!(suspicious_ids(&report), [HIGH_ENTROPY_CODE_ID]);
        assert_eq!(signal(&report, HIGH_ENTROPY_CODE_ID).score, 15);

        pe.imports = 0;
        let report = analyze(&pe.build());
        assert_eq!(
            suspicious_ids(&report),
            [HIGH_ENTROPY_CODE_ID, FEW_IMPORTS_ID]
        );

        // High entropy in data/resources is not a signal.
        let mut pe = TestPe::new(true);
        pe.sections.push((".rsrc".into(), noise(0x4000, 9), RDATA));
        assert!(analyze(&pe.build()).signals.is_empty());
    }

    #[test]
    fn entry_point_outside_sections_or_in_data() {
        for is_64 in [false, true] {
            // Far beyond the image.
            let mut pe = TestPe::new(is_64);
            pe.entry = Some(0x00f0_0000);
            let report = analyze(&pe.build());
            assert_eq!(suspicious_ids(&report), [ENTRY_OUTSIDE_ID]);
            assert_eq!(signal(&report, ENTRY_OUTSIDE_ID).score, 20);
            assert_eq!(report.facts.clone().unwrap().entry_section, None);

            // Inside the headers.
            pe.entry = Some(0x100);
            assert_eq!(suspicious_ids(&analyze(&pe.build())), [ENTRY_OUTSIDE_ID]);

            // Inside the writable .data section.
            pe.entry = Some(SECTION_ALIGN * 2 + 0x10);
            let report = analyze(&pe.build());
            assert_eq!(suspicious_ids(&report), [ENTRY_OUTSIDE_ID]);
            assert_eq!(
                report.facts.clone().unwrap().entry_section.as_deref(),
                Some(".data")
            );

            // Last byte of .text is fine.
            pe.entry = Some(SECTION_ALIGN + 0x5ff);
            assert!(analyze(&pe.build()).signals.is_empty());
        }
    }

    #[test]
    fn overlay_without_certificate_table() {
        let mut pe = TestPe::new(true);
        pe.overlay = b"small appended config".to_vec();
        let layout = pe.layout();
        let report = analyze(&layout.bytes);
        assert!(report.status.is_complete());
        let facts = report.facts.clone().unwrap();
        assert!(!facts.has_cert_table);
        assert_eq!(facts.overlay, Some(layout.sections_end..layout.bytes.len()));
        assert_eq!(ids(&report), [OVERLAY_ID]);
        assert_eq!(signal(&report, OVERLAY_ID).direction, Direction::Info);

        // Large and compressed/encrypted.
        pe.overlay = noise(OVERLAY_ENTROPY_MIN_LEN, 5);
        let report = analyze(&pe.build());
        assert_eq!(ids(&report), [OVERLAY_ID, OVERLAY_HIGH_ENTROPY_ID]);
        assert_eq!(signal(&report, OVERLAY_HIGH_ENTROPY_ID).score, 10);

        // One byte below the size threshold, or large but low entropy: info only.
        pe.overlay = noise(OVERLAY_ENTROPY_MIN_LEN - 1, 5);
        assert_eq!(ids(&analyze(&pe.build())), [OVERLAY_ID]);
        pe.overlay = code_bytes(OVERLAY_ENTROPY_MIN_LEN * 2);
        assert_eq!(ids(&analyze(&pe.build())), [OVERLAY_ID]);
    }

    #[test]
    fn certificate_table_is_not_overlay() {
        for is_64 in [false, true] {
            // Signed file, nothing else appended: a big high-entropy certificate table must not
            // look like an overlay.
            let mut pe = TestPe::new(is_64);
            pe.cert = Some(fake_cert(OVERLAY_ENTROPY_MIN_LEN * 2));
            let report = analyze(&pe.build());
            assert!(report.status.is_complete(), "{:?}", report.status);
            let facts = report.facts.clone().unwrap();
            assert!(facts.has_cert_table);
            assert_eq!(facts.overlay, None);
            assert!(report.signals.is_empty(), "{:?}", ids(&report));

            // Payload between the sections and the certificate table (signed installer).
            pe.overlay = noise(OVERLAY_ENTROPY_MIN_LEN, 6);
            let layout = pe.layout();
            let cert = layout.cert.clone().unwrap();
            let report = analyze(&layout.bytes);
            assert_eq!(
                report.facts.clone().unwrap().overlay,
                Some(layout.sections_end..cert.start)
            );
            assert_eq!(ids(&report), [OVERLAY_ID, OVERLAY_HIGH_ENTROPY_ID]);

            // Data appended after the certificate table.
            pe.overlay = Vec::new();
            pe.trailer = b"appended after the signature".to_vec();
            let layout = pe.layout();
            let cert = layout.cert.clone().unwrap();
            let report = analyze(&layout.bytes);
            assert_eq!(
                report.facts.clone().unwrap().overlay,
                Some(cert.end..layout.bytes.len())
            );
            assert_eq!(ids(&report), [OVERLAY_ID]);
        }
    }

    #[test]
    fn layout_keeps_both_sides_of_the_certificate_table() {
        let limits = ScanLimits::default();
        let mut pe = TestPe::new(true);
        // No overlay, no certificate: no region.
        let (report, layout) = analyze_pe_layout(&pe.build(), &limits);
        let layout = layout.unwrap();
        assert_eq!(report.facts.unwrap().overlay, None);
        assert_eq!(layout.cert_table, None);
        assert!(layout.regions.is_empty());

        // Payload before and data after the certificate table: two regions, cert cut out.
        pe.overlay = b"payload before the signature".to_vec();
        pe.cert = Some(fake_cert(0x100));
        pe.trailer = b"appended".to_vec();
        let built = pe.layout();
        let cert = built.cert.clone().unwrap();
        let (report, layout) = analyze_pe_layout(&built.bytes, &limits);
        let layout = layout.unwrap();
        assert_eq!(layout.image_end, built.sections_end);
        assert_eq!(layout.cert_table, Some(cert.clone()));
        assert_eq!(
            layout.regions,
            vec![built.sections_end..cert.start, cert.end..built.bytes.len()]
        );
        // `analyze_pe` reports the larger side only, and is unchanged.
        assert_eq!(
            report.facts.unwrap().overlay,
            Some(built.sections_end..cert.start)
        );
        assert_eq!(
            analyze_pe(&built.bytes, &limits).signals,
            analyze_pe_layout(&built.bytes, &limits).0.signals
        );

        // Certificate table out of bounds: the whole tail is one region.
        let mut bytes = built.bytes.clone();
        bytes.truncate(cert.start + 0x10);
        let layout = analyze_pe_layout(&bytes, &limits).1.unwrap();
        assert_eq!(layout.cert_table, None);
        assert_eq!(layout.regions, vec![built.sections_end..bytes.len()]);

        // Unparsable input: no layout.
        assert_eq!(analyze_pe_layout(b"MZ", &limits).1, None);
    }

    #[test]
    fn image_extent_ends_at_the_image_or_its_certificate() {
        let mut pe = TestPe::new(false);
        pe.overlay = b"overlay data".to_vec();
        let built = pe.layout();
        assert_eq!(image_extent(&built.bytes), Some(built.sections_end));
        pe.overlay = Vec::new();
        pe.cert = Some(fake_cert(0x80));
        pe.trailer = b"after".to_vec();
        let built = pe.layout();
        assert_eq!(image_extent(&built.bytes), built.cert.map(|c| c.end));
        // Truncated inside the sections: clamped, never beyond the input.
        let cut = &built.bytes[..built.sections_end - 0x10];
        assert!(image_extent(cut).is_some_and(|e| e <= cut.len()));
        assert_eq!(image_extent(b"MZ not a pe"), None);
        assert_eq!(image_extent(b""), None);
    }

    #[test]
    fn installer_markers() {
        let seven = b"7z\xbc\xaf\x27\x1c\x00\x04rest".to_vec();
        assert_eq!(recognise_installer(&seven), Some(Installer::SevenZipSfx));
        let mut config = b";!@Install@!UTF-8!\nTitle=\"x\"\n;!@InstallEnd@!\n".to_vec();
        config.extend_from_slice(&seven);
        assert_eq!(recognise_installer(&config), Some(Installer::SevenZipSfx));
        // Configuration block without an archive after its end marker.
        let lone = b";!@Install@!UTF-8!\n;!@InstallEnd@!\nno archive".to_vec();
        assert_eq!(recognise_installer(&lone), None);
        // Archive signature before the end marker does not count.
        let mut early = b";!@Install@!UTF-8!\n".to_vec();
        early.extend_from_slice(&seven);
        early.extend_from_slice(b";!@InstallEnd@!\n");
        assert_eq!(recognise_installer(&early), None);
        // Archive beyond the 64 KiB configuration window.
        let mut far = b";!@Install@!UTF-8!\n;!@InstallEnd@!\n".to_vec();
        far.resize(SFX_CONFIG_MAX, b' ');
        far.extend_from_slice(&seven);
        assert_eq!(recognise_installer(&far), None);

        assert_eq!(
            recognise_installer(b"Rar!\x1a\x07\x01\x00..."),
            Some(Installer::WinRarSfx)
        );
        assert_eq!(
            recognise_installer(b"Rar!\x1a\x07\x00..."),
            Some(Installer::WinRarSfx)
        );
        assert_eq!(
            recognise_installer(b"Inno Setup Setup Data (6.2.2)\0..."),
            Some(Installer::InnoSetup)
        );
        assert_eq!(recognise_installer(b"xInno Setup Setup Data (6.2.2)"), None);

        for at in [0usize, 512, 64 * 1024 - 512] {
            let mut nsis = vec![0u8; at + 4];
            nsis.extend_from_slice(NSIS_FIRST_HEADER);
            assert_eq!(recognise_installer(&nsis), Some(Installer::Nsis), "{at}");
        }
        for at in [1usize, 511, 64 * 1024] {
            let mut nsis = vec![0u8; at + 4];
            nsis.extend_from_slice(NSIS_FIRST_HEADER);
            assert_eq!(recognise_installer(&nsis), None, "{at}");
        }
        assert_eq!(recognise_installer(b""), None);
        assert_eq!(recognise_installer(&noise(4096, 3)), None);
    }

    #[test]
    fn helper_signals_stay_below_suspicious() {
        let bloat = bloat_signal(0, 300 << 20);
        assert_eq!((bloat.id.as_str(), bloat.score), (BLOAT_ID, 10));
        assert_eq!(bloat.direction, Direction::Suspicious);
        let installer = installer_signal(Installer::Nsis);
        assert_eq!(installer.direction, Direction::Info);
        assert_eq!(installer.score, 0);
        // Even together with every other PE heuristic the PE source cap holds.
        let all = vec![
            bloat,
            installer,
            Signal::suspicious(SignalSource::Pe, 60, 20, WX_SECTION_ID, "x"),
            Signal::suspicious(SignalSource::Pe, 80, 25, PACKER_SECTION_ID, "x"),
        ];
        assert_eq!(decide(&all, &Policy::default()).verdict, Verdict::Clean);
    }

    #[test]
    fn mapped_raw_len_rules() {
        // Raw size rounded to the file alignment: fully mapped.
        assert_eq!(mapped_raw_len(0x400, 0x323, 0x1000, 0x200, 0x3000), 0x400);
        // Raw size beyond the aligned virtual size: capped.
        assert_eq!(mapped_raw_len(0x10000, 0x200, 0x1000, 0x200, 0x3000), 0x200);
        // Virtual size 0: the loader maps the raw size (bounded by SizeOfImage).
        assert_eq!(mapped_raw_len(0x800, 0, 0x1000, 0x200, 0x3000), 0x800);
        assert_eq!(mapped_raw_len(0x8000, 0, 0x1000, 0x200, 0x3000), 0x2000);
        // Invalid file alignment counts as 512.
        assert_eq!(mapped_raw_len(0x10000, 0x201, 0x1000, 3, 0), 0x400);
        // Section beyond SizeOfImage: nothing mapped.
        assert_eq!(mapped_raw_len(0x200, 0x200, 0x5000, 0x200, 0x3000), 0);
    }

    #[test]
    #[allow(clippy::single_range_in_vec_init)]
    fn range_set_helpers() {
        assert_eq!(
            normalize(vec![5..9, 0..2, 1..3, 9..9, 8..12]),
            vec![0..3, 5..12]
        );
        assert_eq!(subtract(&[0..10], &[2..4, 6..20]), vec![0..2, 4..6]);
        assert_eq!(subtract(&[0..10], &[]), vec![0..10]);
        assert_eq!(intersect(&[0..10, 20..30], &[5..25]), vec![5..10, 20..25]);
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der_len(&[0x30, 0x03, 1, 2, 3, 9]), Some(5));
        assert_eq!(der_len(&[0x30, 0x81, 0x02, 1, 2]), Some(5));
        assert_eq!(der_len(&[0x30, 0x82, 0x00, 0x01, 7]), Some(5));
        assert_eq!(der_len(&[0x30, 0x80, 0, 0]), None, "indefinite length");
        assert_eq!(der_len(&[0x30, 0x05, 1]), None, "longer than the body");
        assert_eq!(der_len(&[0x31, 0x00]), None, "not a SEQUENCE");
        assert_eq!(der_len(&[0x30, 0x85, 0, 0, 0, 0, 1]), None);
        assert_eq!(der_len(&[]), None);
    }

    #[test]
    fn certificate_entry_chain() {
        let table = |parts: &[Vec<u8>]| parts.concat();
        let one = av_testkit::win_certificate(&av_testkit::der_blob(37));
        let two = av_testkit::win_certificate(&av_testkit::der_blob(64));
        let data = table(&[one.clone(), two.clone()]);
        let (verified, leftover) = cert_entries(&data, 0..data.len()).unwrap();
        assert_eq!(verified, vec![0..45, one.len()..one.len() + 72]);
        assert!(leftover.is_empty());

        // Data after the DER blob inside the entry.
        let mut body = av_testkit::der_blob(16);
        body.extend_from_slice(b"hidden");
        let data = av_testkit::win_certificate(&body);
        let (_, leftover) = cert_entries(&data, 0..data.len()).unwrap();
        assert_eq!(leftover, vec![24..data.len()]);

        // Malformed: length beyond the table, wrong type, not DER, stray bytes.
        let mut bad_len = one.clone();
        bad_len[..4].copy_from_slice(&0x1000u32.to_le_bytes());
        let mut bad_type = one.clone();
        bad_type[6] = 1;
        let mut not_der = one.clone();
        not_der[8] = 0x31;
        let stray = table(&[one.clone(), b"\x01\0\0".to_vec()]);
        for data in [bad_len, bad_type, not_der, stray, vec![0x5A; 64]] {
            assert!(cert_entries(&data, 0..data.len()).is_err(), "{data:02x?}");
        }
        // Zero bytes after the last entry are padding.
        let padded = table(&[one, vec![0; 7]]);
        assert!(cert_entries(&padded, 0..padded.len()).is_ok());
    }

    #[test]
    fn layout_slack_and_mapped_end() {
        let limits = ScanLimits::default();
        // Normal image: no slack, mapped end = end of the raw data.
        let plain = av_testkit::pe(b"tail");
        let layout = analyze_pe_layout(&plain, &limits).1.unwrap();
        assert!(layout.slack.is_empty());
        assert_eq!(mapped_image_end(&plain), Some(0x400));

        // SizeOfRawData raised over the overlay: the overlay becomes slack.
        let mut inflated = av_testkit::pe(&[0xAB; 0x1000]);
        av_testkit::pe_set_raw_size(&mut inflated, 0x1200);
        let layout = analyze_pe_layout(&inflated, &limits).1.unwrap();
        assert_eq!(layout.image_end, 0x1400);
        assert!(layout.regions.is_empty());
        assert_eq!(layout.slack, vec![0x400..0x1400]);
        assert_eq!(layout.slack_len(), 0x1000);
        assert_eq!(
            layout.carve_regions(),
            vec![(CarveKind::Slack, 0x400..0x1400)]
        );
        assert_eq!(mapped_image_end(&inflated), Some(0x400));
        // Headers only (no section data needed); truncated headers give None.
        assert_eq!(mapped_image_end(&inflated[..0x200]), Some(0x400));
        assert_eq!(mapped_image_end(&inflated[..0x100]), None);
        assert_eq!(mapped_image_end(b"MZ"), None);

        // A malformed certificate table over the overlay is unverified certificate data.
        let mut data = av_testkit::pe(&[0x11; 64]);
        let len = data.len();
        av_testkit::pe_set_cert_dir(&mut data, 0x400..len);
        let layout = analyze_pe_layout(&data, &limits).1.unwrap();
        assert!(layout.cert_malformed.is_some());
        assert_eq!(layout.cert_unverified, vec![0x400..len]);
        assert!(layout.regions.is_empty());
    }

    #[test]
    fn certificate_table_out_of_bounds_is_partial() {
        let mut pe = TestPe::new(true);
        pe.cert = Some(fake_cert(0x400));
        let mut bytes = pe.build();
        bytes.truncate(bytes.len() - 0x100);
        let report = analyze(&bytes);
        assert!(
            matches!(report.status, ScanStatus::Partial { .. }),
            "{:?}",
            report.status
        );
        let facts = report.facts.clone().unwrap();
        assert!(facts.has_cert_table);
        assert!(facts.overlay.is_some());
    }

    #[test]
    fn dotnet_and_tls_are_info_only() {
        for is_64 in [false, true] {
            let mut pe = TestPe::new(is_64);
            pe.clr = true;
            let report = analyze(&pe.build());
            assert!(report.facts.clone().unwrap().is_dotnet);
            assert!(
                report.facts.is_some() && !matches!(report.status, ScanStatus::Unscanned { .. })
            );
            assert_eq!(ids(&report), [DOTNET_ID]);
            assert_eq!(signal(&report, DOTNET_ID).score, 0);

            let mut pe = TestPe::new(is_64);
            pe.tls_callback = true;
            let report = analyze(&pe.build());
            assert!(report.status.is_complete(), "{:?}", report.status);
            assert_eq!(ids(&report), [TLS_CALLBACKS_ID]);
            assert_eq!(signal(&report, TLS_CALLBACKS_ID).direction, Direction::Info);
        }
    }

    #[test]
    fn all_heuristics_together_stay_below_suspicious() {
        let mut pe = TestPe::new(false);
        pe.sections = vec![
            ("UPX0".into(), noise(0x4000, 2), 0xE000_0020),
            (".data".into(), vec![0u8; 0x200], DATA),
        ];
        pe.imports = 1;
        pe.entry = Some(SECTION_ALIGN * 5); // start of .data
        pe.overlay = noise(OVERLAY_ENTROPY_MIN_LEN, 4);
        let report = analyze(&pe.build());
        assert_eq!(
            suspicious_ids(&report),
            [
                WX_SECTION_ID,
                ENTRY_OUTSIDE_ID,
                PACKER_SECTION_ID,
                HIGH_ENTROPY_CODE_ID,
                FEW_IMPORTS_ID,
                OVERLAY_HIGH_ENTROPY_ID
            ]
        );
        let decision = decide(&report.signals, &Policy::default());
        assert_eq!(decision.verdict, Verdict::Clean);
        assert_eq!(decision.score, 35);
    }

    #[test]
    fn non_pe_input_is_unscanned_without_signals() {
        for data in [
            &b""[..],
            b"MZ",
            b"hello world, this is not a PE file at all",
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            &[0u8; 4096],
        ] {
            let report = analyze(data);
            assert!(matches!(report.status, ScanStatus::Unscanned { .. }));
            assert!(report.facts.is_none());
            assert!(report.signals.is_empty());
        }
    }

    #[test]
    fn claimed_but_unparsable_pe_is_malformed() {
        // Valid signature, then garbage where the COFF/optional headers should be.
        let mut bytes = TestPe::new(true).build();
        bytes.truncate(LFANEW + 4 + 10);
        let report = analyze(&bytes);
        assert!(matches!(report.status, ScanStatus::Unscanned { .. }));
        assert!(report.facts.is_none());
        assert_eq!(ids(&report), [MALFORMED_ID]);
        let s = signal(&report, MALFORMED_ID);
        assert_eq!((s.direction, s.score), (Direction::Suspicious, 15));

        // Unsupported optional-header magic.
        let mut bytes = TestPe::new(false).build();
        put16(&mut bytes, LFANEW + 24, 0x0999);
        let report = analyze(&bytes);
        assert!(report.facts.is_none());
        assert_eq!(ids(&report), [MALFORMED_ID]);
    }

    #[test]
    fn size_limit_makes_the_scan_partial() {
        let mut pe = TestPe::new(true);
        pe.overlay = vec![0x41; 0x1000];
        let layout = pe.layout();
        let limits = ScanLimits {
            max_file_size: (layout.sections_end + 0x10) as u64,
            ..ScanLimits::default()
        };
        let report = analyze_pe(&layout.bytes, &limits);
        assert!(matches!(report.status, ScanStatus::Partial { .. }));
        let overlay = report.facts.unwrap().overlay.unwrap();
        assert_eq!(overlay, layout.sections_end..layout.sections_end + 0x10);

        let limits = ScanLimits {
            max_file_size: 0,
            ..ScanLimits::default()
        };
        let report = analyze_pe(&layout.bytes, &limits);
        assert!(report.facts.is_none() && !report.status.is_complete());
    }

    /// Invariants that must hold for any input.
    fn check_invariants(data: &[u8], report: &PeReport) {
        match &report.facts {
            Some(facts) => {
                assert!(!matches!(report.status, ScanStatus::Unscanned { .. }));
                if let Some(o) = &facts.overlay {
                    assert!(o.start < o.end && o.end <= data.len());
                }
            }
            None => assert!(matches!(report.status, ScanStatus::Unscanned { .. })),
        }
        for s in &report.signals {
            assert!(s.id.starts_with("PE-"));
            assert_eq!(s.source, SignalSource::Pe);
        }
        let verdict = decide(&report.signals, &Policy::default()).verdict;
        assert_eq!(
            verdict,
            Verdict::Clean,
            "PE heuristics alone must never convict"
        );
    }

    fn rich_samples() -> Vec<Vec<u8>> {
        [false, true]
            .into_iter()
            .map(|is_64| {
                let mut pe = TestPe::new(is_64);
                pe.tls_callback = true;
                pe.clr = true;
                pe.overlay = b"overlay".to_vec();
                pe.cert = Some(fake_cert(0x80));
                pe.build()
            })
            .collect()
    }

    #[test]
    fn truncation_at_every_offset_never_panics() {
        for sample in rich_samples() {
            let full = analyze(&sample);
            assert!(full.facts.is_some());
            for len in 0..sample.len() {
                let cut = &sample[..len];
                let report = analyze(cut);
                check_invariants(cut, &report);
                // Section data is missing: a truncated image is never a complete scan.
                assert!(!report.status.is_complete(), "complete at length {len}");
            }
        }
    }

    #[test]
    fn deterministic_bit_flips_never_panic() {
        for sample in rich_samples() {
            // Every bit of the headers, then a pseudo-random spread over the rest.
            let header_bits = 0x400 * 8;
            for bit in 0..header_bits {
                let mut mutated = sample.clone();
                mutated[bit / 8] ^= 1 << (bit % 8);
                check_invariants(&mutated, &analyze(&mutated));
            }
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            for _ in 0..2000 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let mut mutated = sample.clone();
                let pos = (x as usize) % mutated.len();
                mutated[pos] ^= 1 << ((x >> 40) % 8);
                // A second, nearby flip to reach multi-field corruptions.
                let pos2 = (pos + ((x >> 48) as usize % 64)) % mutated.len();
                mutated[pos2] ^= 1 << ((x >> 56) % 8);
                check_invariants(&mutated, &analyze(&mutated));
            }
        }
    }

    /// Writes small valid images to the directory named by `AV_PE_SEED_DIR` (seed corpus for the
    /// `pe_analyze` fuzz target). Not run by default.
    #[test]
    #[ignore = "needs AV_PE_SEED_DIR"]
    fn write_fuzz_seeds() {
        let Ok(dir) = std::env::var("AV_PE_SEED_DIR") else {
            return;
        };
        let mut samples = rich_samples();
        samples.push(TestPe::new(false).build());
        samples.push(TestPe::new(true).build());
        for (i, sample) in samples.iter().enumerate() {
            std::fs::write(format!("{dir}/seed-{i}.bin"), sample).unwrap();
        }
    }

    /// Calibration helper, not run by default: analyzes every file under the directories listed
    /// in `AV_PE_CORPUS` (`;`-separated) and fails if a file's PE signals alone reach
    /// `Suspicious`, printing a per-signal histogram. Point it at `C:\Windows\System32`.
    #[test]
    #[ignore = "needs AV_PE_CORPUS"]
    fn corpus_calibration() {
        let Ok(dirs) = std::env::var("AV_PE_CORPUS") else {
            return;
        };
        let mut histogram = std::collections::BTreeMap::<String, usize>::new();
        let mut files = 0usize;
        let mut stack: Vec<std::path::PathBuf> = dirs.split(';').map(Into::into).collect();
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&path) {
                    stack.extend(entries.flatten().map(|e| e.path()));
                }
                continue;
            }
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            if !claims_pe(&data) {
                continue;
            }
            files += 1;
            let report = analyze(&data);
            check_invariants(&data, &report);
            let status = match &report.status {
                ScanStatus::Complete => "status:complete",
                ScanStatus::Partial { .. } => "status:partial",
                ScanStatus::Unscanned { .. } => "status:unscanned",
            };
            *histogram.entry(status.to_owned()).or_default() += 1;
            if !report.status.is_complete() {
                println!("{}: {:?}", path.display(), report.status);
            }
            for s in &report.signals {
                *histogram.entry(s.id.clone()).or_default() += 1;
                if s.direction != Direction::Info {
                    println!("{}: {} ({})", path.display(), s.id, s.reason);
                }
            }
        }
        println!("{files} PE files\n{histogram:#?}");
    }
}
