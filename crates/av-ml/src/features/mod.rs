// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The single EMBER2024 feature version 3 ("thrember") extractor shared by training and
//! scanning (H-17, D-120..D-123).
//!
//! * [`extract`]: file bytes -> [`RawFeatures`] (the JSON shape of an EMBER2024 line). PE parsing
//!   follows pefile's semantics through the bounded reader in `pe`; the Authenticode group
//!   follows signify 0.7.1.
//! * [`vectorize`]: [`RawFeatures`] -> the [`DIM`] = 2,568 `f32` vector, bit-exact with thrember's
//!   `process_raw_features` (verified against thrember on EMBER2024 lines and on generated PEs).
//!
//! Deviations from thrember's extraction are listed, feature by feature and measured, in
//! `docs/PHASE7_FEATURES.md`. Untrusted input: every step is bounded (file-size cap and deadline
//! from [`av_core::Budget`], pefile's own entry limits) and fuzzed (`fuzz/fuzz_targets/ml_features.rs`).

mod arm_log;
mod authenticode;
mod basic;
mod hashing;
mod numeric;
mod pe;
mod pefile_tables;
mod raw;
mod thrember_tables;
mod vectorize;

use av_core::{Budget, LimitHit};
use sha2::{Digest, Sha256};

pub use hashing::murmurhash3_x86_32;
pub use raw::{
    Authenticode, Coff, DataDirectories, DataDirectory, Dos, General, Header, Imports, Optional,
    Overlay, RawFeatures, Section, SectionInfo, Strings,
};
pub use vectorize::{DIM, GROUP_DIMS, vectorize};

/// The EMBER feature version this module implements.
pub const FEATURE_VERSION: u32 = 3;

/// Why features could not be extracted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureError {
    /// Empty input (thrember itself fails on it).
    Empty,
    /// A scan limit was hit (file size or deadline).
    Limit(LimitHit),
    /// An internal invariant failed (e.g. a built-in regex did not compile).
    Internal(&'static str),
    /// A model could not evaluate the vector; the text names the model and the evaluator's
    /// error (D-258).
    Model(String),
}

impl From<LimitHit> for FeatureError {
    fn from(l: LimitHit) -> Self {
        Self::Limit(l)
    }
}

impl std::fmt::Display for FeatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty input"),
            Self::Limit(l) => write!(f, "feature extraction stopped: {l}"),
            Self::Internal(what) => write!(f, "internal error: {what}"),
            Self::Model(what) => write!(f, "model evaluation failed: {what}"),
        }
    }
}

impl std::error::Error for FeatureError {}

/// Extracts the raw EMBER2024 v3 features of `data`.
///
/// # Errors
/// [`FeatureError::Empty`] for empty input, [`FeatureError::Limit`] when `data` exceeds the
/// budget's file-size limit or the deadline passes.
pub fn extract(data: &[u8], budget: &Budget) -> Result<RawFeatures, FeatureError> {
    if data.is_empty() {
        return Err(FeatureError::Empty);
    }
    if data.len() as u64 > budget.limits().max_file_size {
        return Err(FeatureError::Limit(LimitHit::FileSize));
    }
    budget.check_deadline()?;
    let pe = pe::Pe::parse(data, budget)?.ok();
    budget.check_deadline()?;
    let mut raw = RawFeatures {
        sha256: Some(hex(&Sha256::digest(data))),
        general: basic::general(data, pe.is_some()),
        histogram: basic::histogram(data),
        byteentropy: basic::byteentropy(data, budget)?,
        strings: basic::strings(data, budget)?,
        header: None,
        section: None,
        imports: Imports::default(),
        exports: Vec::new(),
        datadirectories: None,
        richheader: Vec::new(),
        authenticode: None,
        pefilewarnings: Vec::new(),
    };
    if let Some(pe) = &pe {
        raw.header = Some(header(pe));
        raw.section = Some(sections(pe));
        raw.imports = imports(pe);
        raw.exports = exports(pe);
        raw.datadirectories = Some(DataDirectories {
            has_relocs: u8::from(pe.has_relocs),
            has_dynamic_relocs: 0,
            entries: pe
                .data_dirs
                .iter()
                .zip(pefile_tables::DIRECTORY_NAMES)
                .map(|((va, size), name)| DataDirectory {
                    name: name.to_owned(),
                    size: u64::from(*size),
                    virtual_address: u64::from(*va),
                })
                .collect(),
        });
        raw.richheader = pe
            .rich_values
            .as_ref()
            .map(|v| v.iter().map(|x| u64::from(*x)).collect())
            .unwrap_or_default();
        raw.authenticode = Some(authenticode::features(data, pe.file.timestamp));
        raw.pefilewarnings = pe.warnings();
    }
    Ok(raw)
}

/// [`extract`] followed by [`vectorize`].
///
/// # Errors
/// As [`extract`].
pub fn feature_vector(data: &[u8], budget: &Budget) -> Result<Vec<f32>, FeatureError> {
    extract(data, budget).map(|raw| vectorize(&raw))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Python `bytes.decode(errors="ignore")`: invalid UTF-8 sequences are dropped.
fn decode_ignore(b: &[u8]) -> String {
    b.utf8_chunks().map(|c| c.valid()).collect()
}

fn header(pe: &pe::Pe<'_>) -> Header {
    let (fh, o) = (&pe.file, &pe.opt);
    let dos = pe.dos;
    Header {
        coff: Coff {
            timestamp: u64::from(fh.timestamp),
            machine: pefile_tables::machine_name(fh.machine).to_owned(),
            number_of_sections: u64::from(fh.number_of_sections),
            number_of_symbols: u64::from(fh.number_of_symbols),
            sizeof_optional_header: u64::from(fh.size_of_optional_header),
            pointer_to_symbol_table: u64::from(fh.pointer_to_symbol_table),
            characteristics: pefile_tables::IMAGE_CHARACTERISTICS
                .iter()
                .filter(|(_, bit)| fh.characteristics & bit != 0)
                .map(|(n, _)| (*n).to_owned())
                .collect(),
        },
        optional: Optional {
            magic: u64::from(o.magic),
            subsystem: pefile_tables::subsystem_name(o.subsystem).to_owned(),
            major_image_version: u64::from(o.major_image),
            minor_image_version: u64::from(o.minor_image),
            major_linker_version: u64::from(o.major_linker),
            minor_linker_version: u64::from(o.minor_linker),
            major_operating_system_version: u64::from(o.major_os),
            minor_operating_system_version: u64::from(o.minor_os),
            major_subsystem_version: u64::from(o.major_subsystem),
            minor_subsystem_version: u64::from(o.minor_subsystem),
            sizeof_code: u64::from(o.size_code),
            sizeof_headers: u64::from(o.size_headers),
            sizeof_image: u64::from(o.size_image),
            sizeof_initialized_data: u64::from(o.size_init),
            sizeof_uninitialized_data: u64::from(o.size_uninit),
            sizeof_stack_reserve: o.stack_reserve,
            sizeof_stack_commit: o.stack_commit,
            sizeof_heap_reserve: o.heap_reserve,
            sizeof_heap_commit: o.heap_commit,
            address_of_entrypoint: u64::from(o.entry),
            base_of_code: u64::from(o.base_code),
            base_of_data: 0,
            image_base: o.image_base,
            section_alignment: u64::from(o.section_alignment),
            checksum: u64::from(o.checksum),
            number_of_rvas_and_sizes: u64::from(o.number_of_rva),
            dll_characteristics: pefile_tables::DLL_CHARACTERISTICS
                .iter()
                .filter(|(_, bit)| o.dll_characteristics & bit != 0)
                .map(|(n, _)| (*n).to_owned())
                .collect(),
        },
        dos: Dos {
            e_magic: dos[0],
            e_cblp: dos[1],
            e_cp: dos[2],
            e_crlc: dos[3],
            e_cparhdr: dos[4],
            e_minalloc: dos[5],
            e_maxalloc: dos[6],
            e_ss: dos[7],
            e_sp: dos[8],
            e_csum: dos[9],
            e_ip: dos[10],
            e_cs: dos[11],
            e_lfarlc: dos[12],
            e_ovno: dos[13],
            e_oemid: dos[14],
            e_oeminfo: dos[15],
            e_lfanew: dos[16],
        },
    }
}

/// Section name as thrember stores it: `Name.strip(b"\0").decode(errors="ignore").lower()`.
fn section_name(name: &[u8; 8]) -> String {
    let start = name.iter().position(|b| *b != 0);
    let end = name.iter().rposition(|b| *b != 0);
    let trimmed = match (start, end) {
        (Some(s), Some(e)) => name.get(s..=e).unwrap_or(&[]),
        _ => &[],
    };
    decode_ignore(trimmed).to_lowercase()
}

fn sections(pe: &pe::Pe<'_>) -> SectionInfo {
    let data = pe.data();
    let len = data.len() as u64;
    let entry_rva = i128::from(pe.opt.entry);
    let mut entry = String::new();
    for s in &pe.sections {
        if s.contains(entry_rva) {
            entry = section_name(&s.name);
        }
    }
    // `while entry_section == "" and ...`: an executable section with an empty name does not
    // stop the search.
    for s in &pe.sections {
        if entry.is_empty() && s.characteristics & 0x2000_0000 != 0 {
            entry = section_name(&s.name);
        }
    }
    let list = pe
        .sections
        .iter()
        .map(|s| Section {
            name: section_name(&s.name),
            size: u64::from(s.raw_size),
            entropy: numeric::py_entropy(pe.section_data(s)),
            vsize: u64::from(s.vsize),
            size_ratio: numeric::py_div(u64::from(s.raw_size), len),
            vsize_ratio: numeric::py_div(u64::from(s.raw_size), u64::from(s.vsize.max(1))),
            props: pefile_tables::SECTION_CHARACTERISTICS
                .iter()
                .filter(|(_, v)| s.characteristics & v != 0)
                .map(|(n, _)| (*n).to_owned())
                .collect(),
        })
        .collect();
    let overlay = match pe
        .overlay_offset()
        .and_then(|o| usize::try_from(o).ok())
        .and_then(|o| data.get(o..))
    {
        Some(ov) => Overlay {
            size: ov.len() as u64,
            size_ratio: numeric::py_div(ov.len() as u64, len),
            entropy: numeric::py_entropy(ov),
        },
        None => Overlay::default(),
    };
    SectionInfo {
        entry,
        sections: list,
        overlay,
    }
}

fn imports(pe: &pe::Pe<'_>) -> Imports {
    let mut out = Imports::default();
    let Some(descs) = &pe.imports else {
        return out;
    };
    for d in descs {
        // pefile validated the DLL name (ASCII), so thrember's strict decode cannot fail.
        let dll = String::from_utf8_lossy(&d.dll).into_owned();
        let mut names = Vec::new();
        for s in &d.imports {
            match (&s.name, s.ordinal) {
                (Some(n), _) if !n.is_empty() => {
                    let name = String::from_utf8_lossy(n);
                    names.push(name.chars().take(10_000).collect());
                }
                (_, Some(ord)) => names.push(format!("{dll}:ordinal{ord}")),
                _ => {}
            }
        }
        out.insert(dll, names);
    }
    out
}

fn exports(pe: &pe::Pe<'_>) -> Vec<String> {
    let Some(syms) = &pe.exports else {
        return Vec::new();
    };
    syms.iter()
        .map(|e| match &e.name {
            Some(n) if !n.is_empty() => String::from_utf8_lossy(n).chars().take(10_000).collect(),
            _ => format!("ordinal{}", e.ordinal),
        })
        .collect()
}

/// thrember's `PEFormatWarnings.raw_features`: each pefile warning mapped to the first matching
/// suffix entry, else the first matching prefix entry of `pefile_warnings.txt`; sorted, unique.
/// thrember iterates Python sets there, so for the few warnings that match two entries its
/// choice depends on the interpreter's hash seed; we take the longest (most specific) match
/// (`docs/PHASE7_FEATURES.md`).
#[cfg(test)]
fn normalize_warnings(warnings: &[String]) -> Vec<String> {
    let mut out: Vec<String> = warnings
        .iter()
        .filter_map(|w| normalize_warning(w))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The entry of `pefile_warnings.txt` one pefile warning is normalised to (see
/// [`normalize_warnings`]); `None` for a warning thrember does not know. The PE reader keeps
/// only these entries, so what it retains is bounded by the table, not by the input (D-249).
pub(crate) fn normalize_warning(warning: &str) -> Option<String> {
    static TABLES: std::sync::OnceLock<(Vec<&'static str>, Vec<&'static str>)> =
        std::sync::OnceLock::new();
    let (suffixes, prefixes) = TABLES.get_or_init(|| {
        let table = thrember_tables::PEFILE_WARNINGS;
        let mut suffixes: Vec<&str> = table.iter().filter_map(|l| l.strip_prefix("...")).collect();
        let mut prefixes: Vec<&str> = table
            .iter()
            .filter(|l| !l.starts_with("..."))
            .filter_map(|l| l.strip_suffix("..."))
            .collect();
        suffixes.sort_by_key(|s| std::cmp::Reverse(s.len()));
        prefixes.sort_by_key(|s| std::cmp::Reverse(s.len()));
        (suffixes, prefixes)
    });
    if let Some(s) = suffixes.iter().find(|s| warning.ends_with(*s)) {
        Some(format!("...{s}"))
    } else {
        prefixes
            .iter()
            .find(|p| warning.starts_with(*p))
            .map(|p| format!("{p}..."))
    }
}

/// The PE builders of the parity corpus (`tests/corpus`), for the unit tests of the PE reader.
#[cfg(test)]
#[path = "../../tests/corpus/mod.rs"]
mod test_corpus;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ignore_drops_invalid_sequences() {
        assert_eq!(decode_ignore(b".te\xffxt"), ".text");
        assert_eq!(section_name(b"\0.TEXT\0\0"), ".text");
        assert_eq!(section_name(&[0; 8]), "");
    }

    #[test]
    fn warning_normalisation() {
        let w = vec![
            "Error parsing section 3. SizeOfRawData is larger than file.".to_owned(),
            "Suspicious value found parsing section 1. VirtualSize is extremely large > 256MiB."
                .to_owned(),
            "Byte 0x00 makes up 60.0000% of the file's contents.".to_owned(),
            "Export directory contains more than 8192 symbol entries. Assuming corrupt.".to_owned(),
        ];
        assert_eq!(
            normalize_warnings(&w),
            vec![
                "...SizeOfRawData is larger than file.",
                "...symbol entries. Assuming corrupt.",
                "Byte 0x...",
                "Suspicious value found parsing section...",
            ]
        );
    }

    #[test]
    fn empty_and_oversized_input() {
        let budget = Budget::new(av_core::ScanLimits::default());
        assert_eq!(extract(b"", &budget), Err(FeatureError::Empty));
        let small = Budget::new(av_core::ScanLimits {
            max_file_size: 3,
            ..av_core::ScanLimits::default()
        });
        assert_eq!(
            extract(b"abcd", &small),
            Err(FeatureError::Limit(LimitHit::FileSize))
        );
    }
}
