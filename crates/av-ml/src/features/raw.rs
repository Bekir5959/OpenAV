// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The raw (JSON-shaped) EMBER2024 feature version 3 structure, as thrember's
//! `PEFeatureExtractor.raw_features` produces it and as the EMBER2024 JSONL lines carry it.
//!
//! Field names and nesting follow thrember exactly so a dataset line deserialises into
//! [`RawFeatures`] (unknown keys such as labels, hashes or capa results are ignored) and our own
//! extraction serialises to the same shape. Groups thrember leaves empty for non-PE input
//! (`{}` / `[]`) are `None`, because the vectorizer treats "empty" differently from "all zero".

use std::collections::BTreeMap;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};

/// All raw feature groups of one file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawFeatures {
    /// SHA-256 of the file (hex); thrember writes it, the vectorizer ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `GeneralFileInfo`.
    pub general: General,
    /// `ByteHistogram`: 256 byte counts.
    pub histogram: Vec<u64>,
    /// `ByteEntropyHistogram`: 16 x 16 counts (entropy bin major).
    pub byteentropy: Vec<u64>,
    /// `StringExtractor`.
    pub strings: Strings,
    /// `HeaderFileInfo` (`{}` when the file is not a PE for pefile).
    #[serde(default, with = "empty_object")]
    pub header: Option<Header>,
    /// `SectionInfo` (`{}` when not a PE).
    #[serde(default, with = "empty_object")]
    pub section: Option<SectionInfo>,
    /// `ImportsInfo`: DLL name -> imported names, in pefile's order.
    #[serde(default)]
    pub imports: Imports,
    /// `ExportsInfo`: exported names (or `ordinalN`).
    #[serde(default)]
    pub exports: Vec<String>,
    /// `DataDirectories` (`[]` when not a PE).
    #[serde(default, with = "data_dirs")]
    pub datadirectories: Option<DataDirectories>,
    /// `RichHeader`: pefile's `RICH_HEADER.values` (comp id, count pairs, XOR-decoded).
    #[serde(default)]
    pub richheader: Vec<u64>,
    /// `AuthenticodeSignature` (`{}` when not a PE).
    #[serde(default, with = "empty_object")]
    pub authenticode: Option<Authenticode>,
    /// `PEFormatWarnings`: normalised pefile warning names, sorted.
    #[serde(default)]
    pub pefilewarnings: Vec<String>,
}

/// `GeneralFileInfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct General {
    /// File size in bytes.
    pub size: u64,
    /// Shannon entropy of the whole file (bits per byte).
    pub entropy: f64,
    /// 1 if pefile parsed the file.
    pub is_pe: u8,
    /// First four bytes (0 where the file is shorter).
    pub start_bytes: [u8; 4],
}

/// `StringExtractor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Strings {
    /// Number of printable runs of five or more bytes in `0x20..=0x7f`.
    pub numstrings: u64,
    /// Average run length.
    pub avlength: f64,
    /// Histogram of the 96 printable characters over all runs (not normalised).
    #[serde(deserialize_with = "lenient_u64_vec")]
    pub printabledist: Vec<u64>,
    /// Total number of characters in all runs.
    pub printables: u64,
    /// Entropy of `printabledist`.
    pub entropy: f64,
    /// Number of runs matching each regex (only non-zero counts, keys sorted).
    pub string_counts: BTreeMap<String, u64>,
}

/// `HeaderFileInfo`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Header {
    /// COFF file header.
    pub coff: Coff,
    /// Optional header.
    pub optional: Optional,
    /// DOS header members.
    pub dos: Dos,
}

/// COFF header fields.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Coff {
    pub timestamp: u64,
    pub machine: String,
    pub number_of_sections: u64,
    pub number_of_symbols: u64,
    pub sizeof_optional_header: u64,
    pub pointer_to_symbol_table: u64,
    pub characteristics: Vec<String>,
}

/// Optional header fields (`base_of_data` is never filled by thrember and stays 0).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Optional {
    pub magic: u64,
    pub subsystem: String,
    pub major_image_version: u64,
    pub minor_image_version: u64,
    pub major_linker_version: u64,
    pub minor_linker_version: u64,
    pub major_operating_system_version: u64,
    pub minor_operating_system_version: u64,
    pub major_subsystem_version: u64,
    pub minor_subsystem_version: u64,
    pub sizeof_code: u64,
    pub sizeof_headers: u64,
    pub sizeof_image: u64,
    pub sizeof_initialized_data: u64,
    pub sizeof_uninitialized_data: u64,
    pub sizeof_stack_reserve: u64,
    pub sizeof_stack_commit: u64,
    pub sizeof_heap_reserve: u64,
    pub sizeof_heap_commit: u64,
    pub address_of_entrypoint: u64,
    pub base_of_code: u64,
    pub base_of_data: u64,
    pub image_base: u64,
    pub section_alignment: u64,
    pub checksum: u64,
    pub number_of_rvas_and_sizes: u64,
    pub dll_characteristics: Vec<String>,
}

/// DOS header members (thrember's `_dos_members` order).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Dos {
    pub e_magic: u64,
    pub e_cblp: u64,
    pub e_cp: u64,
    pub e_crlc: u64,
    pub e_cparhdr: u64,
    pub e_minalloc: u64,
    pub e_maxalloc: u64,
    pub e_ss: u64,
    pub e_sp: u64,
    pub e_csum: u64,
    pub e_ip: u64,
    pub e_cs: u64,
    pub e_lfarlc: u64,
    pub e_ovno: u64,
    pub e_oemid: u64,
    pub e_oeminfo: u64,
    pub e_lfanew: u64,
}

impl Dos {
    /// The members in vector order.
    #[must_use]
    pub fn values(&self) -> [u64; 17] {
        [
            self.e_magic,
            self.e_cblp,
            self.e_cp,
            self.e_crlc,
            self.e_cparhdr,
            self.e_minalloc,
            self.e_maxalloc,
            self.e_ss,
            self.e_sp,
            self.e_csum,
            self.e_ip,
            self.e_cs,
            self.e_lfarlc,
            self.e_ovno,
            self.e_oemid,
            self.e_oeminfo,
            self.e_lfanew,
        ]
    }
}

/// `SectionInfo`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionInfo {
    /// Name of the entry-point section (or of the first executable one), lower case.
    pub entry: String,
    /// Sections in pefile's order (sorted by virtual address).
    pub sections: Vec<Section>,
    /// Overlay statistics.
    pub overlay: Overlay,
}

/// One section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section {
    /// Name (NULs stripped at both ends, invalid UTF-8 dropped, lower case).
    pub name: String,
    /// `SizeOfRawData`.
    pub size: u64,
    /// Entropy of the section's raw data.
    pub entropy: f64,
    /// `Misc_VirtualSize`.
    pub vsize: u64,
    /// `SizeOfRawData / file size`.
    pub size_ratio: f64,
    /// `SizeOfRawData / max(VirtualSize, 1)`.
    pub vsize_ratio: f64,
    /// Characteristic flag names without the `IMAGE_SCN_` prefix.
    pub props: Vec<String>,
}

/// Overlay statistics.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Overlay {
    /// Overlay size in bytes.
    pub size: u64,
    /// `size / file size`.
    pub size_ratio: f64,
    /// Entropy of the overlay.
    pub entropy: f64,
}

/// `DataDirectories`: thrember's list `[{"has_relocs", "has_dynamic_relocs"}, {name, size,
/// virtual_address}, ...]`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DataDirectories {
    /// pefile parsed a non-empty base relocation directory.
    pub has_relocs: u8,
    /// pefile parsed dynamic relocations from the load configuration.
    pub has_dynamic_relocs: u8,
    /// The data directory entries in header order.
    pub entries: Vec<DataDirectory>,
}

/// One data directory entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataDirectory {
    /// Name without the `IMAGE_DIRECTORY_ENTRY_` prefix.
    pub name: String,
    /// Size field.
    pub size: u64,
    /// RVA field.
    pub virtual_address: u64,
}

/// `AuthenticodeSignature`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Authenticode {
    pub num_certs: u64,
    pub self_signed: u8,
    pub empty_program_name: u8,
    pub no_countersigner: u8,
    pub parse_error: u8,
    pub chain_max_depth: u64,
    pub latest_signing_time: f64,
    pub signing_time_diff: f64,
}

/// `ImportsInfo`: an insertion-ordered map DLL -> names (Python `dict` semantics: assigning an
/// existing key keeps its position and replaces the value).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Imports(pub Vec<(String, Vec<String>)>);

impl Imports {
    /// `d[key] = value`.
    pub fn insert(&mut self, key: String, value: Vec<String>) {
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.0.push((key, value));
        }
    }

    /// The list stored under `key`.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Vec<String>> {
        self.0.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// No DLLs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for Imports {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Imports {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Imports;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of DLL name -> list of names")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Imports, A::Error> {
                let mut out = Imports::default();
                while let Some((k, v)) = m.next_entry::<String, Vec<String>>()? {
                    out.insert(k, v);
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

/// `{}` <-> `None` for groups thrember leaves empty for non-PE input.
mod empty_object {
    use super::*;

    pub(super) fn serialize<T: Serialize, S: Serializer>(
        v: &Option<T>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => v.serialize(s),
            None => s.serialize_map(Some(0))?.end(),
        }
    }

    pub(super) fn deserialize<'de, T: serde::de::DeserializeOwned, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<T>, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        match &v {
            serde_json::Value::Object(m) if m.is_empty() => Ok(None),
            serde_json::Value::Null => Ok(None),
            _ => T::deserialize(v).map(Some).map_err(de::Error::custom),
        }
    }
}

/// thrember's data directory list.
mod data_dirs {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Flags {
        has_relocs: u8,
        has_dynamic_relocs: u8,
    }

    pub(super) fn serialize<S: Serializer>(
        v: &Option<DataDirectories>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let Some(v) = v else {
            return s.serialize_seq(Some(0))?.end();
        };
        let mut seq = s.serialize_seq(Some(v.entries.len().saturating_add(1)))?;
        seq.serialize_element(&Flags {
            has_relocs: v.has_relocs,
            has_dynamic_relocs: v.has_dynamic_relocs,
        })?;
        for e in &v.entries {
            seq.serialize_element(e)?;
        }
        seq.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<DataDirectories>, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Option<DataDirectories>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("thrember's data directory list")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let Some(flags) = seq.next_element::<Flags>()? else {
                    return Ok(None);
                };
                let mut entries = Vec::new();
                while let Some(e) = seq.next_element::<DataDirectory>()? {
                    entries.push(e);
                }
                Ok(Some(DataDirectories {
                    has_relocs: flags.has_relocs,
                    has_dynamic_relocs: flags.has_dynamic_relocs,
                    entries,
                }))
            }
        }
        d.deserialize_any(V)
    }
}

/// Integers that thrember may write as floats (`[0.0, ...]` when a file has no strings).
fn lenient_u64_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u64>, D::Error> {
    let raw = Vec::<serde_json::Number>::deserialize(d)?;
    raw.iter()
        .map(|n| {
            if let Some(v) = n.as_u64() {
                return Ok(v);
            }
            match n.as_f64() {
                Some(f) if f >= 0.0 && f.fract() == 0.0 && f < 18_446_744_073_709_551_616.0 =>
                {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    Ok(f as u64)
                }
                _ => Err(de::Error::custom("expected a non-negative integer count")),
            }
        })
        .collect()
}
