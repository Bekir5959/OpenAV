// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Icon pHash masquerade check (H-8, D-76..D-78).
//!
//! The main icon of a PE image ([`crate::pe::resources::main_icon`]) is decoded by our own
//! bounded decoders ([`decode`]: DIB or PNG, at most [`MAX_DIMENSION`] × [`MAX_DIMENSION`]
//! pixels, i.e. a pixel buffer of at most 1 MiB; no `image` crate), reduced to a 64-bit
//! perceptual hash ([`phash`], deterministic integer arithmetic) and compared with the icon
//! reference set ([`IconReferences`], TOML schema in `docs/RULES.md` §7):
//!
//! | Id | Source | Direction / confidence / score | ATT&CK | Condition |
//! |---|---|---|---|---|
//! | [`ICON_MASQUERADE_ID`] | `Pe` (cap 35) | Suspicious / 60 / 25 | T1036.008 | a non-DLL image whose main icon group (its largest image, or its 48 or 32 px image, D-94) is within Hamming distance [`MAX_HAMMING`] of a reference |
//!
//! 25 points stay under the PE cap, so the signal never makes a file `Suspicious` alone; it
//! needs another source, such as a `NAME-*` double extension (`invoice.pdf.exe`). Its reason
//! names the reference and the distance; its evidence is the `RT_ICON` data range.
//!
//! A pHash matches near-copies of specific artwork, not "document-likeness": coverage depends
//! on references for the genuine icons. The bundled set `rules/icons/reference.toml` ships
//! **empty** (project decision §6.5), holds hashes only (never icon files) and is produced
//! offline with `av-cli icon-hash FILE`.
//!
//! **Icons are optional content.** An image without resources, a missing or malformed icon,
//! an unsupported format (interlaced PNG, compressed DIB, …) or a near-flat image gives no hash
//! and no signal, and does **not** make the object `Partial`: there is nothing to scan, not a
//! scan that failed. This is a documented blind spot (threat model T-124).

mod dib;
mod phash;
mod png;

use std::ops::Range;

use av_core::{Evidence, Signal, SignalSource};
use serde::Deserialize;

use crate::lists::{self, ListError};
use crate::pe::resources::{self, IconError};

pub use phash::{COS_Q14, MIN_AC_ENERGY, phash};
pub use png::{MAX_CHUNKS as MAX_PNG_CHUNKS, MAX_IDAT, SIGNATURE as PNG_SIGNATURE};

/// The main icon of a non-DLL image resembles a reference icon.
pub const ICON_MASQUERADE_ID: &str = "PE-ICON-MASQUERADE";
/// Largest width and height of a decoded icon (a 1 MiB RGBA buffer).
pub const MAX_DIMENSION: u32 = 512;
/// Largest Hamming distance (of 64 bits) that still matches a reference.
pub const MAX_HAMMING: u32 = 6;
/// The only icon reference schema version understood.
pub const ICON_REFERENCE_SCHEMA: u32 = 1;
/// Most references one set (or all merged sets together) may hold.
pub const MAX_ICON_REFERENCES: usize = 4096;
/// Largest reference file accepted, in bytes.
pub const MAX_ICON_REFERENCE_BYTES: usize = 1024 * 1024;

/// MITRE ATT&CK: Masquerading — Masquerade File Type.
const ATTACK_MASQUERADE_FILE_TYPE: &str = "T1036.008";
/// The bundled set (compiled in; ships empty).
const BUNDLED: &str = include_str!("../../../../rules/icons/reference.toml");

/// A decoded image: `width × height` RGBA pixels, top row first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rgba {
    /// 1 ..= [`MAX_DIMENSION`].
    pub width: u32,
    /// 1 ..= [`MAX_DIMENSION`].
    pub height: u32,
    /// `width × height × 4` bytes.
    pub pixels: Vec<u8>,
}

/// Why an icon image could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// A valid but unsupported format (interlaced PNG, compressed DIB, …).
    Unsupported(&'static str),
    /// Invalid or truncated data.
    Malformed(&'static str),
    /// Larger than [`MAX_DIMENSION`] or [`MAX_IDAT`].
    TooLarge,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "unsupported icon image: {what}"),
            Self::Malformed(what) => write!(f, "malformed icon image: {what}"),
            Self::TooLarge => write!(
                f,
                "icon image larger than {MAX_DIMENSION} x {MAX_DIMENSION} pixels or {MAX_IDAT} \
                 bytes of compressed data"
            ),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decodes `RT_ICON` data: a PNG when it starts with the PNG signature, otherwise a DIB.
///
/// # Errors
/// Unsupported, malformed or oversized data.
pub fn decode(data: &[u8]) -> Result<Rgba, DecodeError> {
    if data.starts_with(&png::SIGNATURE) {
        png::decode(data)
    } else {
        dib::decode(data)
    }
}

/// A pHash as 16 lower-case hex digits.
#[must_use]
pub fn phash_hex(hash: u64) -> String {
    format!("{hash:016x}")
}

/// Why an image has no icon hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoHash {
    /// No main icon was found ([`crate::pe::resources`]).
    Extract(IconError),
    /// The icon could not be decoded.
    Decode(DecodeError),
    /// The icon is near-flat ([`MIN_AC_ENERGY`]).
    Flat,
}

impl std::fmt::Display for NoHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Extract(e) => e.fmt(f),
            Self::Decode(e) => e.fmt(f),
            Self::Flat => f.write_str("the icon is (almost) flat"),
        }
    }
}

/// The icon check's view of one PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconScan {
    /// The main icon's pHash, or why there is none.
    pub phash: Result<u64, NoHash>,
    /// File range of the chosen `RT_ICON` data, when one was found.
    pub icon: Option<Range<usize>>,
    /// The hashed shell-size images of the same group besides the main one (D-94): their
    /// `RT_ICON` data range and pHash; images that could not be decoded or are flat are left out.
    pub alternates: Vec<(Range<usize>, u64)>,
    /// Whether the image is a DLL (no signal for DLLs).
    pub is_dll: bool,
    /// Resource directories the walk opened.
    pub directories: u32,
}

/// Finds, decodes and hashes the main icon of the PE image `data`. Never panics; every stage
/// is bounded (see the module documentation).
#[must_use]
pub fn scan_icon(data: &[u8]) -> IconScan {
    let extraction = resources::main_icon(data);
    let icon = extraction.icon.as_ref().ok().map(|i| i.data.clone());
    let alternates = extraction
        .icon
        .as_ref()
        .map(|i| i.alternates.as_slice())
        .unwrap_or_default()
        .iter()
        .filter_map(|alt| {
            let img = decode(data.get(alt.data.clone())?).ok()?;
            Some((alt.data.clone(), phash(&img)?))
        })
        .collect();
    let phash = extraction
        .icon
        .map_err(NoHash::Extract)
        .and_then(|i| {
            data.get(i.data).ok_or(NoHash::Extract(IconError::Malformed(
                "icon data outside the file",
            )))
        })
        .and_then(|bytes| decode(bytes).map_err(NoHash::Decode))
        .and_then(|img| phash(&img).ok_or(NoHash::Flat));
    IconScan {
        phash,
        icon,
        alternates,
        is_dll: extraction.is_dll,
        directories: extraction.directories,
    }
}

/// Class of a reference icon (documentation and the signal reason).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IconClass {
    /// A document type (PDF, Office, text).
    Document,
    /// A folder.
    Folder,
    /// An archive type.
    Archive,
}

impl IconClass {
    /// The list spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Folder => "folder",
            Self::Archive => "archive",
        }
    }
}

/// One validated reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconReference {
    /// Unique id (e.g. `I-0001`).
    pub id: String,
    /// Short label shown in the reason (e.g. `pdf-document`).
    pub label: String,
    /// Class of the icon.
    pub class: IconClass,
    /// The pHash (DC bit clear).
    pub phash: u64,
    /// Where the hash was taken from (product, version, resource group).
    pub source: String,
    /// When the entry was added (`YYYY-MM-DD`).
    pub added: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSet {
    schema: u32,
    #[serde(default)]
    icon: Vec<RawReference>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReference {
    id: String,
    label: String,
    class: IconClass,
    phash: String,
    source: String,
    added: Option<String>,
}

/// Exactly 16 hex digits (any case).
fn parse_phash(text: &str) -> Option<u64> {
    if text.len() != 16 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

fn validate(raw: RawReference) -> Result<IconReference, String> {
    let id = lists::id(raw.id)?;
    let label = lists::text("label", raw.label).map_err(|e| format!("{id}: {e}"))?;
    let source = lists::text("source", raw.source).map_err(|e| format!("{id}: {e}"))?;
    let phash = parse_phash(&raw.phash)
        .ok_or_else(|| format!("{id}: phash must be exactly 16 hexadecimal characters"))?;
    if phash >> 63 != 0 {
        return Err(format!(
            "{id}: phash has the DC bit (the highest bit) set; it was not made by this algorithm"
        ));
    }
    let added = lists::optional_date("added", raw.added).map_err(|e| format!("{id}: {e}"))?;
    Ok(IconReference {
        id,
        label,
        class: raw.class,
        phash,
        source,
        added,
    })
}

/// The best reference match of an icon hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IconMatch<'a> {
    /// The matched reference.
    pub reference: &'a IconReference,
    /// Hamming distance (≤ [`MAX_HAMMING`]).
    pub distance: u32,
}

impl IconMatch<'_> {
    /// [`ICON_MASQUERADE_ID`] with the `RT_ICON` data range as evidence.
    #[must_use]
    pub fn signal(&self, icon: &Range<usize>) -> Signal {
        let r = self.reference;
        Signal::suspicious(
            SignalSource::Pe,
            60,
            25,
            ICON_MASQUERADE_ID,
            format!(
                "an image of the main icon group resembles reference icon {} ({}, {}): Hamming \
                 distance {} of 64",
                r.id,
                r.label,
                r.class.as_str(),
                self.distance
            ),
        )
        .with_attack([ATTACK_MASQUERADE_FILE_TYPE])
        .with_evidence([Evidence::range(
            icon.start as u64,
            icon.len() as u64,
            "RT_ICON",
        )])
    }
}

/// A validated icon reference set (linear scan over ≤ 4,096 hashes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IconReferences {
    entries: Vec<IconReference>,
}

impl IconReferences {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// In-process identity of the set (D-86): equal for sets with the same entries in the same
    /// order. Part of [`crate::engine::Engine::definitions_fingerprint`].
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        lists::fingerprint("av-scan icon references v1", &self.entries)
    }

    /// The bundled set `rules/icons/reference.toml` (compiled in; ships empty).
    ///
    /// # Errors
    /// If the bundled file is invalid (a unit test guarantees it is not).
    pub fn bundled() -> Result<Self, ListError> {
        Self::parse(BUNDLED)
    }

    /// Parses and validates a reference set (`docs/RULES.md` §7). The input is hostile: at most
    /// [`MAX_ICON_REFERENCE_BYTES`] bytes and [`MAX_ICON_REFERENCES`] entries, unknown keys
    /// rejected, `phash` exactly 16 hex digits with the DC bit clear, unique ids, bounded text
    /// fields without control or bidi characters. The whole set is rejected on the first
    /// problem.
    ///
    /// # Errors
    /// The first problem found.
    pub fn parse(text: &str) -> Result<Self, ListError> {
        let raw: RawSet = lists::parse_toml(text, MAX_ICON_REFERENCE_BYTES)?;
        if raw.schema != ICON_REFERENCE_SCHEMA {
            return Err(ListError::file(format!(
                "unsupported schema {} (expected {ICON_REFERENCE_SCHEMA})",
                raw.schema
            )));
        }
        if raw.icon.len() > MAX_ICON_REFERENCES {
            return Err(ListError::file(format!(
                "more than {MAX_ICON_REFERENCES} entries"
            )));
        }
        let entries = raw
            .icon
            .into_iter()
            .enumerate()
            .map(|(i, e)| validate(e).map_err(|m| ListError::entry(i, m)))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_entries(entries)
    }

    fn from_entries(entries: Vec<IconReference>) -> Result<Self, ListError> {
        if let Some((i, id)) = lists::first_duplicate(entries.iter().map(|e| e.id.as_str())) {
            return Err(ListError::entry(i, format!("duplicate id {id}")));
        }
        Ok(Self { entries })
    }

    /// Adds every entry of `other`. Ids stay unique and the total stays within
    /// [`MAX_ICON_REFERENCES`].
    ///
    /// # Errors
    /// The first conflict (entry numbers count from the start of `other`); `self` is then
    /// unchanged.
    pub fn merge(&mut self, other: Self) -> Result<(), ListError> {
        if self.entries.len().saturating_add(other.entries.len()) > MAX_ICON_REFERENCES {
            return Err(ListError::file(format!(
                "more than {MAX_ICON_REFERENCES} entries in all sets together"
            )));
        }
        let offset = self.entries.len();
        let mut entries = self.entries.clone();
        entries.extend(other.entries);
        let merged = Self::from_entries(entries).map_err(|mut e| {
            e.entry = e.entry.map(|i| i.saturating_sub(offset));
            e
        })?;
        *self = merged;
        Ok(())
    }

    /// All entries in list order.
    #[must_use]
    pub fn entries(&self) -> &[IconReference] {
        &self.entries
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The closest reference within [`MAX_HAMMING`] (the first in list order on a tie).
    #[must_use]
    pub fn best_match(&self, hash: u64) -> Option<IconMatch<'_>> {
        let mut best: Option<IconMatch<'_>> = None;
        for reference in &self.entries {
            let distance = (reference.phash ^ hash).count_ones();
            if distance <= MAX_HAMMING && best.is_none_or(|b| distance < b.distance) {
                best = Some(IconMatch {
                    reference,
                    distance,
                });
            }
        }
        best
    }
}

/// The masquerade signal for `scan`, if any: only for non-DLL images with a hash and a match.
/// The main image and the shell-size alternates (D-94) are all compared; the closest match
/// wins (the main image on a tie), and the signal's evidence is that image's data range.
#[must_use]
pub fn icon_signal(scan: &IconScan, references: &IconReferences) -> Option<Signal> {
    if scan.is_dll {
        return None;
    }
    let main = scan
        .phash
        .ok()
        .and_then(|hash| Some((scan.icon.clone()?, hash)));
    let mut best: Option<(IconMatch<'_>, Range<usize>)> = None;
    for (range, hash) in main.into_iter().chain(scan.alternates.iter().cloned()) {
        if let Some(m) = references.best_match(hash)
            && best.as_ref().is_none_or(|(b, _)| m.distance < b.distance)
        {
            best = Some((m, range));
        }
    }
    best.map(|(m, range)| m.signal(&range))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(id: &str, phash: &str, extra: &str) -> String {
        format!(
            "[[icon]]\nid = \"{id}\"\nlabel = \"pdf-document\"\nclass = \"document\"\n\
             phash = \"{phash}\"\nsource = \"synthetic test icon\"\n{extra}\n"
        )
    }

    #[test]
    fn bundled_set_is_valid_and_empty() {
        assert!(IconReferences::bundled().unwrap().is_empty());
    }

    #[test]
    fn best_match_and_threshold() {
        let set = IconReferences::parse(&format!(
            "schema = 1\n{}{}",
            reference("I-1", "00000000000000ff", "added = \"2026-11-29\""),
            reference("I-2", "000000000000003f", "")
        ))
        .unwrap();
        assert_eq!(set.len(), 2);
        let m = set.best_match(0x3f).unwrap();
        assert_eq!((m.reference.id.as_str(), m.distance), ("I-2", 0));
        let m = set.best_match(0x7f).unwrap();
        assert_eq!(
            (m.reference.id.as_str(), m.distance),
            ("I-1", 1),
            "tie: first wins"
        );
        assert_eq!(set.best_match(0x3f ^ 0x3f00).map(|m| m.distance), Some(6));
        assert!(set.best_match(0x3f ^ 0x7f00).is_none(), "distance 7");
        let s = set.best_match(0x3f).unwrap().signal(&(10..20));
        assert_eq!(
            (s.id.as_str(), s.score, s.source),
            (ICON_MASQUERADE_ID, 25, SignalSource::Pe)
        );
        assert_eq!(s.attack, ["T1036.008"]);
        assert_eq!((s.evidence[0].offset, s.evidence[0].length), (10, 10));
        assert!(s.reason.contains("I-2") && s.reason.contains("pdf-document"));
    }

    #[test]
    fn parse_rejections() {
        let ok = reference("I-1", "0123456789abcdef", "");
        let cases = [
            ("schema = 2\n".to_owned(), "unsupported schema"),
            ("schema = 1\nextra = 1\n".to_owned(), "unknown field"),
            (
                format!("schema = 1\n{}", reference("I-1", "0123", "")),
                "16 hexadecimal",
            ),
            (
                format!("schema = 1\n{}", reference("I-1", "0123456789abcdeg", "")),
                "16 hexadecimal",
            ),
            (
                format!("schema = 1\n{}", reference("I-1", "8123456789abcdef", "")),
                "DC bit",
            ),
            (
                format!(
                    "schema = 1\n{}",
                    reference("I-1", "0123456789abcdef", "colour = 1")
                ),
                "unknown field",
            ),
            (
                format!(
                    "schema = 1\n{}",
                    ok.replace("\"document\"", "\"spreadsheet\"")
                ),
                "unknown variant",
            ),
            (
                format!(
                    "schema = 1\n{}",
                    ok.replace("synthetic test icon", "a\u{202e}b")
                ),
                "control or bidirectional",
            ),
            (format!("schema = 1\n{ok}{ok}"), "duplicate id"),
            (" ".repeat(MAX_ICON_REFERENCE_BYTES + 1), "larger than"),
        ];
        for (text, want) in cases {
            let err = IconReferences::parse(&text).unwrap_err();
            assert!(err.message.contains(want), "{want}: {err}");
        }
    }

    #[test]
    fn merge_keeps_ids_unique() {
        let mut a = IconReferences::parse(&format!(
            "schema = 1\n{}",
            reference("I-1", "0000000000000001", "")
        ))
        .unwrap();
        let b = IconReferences::parse(&format!(
            "schema = 1\n{}",
            reference("I-1", "0000000000000002", "")
        ))
        .unwrap();
        assert_eq!(a.merge(b).unwrap_err().entry, Some(1));
        assert_eq!(a.len(), 1);
        let c = IconReferences::parse(&format!(
            "schema = 1\n{}",
            reference("I-2", "0000000000000002", "")
        ))
        .unwrap();
        a.merge(c).unwrap();
        assert_eq!(a.len(), 2);
        let mut full = IconReferences {
            entries: vec![a.entries()[0].clone(); MAX_ICON_REFERENCES],
        };
        assert!(full.merge(a).unwrap_err().message.contains("more than"));
    }

    #[test]
    fn no_signal_for_dlls_or_without_hash() {
        let set = IconReferences::parse(&format!(
            "schema = 1\n{}",
            reference("I-1", "0000000000000001", "")
        ))
        .unwrap();
        let scan = IconScan {
            phash: Ok(1),
            icon: Some(0..4),
            alternates: Vec::new(),
            is_dll: false,
            directories: 5,
        };
        assert!(icon_signal(&scan, &set).is_some());
        assert!(
            icon_signal(
                &IconScan {
                    is_dll: true,
                    ..scan.clone()
                },
                &set
            )
            .is_none()
        );
        assert!(
            icon_signal(
                &IconScan {
                    phash: Err(NoHash::Flat),
                    ..scan.clone()
                },
                &set
            )
            .is_none()
        );
        // D-94: a matching shell-size alternate is enough; the closest image wins and is the
        // evidence; the main image wins a tie.
        let far = 1 ^ 0xFF00_0000_0000_0000_u64;
        let with_alt = IconScan {
            phash: Ok(far),
            alternates: vec![(10..20, 1 ^ 0b11), (30..40, 1)],
            ..scan.clone()
        };
        let s = icon_signal(&with_alt, &set).unwrap();
        assert_eq!((s.evidence[0].offset, s.evidence[0].length), (30, 10));
        assert!(s.reason.contains("distance 0"), "{}", s.reason);
        let tie = IconScan {
            phash: Ok(1),
            alternates: vec![(30..40, 1)],
            ..scan.clone()
        };
        let s = icon_signal(&tie, &set).unwrap();
        assert_eq!(s.evidence[0].offset, 0);
        let dll = IconScan {
            is_dll: true,
            ..with_alt
        };
        assert!(icon_signal(&dll, &set).is_none());
        let no_main = IconScan {
            phash: Err(NoHash::Flat),
            alternates: vec![(30..40, 1)],
            ..scan
        };
        assert!(icon_signal(&no_main, &set).is_some());
    }
}
