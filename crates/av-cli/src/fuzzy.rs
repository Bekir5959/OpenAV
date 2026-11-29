// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! TLSH family list and icon reference set for the CLI (H-8, D-75, D-78): the bundled lists
//! (compiled in, shipped empty) plus the optional `--fuzzy-families FILE` /
//! `--icon-references FILE`, and the developer command `av-cli icon-hash FILE`, which prints
//! the main icon's pHash for building reference sets offline (hashes only, never icon files).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use av_scan::fuzzy::{FamilyList, MAX_FAMILY_LIST_BYTES};
use av_scan::icon::{self, IconReferences, MAX_ICON_REFERENCE_BYTES};
use av_scan::pe::resources;
use serde::Serialize;

/// Reads at most `max` bytes of text; a larger file is refused before it is read completely.
fn read_bounded(path: &Path, max: usize, what: &str) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("cannot read {what} {}: {e}", path.display());
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut text = String::new();
    File::open(path)
        .map_err(fail)?
        .take(limit)
        .read_to_string(&mut text)
        .map_err(fail)?;
    Ok(text)
}

/// The bundled TLSH family list plus the optional list file.
///
/// # Errors
/// An unreadable, oversized or invalid list file, or a conflict with the bundled list.
pub fn load_fuzzy_families(extra: Option<&Path>) -> Result<FamilyList, String> {
    let mut list = FamilyList::bundled().map_err(|e| format!("bundled family list: {e}"))?;
    if let Some(path) = extra {
        let text = read_bounded(path, MAX_FAMILY_LIST_BYTES, "family list")?;
        let other = FamilyList::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        list.merge(other)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(list)
}

/// The bundled icon reference set plus the optional set file.
///
/// # Errors
/// An unreadable, oversized or invalid set file, or a conflict with the bundled set.
pub fn load_icon_references(extra: Option<&Path>) -> Result<IconReferences, String> {
    let mut set =
        IconReferences::bundled().map_err(|e| format!("bundled icon reference set: {e}"))?;
    if let Some(path) = extra {
        let text = read_bounded(path, MAX_ICON_REFERENCE_BYTES, "icon reference set")?;
        let other = IconReferences::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        set.merge(other)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(set)
}

/// The main icon of a file, as `av-cli icon-hash` reports it.
#[derive(Debug, Clone, Serialize)]
pub struct IconHashRecord {
    /// The file.
    pub path: String,
    /// pHash (16 hex digits), when the icon could be hashed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phash: Option<String>,
    /// `RT_ICON` id of the hashed image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_id: Option<u16>,
    /// Width, height and bit count from the icon group entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<(u32, u32, u16)>,
    /// File offset and length of the `RT_ICON` data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<(usize, usize)>,
    /// Whether the image is a DLL (the scan never signals DLL icons).
    pub is_dll: bool,
    /// Why there is no hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Hashes the main icon of the file at `path` (at most `max_size` bytes are read; the icon of
/// a larger file is looked for in that prefix).
///
/// # Errors
/// The file cannot be opened or read.
pub fn icon_hash(path: &Path, max_size: u64) -> Result<IconHashRecord, String> {
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(max_size).read_to_end(&mut data))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let extraction = resources::main_icon(&data);
    let scan = icon::scan_icon(&data);
    let found = extraction.icon.as_ref().ok();
    Ok(IconHashRecord {
        path: path.display().to_string(),
        phash: scan.phash.as_ref().ok().map(|h| icon::phash_hex(*h)),
        icon_id: found.map(|i| i.icon_id),
        size: found.map(|i| (i.width, i.height, i.bit_count)),
        range: found.map(|i| (i.data.start, i.data.len())),
        is_dll: scan.is_dll,
        error: scan.phash.err().map(|e| e.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_testkit::icons as ik;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("av-cli-fuzzy-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn bundled_lists_load_empty_and_files_are_merged() {
        assert!(load_fuzzy_families(None).unwrap().is_empty());
        assert!(load_icon_references(None).unwrap().is_empty());
        let d = temp_dir("lists");
        let refs = d.join("icons.toml");
        std::fs::write(
            &refs,
            "schema = 1\n[[icon]]\nid = \"I-1\"\nlabel = \"pdf\"\nclass = \"document\"\n\
             phash = \"0123456789abcdef\"\nsource = \"test\"\n",
        )
        .unwrap();
        assert_eq!(load_icon_references(Some(&refs)).unwrap().len(), 1);
        std::fs::write(&refs, "schema = 1\nsurprise = 1\n").unwrap();
        assert!(
            load_icon_references(Some(&refs))
                .unwrap_err()
                .contains("icons.toml")
        );
        std::fs::write(&refs, " ".repeat(MAX_ICON_REFERENCE_BYTES + 1)).unwrap();
        assert!(
            load_icon_references(Some(&refs))
                .unwrap_err()
                .contains("larger than")
        );
        let fam = d.join("families.toml");
        std::fs::write(
            &fam,
            "schema = 1\n[[family]]\nid = \"F-1\"\nfamily = \"x\"\ntlsh = \"T1\"\n",
        )
        .unwrap();
        assert!(
            load_fuzzy_families(Some(&fam))
                .unwrap_err()
                .contains("tlsh")
        );
        assert!(
            load_fuzzy_families(Some(&d.join("missing.toml")))
                .unwrap_err()
                .contains("cannot read")
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The engine options load both lists; the summary counts their entries and a scan with
    /// the reference set reports the masquerade (schema 2, additive).
    #[test]
    fn engine_options_load_the_lists_and_the_summary_counts_them() {
        let d = temp_dir("engine");
        let img = ik::pdf_like(48, [220, 30, 30]);
        let want = icon::phash(&icon::Rgba {
            width: 48,
            height: 48,
            pixels: img.rgba.clone(),
        })
        .unwrap();
        let refs = d.join("icons.toml");
        std::fs::write(
            &refs,
            format!(
                "schema = 1\n[[icon]]\nid = \"I-1\"\nlabel = \"pdf\"\nclass = \"document\"\n\
                 phash = \"{}\"\nsource = \"synthetic\"\n",
                icon::phash_hex(want)
            ),
        )
        .unwrap();
        let engine = crate::build_engine(&crate::EngineOptions {
            icon_references: Some(refs),
            ..crate::EngineOptions::default()
        })
        .unwrap();
        let summary = crate::Summary::new(&engine);
        assert_eq!(
            (summary.fuzzy_family_entries, summary.icon_reference_entries),
            (0, 1)
        );
        let v = serde_json::to_value(&summary).unwrap();
        assert_eq!(v["icon_reference_entries"], 1);
        assert_eq!(v["fuzzy_family_entries"], 0);
        let exe = ik::pe_with_icon(&ik::dib(&img, 32), 48, 48, 32);
        let mut scanner = engine.scanner();
        let report = engine.scan_bytes(
            &mut scanner,
            "invoice.pdf.exe",
            &exe,
            av_scan::engine::Origin::default(),
        );
        assert!(
            report
                .signals
                .iter()
                .any(|s| s.id == icon::ICON_MASQUERADE_ID)
        );
        assert_eq!(report.verdict, av_core::Verdict::Suspicious);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn icon_hash_reports_the_main_icon() {
        let d = temp_dir("hash");
        let img = ik::pdf_like(48, [220, 30, 30]);
        let data = ik::dib(&img, 32);
        let exe = d.join("x.exe");
        std::fs::write(&exe, ik::pe_with_icon(&data, 48, 48, 32)).unwrap();
        let r = icon_hash(&exe, 1 << 20).unwrap();
        let want = icon::phash(&icon::Rgba {
            width: 48,
            height: 48,
            pixels: img.rgba.clone(),
        })
        .unwrap();
        assert_eq!(r.phash, Some(icon::phash_hex(want)));
        assert_eq!((r.icon_id, r.size), (Some(1), Some((48, 48, 32))));
        assert_eq!(r.range.map(|(_, len)| len), Some(data.len()));
        assert!(r.error.is_none() && !r.is_dll);
        let plain = d.join("plain.exe");
        std::fs::write(&plain, av_testkit::pe(&[])).unwrap();
        let r = icon_hash(&plain, 1 << 20).unwrap();
        assert_eq!(r.phash, None);
        assert_eq!(r.error.as_deref(), Some("no resource directory"));
        assert!(icon_hash(&d.join("missing.exe"), 1 << 20).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
