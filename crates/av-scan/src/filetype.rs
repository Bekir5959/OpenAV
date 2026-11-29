// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! File type detection (magic bytes + heuristics) and extension consistency.
//!
//! CONTRACT (Phase 1, frozen): the signatures of `FileType`, `detect` and `ext_mismatch` do not
//! change. Signal ID prefix: `FT-`.
//!
//! Parser of untrusted input: covered by the `filetype_detect` fuzz target.

use av_core::{Signal, SignalSource};
use serde::{Deserialize, Serialize};

/// Recognized file types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    /// Windows PE (EXE/DLL/SYS), `MZ` + valid `PE\0\0` header.
    Pe,
    /// `MZ` only (DOS or broken PE).
    Mz,
    /// ELF.
    Elf,
    /// Plain ZIP.
    Zip,
    /// Office Open XML (docx/xlsx/pptx) — ZIP-based.
    Ooxml,
    /// Java archive — ZIP-based.
    Jar,
    /// Android package — ZIP-based.
    Apk,
    /// MSIX/AppX — ZIP-based.
    Msix,
    /// 7-Zip.
    SevenZip,
    /// RAR 4.x.
    Rar4,
    /// RAR 5.x.
    Rar5,
    /// GZIP.
    Gzip,
    /// TAR (ustar).
    Tar,
    /// Microsoft Cabinet.
    Cab,
    /// OLE/CFB (legacy Office, MSI).
    Cfb,
    /// PDF.
    Pdf,
    /// Windows shortcut.
    Lnk,
    /// ISO 9660.
    Iso,
    /// RTF.
    Rtf,
    /// PowerShell script (heuristic).
    PowerShell,
    /// JavaScript/JScript (heuristic).
    JavaScript,
    /// VBScript (heuristic).
    VbScript,
    /// Batch/CMD (heuristic).
    Batch,
    /// HTA / HTML.
    Html,
    /// Plain text.
    Text,
    /// Unknown.
    Unknown,
}

impl FileType {
    /// Is this an archive/container (openable with `archive::walk`)?
    #[must_use]
    pub const fn is_container(self) -> bool {
        matches!(
            self,
            Self::Zip
                | Self::Ooxml
                | Self::Jar
                | Self::Apk
                | Self::Msix
                | Self::SevenZip
                | Self::Rar4
                | Self::Rar5
                | Self::Gzip
                | Self::Tar
        )
    }

    /// Is this a script type recognized by the text heuristics (PowerShell, JavaScript,
    /// VBScript, batch)? HTML/HTA is not included.
    #[must_use]
    pub const fn is_script(self) -> bool {
        matches!(
            self,
            Self::PowerShell | Self::JavaScript | Self::VbScript | Self::Batch
        )
    }
}

/// Signal id emitted by [`ext_mismatch`].
pub const EXT_MISMATCH_ID: &str = "FT-EXT-MISMATCH";
/// Score of [`EXT_MISMATCH_ID`]; equal to the `FileType` source cap, below `Suspicious` alone.
const EXT_MISMATCH_SCORE: u16 = 20;

/// How many leading bytes the script/text heuristics look at.
const TEXT_SNIFF_LEN: usize = 4096;
/// `%PDF-` is accepted anywhere in this many leading bytes (as PDF readers do).
const PDF_SNIFF_LEN: usize = 1024;
/// Upper bound on ZIP entry names inspected for subtype detection.
const ZIP_MAX_NAMES: usize = 4096;
/// The end-of-central-directory record is searched in this many trailing bytes
/// (22-byte record + maximum 64 KiB comment).
const ZIP_EOCD_SEARCH: usize = 22 + 65_535;

/// Detects the file type from content. Never panics on any input.
///
/// Order matters: an `MZ` header wins over everything else, so a PE/ZIP polyglot (self-extracting
/// archive, or a ZIP appended to an executable) is reported as [`FileType::Pe`] — the executable
/// interpretation is the dangerous one. Script types are heuristic guesses from the first
/// 4 KiB of text.
#[must_use]
pub fn detect(data: &[u8]) -> FileType {
    if data.starts_with(b"MZ") {
        return if has_pe_signature(data) {
            FileType::Pe
        } else {
            FileType::Mz
        };
    }
    if data.starts_with(b"\x7fELF") {
        return FileType::Elf;
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return zip_subtype(data);
    }
    if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return FileType::SevenZip;
    }
    if data.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return FileType::Rar5;
    }
    if data.starts_with(b"Rar!\x1a\x07\x00") {
        return FileType::Rar4;
    }
    if data.starts_with(b"\x1f\x8b\x08") {
        return FileType::Gzip;
    }
    if data.starts_with(b"MSCF\0\0\0\0") {
        return FileType::Cab;
    }
    if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return FileType::Cfb;
    }
    // Shell link header: HeaderSize 0x4C + LinkCLSID 00021401-0000-0000-C000-000000000046.
    if data.starts_with(
        b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",
    ) {
        return FileType::Lnk;
    }
    if data.starts_with(b"{\\rt") {
        return FileType::Rtf;
    }
    if data.starts_with(b"%PDF-") {
        return FileType::Pdf;
    }
    if [0x8001usize, 0x8801, 0x9001]
        .iter()
        .any(|&off| has_at(data, off, b"CD001"))
    {
        return FileType::Iso;
    }
    if has_at(data, 257, b"ustar") {
        return FileType::Tar;
    }
    let head = data.get(..PDF_SNIFF_LEN).unwrap_or(data);
    if head.windows(5).any(|w| w == b"%PDF-") {
        return FileType::Pdf;
    }
    detect_text(data)
}

/// `needle` present at `offset`? Bounds-checked.
fn has_at(data: &[u8], offset: usize, needle: &[u8]) -> bool {
    offset
        .checked_add(needle.len())
        .and_then(|end| data.get(offset..end))
        .is_some_and(|s| s == needle)
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes: [u8; 2] = data.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// `MZ` + in-bounds `e_lfanew` pointing at `PE\0\0`.
fn has_pe_signature(data: &[u8]) -> bool {
    u32_at(data, 0x3c)
        .and_then(|v| usize::try_from(v).ok())
        .is_some_and(|off| has_at(data, off, b"PE\0\0"))
}

/// Markers found among ZIP entry names.
#[derive(Default)]
struct ZipMarkers {
    content_types: bool,
    android: bool,
    manifest_mf: bool,
    appx: bool,
}

impl ZipMarkers {
    fn note(&mut self, name: &[u8]) {
        if name.eq_ignore_ascii_case(b"[Content_Types].xml") {
            self.content_types = true;
        } else if name.eq_ignore_ascii_case(b"AndroidManifest.xml")
            || name.eq_ignore_ascii_case(b"classes.dex")
        {
            self.android = true;
        } else if name.eq_ignore_ascii_case(b"META-INF/MANIFEST.MF") {
            self.manifest_mf = true;
        } else if name.eq_ignore_ascii_case(b"AppxManifest.xml")
            || name.eq_ignore_ascii_case(b"AppxMetadata/AppxBundleManifest.xml")
        {
            self.appx = true;
        }
    }

    /// Most specific subtype first: APKs also carry `META-INF/MANIFEST.MF`, MSIX packages also
    /// carry `[Content_Types].xml`.
    fn subtype(&self) -> FileType {
        if self.android {
            FileType::Apk
        } else if self.appx {
            FileType::Msix
        } else if self.content_types {
            FileType::Ooxml
        } else if self.manifest_mf {
            FileType::Jar
        } else {
            FileType::Zip
        }
    }
}

/// Classifies a ZIP by its entry names only; nothing is decompressed. Both the central directory
/// and the local headers are consulted (they may disagree in hostile files; either is enough).
fn zip_subtype(data: &[u8]) -> FileType {
    let mut markers = ZipMarkers::default();
    // `None` only means the walk ended early on malformed/truncated structures.
    let _ = zip_central_names(data, &mut markers);
    let _ = zip_local_names(data, &mut markers);
    markers.subtype()
}

/// Walks the central directory located through the end-of-central-directory record.
fn zip_central_names(data: &[u8], markers: &mut ZipMarkers) -> Option<()> {
    let search_start = data.len().saturating_sub(ZIP_EOCD_SEARCH);
    let tail = data.get(search_start..)?;
    let eocd = search_start.checked_add(tail.windows(4).rposition(|w| w == b"PK\x05\x06")?)?;
    let mut pos = usize::try_from(u32_at(data, eocd.checked_add(16)?)?).ok()?;
    for _ in 0..ZIP_MAX_NAMES {
        if !has_at(data, pos, b"PK\x01\x02") {
            break;
        }
        let name_len = usize::from(u16_at(data, pos.checked_add(28)?)?);
        let extra_len = usize::from(u16_at(data, pos.checked_add(30)?)?);
        let comment_len = usize::from(u16_at(data, pos.checked_add(32)?)?);
        let name_start = pos.checked_add(46)?;
        let name_end = name_start.checked_add(name_len)?;
        markers.note(data.get(name_start..name_end)?);
        pos = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
    }
    Some(())
}

/// Walks local file headers from the start of the file for as long as they chain.
fn zip_local_names(data: &[u8], markers: &mut ZipMarkers) -> Option<()> {
    let mut pos = 0usize;
    for _ in 0..ZIP_MAX_NAMES {
        if !has_at(data, pos, b"PK\x03\x04") {
            break;
        }
        let flags = u16_at(data, pos.checked_add(6)?)?;
        let compressed = u32_at(data, pos.checked_add(18)?)?;
        let name_len = usize::from(u16_at(data, pos.checked_add(26)?)?);
        let extra_len = usize::from(u16_at(data, pos.checked_add(28)?)?);
        let name_start = pos.checked_add(30)?;
        let name_end = name_start.checked_add(name_len)?;
        markers.note(data.get(name_start..name_end)?);
        // With a data descriptor (bit 3) the size is not in the header; ZIP64 stores it in the
        // extra field. The chain cannot be followed further without decompressing.
        if flags & 0x0008 != 0 || compressed == u32::MAX {
            break;
        }
        pos = name_end
            .checked_add(extra_len)?
            .checked_add(usize::try_from(compressed).ok()?)?;
    }
    Some(())
}

/// Decodes the leading bytes as text, or `None` if they do not look like text.
fn sniff_text(data: &[u8]) -> Option<String> {
    let head = data.get(..TEXT_SNIFF_LEN).unwrap_or(data);
    let text = if let Some(rest) = head.strip_prefix(b"\xff\xfe") {
        decode_utf16(rest, u16::from_le_bytes)
    } else if let Some(rest) = head.strip_prefix(b"\xfe\xff") {
        decode_utf16(rest, u16::from_be_bytes)
    } else if looks_like_bomless_utf16le(head) {
        decode_utf16(head, u16::from_le_bytes)
    } else {
        String::from_utf8_lossy(head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head)).into_owned()
    };
    let mut total = 0usize;
    let mut bad = 0usize;
    for c in text.chars() {
        total = total.saturating_add(1);
        if c == '\0' {
            return None;
        }
        if c == char::REPLACEMENT_CHARACTER
            || (c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\x0c' | '\x1b'))
        {
            bad = bad.saturating_add(1);
        }
    }
    // A multi-byte sequence cut at the sniff boundary may yield a few replacement characters.
    if total == 0 || bad.saturating_mul(50) > total {
        return None;
    }
    Some(text)
}

fn decode_utf16(bytes: &[u8], conv: fn([u8; 2]) -> u16) -> String {
    let units = bytes
        .chunks_exact(2)
        .filter_map(|c| <[u8; 2]>::try_from(c).ok())
        .map(conv);
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// ASCII text stored as UTF-16LE without a BOM: `x 00 y 00 …`.
fn looks_like_bomless_utf16le(head: &[u8]) -> bool {
    let probe = head.get(..32).unwrap_or(head);
    probe.len() >= 8
        && probe
            .chunks_exact(2)
            .all(|c| matches!(c, [lo, 0] if *lo != 0 && lo.is_ascii()))
}

/// Weighted indicators; a script type needs at least [`SCRIPT_THRESHOLD`] points. Needles are
/// lower-case; a leading `\n` anchors the needle to the start of a line. Plain English words are
/// deliberately avoided so that prose stays [`FileType::Text`].
type Indicators = &'static [(&'static str, u32)];

const SCRIPT_THRESHOLD: u32 = 3;

const POWERSHELL: Indicators = &[
    ("[cmdletbinding", 3),
    ("$psscriptroot", 3),
    ("set-strictmode", 3),
    ("$erroractionpreference", 3),
    ("invoke-expression", 3),
    ("invoke-webrequest", 3),
    ("param(", 2),
    ("write-host", 2),
    ("write-output", 2),
    ("$env:", 2),
    ("new-object", 2),
    ("import-module", 2),
    ("#requires", 2),
    ("get-childitem", 2),
    ("get-content", 2),
    ("foreach-object", 2),
    ("where-object", 2),
    ("start-process", 2),
    ("$null", 2),
    ("-executionpolicy", 2),
    ("frombase64string", 2),
    ("out-null", 2),
    ("-erroraction", 2),
    ("iex ", 2),
    ("iex(", 2),
    (" -eq ", 1),
    (" -ne ", 1),
    ("$_", 1),
    ("[system.", 1),
];

const VBSCRIPT: Indicators = &[
    ("on error resume next", 3),
    ("option explicit", 3),
    ("createobject(", 2),
    ("end sub", 2),
    ("end function", 2),
    ("end if", 2),
    ("msgbox", 2),
    ("vbcrlf", 2),
    ("wscript.", 1),
    ("\ndim ", 1),
    ("\nsub ", 1),
    ("chr(", 1),
    ("execute(", 1),
];

const JAVASCRIPT: Indicators = &[
    ("new activexobject", 3),
    ("'use strict'", 3),
    ("\"use strict\"", 3),
    ("module.exports", 3),
    ("function(", 2),
    ("===", 2),
    ("});", 2),
    ("console.log", 2),
    ("require(", 2),
    ("typeof ", 2),
    (".prototype.", 2),
    ("var ", 1),
    ("const ", 1),
    (") {", 1),
    ("){", 1),
    ("=>", 1),
    ("};", 1),
    ("document.", 1),
    ("window.", 1),
    ("eval(", 1),
    ("wscript.", 1),
    ("catch (", 1),
    ("catch(", 1),
];

const BATCH: Indicators = &[
    ("\n@echo off", 3),
    ("\n@echo on", 3),
    ("setlocal", 2),
    ("endlocal", 2),
    ("%~dp0", 2),
    ("if errorlevel", 2),
    ("%errorlevel%", 2),
    ("if not exist", 2),
    ("exit /b", 2),
    ("\nrem ", 1),
    ("\n::", 1),
    ("\ngoto ", 1),
    ("goto :", 1),
    ("\nset ", 1),
    ("\ncall ", 1),
    ("\n@", 1),
    ("cmd /c", 1),
    ("\necho ", 1),
];

fn indicator_score(text: &str, indicators: Indicators) -> u32 {
    indicators
        .iter()
        .filter(|(needle, _)| text.contains(needle))
        .fold(0u32, |acc, (_, weight)| acc.saturating_add(*weight))
}

/// Script heuristics on the first few KiB of text; falls back to `Text` / `Unknown`.
fn detect_text(data: &[u8]) -> FileType {
    let Some(text) = sniff_text(data) else {
        return FileType::Unknown;
    };
    // Lower-case, normalize line ends and prepend a newline so that `\n`-anchored needles also
    // match on the first line.
    let mut norm = String::with_capacity(text.len().saturating_add(1));
    norm.push('\n');
    for c in text.chars().filter(|&c| c != '\r') {
        norm.extend(c.to_lowercase());
    }
    let trimmed = norm.trim_start();
    if ["<!doctype html", "<html", "<hta:application", "<script"]
        .iter()
        .any(|p| trimmed.starts_with(p))
        || norm.contains("<hta:application")
        || (norm.contains("<html") && (norm.contains("<head") || norm.contains("<body")))
        || (norm.contains("<script") && norm.contains("</script>"))
    {
        return FileType::Html;
    }
    // Ties resolve in this order (first wins).
    let candidates = [
        (FileType::PowerShell, POWERSHELL),
        (FileType::VbScript, VBSCRIPT),
        (FileType::JavaScript, JAVASCRIPT),
        (FileType::Batch, BATCH),
    ];
    let mut best = (FileType::Text, 0u32);
    for (ty, indicators) in candidates {
        let score = indicator_score(&norm, indicators);
        if score >= SCRIPT_THRESHOLD && score > best.1 {
            best = (ty, score);
        }
    }
    best.0
}

/// What an extension promises about the content.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtClass {
    /// Office/PDF documents, images, audio/video: must not be executables or scripts.
    Passive,
    /// Plain-text extensions: must not be native executables. A script inside a `.txt` is still
    /// text, and the script heuristics are too coarse to flag prose with code snippets.
    PlainText,
}

fn ext_class(ext: &str) -> Option<ExtClass> {
    const PASSIVE: &[&str] = &[
        // documents
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "ods", "odp",
        // images
        "jpg", "jpeg", "png", "gif", "bmp", "ico", "tif", "tiff", "webp",
        // audio / video
        "mp3", "mp4", "m4a", "avi", "mkv", "mov", "wav", "wmv", "flac", "ogg", "webm",
    ];
    const PLAIN: &[&str] = &["txt", "csv", "log"];
    if PASSIVE.contains(&ext) {
        Some(ExtClass::Passive)
    } else if PLAIN.contains(&ext) {
        Some(ExtClass::PlainText)
    } else {
        None
    }
}

/// Lower-cased final extension of `name`, the way the Windows shell sees it (path components
/// and trailing dots/spaces are ignored).
fn final_extension(name: &str) -> Option<String> {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let file = file.trim_end_matches(['.', ' ']);
    let (stem, ext) = file.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.trim().to_lowercase())
}

/// Emits a signal when extension and content disagree (e.g. `invoice.pdf` is actually a PE).
///
/// [`EXT_MISMATCH_ID`] (Suspicious, 20, ATT&CK T1036.008) is emitted when the extension promises
/// a document, image, audio/video or plain-text file but the content is a native executable
/// ([`FileType::Pe`], [`FileType::Mz`], [`FileType::Elf`]) or — for non-text extensions — a
/// script ([`FileType::is_script`]). HTML content is never flagged: HTML saved as `.doc`/`.xls`
/// and error pages saved under a media extension are common and benign. Consistent or unknown
/// pairs give `None`. Extension matching is case-insensitive.
#[must_use]
pub fn ext_mismatch(name: &str, ty: FileType) -> Option<Signal> {
    let ext = final_extension(name)?;
    let class = ext_class(&ext)?;
    let native = matches!(ty, FileType::Pe | FileType::Mz | FileType::Elf);
    let mismatch = native || (ty.is_script() && class == ExtClass::Passive);
    if !mismatch {
        return None;
    }
    let what = match ty {
        FileType::Pe => "a Windows PE executable",
        FileType::Mz => "a DOS/MZ executable",
        FileType::Elf => "an ELF executable",
        FileType::PowerShell => "a PowerShell script",
        FileType::JavaScript => "a JavaScript/JScript script",
        FileType::VbScript => "a VBScript script",
        _ => "a batch script",
    };
    Some(
        Signal::suspicious(
            SignalSource::FileType,
            // Magic-byte matches are reliable; script detection is a heuristic.
            if native { 90 } else { 60 },
            EXT_MISMATCH_SCORE,
            EXT_MISMATCH_ID,
            format!("extension .{ext} does not match the content, which is {what}"),
        )
        .with_attack(["T1036.008"]),
    )
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use std::io::{Cursor, Write};

    use av_core::Direction;

    use super::*;

    fn zip_of(names: &[&str], method: zip::CompressionMethod) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default().compression_method(method);
        for name in names {
            w.start_file(*name, opts).unwrap();
            w.write_all(b"some entry content, some entry content")
                .unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// `MZ` stub with `e_lfanew` = 0x80 and a `PE\0\0` signature there.
    fn pe_stub() -> Vec<u8> {
        let mut d = vec![0u8; 0x100];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d
    }

    fn at(offset: usize, magic: &[u8]) -> Vec<u8> {
        let mut d = vec![0u8; offset + magic.len() + 16];
        d[offset..offset + magic.len()].copy_from_slice(magic);
        d
    }

    fn utf16le(s: &str, bom: bool) -> Vec<u8> {
        let mut out = if bom { vec![0xff, 0xfe] } else { Vec::new() };
        out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        out
    }

    const PS: &str =
        "param([string]$Path)\r\n$ErrorActionPreference = 'Stop'\r\nWrite-Host $Path\r\n";
    const JS: &str =
        "'use strict';\nvar fs = require('fs');\nfunction run(a) {\n  return a === 1;\n}\n";
    const VBS: &str =
        "Option Explicit\nDim sh\nSet sh = CreateObject(\"WScript.Shell\")\nMsgBox \"hi\"\n";
    const BAT: &str = "@echo off\r\nsetlocal\r\nrem build\r\necho done\r\nexit /b 0\r\n";

    #[test]
    fn detects_every_variant() {
        use zip::CompressionMethod::{Deflated, Stored};
        let lnk = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46\x9b\x00";
        let cases: Vec<(&str, Vec<u8>, FileType)> = vec![
            ("pe", pe_stub(), FileType::Pe),
            ("mz", b"MZ\x90\x00\x03\x00".to_vec(), FileType::Mz),
            ("elf", b"\x7fELF\x02\x01\x01\x00".to_vec(), FileType::Elf),
            (
                "zip",
                zip_of(&["a.txt", "dir/b.bin"], Deflated),
                FileType::Zip,
            ),
            ("empty zip", zip_of(&[], Stored), FileType::Zip),
            (
                "ooxml",
                zip_of(&["[Content_Types].xml", "word/document.xml"], Deflated),
                FileType::Ooxml,
            ),
            (
                "jar",
                zip_of(&["META-INF/MANIFEST.MF", "a/B.class"], Deflated),
                FileType::Jar,
            ),
            (
                "apk",
                zip_of(
                    &["META-INF/MANIFEST.MF", "AndroidManifest.xml", "classes.dex"],
                    Deflated,
                ),
                FileType::Apk,
            ),
            (
                "apk by dex, stored",
                zip_of(&["res/a.png", "classes.dex"], Stored),
                FileType::Apk,
            ),
            (
                "msix",
                zip_of(&["[Content_Types].xml", "AppxManifest.xml"], Deflated),
                FileType::Msix,
            ),
            (
                "7z",
                b"7z\xbc\xaf\x27\x1c\x00\x04".to_vec(),
                FileType::SevenZip,
            ),
            (
                "rar4",
                b"Rar!\x1a\x07\x00\xcf\x90\x73".to_vec(),
                FileType::Rar4,
            ),
            (
                "rar5",
                b"Rar!\x1a\x07\x01\x00\x33\x92".to_vec(),
                FileType::Rar5,
            ),
            (
                "gzip",
                b"\x1f\x8b\x08\x00\x00\x00\x00\x00".to_vec(),
                FileType::Gzip,
            ),
            ("tar", at(257, b"ustar\x0000"), FileType::Tar),
            ("gnu tar", at(257, b"ustar  \0"), FileType::Tar),
            (
                "cab",
                b"MSCF\0\0\0\0\x10\x00\x00\x00".to_vec(),
                FileType::Cab,
            ),
            (
                "cfb",
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x00".to_vec(),
                FileType::Cfb,
            ),
            (
                "pdf",
                b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec(),
                FileType::Pdf,
            ),
            (
                "pdf after junk",
                [&b"\x00\x01junk junk\n"[..], b"%PDF-1.4\n"].concat(),
                FileType::Pdf,
            ),
            ("lnk", lnk.to_vec(), FileType::Lnk),
            ("iso", at(0x8001, b"CD001"), FileType::Iso),
            (
                "iso (boot record first)",
                at(0x8801, b"CD001"),
                FileType::Iso,
            ),
            (
                "iso (third descriptor)",
                at(0x9001, b"CD001"),
                FileType::Iso,
            ),
            ("rtf", b"{\\rtf1\\ansi hello}".to_vec(), FileType::Rtf),
            ("powershell", PS.as_bytes().to_vec(), FileType::PowerShell),
            (
                "powershell utf-16 bom",
                utf16le(PS, true),
                FileType::PowerShell,
            ),
            (
                "powershell utf-16 no bom",
                utf16le(PS, false),
                FileType::PowerShell,
            ),
            (
                "powershell utf-8 bom",
                [&b"\xef\xbb\xbf"[..], PS.as_bytes()].concat(),
                FileType::PowerShell,
            ),
            ("javascript", JS.as_bytes().to_vec(), FileType::JavaScript),
            (
                "jscript dropper",
                b"var s = new ActiveXObject(\"WScript.Shell\");\ns.Run(\"calc\");\n".to_vec(),
                FileType::JavaScript,
            ),
            ("vbscript", VBS.as_bytes().to_vec(), FileType::VbScript),
            ("batch", BAT.as_bytes().to_vec(), FileType::Batch),
            (
                "html",
                b"<!DOCTYPE html>\n<html><head></head><body>x</body></html>".to_vec(),
                FileType::Html,
            ),
            (
                "hta",
                b"<head><HTA:APPLICATION id=\"x\"/></head><script>var a;</script>".to_vec(),
                FileType::Html,
            ),
            (
                "text",
                b"Dear all,\nplease let me know when the function room is free.\nRegards\n"
                    .to_vec(),
                FileType::Text,
            ),
            (
                "text utf-8",
                "Merhaba dünya, çğıöşü.\n".as_bytes().to_vec(),
                FileType::Text,
            ),
            ("empty", Vec::new(), FileType::Unknown),
            (
                "binary",
                vec![0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 0x10],
                FileType::Unknown,
            ),
            ("zeros", vec![0u8; 5000], FileType::Unknown),
        ];
        for (label, data, expected) in cases {
            assert_eq!(detect(&data), expected, "case: {label}");
        }
    }

    #[test]
    fn zip_subtype_from_local_headers_when_central_directory_is_missing() {
        let full = zip_of(
            &["[Content_Types].xml", "xl/workbook.xml"],
            zip::CompressionMethod::Stored,
        );
        // Cut inside the second local entry: no central directory, no EOCD.
        let cut = &full[..full.len() / 2];
        assert_eq!(detect(cut), FileType::Ooxml);
    }

    #[test]
    fn polyglot_mz_and_zip_is_pe() {
        let mut d = pe_stub();
        d.extend(zip_of(
            &["[Content_Types].xml"],
            zip::CompressionMethod::Stored,
        ));
        assert_eq!(detect(&d), FileType::Pe);
        // An MZ stub without a PE header followed by a ZIP is still an executable, never a ZIP.
        let mut d = b"MZ".to_vec();
        d.resize(0x40, 0);
        d.extend(zip_of(&["a.txt"], zip::CompressionMethod::Stored));
        assert_eq!(detect(&d), FileType::Mz);
    }

    #[test]
    fn e_lfanew_out_of_bounds_is_mz() {
        for lfanew in [
            0x100u32,
            0xfd,
            0xfe,
            0xff,
            0x7fff_ffff,
            0xffff_fffc,
            u32::MAX,
        ] {
            let mut d = pe_stub();
            d[0x3c..0x40].copy_from_slice(&lfanew.to_le_bytes());
            assert_eq!(detect(&d), FileType::Mz, "e_lfanew {lfanew:#x}");
        }
        // Signature exactly at the end of the buffer is accepted.
        let mut d = pe_stub();
        d[0x3c..0x40].copy_from_slice(&0xfcu32.to_le_bytes());
        d[0xfc..0x100].copy_from_slice(b"PE\0\0");
        assert_eq!(detect(&d), FileType::Pe);
        // In bounds but the signature is wrong.
        let mut d = pe_stub();
        d[0x80..0x84].copy_from_slice(b"PE\0\x01");
        assert_eq!(detect(&d), FileType::Mz);
    }

    #[test]
    fn truncated_headers_never_panic_and_never_upgrade() {
        use zip::CompressionMethod::Deflated;
        let samples: Vec<Vec<u8>> = vec![
            pe_stub(),
            zip_of(
                &["[Content_Types].xml", "AppxManifest.xml", "classes.dex"],
                Deflated,
            ),
            at(257, b"ustar\x0000"),
            b"Rar!\x1a\x07\x01\x00".to_vec(),
            b"7z\xbc\xaf\x27\x1c".to_vec(),
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec(),
            PS.as_bytes().to_vec(),
            utf16le(BAT, true),
        ];
        for sample in &samples {
            for len in 0..sample.len() {
                let _ = detect(&sample[..len]);
            }
        }
        assert_eq!(detect(b"M"), FileType::Text);
        assert_eq!(detect(b"MZ"), FileType::Mz);
        assert_eq!(detect(&pe_stub()[..0x3f]), FileType::Mz);
        assert_eq!(detect(&pe_stub()[..0x83]), FileType::Mz);
        assert_eq!(detect(b"Rar!\x1a\x07"), FileType::Unknown);
        assert_eq!(detect(b"Rar!\x1a\x07\x01"), FileType::Unknown);
        assert_eq!(detect(b"PK\x03"), FileType::Unknown);
        assert_eq!(detect(b"PK\x03\x04"), FileType::Zip);
        assert_eq!(detect(&at(257, b"usta")[..261]), FileType::Unknown);
    }

    #[test]
    fn hostile_zip_offsets_do_not_panic() {
        let good = zip_of(&["META-INF/MANIFEST.MF"], zip::CompressionMethod::Stored);
        let eocd = good.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        for value in [
            0u32,
            1,
            u32::MAX,
            u32::MAX - 1,
            good.len() as u32,
            0x7fff_ffff,
        ] {
            let mut bad = good.clone();
            bad[eocd + 16..eocd + 20].copy_from_slice(&value.to_le_bytes());
            // Local headers still name the manifest.
            assert_eq!(detect(&bad), FileType::Jar);
        }
        // Huge name/extra lengths in the local header.
        let mut bad = good.clone();
        bad[26..30].copy_from_slice(&[0xff; 4]);
        bad[18..22].copy_from_slice(&[0xff; 4]);
        assert_eq!(detect(&bad), FileType::Jar);
    }

    #[test]
    fn container_and_script_classes() {
        assert!(FileType::Msix.is_container());
        assert!(!FileType::Pe.is_container());
        assert!(FileType::Batch.is_script());
        assert!(!FileType::Html.is_script());
    }

    #[test]
    fn ext_mismatch_positive() {
        let cases = [
            ("invoice.pdf", FileType::Pe),
            ("INVOICE.PDF", FileType::Pe),
            ("photo.JpG", FileType::Mz),
            ("song.mp3", FileType::Elf),
            ("report.docx", FileType::PowerShell),
            ("scan.png", FileType::JavaScript),
            ("clip.mp4", FileType::VbScript),
            ("sheet.xlsx", FileType::Batch),
            ("notes.txt", FileType::Pe),
            ("data.csv", FileType::Elf),
            ("C:\\Users\\a\\Desktop\\holiday.jpeg", FileType::Pe),
            ("/tmp/x/readme.txt", FileType::Mz),
            ("invoice.pdf. ", FileType::Pe),
        ];
        for (name, ty) in cases {
            let s =
                ext_mismatch(name, ty).unwrap_or_else(|| panic!("no signal for {name} / {ty:?}"));
            assert_eq!(s.id, EXT_MISMATCH_ID);
            assert_eq!(s.source, SignalSource::FileType);
            assert_eq!(s.direction, Direction::Suspicious);
            assert_eq!(s.score, 20);
            assert_eq!(s.attack, ["T1036.008"]);
        }
    }

    #[test]
    fn ext_mismatch_negative() {
        let cases = [
            ("setup.exe", FileType::Pe),
            ("lib.dll", FileType::Pe),
            ("invoice.pdf", FileType::Pdf),
            ("report.docx", FileType::Ooxml),
            ("report.doc", FileType::Cfb),
            ("report.doc", FileType::Html),
            ("export.xls", FileType::Html),
            ("photo.png", FileType::Unknown),
            ("photo.png", FileType::Html),
            ("notes.txt", FileType::Text),
            ("notes.txt", FileType::JavaScript),
            ("build.log", FileType::Batch),
            ("run.ps1", FileType::PowerShell),
            ("archive.zip", FileType::Pe),
            ("blob.bin", FileType::Pe),
            ("noextension", FileType::Pe),
            (".pdf", FileType::Pe),
            ("pdf.", FileType::Pe),
            ("", FileType::Pe),
            ("dir.pdf/tool", FileType::Pe),
            ("song.mp3", FileType::Zip),
        ];
        for (name, ty) in cases {
            assert!(
                ext_mismatch(name, ty).is_none(),
                "unexpected signal for {name} / {ty:?}"
            );
        }
    }

    #[test]
    fn ext_mismatch_alone_stays_below_suspicious() {
        let s = ext_mismatch("invoice.pdf", FileType::Pe).unwrap();
        let d = av_core::decide(&[s], &av_core::Policy::default());
        assert_eq!(d.verdict, av_core::Verdict::Clean);
    }
}
