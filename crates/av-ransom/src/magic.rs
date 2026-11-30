// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A small table of file-type signatures ("magic numbers") for content evidence (P-VK-7).
//!
//! Only the question "is this still the type it was (or claims to be)?" matters here, so the
//! table is deliberately small and cheap: common user-data formats whose first bytes are fixed.
//! It is not the scanner's file-type layer (`av-scan`), which this crate does not depend on.

use serde::{Deserialize, Serialize};

/// A recognised file type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Magic {
    /// `%PDF-`
    Pdf,
    /// ZIP local header (also OOXML `docx/xlsx/pptx`, ODF, JAR, APK).
    Zip,
    /// OLE2 compound file (legacy `doc/xls/ppt`, MSI).
    Ole2,
    /// PNG.
    Png,
    /// JPEG.
    Jpeg,
    /// GIF.
    Gif,
    /// BMP.
    Bmp,
    /// TIFF (little or big endian).
    Tiff,
    /// RTF.
    Rtf,
    /// 7-Zip.
    SevenZip,
    /// RAR (4 or 5).
    Rar,
    /// gzip.
    Gzip,
    /// SQLite 3 database.
    Sqlite,
    /// ISO-BMFF (`ftyp`: MP4, MOV, HEIC, M4A).
    IsoBmff,
    /// MP3 with an ID3 tag.
    Mp3,
    /// RIFF (WAV, AVI, WEBP).
    Riff,
    /// Ogg.
    Ogg,
    /// FLAC.
    Flac,
    /// Matroska / WebM.
    Matroska,
    /// PE / DOS executable.
    Mz,
    /// ELF executable.
    Elf,
    /// PostScript / EPS.
    PostScript,
    /// XML declaration (`<?xml`).
    Xml,
}

/// `(signature, offset, type)` in match order.
const TABLE: &[(&[u8], usize, Magic)] = &[
    (b"%PDF-", 0, Magic::Pdf),
    (b"PK\x03\x04", 0, Magic::Zip),
    (b"PK\x05\x06", 0, Magic::Zip),
    (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 0, Magic::Ole2),
    (b"\x89PNG\r\n\x1A\n", 0, Magic::Png),
    (b"\xFF\xD8\xFF", 0, Magic::Jpeg),
    (b"GIF87a", 0, Magic::Gif),
    (b"GIF89a", 0, Magic::Gif),
    (b"II*\x00", 0, Magic::Tiff),
    (b"MM\x00*", 0, Magic::Tiff),
    (b"{\\rtf", 0, Magic::Rtf),
    (b"7z\xBC\xAF\x27\x1C", 0, Magic::SevenZip),
    (b"Rar!\x1A\x07", 0, Magic::Rar),
    (b"\x1F\x8B", 0, Magic::Gzip),
    (b"SQLite format 3\x00", 0, Magic::Sqlite),
    (b"ftyp", 4, Magic::IsoBmff),
    (b"ID3", 0, Magic::Mp3),
    (b"RIFF", 0, Magic::Riff),
    (b"OggS", 0, Magic::Ogg),
    (b"fLaC", 0, Magic::Flac),
    (b"\x1A\x45\xDF\xA3", 0, Magic::Matroska),
    (b"%!PS", 0, Magic::PostScript),
    (b"<?xml", 0, Magic::Xml),
    (b"\xEF\xBB\xBF<?xml", 0, Magic::Xml),
    (b"\x7FELF", 0, Magic::Elf),
    (b"MZ", 0, Magic::Mz),
    (b"BM", 0, Magic::Bmp),
];

/// The type whose signature `head` (the first bytes of a file) starts with.
#[must_use]
pub fn detect(head: &[u8]) -> Option<Magic> {
    TABLE.iter().find_map(|(sig, off, m)| {
        let end = off.checked_add(sig.len())?;
        (head.get(*off..end) == Some(*sig)).then_some(*m)
    })
}

/// What a file extension (without the dot, any case) claims about the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The extension implies this signature.
    Typed(Magic),
    /// A text format without a signature (judged by entropy).
    Text,
    /// Nothing known.
    Unknown,
}

/// The claim of extension `ext` (no leading dot; case-insensitive).
#[must_use]
pub fn claim(ext: &str) -> Claim {
    let e = ext.to_ascii_lowercase();
    let typed = match e.as_str() {
        "pdf" => Magic::Pdf,
        "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp"
        | "jar" | "apk" | "epub" => Magic::Zip,
        "doc" | "xls" | "ppt" | "msg" | "msi" => Magic::Ole2,
        "png" => Magic::Png,
        "jpg" | "jpeg" | "jpe" => Magic::Jpeg,
        "gif" => Magic::Gif,
        "bmp" => Magic::Bmp,
        "tif" | "tiff" => Magic::Tiff,
        "rtf" => Magic::Rtf,
        "7z" => Magic::SevenZip,
        "rar" => Magic::Rar,
        "gz" | "tgz" => Magic::Gzip,
        "sqlite" | "sqlite3" | "db3" => Magic::Sqlite,
        "mp4" | "m4a" | "m4v" | "mov" | "heic" => Magic::IsoBmff,
        "wav" | "avi" | "webp" => Magic::Riff,
        "ogg" | "oga" | "ogv" => Magic::Ogg,
        "flac" => Magic::Flac,
        "mkv" | "webm" => Magic::Matroska,
        "exe" | "dll" => Magic::Mz,
        "ps" | "eps" => Magic::PostScript,
        _ => {
            return if matches!(
                e.as_str(),
                "txt"
                    | "csv"
                    | "tsv"
                    | "md"
                    | "log"
                    | "ini"
                    | "cfg"
                    | "conf"
                    | "json"
                    | "xml"
                    | "html"
                    | "htm"
                    | "css"
                    | "js"
                    | "ts"
                    | "py"
                    | "rs"
                    | "c"
                    | "h"
                    | "cpp"
                    | "java"
                    | "cs"
                    | "go"
                    | "sql"
                    | "yaml"
                    | "yml"
                    | "toml"
                    | "tex"
                    | "svg"
                    | "eml"
            ) {
                Claim::Text
            } else {
                Claim::Unknown
            };
        }
    };
    Claim::Typed(typed)
}

/// Whether `ext` is a common, known file type (typed or text); an extension change to an
/// unknown extension is a ransomware hint (P-VK-7).
#[must_use]
pub fn known_extension(ext: &str) -> bool {
    !matches!(claim(ext), Claim::Unknown)
        || matches!(
            ext.to_ascii_lowercase().as_str(),
            "bak" | "tmp" | "old" | "orig" | "part" | "crdownload" | "partial" | "swp"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_and_claims() {
        assert_eq!(detect(b"%PDF-1.7\n"), Some(Magic::Pdf));
        assert_eq!(detect(b"PK\x03\x04\x14\x00"), Some(Magic::Zip));
        assert_eq!(detect(b"\x89PNG\r\n\x1a\n...."), Some(Magic::Png));
        assert_eq!(detect(b"\0\0\0\x18ftypmp42"), Some(Magic::IsoBmff));
        assert_eq!(detect(b"\0\0\0"), None, "too short for ftyp");
        assert_eq!(detect(b""), None);
        assert_eq!(detect(b"hello"), None);
        assert_eq!(claim("DOCX"), Claim::Typed(Magic::Zip));
        assert_eq!(claim("txt"), Claim::Text);
        assert_eq!(claim("locked"), Claim::Unknown);
        assert!(known_extension("bak") && known_extension("PDF"));
        assert!(!known_extension("x7k2q") && !known_extension("avsimlocked"));
    }
}
