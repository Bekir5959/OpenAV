// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Ransom-note recognition (D-140). Own patterns, written from the common structure of ransom
//! notes (a claim that files were encrypted, an offer to decrypt, a payment demand, a contact
//! channel, a key or victim id, threats); no third-party note corpus is copied or committed
//! (notes can name victims).
//!
//! The input is hostile: at most [`MAX_NOTE_BYTES`] are looked at, UTF-16LE is recognised by its
//! byte-order mark or zero pattern, everything else is read as lossy UTF-8; matching is
//! case-insensitive on ASCII-lowered text with whitespace runs collapsed. Fuzz target
//! `ransom_note`.

use serde::Serialize;

/// Bytes of a candidate note that are examined.
pub const MAX_NOTE_BYTES: usize = 64 * 1024;
/// Distinct pattern groups a note needs (one of them the encryption claim or the decryption
/// offer).
pub const MIN_GROUPS: usize = 3;

/// `(group name, phrases)`; a group matches when any phrase occurs.
const GROUPS: &[(&str, &[&str])] = &[
    (
        "encrypted-claim",
        &[
            "files have been encrypted",
            "files are encrypted",
            "files were encrypted",
            "have been encrypted",
            "encrypted all your",
            "files are locked",
            "have been locked",
            "your network has been",
            "all your data",
        ],
    ),
    (
        "decrypt-offer",
        &[
            "decrypt",
            "recover your files",
            "restore your files",
            "get your files back",
            "return your files",
        ],
    ),
    (
        "payment",
        &[
            "bitcoin", " btc", "monero", " xmr", "ransom", "payment", "pay us", "wallet",
        ],
    ),
    (
        "contact",
        &[
            ".onion",
            "tor browser",
            "torproject",
            "protonmail",
            "onionmail",
            "tox id",
            "telegram",
            "contact us",
            "write to us",
        ],
    ),
    (
        "key-or-id",
        &[
            "private key",
            "unique key",
            "decryption key",
            "personal id",
            "your id",
            "victim id",
        ],
    ),
    (
        "threat",
        &[
            "do not rename",
            "don't rename",
            "do not try",
            "don't try",
            "permanently",
            "will be lost",
            "publish your",
            "leak",
            "deadline",
            "price will",
        ],
    ),
];

/// The groups a text matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoteMatch {
    /// Matched group names, in table order.
    pub groups: Vec<&'static str>,
}

impl NoteMatch {
    /// Whether this looks like a ransom note: at least [`MIN_GROUPS`] groups, one of them the
    /// encryption claim or the decryption offer.
    #[must_use]
    pub fn is_note(&self) -> bool {
        self.groups.len() >= MIN_GROUPS
            && self
                .groups
                .iter()
                .any(|g| *g == "encrypted-claim" || *g == "decrypt-offer")
    }
}

/// Lower-cased, whitespace-collapsed text of the first [`MAX_NOTE_BYTES`] of `bytes`.
fn normalize(bytes: &[u8]) -> String {
    let bytes = bytes.get(..MAX_NOTE_BYTES).unwrap_or(bytes);
    let utf16 = bytes.starts_with(&[0xFF, 0xFE])
        || (bytes.len() >= 8
            && bytes
                .chunks_exact(2)
                .take(32)
                .filter(|c| c.get(1) == Some(&0))
                .count()
                >= 24);
    let raw: String = if utf16 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| {
                u16::from_le_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                ])
            })
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    let mut out = String::with_capacity(raw.len().min(MAX_NOTE_BYTES));
    let mut space = false;
    for c in raw.chars() {
        if c.is_whitespace() || c.is_control() {
            space = true;
            continue;
        }
        if space && !out.is_empty() {
            out.push(' ');
        }
        space = false;
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Matches the note patterns against the beginning of `bytes`.
#[must_use]
pub fn match_note(bytes: &[u8]) -> NoteMatch {
    let text = format!(" {} ", normalize(bytes));
    let groups = GROUPS
        .iter()
        .filter(|(_, phrases)| phrases.iter().any(|p| text.contains(p)))
        .map(|(g, _)| *g)
        .collect();
    NoteMatch { groups }
}

/// Whether a new file's name looks like a note (`README`, `DECRYPT`, `RESTORE`, `HOW_TO`, …
/// with a text, HTML or HTA extension). Only such files are read and matched by the embedder.
#[must_use]
pub fn note_name_hint(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let Some((stem, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    matches!(ext, "txt" | "html" | "htm" | "hta" | "rtf" | "md")
        && [
            "readme",
            "read_me",
            "read-me",
            "decrypt",
            "restore",
            "recover",
            "how_to",
            "how-to",
            "howto",
            "help",
            "instruction",
            "ransom",
            "unlock",
            "files",
            "!!!",
        ]
        .iter()
        .any(|k| stem.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTE: &str = "!!! ATTENTION !!!\r\n\r\nAll your files have been ENCRYPTED with a strong \
        algorithm. To get your files back you need our decryption key.\nPay 0.1 Bitcoin to the \
        wallet below and contact us through the Tor Browser. Do not rename the files or they will \
        be lost permanently.\nYour ID: 12345";

    #[test]
    fn a_typical_note_matches() {
        let m = match_note(NOTE.as_bytes());
        assert!(m.is_note(), "{m:?}");
        assert!(m.groups.len() >= 5, "{m:?}");
        // UTF-16LE with a BOM.
        let mut u16 = vec![0xFF, 0xFE];
        u16.extend(NOTE.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(match_note(&u16).is_note());
    }

    #[test]
    fn ordinary_documents_do_not_match() {
        for text in [
            "Meeting notes: we will decrypt the backup tapes next week.",
            "README\n\nBuild with cargo build. Bitcoin support is optional.",
            "Invoice 2024-11: payment due in 30 days. Contact us for questions.",
            "",
        ] {
            assert!(!match_note(text.as_bytes()).is_note(), "{text}");
        }
        assert!(!match_note(&[0xFF; 100_000]).is_note());
    }

    #[test]
    fn note_names() {
        for n in [
            "README.txt",
            "HOW_TO_DECRYPT.html",
            "!!!RESTORE-FILES!!!.hta",
            "decrypt-me.TXT",
        ] {
            assert!(note_name_hint(n), "{n}");
        }
        for n in ["report.docx", "readme", "notes.txt", "photo.jpg"] {
            assert!(!note_name_hint(n), "{n}");
        }
    }

    #[test]
    fn only_the_prefix_is_examined() {
        let mut big = vec![b'x'; MAX_NOTE_BYTES];
        big.extend_from_slice(NOTE.as_bytes());
        assert!(match_note(&big).groups.is_empty());
    }
}
