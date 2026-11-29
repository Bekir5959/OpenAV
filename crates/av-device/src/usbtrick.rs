// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Heuristics for the root directory of a freshly arrived removable volume.
//!
//! Two classic USB-worm patterns are flagged from a plain directory listing (no file content is
//! read, nothing is executed):
//!
//! * `autorun.inf` in the root (ATT&CK T1091; AutoRun is disabled for USB media on supported
//!   Windows versions, but the file still shows intent and still works for optical media);
//! * the *hidden folder + same-name shortcut* trick: the user's real folder `Photos` is hidden
//!   and a `Photos.lnk` (or `Photos.exe`, …) with a folder icon takes its place; opening it runs
//!   the payload and then shows the folder.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// At most this many findings are returned per listing.
pub const MAX_FINDINGS: usize = 256;

/// Extensions that make a file runnable by double-click and are used as folder decoys.
const DECOY_EXTENSIONS: &[&str] = &[
    "lnk", "exe", "scr", "pif", "com", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "url",
];

/// One entry of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingEntry {
    /// File name (final component).
    pub name: String,
    /// The entry is a directory.
    pub is_dir: bool,
    /// The entry has the hidden attribute (`FILE_ATTRIBUTE_HIDDEN`).
    pub hidden: bool,
}

/// A suspicious pattern in a volume root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum UsbFinding {
    /// An `autorun.inf` file exists.
    AutorunInf {
        /// Its name as listed (case preserved).
        name: String,
    },
    /// A hidden folder has a visible, runnable file of the same name next to it.
    HiddenFolderDecoy {
        /// The hidden folder.
        folder: String,
        /// The shortcut / executable posing as the folder.
        decoy: String,
    },
}

/// Windows ignores trailing dots and spaces in names and compares case-insensitively.
fn normalize(name: &str) -> String {
    name.trim_end_matches(['.', ' ']).to_lowercase()
}

/// Flags `autorun.inf` and hidden-folder decoys in a directory listing. Pure function; the order
/// of the findings follows the order of the listing.
#[must_use]
pub fn usb_root_findings(entries: &[ListingEntry]) -> Vec<UsbFinding> {
    let hidden_dirs: HashMap<String, &str> = entries
        .iter()
        .filter(|e| e.is_dir && e.hidden)
        .map(|e| (normalize(&e.name), e.name.as_str()))
        .collect();

    let mut findings = Vec::new();
    for entry in entries.iter().filter(|e| !e.is_dir) {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        let name = normalize(&entry.name);
        if name == "autorun.inf" {
            findings.push(UsbFinding::AutorunInf {
                name: entry.name.clone(),
            });
            continue;
        }
        // A hidden decoy would not be seen by the user; the trick needs a visible one.
        if entry.hidden {
            continue;
        }
        let Some((stem, ext)) = name.rsplit_once('.') else {
            continue;
        };
        if !DECOY_EXTENSIONS.contains(&ext) {
            continue;
        }
        if let Some(folder) = hidden_dirs.get(&normalize(stem)) {
            findings.push(UsbFinding::HiddenFolderDecoy {
                folder: (*folder).to_string(),
                decoy: entry.name.clone(),
            });
        }
    }
    findings
}

/// At most this many root entries are listed by `list_volume_root` (Windows only).
pub const MAX_ROOT_ENTRIES: usize = 4096;

/// Lists the root directory of a volume for [`usb_root_findings`] (names and attributes only; at
/// most [`MAX_ROOT_ENTRIES`] entries, the rest is ignored).
///
/// # Errors
/// The I/O error of the directory enumeration.
#[cfg(windows)]
pub fn list_volume_root(root: &std::path::Path) -> std::io::Result<Vec<ListingEntry>> {
    use std::os::windows::fs::MetadataExt;

    /// `FILE_ATTRIBUTE_HIDDEN`.
    const HIDDEN: u32 = 0x2;
    /// `FILE_ATTRIBUTE_DIRECTORY`.
    const DIRECTORY: u32 = 0x10;

    let mut entries = Vec::new();
    for entry in std::fs::read_dir(root)?.take(MAX_ROOT_ENTRIES) {
        let entry = entry?;
        // On Windows the attributes come with the directory enumeration: no extra open, and a
        // reparse point is described itself, not its target.
        let attrs = entry.metadata()?.file_attributes();
        entries.push(ListingEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: attrs & DIRECTORY != 0,
            hidden: attrs & HIDDEN != 0,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> ListingEntry {
        ListingEntry {
            name: name.into(),
            is_dir: false,
            hidden: false,
        }
    }

    fn dir(name: &str, hidden: bool) -> ListingEntry {
        ListingEntry {
            name: name.into(),
            is_dir: true,
            hidden,
        }
    }

    #[test]
    fn clean_stick_has_no_findings() {
        let listing = [
            dir("Photos", false),
            dir("System Volume Information", true),
            file("notes.txt"),
            file("Photos.zip"),
            file("setup.exe"),
            file("shortcut.lnk"),
        ];
        assert!(usb_root_findings(&listing).is_empty());
        assert!(usb_root_findings(&[]).is_empty());
    }

    #[test]
    fn flags_autorun_inf() {
        let mut hidden = file("AUTORUN.INF");
        hidden.hidden = true;
        assert_eq!(
            usb_root_findings(&[file("a.txt"), hidden, dir("autorun.inf", false)]),
            vec![UsbFinding::AutorunInf {
                name: "AUTORUN.INF".into()
            }]
        );
        // Trailing dots/spaces name the same file on Windows.
        assert_eq!(usb_root_findings(&[file("autorun.inf. ")]).len(), 1);
        assert!(usb_root_findings(&[file("autorun.inf.txt"), file("my autorun.inf")]).is_empty());
    }

    #[test]
    fn flags_hidden_folder_decoys() {
        let listing = [
            dir("Photos", true),
            dir("Work", true),
            dir("Music", false),
            file("photos.LNK"),
            file("Work.exe"),
            file("Music.lnk"),
            file("Photos.txt"),
            file("Other.lnk"),
        ];
        assert_eq!(
            usb_root_findings(&listing),
            vec![
                UsbFinding::HiddenFolderDecoy {
                    folder: "Photos".into(),
                    decoy: "photos.LNK".into()
                },
                UsbFinding::HiddenFolderDecoy {
                    folder: "Work".into(),
                    decoy: "Work.exe".into()
                },
            ]
        );
    }

    #[test]
    fn decoy_must_be_a_visible_file() {
        let mut hidden_lnk = file("Docs.lnk");
        hidden_lnk.hidden = true;
        assert!(
            usb_root_findings(&[dir("Docs", true), hidden_lnk, dir("Docs.lnk", false)]).is_empty()
        );
        // Folder names with dots: the decoy stem is everything before the last dot.
        assert_eq!(
            usb_root_findings(&[dir("v1.2", true), file("v1.2.lnk")]).len(),
            1
        );
    }

    #[test]
    fn findings_are_capped() {
        let mut listing = Vec::new();
        for i in 0..MAX_FINDINGS + 50 {
            listing.push(dir(&format!("d{i}"), true));
            listing.push(file(&format!("d{i}.lnk")));
        }
        assert_eq!(usb_root_findings(&listing).len(), MAX_FINDINGS);
    }

    #[cfg(windows)]
    #[test]
    fn lists_a_directory() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("autorun.inf"), b"[autorun]").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        let listing = list_volume_root(d.path()).unwrap();
        assert_eq!(listing.len(), 2);
        assert_eq!(usb_root_findings(&listing).len(), 1);
    }
}
