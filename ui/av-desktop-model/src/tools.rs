// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! View models of the command-line tools the app runs as the signed-in user (Phase 12 WP F2,
//! D-318): ransomware family identification (`av-cli recover identify --jsonl`) and capture
//! analysis (`av-cli net pcap`). The tool parses the hostile files in its own process; the app
//! only reads the tool's bounded output, and every string is shown as text.

use serde::{Deserialize, Serialize};

use crate::view::{Word, display_path};

/// Most families shown.
pub const MAX_FAMILIES: usize = 20;
/// Most lines of capture output shown.
pub const MAX_LINES: usize = 500;
/// Longest line kept.
const MAX_LINE: usize = 1000;

#[derive(Debug, Deserialize)]
struct Report {
    files_examined: u64,
    files_unreadable: u64,
    truncated: bool,
    ransom_notes: Vec<String>,
    candidates: Vec<Candidate>,
    disclaimer: String,
}

#[derive(Debug, Deserialize)]
struct Candidate {
    name: String,
    strength: usize,
    evidence: Vec<Evidence>,
    decryptors: Vec<Reference>,
}

#[derive(Debug, Deserialize)]
struct Evidence {
    kind: String,
    files: u64,
    examples: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Reference {
    title: String,
    url: String,
    note: String,
}

/// A decryptor reference (shown as text: the app opens no address from a database).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecryptorRow {
    /// What it is.
    pub title: String,
    /// The address, to copy.
    pub url: String,
    /// Limits.
    pub note: String,
}

/// One candidate family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyRow {
    /// Family name.
    pub name: String,
    /// `Strong hint` (3 kinds of evidence), `Hint` (2), `Weak hint` (1).
    pub word: Word,
    /// `Encrypted file names: 214 files (report.docx.lockbit) · …`.
    pub evidence: Vec<String>,
    /// Decryptor references; empty: none known.
    pub decryptors: Vec<DecryptorRow>,
}

/// The identification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentifyView {
    /// `1,204 files examined · 3 unreadable`.
    pub summary: String,
    /// Ransom notes found (DOS paths).
    pub notes: Vec<String>,
    /// Candidate families, strongest first.
    pub families: Vec<FamilyRow>,
    /// The tool's own disclaimer (identification is a hint; no promise of decryption).
    pub disclaimer: String,
}

fn cut(s: &str) -> String {
    match s.char_indices().nth(MAX_LINE) {
        Some((i, _)) => format!("{}…", s.get(..i).unwrap_or_default()),
        None => s.to_owned(),
    }
}

fn evidence_kind(k: &str) -> &'static str {
    match k {
        "encrypted_name" | "EncryptedName" => "Encrypted file names",
        "note_name" | "NoteName" => "Ransom note names",
        "marker" | "Marker" => "Markers in file content",
        _ => "Other evidence",
    }
}

/// The identification result from the tool's JSON line.
///
/// # Errors
/// Output that is not the tool's report.
pub fn identify(json: &str) -> Result<IdentifyView, String> {
    let r: Report =
        serde_json::from_str(json.trim()).map_err(|e| format!("unexpected tool output: {e}"))?;
    let mut summary = format!("{} files examined", crate::format::count(r.files_examined));
    if r.files_unreadable > 0 {
        summary.push_str(&format!(
            " \u{b7} {} unreadable",
            crate::format::count(r.files_unreadable)
        ));
    }
    if r.truncated {
        summary.push_str(" \u{b7} stopped at the file limit");
    }
    let mut candidates = r.candidates;
    candidates.sort_by_key(|c| std::cmp::Reverse(c.strength));
    candidates.truncate(MAX_FAMILIES);
    Ok(IdentifyView {
        summary,
        notes: r
            .ransom_notes
            .iter()
            .take(MAX_FAMILIES)
            .map(|n| cut(&display_path(n)))
            .collect(),
        families: candidates
            .into_iter()
            .map(|c| FamilyRow {
                name: cut(&c.name),
                word: match c.strength {
                    0 | 1 => Word {
                        text: "Weak hint",
                        tone: "muted",
                    },
                    2 => Word {
                        text: "Hint",
                        tone: "warn",
                    },
                    _ => Word {
                        text: "Strong hint",
                        tone: "danger",
                    },
                },
                evidence: c
                    .evidence
                    .iter()
                    .take(8)
                    .map(|e| {
                        let examples: Vec<String> =
                            e.examples.iter().take(3).map(|x| cut(x)).collect();
                        let mut line = format!(
                            "{}: {} {}",
                            evidence_kind(&e.kind),
                            crate::format::count(e.files),
                            if e.files == 1 { "file" } else { "files" }
                        );
                        if !examples.is_empty() {
                            line.push_str(&format!(" ({})", examples.join(", ")));
                        }
                        line
                    })
                    .collect(),
                decryptors: c
                    .decryptors
                    .iter()
                    .take(8)
                    .map(|d| DecryptorRow {
                        title: cut(&d.title),
                        url: cut(&d.url),
                        note: cut(&d.note),
                    })
                    .collect(),
            })
            .collect(),
        disclaimer: cut(&r.disclaimer),
    })
}

/// Most deleted files shown.
pub const MAX_DELETED: usize = 2000;

#[derive(Debug, Deserialize)]
struct Deleted {
    record: u64,
    sequence: u16,
    name: String,
    path: String,
    size: u64,
    state: String,
    #[serde(default)]
    reused: u64,
    #[serde(default)]
    total: u64,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Deserialize)]
struct DeletedSummary {
    summary: DeletedCounts,
}

#[derive(Debug, Deserialize)]
struct DeletedCounts {
    listed: u64,
    not_listed: u64,
    records_examined: u64,
    stopped_by: Option<String>,
    limits: String,
}

/// One deleted file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeletedRow {
    /// MFT record number (for the extraction).
    pub record: u64,
    /// Its sequence number (for the extraction).
    pub sequence: u16,
    /// File name (also the suggested name of the recovered file).
    pub name: String,
    /// Path on the volume.
    pub path: String,
    /// `12.1 KB`.
    pub size: String,
    /// `Recoverable`, `May be overwritten`, `Partly lost`, `Not supported`.
    pub word: Word,
    /// Why, in a few words.
    pub detail: String,
    /// The app offers "Recover" for it.
    pub recoverable: bool,
}

/// The deleted files of a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeletedView {
    /// Deleted files, most recoverable first, at most [`MAX_DELETED`].
    pub rows: Vec<DeletedRow>,
    /// `214 deleted files · 3,901 records examined`.
    pub summary: String,
    /// The tool's statement of what is never promised.
    pub limits: String,
}

/// The deleted files from the tool's JSON lines (`recover undelete list --jsonl`).
///
/// # Errors
/// Output without the tool's summary line.
pub fn deleted(jsonl: &str) -> Result<DeletedView, String> {
    let mut rows = Vec::new();
    let mut counts = None;
    for line in jsonl.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(d) = serde_json::from_str::<Deleted>(line) {
            if rows.len() >= MAX_DELETED {
                continue;
            }
            let (text, tone, detail, recoverable) = match d.state.as_str() {
                "resident" => (
                    "Recoverable",
                    "plain",
                    "kept inside its file record".to_owned(),
                    true,
                ),
                "clusters_free" => (
                    "May be overwritten",
                    "warn",
                    "its space is free; the content may have been overwritten since".to_owned(),
                    true,
                ),
                "partly_reused" => (
                    "Partly lost",
                    "danger",
                    format!(
                        "{} of {} clusters belong to another file now",
                        d.reused, d.total
                    ),
                    false,
                ),
                _ => ("Not supported", "muted", cut(&d.reason), false),
            };
            rows.push(DeletedRow {
                record: d.record,
                sequence: d.sequence,
                name: cut(&d.name),
                path: cut(&d.path),
                size: crate::format::size(d.size),
                word: Word { text, tone },
                detail,
                recoverable,
            });
        } else if let Ok(s) = serde_json::from_str::<DeletedSummary>(line) {
            counts = Some(s.summary);
        } else {
            return Err("unexpected tool output".into());
        }
    }
    let c = counts.ok_or("the tool's list ended without its summary")?;
    rows.sort_by_key(|r| match r.word.text {
        "Recoverable" => 0,
        "May be overwritten" => 1,
        "Partly lost" => 2,
        _ => 3,
    });
    let mut summary = format!(
        "{} deleted files \u{b7} {} records examined",
        crate::format::count(c.listed),
        crate::format::count(c.records_examined)
    );
    if c.not_listed > 0 {
        summary.push_str(&format!(
            " \u{b7} {} more not listed",
            crate::format::count(c.not_listed)
        ));
    }
    if let Some(why) = c.stopped_by {
        summary.push_str(&format!(" \u{b7} stopped: {}", cut(&why)));
    }
    Ok(DeletedView {
        rows,
        summary,
        limits: cut(&c.limits),
    })
}

/// The capture analysis result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaptureView {
    /// `Malicious`, `Suspicious`, `Findings`, `Nothing found`, `Failed`.
    pub word: Word,
    /// The tool's lines (findings, facts, the summary), at most [`MAX_LINES`].
    pub lines: Vec<String>,
    /// Lines left out.
    pub more: usize,
}

/// The capture analysis result from the tool's exit code (0 nothing, 1 findings, 2 malicious,
/// other: failed) and its text output.
#[must_use]
pub fn capture(code: i32, text: &str) -> CaptureView {
    let all: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let more = all.len().saturating_sub(MAX_LINES);
    // The summary is at the end: keep the last lines when the output is long.
    let lines = all
        .iter()
        .skip(more)
        .map(|l| cut(l))
        .collect::<Vec<String>>();
    CaptureView {
        word: match code {
            0 => Word {
                text: "Nothing found",
                tone: "plain",
            },
            1 => Word {
                text: "Findings",
                tone: "warn",
            },
            2 => Word {
                text: "Malicious",
                tone: "danger",
            },
            _ => Word {
                text: "Failed",
                tone: "muted",
            },
        },
        lines,
        more,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"{"files_examined":1204,"files_unreadable":3,"truncated":false,
        "ransom_notes":["\\\\?\\C:\\Users\\u\\Desktop\\README.txt"],
        "candidates":[
          {"id":"weak","name":"Weak family","strength":1,"evidence":[{"kind":"note_name","files":1,"examples":["HOW_TO.txt"]}],"decryptors":[]},
          {"id":"lb","name":"LockBit","strength":3,"evidence":[{"kind":"encrypted_name","files":214,"examples":["a.docx.lockbit","b.xlsx.lockbit","c","d"]}],
           "decryptors":[{"title":"No Ransom","url":"https://www.nomoreransom.org/","note":"3.0 only"}]}],
        "general_references":[],"disclaimer":"Identification is a hint."}"#;

    #[test]
    fn identify_orders_families_and_keeps_text_bounded() {
        let v = identify(REPORT).unwrap();
        assert_eq!(v.summary, "1,204 files examined \u{b7} 3 unreadable");
        assert_eq!(v.notes, ["C:\\Users\\u\\Desktop\\README.txt"]);
        assert_eq!(v.families[0].name, "LockBit");
        assert_eq!(v.families[0].word.text, "Strong hint");
        assert_eq!(
            v.families[0].evidence,
            ["Encrypted file names: 214 files (a.docx.lockbit, b.xlsx.lockbit, c)"]
        );
        assert_eq!(
            v.families[0].decryptors[0].url,
            "https://www.nomoreransom.org/"
        );
        assert_eq!(v.families[1].word.text, "Weak hint");
        assert_eq!(v.disclaimer, "Identification is a hint.");
        assert!(identify("not json").is_err());
        let long = REPORT.replace("LockBit", &"x".repeat(5000));
        assert!(identify(&long).unwrap().families[0].name.chars().count() <= MAX_LINE + 1);
    }

    #[test]
    fn deleted_files_are_ordered_by_what_can_be_recovered() {
        let jsonl = concat!(
            r#"{"record":40,"sequence":2,"name":"a.docx","path":"\\Users\\a.docx","size":12345,"modified":null,"state":"partly_reused","reused":3,"total":4}"#,
            "\n",
            r#"{"record":41,"sequence":1,"name":"b.txt","path":"\\b.txt","size":10,"modified":null,"state":"resident"}"#,
            "\n",
            r#"{"record":42,"sequence":1,"name":"c.bin","path":"\\c.bin","size":0,"modified":null,"state":"unsupported","reason":"compressed"}"#,
            "\n",
            r#"{"summary":{"listed":3,"not_listed":5,"records_examined":900,"records_empty":1,"records_damaged":0,"stopped_by":null,"limits":"Recovery is never promised."}}"#,
        );
        let v = deleted(jsonl).unwrap();
        let names: Vec<&str> = v.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["b.txt", "a.docx", "c.bin"]);
        assert!(v.rows[0].recoverable && !v.rows[1].recoverable && !v.rows[2].recoverable);
        assert_eq!(
            v.rows[1].detail,
            "3 of 4 clusters belong to another file now"
        );
        assert_eq!(v.rows[2].detail, "compressed");
        assert_eq!((v.rows[0].record, v.rows[0].sequence), (41, 1));
        assert_eq!(
            v.summary,
            "3 deleted files \u{b7} 900 records examined \u{b7} 5 more not listed"
        );
        assert_eq!(v.limits, "Recovery is never promised.");
        assert!(deleted("").is_err(), "no summary: the list is not complete");
        assert!(deleted("garbage").is_err());
    }

    #[test]
    fn capture_words_and_long_output() {
        assert_eq!(capture(0, "a\n\nb\n").lines, ["a", "b"]);
        assert_eq!(capture(0, "").word.text, "Nothing found");
        assert_eq!(capture(1, "").word.text, "Findings");
        assert_eq!(capture(2, "").word.tone, "danger");
        assert_eq!(capture(3, "error").word.text, "Failed");
        let text: String = (0..600).map(|i| format!("line {i}\n")).collect();
        let v = capture(0, &text);
        assert_eq!((v.lines.len(), v.more), (MAX_LINES, 100));
        assert_eq!(v.lines.last().unwrap(), "line 599");
    }
}
