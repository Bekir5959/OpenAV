// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli recover`: the post-infection recovery assistant (Phase 8 WP E, D-150..D-153).
//!
//! ```text
//! av-cli recover shadows [--format human|jsonl]                       (Windows, admin)
//! av-cli recover shadow-copy --shadow DEVICE --path PATH --to NEWFILE  (Windows, admin)
//! av-cli recover undelete list --volume C:|IMAGE [--name S] [--ext E]... [--min-size N]
//! av-cli recover undelete extract --volume C:|IMAGE --record N --sequence S --to NEWFILE
//! av-cli recover identify [--families FILE] [--format human|jsonl] <PATH>...
//! ```
//!
//! Everything reads; the only writes are new files the user names (create-new, never an
//! overwrite). An undelete output on the examined volume is refused (it could overwrite the very
//! clusters being recovered). Every report carries the honest limits of recovery.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use av_ransom::note::{MAX_NOTE_BYTES, match_note, note_name_hint};
use av_ransom::recovery::family::{self, Candidate, FamilyDb, Identifier};
use av_ransom::recovery::undelete::{Filter, NtfsVolume, UndeleteLimits};
use av_ransom::recovery::volume::FileVolume;
use av_ransom::recovery::{LIMITS, vss};
use clap::Subcommand;
use serde::Serialize;

use crate::display_safe;

/// Files examined by `identify` at most.
pub const MAX_IDENTIFY_FILES: u64 = 200_000;
/// Bytes read from each end of a file for marker checks at most.
pub const MAX_MARKER_WINDOW: u64 = 1024 * 1024;

/// `av-cli recover` subcommands.
#[derive(Debug, Subcommand)]
pub enum RecoverCommand {
    /// List Volume Shadow Copies (Windows, elevated administrator).
    Shadows {
        /// Emit JSON Lines.
        #[arg(long)]
        jsonl: bool,
    },
    /// Copy one file out of a shadow copy to a new file (Windows, elevated administrator).
    ShadowCopy {
        /// Shadow-copy device (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`).
        #[arg(long)]
        shadow: String,
        /// Path inside the snapshot, relative to the volume root (`Users\a\doc.docx`), or an
        /// absolute path on the snapshot's volume (`C:\Users\a\doc.docx`, Windows).
        #[arg(long)]
        path: String,
        /// New output file (never overwritten).
        #[arg(long)]
        to: PathBuf,
    },
    /// NTFS undelete of originals deleted after encryption.
    Undelete {
        #[command(subcommand)]
        command: UndeleteCommand,
    },
    /// Identify the ransomware family offline from file names, note names and markers.
    Identify {
        /// Files or directories (links are not followed).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Extra family database (TOML, `rules/ransom/families.toml` format).
        #[arg(long)]
        families: Option<PathBuf>,
        /// Emit JSON Lines.
        #[arg(long)]
        jsonl: bool,
    },
}

/// `av-cli recover undelete` subcommands.
#[derive(Debug, Subcommand)]
pub enum UndeleteCommand {
    /// List deleted files and what can be said about their content.
    List {
        /// A drive letter (`C:`, raw read-only access, Windows admin) or an NTFS image file.
        #[arg(long)]
        volume: String,
        /// Only names containing this text (case-insensitive).
        #[arg(long)]
        name: Option<String>,
        /// Only these extensions (repeatable, without dot).
        #[arg(long = "ext")]
        extensions: Vec<String>,
        /// Only files of at least this many bytes.
        #[arg(long, default_value_t = 0)]
        min_size: u64,
        /// Emit JSON Lines.
        #[arg(long)]
        jsonl: bool,
        /// Write the list to this new file instead of standard output (never overwritten; the
        /// desktop app reads it after the elevated run, D-320).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Extract one deleted file into a new file on another volume.
    Extract {
        /// A drive letter (`C:`) or an NTFS image file.
        #[arg(long)]
        volume: String,
        /// MFT record number (from `undelete list`).
        #[arg(long)]
        record: u64,
        /// Sequence number (from `undelete list`; guards against a reused record).
        #[arg(long)]
        sequence: u16,
        /// New output file (never overwritten; not on the examined volume).
        #[arg(long)]
        to: PathBuf,
    },
}

/// Runs a recover command; returns the process exit code (0 ok, 3 error).
pub fn run(out: &mut dyn Write, cmd: RecoverCommand) -> u8 {
    match exec(out, cmd) {
        Ok(()) => 0,
        Err(e) => {
            let _ = out.flush();
            eprintln!("error: {}", display_safe(&e));
            3
        }
    }
}

fn line(out: &mut dyn Write, s: &str) -> Result<(), String> {
    writeln!(out, "{s}").map_err(|e| e.to_string())
}

fn json(out: &mut dyn Write, v: &impl Serialize) -> Result<(), String> {
    let s = serde_json::to_string(v).map_err(|e| e.to_string())?;
    line(out, &s)
}

fn exec(out: &mut dyn Write, cmd: RecoverCommand) -> Result<(), String> {
    match cmd {
        RecoverCommand::Shadows { jsonl } => {
            let list = vss::list().map_err(|e| e.to_string())?;
            if jsonl {
                for s in &list {
                    json(out, s)?;
                }
                json(
                    out,
                    &serde_json::json!({"summary": {"shadow_copies": list.len(), "limits": LIMITS}}),
                )
            } else {
                for s in &list {
                    line(
                        out,
                        &display_safe(&format!(
                            "{}  {}  volume {}  created {}{}",
                            s.device_object,
                            s.id,
                            s.volume_name,
                            s.install_date,
                            if s.client_accessible {
                                ""
                            } else {
                                "  (not client-accessible)"
                            }
                        )),
                    )?;
                }
                if list.is_empty() {
                    line(
                        out,
                        "No shadow copies exist on this machine (none were created, or they were deleted).",
                    )?;
                }
                line(out, LIMITS)
            }
        }
        RecoverCommand::ShadowCopy { shadow, path, to } => {
            let relative = if Path::new(&path).is_absolute() {
                vss::locate(Path::new(&path)).map_err(|e| e.to_string())?.1
            } else {
                path
            };
            let n = vss::copy_out(&shadow, &relative, &to, vss::DEFAULT_MAX_COPY)
                .map_err(|e| e.to_string())?;
            line(
                out,
                &display_safe(&format!("copied {n} bytes to {}", to.display())),
            )
        }
        RecoverCommand::Undelete { command } => undelete(out, command),
        RecoverCommand::Identify {
            paths,
            families,
            jsonl,
        } => identify(out, &paths, families.as_deref(), jsonl),
    }
}

/// A drive letter `X:`.
fn drive_letter(s: &str) -> Option<char> {
    let mut c = s.chars();
    match (c.next(), c.next(), c.next()) {
        (Some(l), Some(':'), None) if l.is_ascii_alphabetic() => Some(l.to_ascii_uppercase()),
        _ => None,
    }
}

fn open_volume(volume: &str) -> Result<FileVolume, String> {
    match drive_letter(volume) {
        Some(l) if cfg!(windows) => FileVolume::open_device(Path::new(&format!(r"\\.\{l}:")))
            .map_err(|e| {
                format!("cannot open volume {l}: read-only (needs an elevated administrator): {e}")
            }),
        Some(_) => {
            Err("drive letters are only available on Windows; pass an image file".to_owned())
        }
        None => FileVolume::open_image(Path::new(volume))
            .map_err(|e| format!("cannot open image {volume}: {e}")),
    }
}

/// Refuses an output path on the volume being examined (drive-letter sources) or the image
/// itself.
///
/// # Errors
/// A message saying why the output is refused.
pub fn check_output(volume: &str, to: &Path) -> Result<(), String> {
    let parent = to
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = std::fs::canonicalize(parent)
        .map_err(|e| format!("output directory {}: {e}", parent.display()))?;
    if let Some(l) = drive_letter(volume) {
        let text = dir.to_string_lossy().to_string();
        let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
        if drive_letter(text.get(..2).unwrap_or_default()) == Some(l) {
            return Err(format!(
                "refusing to write to volume {l}: — the output could overwrite the deleted data being recovered; choose another drive"
            ));
        }
    } else if let Ok(img) = std::fs::canonicalize(volume)
        && to.file_name().is_some_and(|n| dir.join(n) == img)
    {
        return Err("the output must not be the image itself".to_owned());
    }
    Ok(())
}

fn undelete(out: &mut dyn Write, cmd: UndeleteCommand) -> Result<(), String> {
    let limits = UndeleteLimits::default();
    match cmd {
        UndeleteCommand::List {
            volume,
            name,
            extensions,
            min_size,
            jsonl,
            out: out_file,
        } => {
            let mut file;
            let out: &mut dyn Write = match &out_file {
                Some(p) => {
                    file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(p)
                        .map_err(|e| format!("{}: {e}", p.display()))?;
                    &mut file
                }
                None => out,
            };
            let mut vol = NtfsVolume::open(open_volume(&volume)?).map_err(|e| e.to_string())?;
            let filter = Filter {
                name_contains: name,
                extensions,
                min_size,
            };
            let r = vol.scan(&filter, &limits).map_err(|e| e.to_string())?;
            if jsonl {
                for f in &r.files {
                    json(out, f)?;
                }
                json(
                    out,
                    &serde_json::json!({"summary": {
                        "listed": r.files.len(),
                        "not_listed": r.not_listed,
                        "records_examined": r.records_examined,
                        "records_empty": r.records_empty,
                        "records_damaged": r.records_damaged,
                        "stopped_by": r.stopped_by,
                        "limits": LIMITS,
                    }}),
                )
            } else {
                for f in &r.files {
                    let state = match &f.state {
                        av_ransom::recovery::undelete::RecoveryState::Resident => {
                            "resident (in the record)".to_owned()
                        }
                        av_ransom::recovery::undelete::RecoveryState::ClustersFree => {
                            "clusters free (content may still be overwritten or trimmed)".to_owned()
                        }
                        av_ransom::recovery::undelete::RecoveryState::PartlyReused {
                            reused,
                            total,
                        } => {
                            format!("LOST: {reused}/{total} clusters reused")
                        }
                        av_ransom::recovery::undelete::RecoveryState::Unsupported { reason } => {
                            format!("unsupported: {reason}")
                        }
                    };
                    line(
                        out,
                        &display_safe(&format!(
                            "record {} seq {}  {} bytes  {}  {}",
                            f.record, f.sequence, f.size, f.path, state
                        )),
                    )?;
                }
                line(
                    out,
                    &format!(
                        "{} deleted files listed ({} more not listed); {} records examined, {} damaged{}",
                        r.files.len(),
                        r.not_listed,
                        r.records_examined,
                        r.records_damaged,
                        r.stopped_by
                            .map_or(String::new(), |h| format!("; stopped: {h}"))
                    ),
                )?;
                line(out, LIMITS)
            }
        }
        UndeleteCommand::Extract {
            volume,
            record,
            sequence,
            to,
        } => {
            check_output(&volume, &to)?;
            let mut vol = NtfsVolume::open(open_volume(&volume)?).map_err(|e| e.to_string())?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&to)
                .map_err(|e| format!("{}: {e}", to.display()))?;
            let r = vol
                .extract(record, sequence, &mut file, &limits)
                .map_err(|e| e.to_string())
                .and_then(|x| file.sync_all().map(|()| x).map_err(|e| e.to_string()));
            match r {
                Ok(x) => {
                    line(
                        out,
                        &display_safe(&format!(
                            "extracted {} bytes to {} (sha256 {})",
                            x.bytes,
                            to.display(),
                            x.sha256
                        )),
                    )?;
                    if x.all_zero {
                        line(
                            out,
                            "WARNING: every byte is zero — the clusters were trimmed or wiped; this is not the original content.",
                        )?;
                    } else {
                        line(
                            out,
                            "Check the file before relying on it: free clusters may have been overwritten since the deletion.",
                        )?;
                    }
                    Ok(())
                }
                Err(e) => {
                    drop(file);
                    let _ = std::fs::remove_file(&to);
                    Err(e)
                }
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct IdentifyReport<'a> {
    files_examined: u64,
    files_unreadable: u64,
    truncated: bool,
    ransom_notes: Vec<String>,
    candidates: &'a [Candidate],
    general_references: &'a [family::Reference],
    disclaimer: &'static str,
}

fn read_window(path: &Path, len: u64, window: u64) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut f = File::open(path)?;
    let head_len = usize::try_from(window.min(len)).map_err(io::Error::other)?;
    let mut head = vec![0_u8; head_len];
    f.read_exact(&mut head)?;
    let tail_start = len.saturating_sub(window);
    let mut tail =
        vec![0_u8; usize::try_from(len.saturating_sub(tail_start)).map_err(io::Error::other)?];
    f.seek(SeekFrom::Start(tail_start))?;
    f.read_exact(&mut tail)?;
    Ok((head, tail))
}

fn identify(
    out: &mut dyn Write,
    paths: &[PathBuf],
    families: Option<&Path>,
    jsonl: bool,
) -> Result<(), String> {
    let mut db = FamilyDb::builtin().map_err(|e| e.to_string())?;
    if let Some(p) = families {
        let meta = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.len() > u64::try_from(family::MAX_DB_BYTES).unwrap_or(u64::MAX) {
            return Err(format!("{}: family database too large", p.display()));
        }
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        db.merge(FamilyDb::parse(&text).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let window = family::marker_window(&db).min(MAX_MARKER_WINDOW);
    let mut id = Identifier::new(&db);
    let mut examined = 0_u64;
    let mut unreadable = 0_u64;
    let mut truncated = false;
    let mut notes = Vec::new();
    'outer: for root in paths {
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            let Ok(entry) = entry else {
                unreadable = unreadable.saturating_add(1);
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if examined >= MAX_IDENTIFY_FILES {
                truncated = true;
                break 'outer;
            }
            examined = examined.saturating_add(1);
            let name = entry.file_name().to_string_lossy().to_string();
            id.observe_name(&name);
            let Ok(meta) = entry.metadata() else {
                unreadable = unreadable.saturating_add(1);
                continue;
            };
            if window > 0 {
                match read_window(entry.path(), meta.len(), window) {
                    Ok((head, tail)) => id.observe_content(&name, &head, &tail, meta.len()),
                    Err(_) => unreadable = unreadable.saturating_add(1),
                }
            }
            if note_name_hint(&name) && notes.len() < 100 {
                let cap = u64::try_from(MAX_NOTE_BYTES).unwrap_or(u64::MAX);
                if let Ok((head, _)) = read_window(entry.path(), meta.len().min(cap), cap)
                    && match_note(&head).is_note()
                {
                    notes.push(entry.path().display().to_string());
                }
            }
        }
    }
    let candidates = id.finish();
    let report = IdentifyReport {
        files_examined: examined,
        files_unreadable: unreadable,
        truncated,
        ransom_notes: notes,
        candidates: &candidates,
        general_references: &db.general,
        disclaimer: family::DISCLAIMER,
    };
    if jsonl {
        return json(out, &report);
    }
    line(
        out,
        &format!(
            "{examined} files examined ({unreadable} unreadable){}",
            if truncated {
                ", stopped at the file limit"
            } else {
                ""
            }
        ),
    )?;
    for n in &report.ransom_notes {
        line(out, &display_safe(&format!("ransom note: {n}")))?;
    }
    if candidates.is_empty() {
        line(out, "No known family matched.")?;
    }
    for c in &candidates {
        line(
            out,
            &display_safe(&format!(
                "candidate: {} ({} evidence kinds)",
                c.name, c.strength
            )),
        )?;
        for e in &c.evidence {
            line(
                out,
                &display_safe(&format!(
                    "  {:?}: {} files, e.g. {}",
                    e.kind,
                    e.files,
                    e.examples.join(", ")
                )),
            )?;
        }
        if c.decryptors.is_empty() {
            line(
                out,
                "  no free decryptor is known to OpenAV's database for this family",
            )?;
        }
        for d in &c.decryptors {
            line(
                out,
                &display_safe(&format!(
                    "  decryptor reference: {} <{}> — {}",
                    d.title, d.url, d.note
                )),
            )?;
        }
    }
    for r in &db.general {
        line(
            out,
            &display_safe(&format!("reference: {} <{}>", r.title, r.url)),
        )?;
    }
    line(out, family::DISCLAIMER)?;
    line(out, LIMITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letters() {
        assert_eq!(drive_letter("c:"), Some('C'));
        assert_eq!(drive_letter("C:\\"), None);
        assert_eq!(drive_letter("image.bin"), None);
    }

    #[test]
    fn output_must_not_be_the_image() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("vol.img");
        std::fs::write(&img, b"x").unwrap();
        assert!(check_output(img.to_str().unwrap(), &img).is_err());
        assert!(check_output(img.to_str().unwrap(), &dir.path().join("out.bin")).is_ok());
        assert!(check_output(img.to_str().unwrap(), &dir.path().join("missing/out.bin")).is_err());
    }
}
