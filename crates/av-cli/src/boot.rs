// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli boot`: user-mode boot-record protection (Phase 8 WP F, D-154..D-158).
//!
//! ```text
//! av-cli boot baseline (--disk N | --image FILE [--sector-size 512|4096]) --out FILE --key FILE [--new-key]
//! av-cli boot check    (--disk N | --image FILE ...) [--baseline FILE --key FILE] [--scan-esp] [--jsonl]
//! av-cli boot restore  --image FILE [--sector-size N] --baseline FILE --key FILE [--region mbr|gpt|vbr]... [--yes]
//! av-cli boot secureboot [--jsonl]
//! ```
//!
//! `--disk N` opens `\\.\PhysicalDriveN` read-only (Windows, elevated administrator). Restore
//! works on image files only (D-157) and only with `--yes`; without it, it prints what would be
//! written. Exit codes of `check`: 0 nothing found, 1 warnings, 2 critical findings or a
//! malicious ESP file, 3 errors.

use std::io::Write;
use std::path::{Path, PathBuf};

use av_boot::baseline::{self, Baseline};
use av_boot::check::{self, Finding, Severity};
use av_boot::disk::{Disk, ImageDisk};
use av_boot::esp;
use av_boot::fat::FatLimits;
use av_boot::layout::{RegionKind, read_layout};
use av_boot::restore::restore;
use av_boot::secureboot;
use av_core::Verdict;
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::{EngineOptions, build_engine, display_safe};

/// Which disk to read.
#[derive(Debug, Args)]
pub struct DiskArgs {
    /// Physical disk number (`\\.\PhysicalDriveN`, Windows, read-only, elevated administrator).
    #[arg(long, conflicts_with = "image", required_unless_present = "image")]
    pub disk: Option<u32>,
    /// Disk image file instead of a physical disk.
    #[arg(long)]
    pub image: Option<PathBuf>,
    /// Logical sector size of the image.
    #[arg(long, default_value_t = 512)]
    pub sector_size: u32,
}

/// Regions a restore may write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RegionArg {
    /// Sector 0 (boot code, disk signature, partition table).
    Mbr,
    /// Both GPT headers and entry arrays.
    Gpt,
    /// Partition boot areas.
    Vbr,
}

/// `av-cli boot` subcommands.
#[derive(Debug, Subcommand)]
pub enum BootCommand {
    /// Save an integrity-protected baseline of the boot structures.
    Baseline {
        #[command(flatten)]
        disk: DiskArgs,
        /// New baseline file (never overwritten).
        #[arg(long)]
        out: PathBuf,
        /// Key file (HMAC key; DPAPI-wrapped on Windows).
        #[arg(long)]
        key: PathBuf,
        /// Create a new key file at `--key` (otherwise an existing key is used).
        #[arg(long)]
        new_key: bool,
    },
    /// Check the boot structures (and compare with a baseline, if given).
    Check {
        #[command(flatten)]
        disk: DiskArgs,
        /// Baseline file to compare with.
        #[arg(long, requires = "key")]
        baseline: Option<PathBuf>,
        /// Key file of the baseline.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Also scan the EFI System Partition's files with the static engine.
        #[arg(long)]
        scan_esp: bool,
        /// Emit JSON Lines.
        #[arg(long)]
        jsonl: bool,
    },
    /// Restore saved boot sectors into a disk IMAGE (never a physical disk).
    Restore {
        /// Disk image to restore.
        #[arg(long)]
        image: PathBuf,
        /// Logical sector size of the image.
        #[arg(long, default_value_t = 512)]
        sector_size: u32,
        /// Baseline file.
        #[arg(long)]
        baseline: PathBuf,
        /// Key file of the baseline.
        #[arg(long)]
        key: PathBuf,
        /// Regions to restore (repeatable; default all).
        #[arg(long = "region", value_enum)]
        regions: Vec<RegionArg>,
        /// Really write (without it: dry run).
        #[arg(long)]
        yes: bool,
    },
    /// Report the Secure Boot state (read-only).
    Secureboot {
        /// Emit JSON.
        #[arg(long)]
        jsonl: bool,
    },
}

/// Runs a boot command; returns the exit code.
pub fn run(out: &mut dyn Write, cmd: BootCommand) -> u8 {
    match exec(out, cmd) {
        Ok(code) => code,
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
    line(out, &serde_json::to_string(v).map_err(|e| e.to_string())?)
}

fn open_disk(a: &DiskArgs) -> Result<Box<dyn Disk>, String> {
    if let Some(img) = &a.image {
        return Ok(Box::new(
            ImageDisk::open(img, a.sector_size).map_err(|e| format!("{}: {e}", img.display()))?,
        ));
    }
    let n = a.disk.ok_or("--disk or --image is required")?;
    open_physical(n)
}

#[cfg(windows)]
fn open_physical(n: u32) -> Result<Box<dyn Disk>, String> {
    Ok(Box::new(av_boot::disk::PhysicalDrive::open(n).map_err(
        |e| format!("PhysicalDrive{n} (read-only; needs an elevated administrator): {e}"),
    )?))
}

#[cfg(not(windows))]
fn open_physical(_n: u32) -> Result<Box<dyn Disk>, String> {
    Err("--disk is only available on Windows; use --image".to_owned())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn load_baseline(path: &Path, key: &Path) -> Result<Baseline, String> {
    let key = baseline::load_key(key).map_err(|e| e.to_string())?;
    let bytes = baseline::read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Baseline::load(&bytes, &key).map_err(|e| e.to_string())
}

fn print_findings(out: &mut dyn Write, findings: &[Finding]) -> Result<(), String> {
    for f in findings {
        let sev = match f.severity {
            Severity::Critical => "CRITICAL",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        line(
            out,
            &display_safe(&format!("{sev}: {} — {}", f.code, f.message)),
        )?;
    }
    Ok(())
}

#[derive(Serialize)]
struct EspScanHit {
    path: String,
    verdict: Verdict,
    reasons: Vec<String>,
}

fn exec(out: &mut dyn Write, cmd: BootCommand) -> Result<u8, String> {
    let limits = FatLimits::default();
    match cmd {
        BootCommand::Baseline {
            disk,
            out: path,
            key,
            new_key,
        } => {
            let key = if new_key {
                baseline::create_key(&key)
            } else {
                baseline::load_key(&key)
            }
            .map_err(|e| e.to_string())?;
            let mut d = open_disk(&disk)?;
            let l = read_layout(d.as_mut(), &limits).map_err(|e| e.to_string())?;
            let b = Baseline::from_layout(&l, now());
            let bytes = b.encode(&key).map_err(|e| e.to_string())?;
            baseline::write_new(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            line(
                out,
                &display_safe(&format!(
                    "baseline written to {}: {} regions, {} ESP files, {} bytes",
                    path.display(),
                    b.regions.len(),
                    b.esp_files.len(),
                    bytes.len()
                )),
            )?;
            print_findings(out, &check::structural(&l))?;
            line(
                out,
                "Keep a copy of the baseline and its key on offline media: an attacker with administrator rights can read the key on this machine.",
            )?;
            Ok(0)
        }
        BootCommand::Check {
            disk,
            baseline: base_path,
            key,
            scan_esp,
            jsonl,
        } => {
            let mut d = open_disk(&disk)?;
            let l = read_layout(d.as_mut(), &limits).map_err(|e| e.to_string())?;
            let mut findings = check::structural(&l);
            if let (Some(b), Some(k)) = (&base_path, &key) {
                findings.extend(check::diff(&load_baseline(b, k)?, &l));
            }
            let mut hits = Vec::new();
            if scan_esp && let Some(p) = l.partitions.iter().find(|p| p.esp) {
                let engine = build_engine(&EngineOptions::default())?;
                let mut scanner = engine.scanner();
                let mut visit = |path: &str, data: &[u8]| {
                    let r = engine.scan_bytes(
                        &mut scanner,
                        path,
                        data,
                        av_scan::engine::Origin::default(),
                    );
                    if r.verdict != Verdict::Clean {
                        hits.push(EspScanHit {
                            path: path.to_owned(),
                            verdict: r.verdict,
                            reasons: r.reasons.iter().map(ToString::to_string).collect(),
                        });
                    }
                };
                esp::inventory_with(
                    d.as_mut(),
                    p.index,
                    p.first_lba,
                    p.last_lba,
                    &limits,
                    Some(&mut visit),
                );
            }
            let worst = check::worst(&findings);
            let malicious = hits.iter().any(|h| h.verdict == Verdict::Malicious);
            let code = if worst == Some(Severity::Critical) || malicious {
                2
            } else if worst == Some(Severity::Warning) || !hits.is_empty() {
                1
            } else {
                0
            };
            if jsonl {
                json(
                    out,
                    &serde_json::json!({"layout": &l, "findings": &findings, "esp_scan": &hits}),
                )?;
            } else {
                line(
                    out,
                    &format!(
                        "disk: {} bytes, {} B sectors, MBR {:?}, {} partitions{}",
                        l.disk_size,
                        l.sector_size,
                        l.mbr.form,
                        l.partitions.len(),
                        l.esp.as_ref().map_or(String::new(), |e| format!(
                            ", ESP with {} files",
                            e.files().len()
                        ))
                    ),
                )?;
                print_findings(out, &findings)?;
                for h in &hits {
                    line(
                        out,
                        &display_safe(&format!(
                            "ESP file {:?}: {} ({})",
                            h.verdict,
                            h.path,
                            h.reasons.join("; ")
                        )),
                    )?;
                }
                if findings.is_empty() && hits.is_empty() {
                    line(out, "no findings")?;
                }
            }
            Ok(code)
        }
        BootCommand::Restore {
            image,
            sector_size,
            baseline: base_path,
            key,
            regions,
            yes,
        } => {
            let b = load_baseline(&base_path, &key)?;
            let mut kinds = Vec::new();
            let all = regions.is_empty();
            if all || regions.contains(&RegionArg::Mbr) {
                kinds.push(RegionKind::Mbr);
            }
            if all || regions.contains(&RegionArg::Gpt) {
                kinds.extend([
                    RegionKind::GptPrimaryHeader,
                    RegionKind::GptPrimaryEntries,
                    RegionKind::GptBackupHeader,
                    RegionKind::GptBackupEntries,
                ]);
            }
            if all || regions.contains(&RegionArg::Vbr) {
                kinds.push(RegionKind::Vbr);
            }
            if !yes {
                let d = ImageDisk::open(&image, sector_size)
                    .map_err(|e| format!("{}: {e}", image.display()))?;
                let mut d = d;
                let l = read_layout(&mut d, &limits).map_err(|e| e.to_string())?;
                let diff: Vec<_> = check::diff(&b, &l)
                    .into_iter()
                    .filter(|f| f.code != "REGION-NEW" && !f.code.starts_with("ESP-"))
                    .collect();
                line(out, "dry run (nothing written; add --yes to restore):")?;
                print_findings(out, &diff)?;
                return Ok(0);
            }
            let mut d = ImageDisk::open_writable(&image, sector_size)
                .map_err(|e| format!("{}: {e}", image.display()))?;
            let done = restore(&mut d, &b, &kinds).map_err(|e| e.to_string())?;
            for r in &done {
                line(
                    out,
                    &format!(
                        "{:?} {} at LBA {}: {}",
                        r.kind,
                        r.index,
                        r.lba,
                        if r.written {
                            "restored and verified"
                        } else {
                            "unchanged"
                        }
                    ),
                )?;
            }
            Ok(0)
        }
        BootCommand::Secureboot { jsonl } => {
            let r = secureboot::report();
            if jsonl {
                json(out, &r)?;
            } else {
                line(out, &format!("firmware: {:?}", r.firmware))?;
                line(out, &format!("Secure Boot: {:?}", r.secure_boot))?;
                line(out, &format!("setup mode: {:?}", r.setup_mode))?;
                if let Some(e) = r.registry_secure_boot_enabled {
                    line(out, &format!("registry UEFISecureBootEnabled: {e}"))?;
                }
                if let Some(d) = &r.dbx {
                    line(
                        out,
                        &format!(
                            "dbx: {} bytes, {} lists, {} SHA-256 hashes, {} certificates, {} other{} (sha256 {})",
                            d.bytes,
                            d.lists,
                            d.sha256_entries,
                            d.x509_entries,
                            d.other_entries,
                            if d.malformed { ", MALFORMED" } else { "" },
                            d.sha256
                        ),
                    )?;
                }
                for n in &r.notes {
                    line(out, &display_safe(&format!("note: {n}")))?;
                }
            }
            Ok(0)
        }
    }
}
