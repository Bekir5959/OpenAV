// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `openav-release`: release tooling for signed definition updates (Phase 9 WP B). Not shipped.
//!
//! ```text
//! openav-release keygen --out <secret-key-file>        # prints the public key and its id
//! openav-release pubkey --key <secret-key-file>
//! openav-release build --key <k1> [--key <k2>] --counter N --valid-days D \
//!     [--channel stable] [--issued-at UNIX] [--next-keyset keyset.toml] \
//!     --artefact <kind>:<file> [--artefact ...] --out <new update directory>
//! ```
//!
//! `build` copies every artefact into the output directory under its file name and writes the
//! signed `manifest.bin`. Kinds: yara, hashdb, clean-hashdb, signers, fuzzy-families,
//! icon-references, ml-main, ml-monotone, ml-thresholds.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use av_update::keyset::{Keyset, key_id};
use av_update::manifest::{ArtefactKind, Manifest};
use av_update::release::{
    describe_artefact, generate_signing_key, read_secret_key, sign_manifest, write_secret_key,
};
use av_update::source::MANIFEST_FILE;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "openav-release",
    about = "OpenAV update release tooling (not shipped)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generates a new Ed25519 signing key (the file must not exist).
    Keygen {
        /// Where to write the 32-byte secret key (mode 0600). Keep it offline.
        #[arg(long)]
        out: PathBuf,
    },
    /// Prints the public key and key id of a secret key file.
    Pubkey {
        /// Secret key file.
        #[arg(long)]
        key: PathBuf,
    },
    /// Builds and signs an update directory.
    Build {
        /// Secret key files (one signature each).
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Release counter (must be above every released counter).
        #[arg(long)]
        counter: u64,
        /// Validity in days (at most 60).
        #[arg(long)]
        valid_days: u32,
        /// Channel.
        #[arg(long, default_value = "stable")]
        channel: String,
        /// Issue time in Unix seconds (default: now).
        #[arg(long)]
        issued_at: Option<i64>,
        /// Keyset to rotate to (TOML: version, threshold, keys); the build must then also be
        /// signed by `threshold` of the new keys.
        #[arg(long)]
        next_keyset: Option<PathBuf>,
        /// `<kind>:<file>`; the artefact keeps the file's name.
        #[arg(long = "artefact", required = true)]
        artefacts: Vec<String>,
        /// Output directory (must not exist).
        #[arg(long)]
        out: PathBuf,
    },
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::Keygen { out } => {
            let k = generate_signing_key().map_err(|e| e.to_string())?;
            write_secret_key(&out, &k).map_err(|e| format!("{}: {e}", out.display()))?;
            let vk = k.verifying_key();
            println!("public key: {}", av_update::hex(vk.as_bytes()));
            println!("key id:     {}", av_update::hex(&key_id(&vk)));
            Ok(())
        }
        Cmd::Pubkey { key } => {
            let k = read_secret_key(&key).map_err(|e| format!("{}: {e}", key.display()))?;
            let vk = k.verifying_key();
            println!("public key: {}", av_update::hex(vk.as_bytes()));
            println!("key id:     {}", av_update::hex(&key_id(&vk)));
            Ok(())
        }
        Cmd::Build {
            keys,
            counter,
            valid_days,
            channel,
            issued_at,
            next_keyset,
            artefacts,
            out,
        } => {
            let issued_at = match issued_at {
                Some(t) => t,
                None => SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| e.to_string())
                    .and_then(|d| i64::try_from(d.as_secs()).map_err(|e| e.to_string()))?,
            };
            let expires_at = issued_at
                .checked_add(i64::from(valid_days).saturating_mul(86_400))
                .ok_or("validity overflows")?;
            let next = match next_keyset {
                Some(p) => {
                    let text =
                        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                    let ks = Keyset::from_toml(&text, false).map_err(|e| e.to_string())?;
                    Some((
                        ks.version,
                        ks.threshold,
                        ks.keys().iter().map(|k| k.to_bytes()).collect(),
                    ))
                }
                None => None,
            };
            std::fs::create_dir(&out).map_err(|e| format!("{}: {e}", out.display()))?;
            let mut list = Vec::new();
            for spec in &artefacts {
                let (kind, file) = spec
                    .split_once(':')
                    .ok_or("artefact must be <kind>:<file>")?;
                let kind = ArtefactKind::from_name(kind).ok_or(format!("unknown kind {kind}"))?;
                let file = PathBuf::from(file);
                let name = file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or("artefact file name is not UTF-8")?
                    .to_string();
                let art =
                    describe_artefact(kind, &name, &file).map_err(|e| format!("{spec}: {e}"))?;
                std::fs::copy(&file, out.join(&name)).map_err(|e| format!("{spec}: {e}"))?;
                list.push(art);
            }
            let manifest = Manifest {
                channel,
                counter,
                issued_at,
                expires_at,
                next_keyset: next,
                artefacts: list,
            };
            let secret = keys
                .iter()
                .map(|p| read_secret_key(p).map_err(|e| format!("{}: {e}", p.display())))
                .collect::<Result<Vec<_>, _>>()?;
            let refs: Vec<_> = secret.iter().collect();
            let file = sign_manifest(&manifest, &refs).map_err(|e| e.to_string())?;
            std::fs::write(out.join(MANIFEST_FILE), file).map_err(|e| e.to_string())?;
            println!(
                "update {} (counter {counter}, {} artefact(s)) written to {}",
                manifest.channel,
                manifest.artefacts.len(),
                out.display()
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
