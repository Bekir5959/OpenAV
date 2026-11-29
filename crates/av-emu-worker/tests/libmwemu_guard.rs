// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Guards for the libmwemu dependency exceptions and the no-network rule (D-98 (a), D-105,
//! D-107).
//!
//! 1. **Pinned version.** The resolved `libmwemu` is exactly 1.0.2: the exceptions of D-105
//!    (CDLA-Permissive-2.0 through `webpki-roots`; RUSTSEC-2023-0018 and RUSTSEC-2018-0017
//!    through `tempdir`) were evaluated for that version only and must be re-evaluated on a
//!    bump.
//! 2. **`tempdir`/`remove_dir_all` unreachable (D-105 (b)).** The published sources of the
//!    resolved crate (located through `cargo metadata`) are scanned: no file under `src/`
//!    outside the crate's test-only `src/tests/` tree (declared `#[cfg(test)] mod tests;` in
//!    `src/lib.rs`, checked here too) may use the `tempdir` crate or the `remove_dir_all` crate.
//!    A use is the identifier as the *first* segment of a path (`tempdir::TempDir`,
//!    `::remove_dir_all::…`, `use tempdir…`, `extern crate tempdir`); a later segment
//!    (`tempfile::tempdir()`, `std::fs::remove_dir_all`) is another crate's item and allowed.
//!    The check errs on the safe side: it does not skip comments or strings, so a mention there
//!    also fails and must be looked at by a person.
//! 3. **No download, ISO or host-file API in the worker.** The worker's own sources never name
//!    libmwemu's Windows-version, symbol-server, ISO, maps-folder-creating or guest-file-system
//!    APIs, never enable network endpoint emulation and never set `winver` (comments are
//!    skipped; they explain these very names).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const PINNED: &str = "1.0.2";

fn libmwemu_package() -> Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| env!("CARGO").to_owned());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--color",
            "never",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let meta: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let found: Vec<Value> = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter(|p| p["name"] == "libmwemu")
        .cloned()
        .collect();
    assert_eq!(found.len(), 1, "exactly one libmwemu in the graph");
    found.into_iter().next().unwrap()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Byte offsets where `ident` is used as the first segment of a path or imported as a crate.
fn crate_uses(text: &str, ident: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut hits = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find(ident) {
        let at = from + found;
        from = at + ident.len();
        let before = &text[..at];
        let after = &text[at + ident.len()..];
        if at > 0 && is_ident(bytes[at - 1]) || after.bytes().next().is_some_and(is_ident) {
            continue; // part of a longer identifier
        }
        let prefix = before.trim_end();
        let rooted = !prefix.ends_with("::") || {
            // `::tempdir::` (an absolute crate path) is a use, `foo::tempdir` is not.
            let p = prefix.trim_end_matches("::").trim_end();
            p.is_empty() || !p.bytes().last().is_some_and(is_ident)
        };
        let starts_path = after.trim_start().starts_with("::");
        let imported = prefix.ends_with("use") || prefix.ends_with("extern crate");
        if (starts_path && rooted && !prefix.ends_with('.')) || imported {
            hits.push(at);
        }
    }
    hits
}

#[test]
fn the_detector_finds_crate_uses_and_ignores_other_items() {
    assert_eq!(crate_uses("use tempdir::TempDir;", "tempdir").len(), 1);
    assert_eq!(
        crate_uses("let d = tempdir::TempDir::new(\"x\");", "tempdir").len(),
        1
    );
    assert_eq!(
        crate_uses("let d = ::tempdir::TempDir::new(\"x\");", "tempdir").len(),
        1
    );
    assert_eq!(crate_uses("extern crate tempdir;", "tempdir").len(), 1);
    assert_eq!(crate_uses("use tempdir as t;", "tempdir").len(), 1);
    assert_eq!(
        crate_uses("remove_dir_all::remove_dir_all(p)", "remove_dir_all").len(),
        1
    );
    assert!(crate_uses("let d = tempfile::tempdir();", "tempdir").is_empty());
    assert!(crate_uses("use tempfile::tempdir;", "tempdir").is_empty());
    assert!(crate_uses("let _ = fs::remove_dir_all(&tmp);", "remove_dir_all").is_empty());
    assert!(crate_uses("std::fs::remove_dir_all(p)", "remove_dir_all").is_empty());
    assert!(crate_uses("let my_tempdir = 1;", "tempdir").is_empty());
}

#[test]
fn libmwemu_is_the_pinned_version() {
    let package = libmwemu_package();
    assert_eq!(
        package["version"], PINNED,
        "libmwemu changed: re-evaluate the D-105 exceptions (licences, advisories, this guard, \
         the diagnostic formats in logcap.rs) before accepting the new version"
    );
    assert_eq!(package["license"], "Apache-2.0");
}

#[test]
fn libmwemu_code_reachable_from_our_api_never_uses_tempdir_or_remove_dir_all() {
    let package = libmwemu_package();
    let manifest = PathBuf::from(package["manifest_path"].as_str().expect("manifest_path"));
    let src = manifest.parent().expect("crate root").join("src");
    let lib = std::fs::read_to_string(src.join("lib.rs")).expect("libmwemu src/lib.rs");
    assert!(
        lib.contains("#[cfg(test)]\nmod tests;"),
        "libmwemu's src/tests/ is no longer a test-only module: re-evaluate D-105 (b)"
    );
    let tests_dir = src.join("tests");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(
        files.len() > 100,
        "libmwemu sources not found under {}",
        src.display()
    );
    let mut offenders = Vec::new();
    for file in files.iter().filter(|f| !f.starts_with(&tests_dir)) {
        let text = std::fs::read_to_string(file).unwrap();
        for ident in ["tempdir", "remove_dir_all"] {
            for at in crate_uses(&text, ident) {
                let line = text[..at].lines().count();
                offenders.push(format!("{}:{line}: {ident}", file.display()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "libmwemu code outside its tests uses tempdir/remove_dir_all — the D-105 advisory \
         exceptions no longer hold:\n{}",
        offenders.join("\n")
    );
}

fn without_comments(text: &str) -> String {
    text.lines()
        .map(|line| line.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_worker_never_names_download_iso_or_host_file_apis() {
    const FORBIDDEN: &[&str] = &[
        "set_winver",
        ".winver",
        "winver::",
        "set_maps_from_winver",
        "ensure_dll",
        "set_maps_from_iso",
        "iso::",
        "set_maps_folder",
        "init_file_system",
        "init_guest_file_system",
        "set_endpoint",
        "endpoint = true",
        "emulate_winapi = true",
        "console_enabled = true",
        "init_logger",
        "ureq",
    ];
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(!files.is_empty());
    let mut offenders = Vec::new();
    for file in &files {
        // The unit tests assert these very settings; only production code is checked.
        if file.file_name().is_some_and(|n| n == "tests.rs") {
            continue;
        }
        let code = without_comments(&std::fs::read_to_string(file).unwrap());
        for name in FORBIDDEN {
            if code.contains(name) {
                offenders.push(format!("{}: {name}", file.display()));
            }
        }
    }
    assert!(offenders.is_empty(), "{}", offenders.join("\n"));
}
