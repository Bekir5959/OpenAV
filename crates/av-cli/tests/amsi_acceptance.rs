// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 5 acceptance (`docs/PROJECT_BRIEF.md` §8, `docs/PHASE5_PLAN.md`): an obfuscated
//! PowerShell test script is scanned in its deobfuscated form.
//!
//! Windows only, elevated administrator (GitHub Windows runners are): checks that a copy of
//! `av_amsi.dll` in the user's temp directory is refused (user-writable location), then registers
//! `av_amsi.dll` (built beforehand with `cargo build -p av-amsi` in the same profile) with `av-cli
//! amsi register --allow-unsafe-dll-path` (the runner's build directory is not administrator-only),
//! runs `powershell -NoProfile -Command` with a script that assembles the harmless
//! project marker only at run time (split + join, char codes, Base64, `Invoke-Expression`), and
//! requires an `S-0001` finding whose excerpt holds the whole marker while the command line does
//! not. A guard unregisters the provider even when an assertion fails.
#![cfg(windows)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The project's harmless AMSI test marker (rule S-0001).
const MARKER: &str = concat!("AV-AMSI-", "TEST-MARKER-", "6D1F0C");
const AMSI_KEY: &str = r"HKLM\SOFTWARE\Microsoft\AMSI";

fn av_cli() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_av-cli"))
}

fn av_cli_run(args: &[&str]) -> String {
    let out = Command::new(av_cli()).args(args).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "av-cli {args:?} failed: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    println!("av-cli {args:?}:\n{stdout}");
    stdout
}

/// Unregisters the provider when the test ends, also after a failed assertion.
struct Unregister;

impl Drop for Unregister {
    fn drop(&mut self) {
        let _ = Command::new(av_cli()).args(["amsi", "unregister"]).status();
    }
}

/// AMSI loads only Authenticode-signed providers when `HKLM\SOFTWARE\Microsoft\AMSI\FeatureBits`
/// is 0x2 ("signature check enabled"); absent or 0x1 means unsigned providers load (the default).
/// CI runner only: if the runner image enforces the check, it is relaxed for the duration of the
/// test and restored afterwards (the provider DLL is not signed yet; see THREAT_MODEL.md).
struct FeatureBits {
    restore: Option<u32>,
}

impl FeatureBits {
    fn relax() -> Self {
        let out = Command::new("reg")
            .args(["query", AMSI_KEY, "/v", "FeatureBits"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        let value = text.split_whitespace().find_map(|t| {
            t.strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
        });
        println!("AMSI FeatureBits: {value:?}");
        if value == Some(2) {
            set_feature_bits(1);
            return Self { restore: Some(2) };
        }
        Self { restore: None }
    }
}

impl Drop for FeatureBits {
    fn drop(&mut self) {
        if let Some(v) = self.restore {
            set_feature_bits(v);
        }
    }
}

fn set_feature_bits(v: u32) {
    let status = Command::new("reg")
        .args([
            "add",
            AMSI_KEY,
            "/v",
            "FeatureBits",
            "/t",
            "REG_DWORD",
            "/d",
        ])
        .arg(v.to_string())
        .arg("/f")
        .status()
        .unwrap();
    assert!(status.success(), "reg add FeatureBits={v} failed");
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A script that never contains the marker whole: `AV-AM|SI-T` is split and joined, `EST-` is
/// built from char codes, the rest is Base64, and the result is executed with
/// `Invoke-Expression`, so only the deobfuscated script block that PowerShell hands to AMSI
/// carries the marker.
fn obfuscated_script() -> String {
    let (head, rest) = MARKER.split_at(9); // "AV-AMSI-T"
    let (codes, tail) = rest.split_at(4); // "EST-", "MARKER-6D1F0C"
    let (h1, h2) = head.split_at(5);
    let codes: Vec<String> = codes.bytes().map(|b| b.to_string()).collect();
    format!(
        "$p1 = ('{h1}|{h2}' -split '[|]') -join ''; \
         $p2 = -join [char[]]({}); \
         $p3 = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('{}')); \
         $m = $p1 + $p2 + $p3; \
         Invoke-Expression (\"Write-Output '\" + $m + \"'\")",
        codes.join(","),
        base64(tail.as_bytes())
    )
}

fn log_path(status: &str) -> PathBuf {
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("log_path: "))
        .expect("status prints log_path");
    PathBuf::from(line.trim())
}

fn read_from(path: &Path, offset: u64) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    let start = usize::try_from(offset).unwrap().min(bytes.len());
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

#[test]
fn base64_encoder_is_standard() {
    assert_eq!(base64(b"MARKER-6D1F0C"), "TUFSS0VSLTZEMUYwQw==");
    assert_eq!(base64(b"ab"), "YWI=");
    assert_eq!(base64(b"abc"), "YWJj");
}

#[test]
#[ignore = "needs administrator; registers the AMSI provider on the CI runner"]
fn obfuscated_powershell_is_scanned_deobfuscated() {
    let dll = av_cli().with_file_name("av_amsi.dll");
    assert!(
        dll.is_file(),
        "{} is missing: run `cargo build -p av-amsi` with the same profile first",
        dll.display()
    );
    let script = obfuscated_script();
    // The command line alone never contains the marker: whatever reaches the log was
    // deobfuscated by PowerShell before it called AMSI.
    assert!(
        !script.to_lowercase().contains(&MARKER.to_lowercase()),
        "{script}"
    );

    let _feature_bits = FeatureBits::relax();
    let _unregister = Unregister;

    // A DLL in a user-writable location (the user's temp directory) is refused without the
    // override, before anything is registered.
    let tmp = std::env::temp_dir().join(format!("av-amsi-unsafe-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let unsafe_dll = tmp.join("av_amsi.dll");
    std::fs::copy(&dll, &unsafe_dll).unwrap();
    let refused = Command::new(av_cli())
        .args(["amsi", "register", "--dll", unsafe_dll.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    println!("register from {}: {stderr}", tmp.display());
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        !refused.status.success(),
        "a user-writable DLL path was accepted"
    );
    assert!(stderr.contains("refusing to register"), "{stderr}");
    let status = av_cli_run(&["amsi", "status"]);
    assert!(status.contains("provider_registered: false"), "{status}");

    // The build output directory on the CI runner is not administrator-only either, so the
    // real registration uses the documented CI override; everything after it is the real path.
    av_cli_run(&[
        "amsi",
        "register",
        "--dll",
        dll.to_str().unwrap(),
        "--allow-unsafe-dll-path",
    ]);
    let status = av_cli_run(&["amsi", "status"]);
    assert!(status.contains("provider_registered: true"), "{status}");
    assert!(status.contains("threading_model: Both"), "{status}");
    assert!(status.contains("mode: passive"), "{status}");
    let log = log_path(&status);
    let before = std::fs::metadata(&log).map(|m| m.len()).unwrap_or(0);

    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!(
        "powershell exit {:?}\nstdout: {stdout}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    // Passive mode: the script ran to completion and printed the assembled marker.
    assert!(out.status.success());
    assert!(stdout.contains(MARKER), "{stdout}");

    let new = read_from(&log, before);
    println!("new log records:\n{new}");
    let marker = MARKER.to_lowercase();
    let found = new
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .any(|rec| {
            let app = rec["app"].as_str().unwrap_or("").to_lowercase();
            let hit = rec["findings"].as_array().is_some_and(|f| {
                f.iter().any(|h| {
                    h["rule"] == "S-0001"
                        && h["excerpt"]
                            .as_str()
                            .is_some_and(|e| e.to_lowercase().contains(&marker))
                })
            });
            hit && app.contains("powershell") && rec["action"] == "reported"
        });
    assert!(
        found,
        "no S-0001 finding with the deobfuscated marker in {}",
        log.display()
    );
}
