// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli boot` end to end over synthetic disk images (Phase 8 WP F): baseline, check, ESP
//! scan, dry-run and real restore of an image file, geometry refusal, Secure Boot report.
//! Physical disks are never touched here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::process::Command;

use av_testkit::disk::{self as tk, Fat, PartSpec};

fn av_cli(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn baseline_check_tamper_restore_cycle() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("disk.img");
    let good = tk::standard_gpt_disk();
    std::fs::write(&img, &good).unwrap();
    let base = dir.path().join("boot.baseline");
    let key = dir.path().join("boot.key");

    let (code, out, err) = av_cli(&[
        "boot",
        "baseline",
        "--image",
        s(&img),
        "--out",
        s(&base),
        "--key",
        s(&key),
        "--new-key",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("3 ESP files"), "{out}");
    assert!(out.contains("offline media"), "{out}");
    let (code, out, _) = av_cli(&[
        "boot",
        "check",
        "--image",
        s(&img),
        "--baseline",
        s(&base),
        "--key",
        s(&key),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("no findings"), "{out}");

    // Overwrite the MBR boot code and the data partition's boot sector.
    let mut bad = good.clone();
    bad[0..440].fill(0xCD);
    bad[10_240 * 512 + 0x80] ^= 0x55;
    std::fs::write(&img, &bad).unwrap();
    let (code, out, _) = av_cli(&[
        "boot",
        "check",
        "--image",
        s(&img),
        "--baseline",
        s(&base),
        "--key",
        s(&key),
        "--jsonl",
    ]);
    assert_eq!(code, 2, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    let codes: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes, ["MBR-BOOT-CODE-CHANGED", "VBR-CHANGED"]);

    // Dry run writes nothing.
    let (code, out, _) = av_cli(&[
        "boot",
        "restore",
        "--image",
        s(&img),
        "--baseline",
        s(&base),
        "--key",
        s(&key),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("dry run"), "{out}");
    assert_eq!(std::fs::read(&img).unwrap(), bad);
    // Restore only the MBR first, then everything.
    let (code, out, err) = av_cli(&[
        "boot",
        "restore",
        "--image",
        s(&img),
        "--baseline",
        s(&base),
        "--key",
        s(&key),
        "--region",
        "mbr",
        "--yes",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("Mbr 0 at LBA 0: restored and verified"),
        "{out}"
    );
    let (code, _, err) = av_cli(&[
        "boot",
        "restore",
        "--image",
        s(&img),
        "--baseline",
        s(&base),
        "--key",
        s(&key),
        "--yes",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(&img).unwrap(), good);

    // A tampered baseline is refused.
    let mut b = std::fs::read(&base).unwrap();
    b[40] ^= 1;
    let forged = dir.path().join("forged.baseline");
    std::fs::write(&forged, &b).unwrap();
    let (code, _, err) = av_cli(&[
        "boot",
        "check",
        "--image",
        s(&img),
        "--baseline",
        s(&forged),
        "--key",
        s(&key),
    ]);
    assert_eq!(code, 3);
    assert!(err.contains("authentication failed"), "{err}");
}

#[test]
fn restore_refuses_another_geometry() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("disk.img");
    std::fs::write(&img, tk::standard_gpt_disk()).unwrap();
    let base = dir.path().join("b");
    let key = dir.path().join("k");
    assert_eq!(
        av_cli(&[
            "boot",
            "baseline",
            "--image",
            s(&img),
            "--out",
            s(&base),
            "--key",
            s(&key),
            "--new-key"
        ])
        .0,
        0
    );
    let other = dir.path().join("other.img");
    let mut d = tk::standard_gpt_disk();
    d.extend([0_u8; 4096]);
    std::fs::write(&other, &d).unwrap();
    let (code, _, err) = av_cli(&[
        "boot",
        "restore",
        "--image",
        s(&other),
        "--baseline",
        s(&base),
        "--key",
        s(&key),
        "--yes",
    ]);
    assert_eq!(code, 3);
    assert!(err.contains("geometry mismatch"), "{err}");
    assert_eq!(std::fs::read(&other).unwrap(), d);
}

#[test]
fn esp_scan_finds_malicious_boot_files() {
    let dir = tempfile::tempdir().unwrap();
    let eicar = av_testkit::eicar();
    let esp = tk::fat_image(Fat::Fat16, 8192, &[("EFI/Boot/bootx64.efi", &eicar)]);
    let img = tk::gpt_disk(
        512,
        16_384,
        &[PartSpec {
            type_guid: tk::ESP_TYPE,
            mbr_type: 0,
            name: "ESP",
            first_lba: 2048,
            sectors: 8192,
            content: esp,
        }],
    );
    let path = dir.path().join("disk.img");
    std::fs::write(&path, img).unwrap();
    let (code, out, _) = av_cli(&["boot", "check", "--image", s(&path)]);
    assert_eq!(code, 0, "{out}");
    let (code, out, _) = av_cli(&["boot", "check", "--image", s(&path), "--scan-esp"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("ESP file Malicious: /EFI/Boot/bootx64.efi"),
        "{out}"
    );
}

#[test]
fn secure_boot_report_and_platform_limits() {
    let (code, out, _) = av_cli(&["boot", "secureboot", "--jsonl"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert!(v["secure_boot"].is_string());
    if v["secure_boot"] == "unknown" {
        assert!(!v["notes"].as_array().unwrap().is_empty());
    }
    #[cfg(not(windows))]
    {
        let (code, _, err) = av_cli(&["boot", "check", "--disk", "0"]);
        assert_eq!(code, 3);
        assert!(err.contains("only available on Windows"), "{err}");
    }
    // There is no option to restore a physical disk.
    let (code, _, err) = av_cli(&[
        "boot",
        "restore",
        "--disk",
        "0",
        "--baseline",
        "b",
        "--key",
        "k",
        "--yes",
    ]);
    assert_eq!(code, 2, "usage error from clap");
    assert!(err.contains("--disk"), "{err}");
}
