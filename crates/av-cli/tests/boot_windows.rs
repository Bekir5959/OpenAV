// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Boot-record protection on a real Windows host (Phase 8 WP F, D-154..D-158): reads
//! `\\.\PhysicalDrive0` read-only, takes a baseline into a temporary directory and checks the
//! disk against it, and reports the Secure Boot state. Nothing is written to the disk. Runs in
//! the blocking Windows CI step "Recovery and boot-record acceptance" (elevated administrator).
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use av_boot::baseline::Baseline;
use av_boot::check::{self, Severity};
use av_boot::disk::{Disk, PhysicalDrive};
use av_boot::fat::FatLimits;
use av_boot::layout::read_layout;
use av_boot::secureboot::{self, Firmware, Tri};

#[test]
#[ignore = "Windows CI only: reads \\\\.\\PhysicalDrive0 raw (elevated administrator)"]
fn physical_drive_layout_baseline_and_check() {
    let mut d = PhysicalDrive::open(0).unwrap();
    assert!(d.sector_size() == 512 || d.sector_size() == 4096);
    assert!(d.size_bytes() > 1 << 30);
    let l = read_layout(&mut d, &FatLimits::default()).unwrap();
    println!(
        "PhysicalDrive0: {:?}, {} partitions, ESP {:?}",
        l.mbr.form,
        l.partitions.len(),
        l.esp.as_ref().map(|e| e.files().len())
    );
    let structural = check::structural(&l);
    println!("structural findings: {structural:?}");
    assert_ne!(
        check::worst(&structural),
        Some(Severity::Critical),
        "{structural:?}"
    );
    assert!(!l.partitions.is_empty());
    // Baseline and an immediate check: the boot structures do not change within seconds.
    let base = Baseline::from_layout(&l, 0);
    let l2 = read_layout(&mut d, &FatLimits::default()).unwrap();
    let diff = check::diff(&base, &l2);
    assert!(
        diff.iter().all(|f| f.severity != Severity::Critical),
        "{diff:?}"
    );

    // The CLI end to end, baseline file and DPAPI-wrapped key in a temp directory.
    let dir = tempfile::tempdir().unwrap();
    let b = dir.path().join("boot.baseline");
    let k = dir.path().join("boot.key");
    let o = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args([
            "boot",
            "baseline",
            "--disk",
            "0",
            "--out",
            b.to_str().unwrap(),
            "--key",
            k.to_str().unwrap(),
            "--new-key",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args([
            "boot",
            "check",
            "--disk",
            "0",
            "--baseline",
            b.to_str().unwrap(),
            "--key",
            k.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    println!("{}", String::from_utf8_lossy(&o.stdout));
    assert!(
        matches!(o.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
#[ignore = "Windows CI only: reads UEFI variables (elevated administrator)"]
fn secure_boot_state_is_consistent() {
    let r = secureboot::report();
    println!("{r:?}");
    if r.firmware == Firmware::Uefi
        && r.secure_boot != Tri::Unknown
        && let Some(reg) = r.registry_secure_boot_enabled
    {
        assert_eq!(
            reg,
            r.secure_boot == Tri::On,
            "registry and UEFI variable disagree"
        );
    }
    if r.secure_boot == Tri::Unknown {
        assert!(!r.notes.is_empty(), "unknown must carry a reason");
    }
    if let Some(d) = &r.dbx {
        assert!(!d.malformed, "{d:?}");
    }
}
