// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli recover` end to end over synthetic data (Phase 8 WP E): undelete from an NTFS image
//! file (never a real volume) and offline family identification in a temporary directory.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::process::Command;

use av_testkit::ntfs::{FileSpec, ImageBuilder};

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

#[test]
fn undelete_list_and_extract_from_an_image() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = ImageBuilder::new();
    let docs = b.add(FileSpec::dir("Documents", 5));
    let original: Vec<u8> = (0..12_345_u32).map(|i| (i % 253) as u8).collect();
    b.add(FileSpec::file("thesis.odt", docs, &original).deleted());
    let (img, placed) = b.build();
    let img_path = dir.path().join("vol.img");
    std::fs::write(&img_path, &img).unwrap();
    let vol = img_path.to_str().unwrap();

    let (code, out, err) = av_cli(&["recover", "undelete", "list", "--volume", vol, "--jsonl"]);
    assert_eq!(code, 0, "{err}");
    let first: serde_json::Value = serde_json::from_str(out.lines().next().unwrap()).unwrap();
    assert_eq!(first["name"], "thesis.odt");
    assert_eq!(first["path"], r"\Documents\thesis.odt");
    assert_eq!(first["state"], "clusters_free");
    let summary: serde_json::Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert!(
        summary["summary"]["limits"]
            .as_str()
            .unwrap()
            .contains("never promised")
    );

    // `--out` writes the same list to a new file and nothing to standard output (D-320); an
    // existing file is never overwritten.
    let list = dir.path().join("list.jsonl");
    let list_arg = list.to_str().unwrap();
    let (code, printed, err) = av_cli(&[
        "recover", "undelete", "list", "--volume", vol, "--jsonl", "--out", list_arg,
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(printed.is_empty(), "{printed}");
    assert_eq!(std::fs::read_to_string(&list).unwrap(), out);
    let (code, _, _) = av_cli(&[
        "recover", "undelete", "list", "--volume", vol, "--jsonl", "--out", list_arg,
    ]);
    assert_eq!(code, 3);
    assert_eq!(std::fs::read_to_string(&list).unwrap(), out);

    let to = dir.path().join("thesis.recovered.odt");
    let rec = placed[1].record.to_string();
    let seq = placed[1].sequence.to_string();
    let args = [
        "recover",
        "undelete",
        "extract",
        "--volume",
        vol,
        "--record",
        &rec,
        "--sequence",
        &seq,
        "--to",
        to.to_str().unwrap(),
    ];
    let (code, out, err) = av_cli(&args);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("extracted 12345 bytes"), "{out}");
    assert_eq!(std::fs::read(&to).unwrap(), original);
    // A second run never overwrites the output.
    let (code, _, _) = av_cli(&args);
    assert_eq!(code, 3);
    assert_eq!(std::fs::read(&to).unwrap(), original);
    // The image itself is never an output.
    let mut bad = args;
    bad[10] = vol;
    let (code, _, err) = av_cli(&bad);
    assert_eq!(code, 3);
    assert!(err.contains("image itself"), "{err}");
    assert_eq!(std::fs::read(&img_path).unwrap(), img);
}

#[test]
fn identify_reports_family_note_and_limits() {
    let dir = tempfile::tempdir().unwrap();
    let mut enc = b"WANACRY!".to_vec();
    enc.extend([0x11_u8; 200]);
    std::fs::write(dir.path().join("budget.xlsx.WNCRY"), &enc).unwrap();
    std::fs::write(dir.path().join("plain.txt"), b"nothing to see").unwrap();
    // A synthetic note in our own words (not a real ransom note).
    std::fs::write(
        dir.path().join("README_RESTORE.txt"),
        b"All your files have been encrypted. To decrypt them, pay in bitcoin. Contact us via tor browser.",
    )
    .unwrap();
    let (code, out, err) = av_cli(&[
        "recover",
        "identify",
        "--jsonl",
        dir.path().to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["files_examined"], 3);
    assert_eq!(v["candidates"][0]["id"], "wannacry");
    assert_eq!(v["candidates"][0]["strength"], 2);
    assert_eq!(v["ransom_notes"].as_array().unwrap().len(), 1);
    assert!(
        v["disclaimer"]
            .as_str()
            .unwrap()
            .contains("never promises decryption")
    );

    let (code, out, _) = av_cli(&[
        "recover",
        "identify",
        dir.path().join("plain.txt").to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("No known family matched."), "{out}");
}

#[cfg(not(windows))]
#[test]
fn shadow_copies_and_drive_letters_are_windows_only() {
    let (code, _, err) = av_cli(&["recover", "shadows"]);
    assert_eq!(code, 3);
    assert!(err.contains("only available on Windows"), "{err}");
    let (code, _, err) = av_cli(&["recover", "undelete", "list", "--volume", "C:"]);
    assert_eq!(code, 3);
    assert!(err.contains("only available on Windows"), "{err}");
}
