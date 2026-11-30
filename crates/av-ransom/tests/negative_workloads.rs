// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 8 negative acceptance (`docs/PHASE8_PLAN.md` §2): scripted legitimate workloads —
//! a compiler, an archiver, a photo editor, a video export, a backup tool, a database, a git
//! checkout, a cloud-sync client and an encrypting sync client — run through the real guard
//! pipeline (own handle, content sampling, backup, journal, ransom engine, behaviour rules) and
//! never reach `Malicious`. Each workload is attributed to its own process key by the polling
//! development sensor; the guard runs passive.
#![cfg(unix)]
// The harness helpers outside `#[test]` functions fail the test the same way.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use av_behavior::builtin::builtin_rules;
use av_behavior::{DeviceMap, ProcessKey};
use av_core::Verdict;
use av_ransom::devsensor::DirPoller;
use av_ransom::guard::{Guard, GuardOptions, GuardRecord, NoTrust, filetime_now};

fn noise(n: usize, mut seed: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed.to_le_bytes()[0]
        })
        .collect()
}

fn text(n: usize, salt: usize) -> Vec<u8> {
    format!("fn item_{salt}() {{ let total = price * quantity + tax; println!(\"{{total}}\"); }}\n")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(n)
        .collect()
}

fn typed(head: &[u8], n: usize, seed: u64) -> Vec<u8> {
    let mut v = head.to_vec();
    v.extend(noise(n, seed));
    v
}

/// A workspace with typical user data: documents, photos, a database, a source tree.
fn seed(root: &Path) {
    for d in ["docs", "photos", "src", "db", "sync", "video"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    for i in 0..40 {
        std::fs::write(
            root.join(format!("docs/report-{i}.docx")),
            typed(b"PK\x03\x04", 6000, i),
        )
        .unwrap();
        std::fs::write(
            root.join(format!("photos/IMG_{i}.jpg")),
            typed(b"\xFF\xD8\xFF\xE0", 8000, 100 + i),
        )
        .unwrap();
        std::fs::write(root.join(format!("src/mod{i}.rs")), text(3000, i as usize)).unwrap();
        std::fs::write(
            root.join(format!("sync/shared-{i}.xlsx")),
            typed(b"PK\x03\x04", 4000, 200 + i),
        )
        .unwrap();
    }
    std::fs::write(
        root.join("db/app.sqlite"),
        typed(b"SQLite format 3\x00", 64 * 1024, 7),
    )
    .unwrap();
}

type Workload = fn(&Path);

fn compiler(root: &Path) {
    let out = root.join("src/target/debug");
    std::fs::create_dir_all(&out).unwrap();
    for i in 0..120 {
        std::fs::write(
            out.join(format!("obj{i}.o")),
            typed(b"\x7FELF", 5000, 300 + i),
        )
        .unwrap();
    }
}

fn archiver(root: &Path) {
    // Reads every document and writes one new compressed archive (high entropy, new file).
    let mut all = Vec::new();
    for i in 0..40 {
        all.extend(std::fs::read(root.join(format!("docs/report-{i}.docx"))).unwrap());
    }
    std::fs::write(
        root.join("docs-backup.7z"),
        typed(b"7z\xBC\xAF\x27\x1C", all.len() / 2, 9),
    )
    .unwrap();
    std::fs::write(
        root.join("docs-backup.zip"),
        typed(b"PK\x03\x04", all.len() / 2, 10),
    )
    .unwrap();
}

fn photo_editor(root: &Path) {
    // Re-encodes every photo in place: still JPEG, still high entropy.
    for i in 0..40 {
        std::fs::write(
            root.join(format!("photos/IMG_{i}.jpg")),
            typed(b"\xFF\xD8\xFF\xE1", 9000, 500 + i),
        )
        .unwrap();
    }
}

fn video_export(root: &Path) {
    for i in 0..3 {
        std::fs::write(
            root.join(format!("video/export-{i}.mp4")),
            typed(b"\0\0\0\x18ftypmp42", 400_000, 600 + i),
        )
        .unwrap();
    }
}

fn backup_tool(root: &Path) {
    let dest = root.join("Backups/2026-11-30");
    std::fs::create_dir_all(&dest).unwrap();
    for i in 0..40 {
        std::fs::copy(
            root.join(format!("docs/report-{i}.docx")),
            dest.join(format!("report-{i}.docx")),
        )
        .unwrap();
    }
    std::fs::write(dest.join("catalog.bkf"), noise(20_000, 11)).unwrap();
}

fn database(root: &Path) {
    // Page writes keep the header; the file grows and changes many times.
    for i in 0..60 {
        std::fs::write(
            root.join("db/app.sqlite"),
            typed(b"SQLite format 3\x00", 64 * 1024 + i * 512, 700 + i as u64),
        )
        .unwrap();
        std::fs::write(root.join("db/app.sqlite-journal"), noise(4096, i as u64)).unwrap();
    }
}

fn git_checkout(root: &Path) {
    // Every source file is rewritten with other source text through a lock file and a rename.
    for i in 0..40 {
        let lock = root.join(format!("src/mod{i}.rs.lock"));
        std::fs::write(&lock, text(3500, 1000 + i)).unwrap();
        std::fs::rename(&lock, root.join(format!("src/mod{i}.rs"))).unwrap();
    }
    std::fs::write(root.join("src/index.lock"), noise(2048, 12)).unwrap();
    std::fs::rename(root.join("src/index.lock"), root.join("src/index")).unwrap();
}

fn cloud_sync(root: &Path) {
    // Downloads newer versions into temporary names and renames them over the old ones.
    for i in 0..40 {
        let tmp = root.join(format!("sync/.~sync-{i}.tmp"));
        std::fs::write(&tmp, typed(b"PK\x03\x04", 4500, 800 + i)).unwrap();
        std::fs::rename(&tmp, root.join(format!("sync/shared-{i}.xlsx"))).unwrap();
    }
}

fn encrypting_sync(root: &Path) {
    // A client-side encrypting vault writes new ciphertext files next to the originals.
    let vault = root.join("sync/vault/d/AB");
    std::fs::create_dir_all(&vault).unwrap();
    for i in 0..40 {
        std::fs::write(vault.join(format!("{i:08x}.c9r")), noise(4000, 900 + i)).unwrap();
    }
}

#[test]
fn legitimate_workloads_never_reach_malicious() {
    let workloads: [(&str, Workload); 9] = [
        ("compiler", compiler),
        ("archiver", archiver),
        ("photo editor", photo_editor),
        ("video export", video_export),
        ("backup tool", backup_tool),
        ("database", database),
        ("git checkout", git_checkout),
        ("cloud sync", cloud_sync),
        ("encrypting sync", encrypting_sync),
    ];
    let t = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(t.path()).unwrap();
    // Not under a temp-named folder: the weights must be the full user-data weights.
    let root: PathBuf = base.join("Users/ann/Documents");
    std::fs::create_dir_all(&root).unwrap();
    seed(&root);
    let opts = GuardOptions {
        protect: vec![root.clone()],
        state_dir: base.join("state"),
        canaries: true,
        ..GuardOptions::default()
    };
    let (mut guard, _) = Guard::start(
        opts,
        builtin_rules().unwrap(),
        DeviceMap::new(),
        Box::new(NoTrust),
    )
    .unwrap();
    let mut poller = DirPoller::new(vec![root.clone()], vec![], 100_000);
    let mut records: Vec<(String, GuardRecord)> = Vec::new();
    for (i, (name, work)) in workloads.iter().enumerate() {
        let key = ProcessKey {
            pid: 900_000 + u32::try_from(i).unwrap(),
            start_time: 1,
        };
        work(&root);
        for ev in poller.poll(key, filetime_now()) {
            for r in guard.on_event(&ev) {
                records.push(((*name).to_owned(), r));
            }
        }
    }
    let decisions = guard.decisions();
    let malicious: Vec<_> = decisions
        .clone()
        .into_iter()
        .filter(|(_, d)| d.verdict == Verdict::Malicious)
        .collect();
    for (name, r) in &records {
        eprintln!("{name}: {}", serde_json::to_string(r).unwrap());
    }
    let (_, summary) = guard.finish();
    assert!(
        summary.activities > 500,
        "the workloads were observed: {summary:?}"
    );
    assert!(
        malicious.is_empty(),
        "legitimate workloads convicted: {malicious:?}"
    );
    assert_eq!(summary.malicious, 0);
    // The engine is not blind to them: the bulk rewrites raise the burst indicator
    // (Suspicious), which a second, independent indicator would be needed to turn into a
    // conviction.
    for pid in [900_002, 900_006, 900_007] {
        let d = decisions
            .iter()
            .find(|(k, _)| k.pid == pid)
            .map(|(_, d)| d.verdict);
        assert_eq!(d, Some(Verdict::Suspicious), "pid {pid}");
    }
}
