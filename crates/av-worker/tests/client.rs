// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The service-side client against the real worker program (plain child off Windows,
//! AppContainer on Windows).

// Test helpers outside `#[test]` functions may panic on setup failures.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use av_core::Verdict;
use av_sandbox::{SandboxCommand, SandboxPolicy};
use av_update::manifest::{Artefact, ArtefactKind, Manifest};
use av_update::release::{generate_signing_key, sign_manifest};
use av_worker::client::{WorkerError, WorkerPool, WorkerSpec};

/// The worker program. On Windows a copy in a private directory under `tmp`: the sandbox
/// grants the AppContainer read access to the program's directory, which must not be the
/// whole Cargo target directory (an inheritable grant there is propagated to every file).
fn worker(tmp: &Path) -> PathBuf {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_av-worker"));
    if cfg!(windows) {
        let bin = tmp.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let copy = bin.join(built.file_name().unwrap());
        std::fs::copy(&built, &copy).unwrap();
        copy
    } else {
        built
    }
}

fn spec(program: PathBuf, args: Vec<std::ffi::OsString>, tmp: &Path) -> WorkerSpec {
    let mut env = vec![
        ("TEMP".into(), tmp.as_os_str().to_owned()),
        ("TMP".into(), tmp.as_os_str().to_owned()),
        ("TMPDIR".into(), tmp.as_os_str().to_owned()),
    ];
    if let Some(root) = std::env::var_os("SystemRoot") {
        env.push(("SystemRoot".into(), root));
    }
    let program_dir = program.parent().map(Path::to_path_buf).unwrap_or_default();
    WorkerSpec {
        command: SandboxCommand {
            program,
            args,
            env,
            current_dir: tmp.to_path_buf(),
        },
        policy: SandboxPolicy {
            profile: "OpenAV.WorkerTest".into(),
            memory_limit: 2 * 1024 * 1024 * 1024,
            max_processes: 8,
            read_dirs: vec![program_dir],
            write_dirs: vec![tmp.to_path_buf()],
        },
        ready_timeout: Duration::from_secs(60),
        scan_timeout: Duration::from_secs(60),
    }
}

#[test]
fn pool_scans_with_compiled_in_definitions() {
    let tmp = tempfile::tempdir().unwrap();
    let pool = WorkerPool::new(spec(worker(tmp.path()), vec!["serve".into()], tmp.path())).unwrap();
    let r = pool.scan("eicar.com", &av_testkit::eicar()).unwrap();
    assert_eq!(r.verdict, Verdict::Malicious);
    assert!(r.decisive);
    let r = pool.scan("hello.txt", b"hello world").unwrap();
    assert_eq!(r.verdict, Verdict::Clean);
    assert!(r.complete);
    assert_ne!(pool.fingerprint(), [0; 32]);
}

/// D-258: a worker that saw a non-clean file is not reused; clean files keep their worker.
#[test]
fn a_worker_is_not_reused_after_a_detection() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = tempfile::tempdir().unwrap();
    let pool = WorkerPool::new(spec(worker(tmp.path()), vec!["serve".into()], tmp.path())).unwrap();
    assert_eq!(
        pool.scan("a.txt", b"hello").unwrap().verdict,
        Verdict::Clean
    );
    let started0 = pool.started.load(Relaxed);
    assert_eq!(
        pool.scan("b.txt", b"world").unwrap().verdict,
        Verdict::Clean
    );
    assert_eq!(
        pool.started.load(Relaxed),
        started0,
        "clean files reuse the worker"
    );
    assert_eq!(pool.discarded.load(Relaxed), 0);
    let r = pool.scan("eicar.com", &av_testkit::eicar()).unwrap();
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(
        pool.discarded.load(Relaxed),
        1,
        "the worker that saw the detection is retired"
    );
    assert_eq!(
        pool.scan("c.txt", b"again").unwrap().verdict,
        Verdict::Clean
    );
    assert_eq!(
        pool.started.load(Relaxed),
        started0 + 1,
        "a fresh worker scans the next file"
    );
}

#[test]
fn worker_loads_a_definition_set() {
    let tmp = tempfile::tempdir().unwrap();
    let set = tmp.path().join("set");
    std::fs::create_dir(&set).unwrap();
    let rule = br#"rule openav_test_set_rule {
  meta:
    id = "OPENAV_TEST_SET_RULE"
    verdict = "suspicious"
    confidence = 90
    score = 50
    attack = ""
    description = "test rule delivered by a definition set"
  strings:
    $a = "openav-definition-set-marker"
  condition:
    $a
}
"#;
    std::fs::write(set.join("extra.yar"), rule).unwrap();
    let m = Manifest {
        channel: "stable".into(),
        counter: 1,
        issued_at: 0,
        expires_at: 1,
        next_keyset: None,
        artefacts: vec![Artefact {
            kind: ArtefactKind::Yara,
            name: "extra.yar".into(),
            length: rule.len() as u64,
            sha256: [0; 32],
        }],
    };
    let key = generate_signing_key().unwrap();
    std::fs::write(
        set.join("manifest.bin"),
        sign_manifest(&m, &[&key]).unwrap(),
    )
    .unwrap();
    let program = worker(tmp.path());
    let base = WorkerPool::new(spec(program.clone(), vec!["serve".into()], tmp.path())).unwrap();
    let with_set = WorkerPool::new(spec(
        program,
        vec!["serve".into(), "--definitions".into(), set.into_os_string()],
        tmp.path(),
    ))
    .unwrap();
    assert_ne!(base.fingerprint(), with_set.fingerprint());
    let r = with_set
        .scan("m.txt", b"xx openav-definition-set-marker xx")
        .unwrap();
    assert!(
        r.signals.iter().any(|s| s.id == "OPENAV_TEST_SET_RULE"),
        "{r:?}"
    );
}

#[test]
fn a_worker_that_cannot_build_its_engine_fails_to_start() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("no-such-set");
    let e = WorkerPool::new(spec(
        worker(tmp.path()),
        vec![
            "serve".into(),
            "--definitions".into(),
            missing.into_os_string(),
        ],
        tmp.path(),
    ))
    .unwrap_err();
    // The refusal is the worker's own (it ran, in its sandbox, and names the manifest it could
    // not read): a launcher that failed to start the program at all is a different error.
    assert!(
        matches!(&e, WorkerError::Start(m) if m.contains("no-such-set") && m.contains("manifest.bin")),
        "{e}"
    );
}

/// A fake worker that reports ready and then never answers: the scan deadline kills it.
#[cfg(unix)]
#[test]
fn a_hanging_worker_is_killed_at_the_deadline_and_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let script = "printf '\\041\\000\\000\\000\\001'; head -c 32 /dev/zero; sleep 30";
    let mut s = spec(
        PathBuf::from("/bin/sh"),
        vec!["-c".into(), script.into()],
        tmp.path(),
    );
    s.command.env.push(("PATH".into(), "/usr/bin:/bin".into()));
    s.scan_timeout = Duration::from_millis(300);
    let pool = WorkerPool::new(s).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(pool.scan("x", b"data").unwrap_err(), WorkerError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(10));
    // The next scan starts a fresh worker (which hangs too).
    assert_eq!(pool.scan("x", b"data").unwrap_err(), WorkerError::Timeout);
    assert_eq!(pool.started.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(pool.discarded.load(std::sync::atomic::Ordering::Relaxed), 2);
}

/// A fake worker that answers with garbage: protocol error, never a result.
#[cfg(unix)]
#[test]
fn a_lying_worker_is_a_protocol_error() {
    let tmp = tempfile::tempdir().unwrap();
    // Ready, then a Result frame whose JSON is not a report.
    let script = "printf '\\041\\000\\000\\000\\001'; head -c 32 /dev/zero; head -c 1 >/dev/null; \
                  printf '\\013\\000\\000\\000\\002\\001\\000\\000\\000\\000\\000\\000\\000{}'; sleep 5";
    let mut s = spec(
        PathBuf::from("/bin/sh"),
        vec!["-c".into(), script.into()],
        tmp.path(),
    );
    s.command.env.push(("PATH".into(), "/usr/bin:/bin".into()));
    let pool = WorkerPool::new(s).unwrap();
    let e = pool.scan("x", b"data").unwrap_err();
    assert!(matches!(e, WorkerError::Protocol(_)), "{e}");
}

/// Phase 9.5 WP 0: the rules alone over a memory chunk; a worker is reused only after a
/// complete chunk without a match.
#[test]
fn match_runs_the_rules_and_follows_the_reuse_rule() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = tempfile::tempdir().unwrap();
    let pool = WorkerPool::new(spec(worker(tmp.path()), vec!["serve".into()], tmp.path())).unwrap();
    let quiet = pool
        .match_bytes(
            "pid 1 region 0x1000",
            b"nothing here",
            Duration::from_secs(5),
        )
        .unwrap();
    assert!(quiet.complete);
    assert!(quiet.signals.is_empty());
    assert_eq!(
        pool.discarded.load(Relaxed),
        0,
        "a quiet chunk keeps the worker"
    );
    let hit = pool
        .match_bytes(
            "pid 1 region 0x2000",
            &av_testkit::eicar(),
            Duration::from_secs(5),
        )
        .unwrap();
    let (signals, status) = hit.to_signals();
    assert_eq!(status, av_core::ScanStatus::Complete);
    assert!(
        signals
            .iter()
            .any(|s| s.direction == av_core::Direction::Malicious
                && s.source == av_core::SignalSource::Yara),
        "{signals:?}"
    );
    assert_eq!(
        pool.discarded.load(Relaxed),
        1,
        "a match retires the worker"
    );
}

/// A `Match` has its own deadline, independent of the scan deadline: a hung worker is killed
/// when it passes.
#[cfg(unix)]
#[test]
fn a_hung_match_is_killed_at_its_own_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let script = "printf '\\041\\000\\000\\000\\001'; head -c 32 /dev/zero; sleep 30";
    let mut s = spec(
        PathBuf::from("/bin/sh"),
        vec!["-c".into(), script.into()],
        tmp.path(),
    );
    s.command.env.push(("PATH".into(), "/usr/bin:/bin".into()));
    // The scan deadline is long; the match deadline alone must end the call.
    s.scan_timeout = Duration::from_secs(60);
    let pool = WorkerPool::new(s).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        pool.match_bytes("pid 1 region 0x1000", b"data", Duration::from_millis(300))
            .unwrap_err(),
        WorkerError::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(pool.discarded.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// Phase 9.5 WP C: a pre-warmed pool knows its workers' pids, serves `scan_idle` only from
/// idle workers and fails at once when none is idle.
#[test]
fn a_warm_pool_knows_its_workers_and_never_starts_one_for_scan_idle() {
    use std::sync::atomic::Ordering::Relaxed;
    let tmp = tempfile::tempdir().unwrap();
    let pool = WorkerPool::new(spec(worker(tmp.path()), vec!["serve".into()], tmp.path())).unwrap();
    pool.warm(2).unwrap();
    assert_eq!(pool.idle_count(), 2);
    assert_eq!(pool.started.load(Relaxed), 2);
    assert!(!pool.owns(std::process::id()));
    let pids = pool.pids();
    assert_eq!(pids.len(), 2);
    assert!(pids.iter().all(|p| pool.owns(*p)));
    // A detection retires its worker; the other one serves, then none is idle.
    let r = pool.scan_idle("eicar.com", &av_testkit::eicar()).unwrap();
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(pool.idle_count(), 1);
    let r = pool.scan_idle("eicar.com", &av_testkit::eicar()).unwrap();
    assert_eq!(r.verdict, Verdict::Malicious);
    assert_eq!(pool.idle_count(), 0);
    assert!(pool.pids().is_empty(), "retired workers leave the set");
    assert!(matches!(
        pool.scan_idle("a.txt", b"hello"),
        Err(WorkerError::Failed(_))
    ));
    assert_eq!(
        pool.started.load(Relaxed),
        2,
        "no worker was started for scan_idle"
    );
    pool.warm(1).unwrap();
    assert_eq!(
        pool.scan_idle("a.txt", b"hello").unwrap().verdict,
        Verdict::Clean
    );
}
