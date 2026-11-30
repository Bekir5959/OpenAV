// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 9 acceptance on Windows ("tamper tests raise alarms", `docs/PHASE9_PLAN.md` §2): the
//! real `OpenAV` and `OpenAVWatchdog` services are installed from a private install directory,
//! then every Windows-only row of the tamper table is played against them and the alarm must
//! appear in the service's tamper-evident log:
//!
//! | Row | Tamper action | Alarm |
//! |---|---|---|
//! | Pipe squatting | the service's pipe exists before the service starts | `tamper.pipe_squat` |
//! | IPC | a client from an unexpected image asks for the status | `tamper.ipc_client` |
//! | Service stop | `sc stop OpenAV` without authorisation | `tamper.stop_attempt` (keeps running) |
//! | Watchdog | `sc stop OpenAVWatchdog` | `tamper.watchdog` (started again) |
//! | SCM configuration | `sc config OpenAV start= demand` | `tamper.service_config` |
//! | Configuration | edit `config/service.toml` | `tamper.config` |
//! | Binaries | plant a DLL next to the programs | `tamper.binary` |
//! | Service kill | `taskkill /F` of the service process | `service.restarted` |
//!
//! plus the real-time path in the installed service (EICAR in a watched directory is scanned by
//! the AppContainer worker and quarantined by the default policy). Finally the stop is
//! authorised with `av-cli service authorise-stop` and both services are removed.
//!
//! Installing services changes the system: this test is `#[ignore]`d and runs only in the
//! blocking Windows CI step (CLAUDE.md §5), which builds `av-service`, `av-worker` and `av-cli`
//! first. It refuses to run when an `OpenAV` service already exists.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use av_ipc::{Endpoint, Request, Response, Server};
use av_tlog::{LogKey, Record, Severity};

const SERVICE: &str = "OpenAV";
const WATCHDOG: &str = "OpenAVWatchdog";

/// A program Cargo built next to the test binaries.
fn built(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().and_then(Path::parent).unwrap();
    let p = dir.join(format!("{name}.exe"));
    assert!(
        p.is_file(),
        "{} is missing: build it first (cargo build -p av-service -p av-worker -p av-cli)",
        p.display()
    );
    p
}

fn sc(args: &[&str]) -> String {
    let out = Command::new("sc.exe").args(args).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `STATE` and `PID` of a service from `sc queryex` (`None` when it does not exist).
fn query(name: &str) -> Option<(u32, u32)> {
    let text = sc(&["queryex", name]);
    let field = |key: &str| {
        text.lines()
            .find(|l| l.trim_start().starts_with(key))
            .and_then(|l| l.split(':').nth(1))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u32>().ok())
    };
    Some((field("STATE")?, field("PID").unwrap_or(0)))
}

const RUNNING: u32 = 4;

fn wait_until(timeout: Duration, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The installed services, removed again on drop (stop authorised first).
struct Installed {
    install: PathBuf,
    data: PathBuf,
}

impl Installed {
    fn records(&self) -> Vec<Record> {
        let Ok(key) = LogKey::load(&self.data.join("keys").join("install.key")) else {
            return Vec::new();
        };
        let Ok(bytes) = std::fs::read(self.data.join("log").join(av_tlog::LOG_FILE)) else {
            return Vec::new();
        };
        // The service writes concurrently: a half-written last line is retried by the caller.
        av_tlog::verify(&bytes, &key)
            .map(|v| v.records)
            .unwrap_or_default()
    }

    fn alarms(&self, kind: &str) -> Vec<Record> {
        self.records()
            .into_iter()
            .filter(|r| r.kind == kind && r.severity == Severity::Alarm)
            .collect()
    }

    fn wait_alarm(&self, kind: &str, timeout: Duration) -> Record {
        let mut found = None;
        wait_until(timeout, kind, || {
            found = self.alarms(kind).into_iter().next_back();
            found.is_some()
        });
        found.unwrap()
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        Command::new(self.install.join("av-cli.exe"))
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let out = self.cli(&[
            "service",
            "authorise-stop",
            "--reason",
            "acceptance test done",
        ]);
        eprintln!(
            "authorise-stop: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let out = Command::new(self.install.join("av-service.exe"))
            .arg("uninstall")
            .output()
            .unwrap();
        eprintln!(
            "uninstall: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
#[ignore = "installs and tampers with Windows services: the blocking Windows CI step only (CLAUDE.md §5)"]
fn windows_service_tamper_acceptance() {
    assert!(
        query(SERVICE).is_none() && query(WATCHDOG).is_none(),
        "an OpenAV service already exists on this machine; refusing to touch it"
    );
    let tmp = tempfile::tempdir().unwrap();
    let install = tmp.path().join("install");
    let data = tmp.path().join("data");
    let watched = tmp.path().join("watched");
    std::fs::create_dir_all(&install).unwrap();
    std::fs::create_dir_all(&watched).unwrap();
    for name in ["av-service", "av-worker", "av-cli"] {
        std::fs::copy(built(name), install.join(format!("{name}.exe"))).unwrap();
    }

    // Row "pipe squatting": the service's pipe name is taken before the service starts.
    let endpoint = Endpoint::default_for(&data);
    let squatter = Server::bind(&endpoint).unwrap();

    let out = Command::new(install.join("av-service.exe"))
        .arg("install")
        .arg("--data-dir")
        .arg(&data)
        .arg("--watch")
        .arg(&watched)
        .output()
        .unwrap();
    let inst = Installed {
        install: install.clone(),
        data: data.clone(),
    };
    assert!(
        out.status.success(),
        "install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(query(SERVICE).map(|s| s.0), Some(RUNNING));
    assert_eq!(query(WATCHDOG).map(|s| s.0), Some(RUNNING));
    let squat = inst.wait_alarm("tamper.pipe_squat", Duration::from_secs(60));
    assert!(squat.detail.contains("OpenAV.Service"), "{squat:?}");
    drop(squatter);
    wait_until(
        Duration::from_secs(60),
        "the service to serve its pipe",
        || inst.records().iter().any(|r| r.kind == "ipc.listening"),
    );

    // Row "IPC": this test binary is not one of the allowed client images.
    let reply = av_ipc::call(
        &endpoint,
        Some(&install.join("av-service.exe")),
        &Request::Status,
    )
    .unwrap();
    assert!(
        matches!(&reply, Response::Error { code, .. } if code == "denied"),
        "{reply:?}"
    );
    // (A client that exits right after connecting can add an "unidentifiable" record without an
    // image; the refusal of this client names its image.)
    let me = std::env::current_exe().unwrap();
    let me = me.file_name().unwrap().to_string_lossy().into_owned();
    wait_until(
        Duration::from_secs(30),
        "the tamper.ipc_client alarm",
        || {
            inst.alarms("tamper.ipc_client")
                .iter()
                .any(|r| r.fields.get("image").is_some_and(|i| i.contains(&me)))
        },
    );
    // The genuine CLI is answered (exit 0, or 1 when an integrity finding is already listed;
    // 3 would mean refused, unreachable or a wrong server).
    let status = inst.cli(&["service", "status"]);
    assert!(
        matches!(status.status.code(), Some(0 | 1)) && !status.stdout.is_empty(),
        "av-cli service status: {:?} {} {}",
        status.status.code(),
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );

    // Real-time protection in the installed service: the worker runs in its AppContainer.
    let eicar = watched.join("eicar.com");
    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    let detection = {
        let mut found = None;
        wait_until(Duration::from_secs(180), "the EICAR detection", || {
            found = inst
                .records()
                .into_iter()
                .find(|r| r.kind == "detection.file");
            found.is_some()
        });
        found.unwrap()
    };
    assert_eq!(detection.fields["verdict"], "malicious", "{detection:?}");
    assert!(
        detection.fields["response_taken"].starts_with("quarantine ")
            && !detection.fields["response_taken"].contains("failed"),
        "{detection:?}"
    );
    wait_until(Duration::from_secs(30), "the original to be gone", || {
        !eicar.exists()
    });

    // Row "service stop": refused without authorisation; the service keeps running.
    let _ = sc(&["stop", SERVICE]);
    inst.wait_alarm("tamper.stop_attempt", Duration::from_secs(30));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(query(SERVICE).map(|s| s.0), Some(RUNNING));

    // Row "watchdog": stopping it is noticed and undone by the service.
    let _ = sc(&["stop", WATCHDOG]);
    let wd = inst.wait_alarm("tamper.watchdog", Duration::from_secs(60));
    assert!(wd.detail.contains(WATCHDOG), "{wd:?}");
    wait_until(Duration::from_secs(60), "the watchdog to run again", || {
        query(WATCHDOG).is_some_and(|s| s.0 == RUNNING)
    });

    // Row "configuration".
    let config = data.join("config").join("service.toml");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("\n# tampered\n");
    std::fs::write(&config, text).unwrap();
    inst.wait_alarm("tamper.config", Duration::from_secs(120));

    // Row "binaries": a module planted next to the programs.
    // (A name no program imports: a planted `version.dll` would be loaded by our own programs.)
    std::fs::write(install.join("planted-module.dll"), b"MZ planted").unwrap();
    inst.wait_alarm("tamper.binary", Duration::from_secs(120));

    // Row "SCM configuration".
    let changed = sc(&["config", SERVICE, "start=", "demand"]);
    assert!(changed.contains("SUCCESS"), "{changed}");
    inst.wait_alarm("tamper.service_config", Duration::from_secs(120));
    let _ = sc(&["config", SERVICE, "start=", "auto"]);

    // Row "service kill": the process is killed; it is restarted (SCM failure actions or the
    // watchdog) and the watchdog's service.restarted lands in the log.
    let before = inst.alarms("service.restarted").len();
    let pid = query(SERVICE).unwrap().1;
    assert_ne!(pid, 0);
    let killed = Command::new("taskkill.exe")
        .args(["/F", "/PID", &pid.to_string()])
        .output()
        .unwrap();
    assert!(killed.status.success(), "{killed:?}");
    wait_until(Duration::from_secs(240), "service.restarted", || {
        inst.alarms("service.restarted").len() > before
    });
    let restarted = inst.alarms("service.restarted").pop().unwrap();
    assert_eq!(restarted.source, "watchdog", "{restarted:?}");
    wait_until(Duration::from_secs(120), "a running service again", || {
        query(SERVICE).is_some_and(|s| s.0 == RUNNING && s.1 != pid)
    });

    // The log stayed one verifiable chain through all of it.
    let recs = inst.records();
    assert!(!recs.is_empty());
    drop(inst);
    assert!(query(SERVICE).is_none(), "the service was removed");
    assert!(query(WATCHDOG).is_none(), "the watchdog was removed");
}
