// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 9.5 WP A acceptance on Windows: the real `OpenAV` service is installed with a protected
//! folder (`[guard]` on, response mode `policy`), and
//!
//! * `av-sim ransom-sim` encrypting its generated files there is suspended and rolled back by the
//!   service through the live ETW sensor (`guard.response`, `guard.rollback`, the simulator's own
//!   byte-for-byte verifier);
//! * the simulator's memory (`--memory-payload`: the EICAR test string decrypted into a heap
//!   buffer) is scanned by the memory feed: `memscan.finding` and a guard result with
//!   `memory_finding` (Phase 9.5 WP B);
//! * `av-sim shadow-delete-dryrun`, started elevated and unsigned (by a shell), is suspended
//!   at its first `vssadmin delete shadows` (Phase 13 WP 3);
//! * a canary file (planted by default) appended to by `cmd.exe` gets the writer suspended at
//!   its first write (Phase 13 WP 4);
//! * `av-cli guard run` refuses while the service runs the guard;
//! * `logman stop` of the guard's ETW session raises `tamper.etw` and the sensor runs again
//!   (the session exists again) without the guard being restarted.
//!
//! Installing services changes the system: `#[ignore]`d, run only in the blocking Windows CI
//! step, which builds `av-service`, `av-worker`, `av-cli` and `av-sim` first. It refuses to run
//! when an `OpenAV` service already exists.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{BufRead, BufReader, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use av_tlog::{LogKey, Record, Severity};

const SERVICE: &str = "OpenAV";

fn built(name: &str) -> PathBuf {
    av_testkit::built_program(name)
}

fn service_exists() -> bool {
    Command::new("sc.exe")
        .args(["query", SERVICE])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn wait_until(timeout: Duration, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Runs `cmd` to its end within `limit`, its output in files rather than pipes (a suspended
/// grandchild holding an inherited pipe cannot block the read). `Err` when it is still running
/// at the limit: it is then killed (with its tree) and the error names it, so a stuck command
/// fails the test with a readable message instead of hanging the CI step (D-473).
fn run_within(cmd: &mut Command, limit: Duration) -> Result<std::process::Output, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (out_path, err_path) = (dir.path().join("out"), dir.path().join("err"));
    let what = format!("{cmd:?}");
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out_path).map_err(|e| e.to_string())?)
        .stderr(std::fs::File::create(&err_path).map_err(|e| e.to_string())?)
        .spawn()
        .map_err(|e| format!("{what}: {e}"))?;
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("{what}: {e}"))? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = Command::new("taskkill")
                .args(["/T", "/F", "/PID", &child.id().to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{what} still running after {} s; output so far: {}{}",
                limit.as_secs(),
                std::fs::read_to_string(&out_path).unwrap_or_default(),
                std::fs::read_to_string(&err_path).unwrap_or_default()
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    Ok(std::process::Output {
        status,
        stdout: std::fs::read(&out_path).unwrap_or_default(),
        stderr: std::fs::read(&err_path).unwrap_or_default(),
    })
}

/// [`run_within`] that fails the test at the limit.
fn run(cmd: &mut Command, limit: Duration) -> std::process::Output {
    run_within(cmd, limit).unwrap_or_else(|e| panic!("{e}"))
}

/// Marks a stage on stderr (the CI step runs `--nocapture`), so a failed or stuck run shows
/// how far it got.
fn stage(what: &str) {
    eprintln!("guard acceptance: {what}");
}

fn sim(dir: &Path, args: &[&str]) -> std::process::Output {
    run(
        Command::new(built("av-sim"))
            .args(["ransom-sim", "--i-am-in-a-vm", "--dir"])
            .arg(dir)
            .args(args),
        Duration::from_secs(300),
    )
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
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
        av_tlog::verify(&bytes, &key)
            .map(|v| v.records)
            .unwrap_or_default()
    }

    fn of(&self, kind: &str) -> Vec<Record> {
        self.records()
            .into_iter()
            .filter(|r| r.kind == kind)
            .collect()
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        run(
            Command::new(self.install.join("av-cli.exe")).args(args),
            Duration::from_secs(120),
        )
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        // No panics here (a panic while unwinding aborts the test without its message).
        stage("removing the services");
        let out = run_within(
            Command::new(self.install.join("av-cli.exe")).args([
                "service",
                "authorise-stop",
                "--reason",
                "guard acceptance done",
            ]),
            Duration::from_secs(120),
        );
        eprintln!("authorise-stop: {}", out.map_or_else(|e| e, |o| text(&o)));
        let out = run_within(
            Command::new(self.install.join("av-service.exe")).arg("uninstall"),
            Duration::from_secs(300),
        );
        eprintln!("uninstall: {}", out.map_or_else(|e| e, |o| text(&o)));
    }
}

#[test]
#[ignore = "installs a Windows service and runs a ransomware simulator against it: the blocking Windows CI step only (CLAUDE.md §5)"]
fn windows_service_guard_acceptance() {
    assert!(
        !service_exists(),
        "an OpenAV service already exists on this machine; refusing to touch it"
    );
    let tmp = tempfile::tempdir().unwrap();
    let install = tmp.path().join("install");
    let data = tmp.path().join("data");
    let test = tmp.path().join("protected");
    std::fs::create_dir_all(&install).unwrap();
    std::fs::create_dir_all(&test).unwrap();
    for name in ["av-service", "av-worker", "av-cli"] {
        std::fs::copy(built(name), install.join(format!("{name}.exe"))).unwrap();
    }
    // 200 files at 100 ms keep the simulator running for about 20 s: well past the sensor's
    // delivery delay (reorder holdback 3 s + the ETW flush second + the hub's tick), so it is
    // stopped mid-run. The default 30 files are over in 3 s, before the first event is released
    // (the CLI guard's "finished before detection" case, `ransom_acceptance.rs`; D-273).
    let prepared = sim(&test, &["--prepare", "--files", "200"]);
    assert!(prepared.status.success(), "{}", text(&prepared));

    stage("installing the service");
    let out = run(
        Command::new(install.join("av-service.exe"))
            .arg("install")
            .arg("--data-dir")
            .arg(&data)
            .arg("--protect")
            .arg(&test),
        Duration::from_secs(300),
    );
    let inst = Installed {
        install: install.clone(),
        data: data.clone(),
    };
    assert!(out.status.success(), "install failed: {}", text(&out));
    wait_until(Duration::from_secs(180), "guard.started", || {
        !inst.of("guard.started").is_empty()
    });
    // The baseline copies end before the first write by more than the capture margin.
    std::thread::sleep(Duration::from_secs(2));

    stage("`guard run` refusal");
    // `guard run` refuses while the service runs the guard.
    let refused = inst.cli(&[
        "guard",
        "run",
        "--protect",
        &test.to_string_lossy(),
        "--state",
        &tmp.path().join("cli-state").to_string_lossy(),
        "--for-secs",
        "5",
    ]);
    assert_eq!(refused.status.code(), Some(3), "{}", text(&refused));
    assert!(
        text(&refused).contains("runs the ransomware guard"),
        "{}",
        text(&refused)
    );

    stage("ransomware simulator");
    // The simulator: suspended by the service's response, its changes rolled back.
    let mut child = Command::new(built("av-sim"))
        .args(["ransom-sim", "--i-am-in-a-vm", "--dir"])
        .arg(&test)
        .arg("--wait-stdin")
        .arg("--memory-payload")
        // The pace and the file count of the CLI guard's stopped case (`ransom_acceptance.rs`).
        .args(["--pace-ms", "100"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert!(line.starts_with("ready pid="), "{line}");
    let sim_pid: u32 = line
        .trim()
        .trim_start_matches("ready pid=")
        .parse()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"go\n").unwrap();
    wait_until(Duration::from_secs(180), "guard.rollback", || {
        !inst.of("guard.rollback").is_empty()
    });
    let response = inst.of("guard.response").into_iter().next().unwrap();
    assert_eq!(response.severity, Severity::Alarm);
    assert_eq!(response.fields["taken_stop"], "suspend", "{response:?}");
    // Phase 13 WP 2: the convicted simulator's image goes on the block list, so the driver
    // refuses the same content at its next start.
    let sim_sha = {
        use sha2::Digest;
        av_update::hex(&sha2::Sha256::digest(
            std::fs::read(built("av-sim")).unwrap(),
        ))
    };
    wait_until(Duration::from_secs(30), "blocklist.added", || {
        inst.of("blocklist.added")
            .iter()
            .any(|r| r.fields["sha256"] == sim_sha)
    });
    let pid_prefix = format!("{sim_pid}:");
    let actions = inst.of("guard.action");
    assert!(
        child.try_wait().unwrap().is_none(),
        "the simulator was suspended, not finished: {response:?}\n{actions:#?}"
    );
    // The stop is a real suspension of the simulator itself, not only the planned action.
    assert!(
        actions.iter().any(|r| {
            r.fields["incident"] == response.fields["incident"]
                && r.fields["target"].starts_with(&pid_prefix)
                && r.fields["action"] == "suspend"
                && r.fields["ok"] == "true"
        }),
        "no successful suspend of the simulator: {response:?}\n{actions:#?}"
    );
    // The memory feed scanned the simulator (suspicious, then convicted) and found the payload.
    wait_until(Duration::from_secs(180), "memscan.finding", || {
        inst.of("memscan.finding")
            .iter()
            .any(|r| r.fields["subject"].starts_with(&pid_prefix))
    });
    let finding = inst
        .of("memscan.finding")
        .into_iter()
        .find(|r| r.fields["subject"].starts_with(&pid_prefix))
        .unwrap();
    assert_eq!(finding.severity, Severity::Alarm);
    assert!(
        finding.fields["signals"].contains("EICAR_EMBEDDED"),
        "{finding:?}"
    );
    wait_until(Duration::from_secs(60), "the finding in the guard", || {
        inst.of("guard.external").iter().any(|r| {
            r.fields["subject"].starts_with(&pid_prefix) && r.fields["memory_finding"] == "true"
        })
    });
    let _ = child.kill();
    let _ = child.wait();
    // D-275: a file the suspended simulator still holds open cannot be moved away, so its
    // step stays undone (the original is next to it) until the simulator has exited; the
    // guard then runs the rollback again. Rollbacks of late changes of the stopped tree may
    // follow as well; the verifier decides: every file byte-identical at its own path. The
    // retried rollback is due at the latest `max_drain` (120 s) after the exit.
    stage("verifying the rollback");
    let mut verdict = sim(&test, &["--verify"]);
    let deadline = Instant::now() + Duration::from_secs(180);
    while !verdict.status.success() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(2));
        verdict = sim(&test, &["--verify"]);
    }
    assert!(
        verdict.status.success(),
        "{}\n{:#?}",
        text(&verdict),
        inst.records()
            .iter()
            .filter(|r| r.kind.starts_with("guard."))
            .collect::<Vec<_>>()
    );
    // The last rollback left no step undone.
    let last = inst.of("guard.rollback").into_iter().next_back().unwrap();
    assert_eq!(last.fields["failed"], "0", "{last:?}");

    // Phase 13 WP 3: an elevated program nothing vouches for (the simulator, started from
    // this elevated test) is stopped at its first shadow-copy deletion, before its score adds
    // up: it is suspended while it would still run `vssadmin delete shadows` nine more times.
    let responses_before = inst.of("guard.response").len();
    stage("shadow-delete simulator");
    // Started by a shell (D-477), like the canary writer (D-474): the guard counts a process's
    // changes for its parent's family unless that parent is a shell, and this test process is
    // not one. The family of this test already holds the ransomware simulator's indicators, so
    // a direct child's shadow-copy deletion convicted the family head, the test itself, and the
    // guard suspended it (full CI run 47950725371 stopped inside this stage). `cmd.exe` passes
    // its standard output on to the simulator.
    let mut shadow = Command::new("cmd.exe")
        .args(["/d", "/c"])
        .arg(built("av-sim"))
        .args([
            "shadow-delete-dryrun",
            "--i-am-in-a-vm",
            "--repeat",
            "10",
            "--dir",
        ])
        .arg(&test)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let shadow_shell_prefix = format!("{}:", shadow.id());
    let own_prefix = format!("{}:", std::process::id());
    let is_shadow_response = |r: &Record| {
        !r.fields["subject"].starts_with(&shadow_shell_prefix)
            && r.fields["image"].to_lowercase().ends_with(r"\av-sim.exe")
    };
    wait_until(
        Duration::from_secs(120),
        "the shadow-delete response",
        || {
            inst.of("guard.response")
                .iter()
                .skip(responses_before)
                .any(is_shadow_response)
        },
    );
    let response = inst
        .of("guard.response")
        .into_iter()
        .skip(responses_before)
        .find(is_shadow_response)
        .unwrap();
    let shadow_prefix = format!(
        "{}:",
        response.fields["subject"]
            .split(':')
            .next()
            .unwrap_or_default()
    );
    assert_eq!(response.fields["verdict"], "malicious", "{response:?}");
    assert_eq!(response.fields["taken_stop"], "suspend", "{response:?}");
    assert!(
        response.fields["reasons"].contains(av_ransom::guard::ELEVATED_UNKNOWN_ID),
        "not convicted by the elevated-unknown rule: {response:?}"
    );
    assert!(
        inst.of("guard.action").iter().any(|r| {
            r.fields["incident"] == response.fields["incident"]
                && r.fields["target"].starts_with(&shadow_prefix)
                && r.fields["action"] == "suspend"
                && r.fields["ok"] == "true"
        }),
        "no successful suspend of the shadow-delete simulator: {response:?}"
    );
    // Neither the shell that started the simulator nor this test is stopped for it.
    let stopped_wrongly: Vec<Record> = inst
        .of("guard.action")
        .into_iter()
        .filter(|r| {
            r.fields["target"].starts_with(&own_prefix)
                || r.fields["target"].starts_with(&shadow_shell_prefix)
        })
        .collect();
    assert!(
        stopped_wrongly.is_empty(),
        "the test or the simulator's parent shell was a response target: {stopped_wrongly:#?}"
    );
    std::thread::sleep(Duration::from_secs(3));
    // The shell waits for the simulator, so it still runs while the simulator is suspended.
    assert!(
        shadow.try_wait().unwrap().is_none(),
        "the shadow-delete simulator finished instead of being suspended"
    );
    // The whole tree: killing the shell alone leaves the suspended simulator holding the pipe.
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &shadow.id().to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = shadow.kill();
    let shadow_out = shadow.wait_with_output().unwrap();
    let runs = String::from_utf8_lossy(&shadow_out.stdout)
        .lines()
        .filter(|l| l.contains("ran vssadmin"))
        .count();
    assert!(
        runs <= 2,
        "the simulator was not stopped at its first destructive step ({runs} commands)\n\
         {response:?}\n{:#?}",
        inst.records()
            .iter()
            .filter(|r| r.kind.starts_with("guard.")
                && r.fields.values().any(|v| v.starts_with(&shadow_prefix)))
            .collect::<Vec<_>>()
    );
    eprintln!("shadow-delete simulator stopped after {runs} command(s)");

    // Phase 13 WP 4: canaries are planted by default; the first write to one convicts the
    // writer at once (here a script host appending to it), which is then suspended.
    stage("canary write");
    let canary = std::fs::read_dir(&test)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(av_ransom::canary::CANARY_PREFIX)
        })
        .expect("a canary planted by default");
    let responses_before = inst.of("guard.response").len();
    let records_before = inst.records().len();
    let canary_size = |p: &Path| std::fs::metadata(p).map(|m| m.len());
    let size_before = canary_size(&canary);
    // `raw_arg`: `arg` would escape the inner quotes as `\"`, which cmd.exe does not
    // understand ("The filename, directory name, or volume label syntax is incorrect.",
    // full CI run 47520640445), so the canary was never written.
    //
    // The writer is a `cmd.exe` started by another `cmd.exe` (D-474): the guard counts a
    // process's changes for its parent's family too unless that parent is a shell, and this
    // test process (unsigned, elevated) is the parent of the ransomware simulator above. A
    // canary write by its direct child added the canary to that family's indicators, which
    // convicted the family head, the test itself, and the guard suspended it (focus run
    // 47916921053 stopped inside this stage). The outer shell only starts the writer: the
    // operators are escaped with `^` so that the inner `cmd.exe` runs them.
    let mut shell = Command::new("cmd.exe")
        .arg("/c")
        .raw_arg(format!(
            "cmd.exe /c echo encrypted^>^>\"{}\" ^& ping -n 60 127.0.0.1 ^>nul",
            canary.display()
        ))
        // No inherited handles: the guard suspends the writer's tree (its `ping.exe` too), and a
        // suspended child holding the test's stderr kept the CI step open after the test (D-472).
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let shell_prefix = format!("{}:", shell.id());
    let is_canary_response = |r: &Record| {
        r.fields["reasons"].contains(av_ransom::guard::CANARY_WRITER_ID)
            && !r.fields["subject"].starts_with(&shell_prefix)
            && r.fields["image"].to_lowercase().ends_with(r"\cmd.exe")
    };
    // The same 120 s as `wait_until`; a timeout says how far the write got (D-465): whether the
    // writer ran, whether the canary changed, and every record the service wrote since.
    let deadline = Instant::now() + Duration::from_secs(120);
    while !inst
        .of("guard.response")
        .iter()
        .skip(responses_before)
        .any(is_canary_response)
    {
        if Instant::now() >= deadline {
            let exit = shell.try_wait();
            let since: Vec<Record> = inst.records().into_iter().skip(records_before).collect();
            let status = inst.cli(&["service", "status"]);
            let _ = Command::new("taskkill")
                .args(["/T", "/F", "/PID", &shell.id().to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = shell.kill();
            panic!(
                "timed out waiting for the canary response\n\
                 canary {}: size before {size_before:?}, after {:?}\n\
                 shell pid {}: exit status after 120 s {exit:?} (None: still running)\n\
                 service status:\n{}\n\
                 {} record(s) since the write ({} of kind guard.*):\n{since:#?}",
                canary.display(),
                canary_size(&canary),
                shell.id(),
                text(&status),
                since.len(),
                since
                    .iter()
                    .filter(|r| r.kind.starts_with("guard."))
                    .count(),
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let response = inst
        .of("guard.response")
        .into_iter()
        .skip(responses_before)
        .find(is_canary_response)
        .unwrap();
    assert_eq!(response.fields["verdict"], "malicious", "{response:?}");
    let writer_prefix = format!(
        "{}:",
        response.fields["subject"]
            .split(':')
            .next()
            .unwrap_or_default()
    );
    assert!(
        inst.of("guard.action").iter().any(|r| {
            r.fields["incident"] == response.fields["incident"]
                && r.fields["target"].starts_with(&writer_prefix)
                && r.fields["action"] == "suspend"
                && r.fields["ok"] == "true"
        }),
        "no successful suspend of the canary writer: {response:?}"
    );
    // Neither the shell that started the writer nor this test is stopped for it.
    let stopped_wrongly: Vec<Record> = inst
        .of("guard.action")
        .into_iter()
        .filter(|r| {
            r.fields["target"].starts_with(&own_prefix)
                || r.fields["target"].starts_with(&shell_prefix)
        })
        .collect();
    assert!(
        stopped_wrongly.is_empty(),
        "the test or the writer's parent shell was a response target: {stopped_wrongly:#?}"
    );
    // Whole trees, suspended or not: `ping.exe` outlives a killed `cmd.exe` (D-472). The
    // writer by its PID (from the response), then the shell's tree.
    for pid in [
        writer_prefix.trim_end_matches(':').to_owned(),
        shell.id().to_string(),
    ] {
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = shell.kill();
    let _ = shell.wait();

    // The guard's ETW session stopped from outside: `tamper.etw`, and the sensor runs again.
    stage("stopping the guard's ETW session from outside");
    let stopped = run(
        Command::new("logman").args(["stop", av_service::guard::SESSION_NAME, "-ets"]),
        Duration::from_secs(60),
    );
    assert!(stopped.status.success(), "{}", text(&stopped));
    wait_until(Duration::from_secs(60), "tamper.etw", || {
        inst.of("tamper.etw")
            .iter()
            .any(|r| r.severity == Severity::Alarm)
    });
    wait_until(Duration::from_secs(60), "the session to run again", || {
        run_within(
            Command::new("logman").args(["query", av_service::guard::SESSION_NAME, "-ets"]),
            Duration::from_secs(30),
        )
        .is_ok_and(|o| o.status.success())
    });
    assert_eq!(
        inst.of("guard.started").len(),
        1,
        "the sensor restarted, not the guard"
    );
    stage("undo");
    let undo = sim(&test, &["--undo"]);
    assert!(undo.status.success(), "{}", text(&undo));
}
