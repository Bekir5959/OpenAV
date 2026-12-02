// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The Windows Sandbox runner (D-426) with a scripted sandbox host and a fake clock: success,
//! consent, preflight, timeouts, hostile output folders and results, and that the sandbox is
//! closed on every path. The sample is the EICAR test file, assembled at run time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::Duration;

use av_detonate::client::{Clock, sha256_hex};
use av_detonate::wsb::host::{HostFacts, PreflightError, Resources, SandboxHost};
use av_detonate::wsb::result::{AlertRecord, AlertVerdict, ProcessRecord, WsbResult};
use av_detonate::wsb::runner::{
    ENDPOINT_NETWORKED, ENDPOINT_OFFLINE, WSB_FILE, WsbError, WsbOptions, run,
};
use av_remote::consent::{self, ConsentError, Scope};
use av_remote::log::{AnalysisLog, Outcome, RecordKind};

struct FakeClock(Cell<Duration>);

impl Clock for FakeClock {
    fn elapsed(&self) -> Duration {
        self.0.get()
    }
    fn sleep(&self, d: Duration) {
        self.0.set(self.0.get() + d);
    }
}

/// What the scripted sandbox does when started.
enum Behaviour {
    /// Writes these bytes as `result.json`.
    Result(Vec<u8>),
    /// Writes nothing.
    Nothing,
    /// Writes a large junk file next to the result.
    Flood(usize),
    /// Fails to start.
    FailStart,
    /// Plants `result.json` as a symbolic link to another file (Unix).
    #[cfg(unix)]
    Symlink(PathBuf),
}

struct ScriptedHost {
    facts: HostFacts,
    behaviour: Behaviour,
    starts: usize,
    stops: usize,
    /// Stopping does not end the sandbox.
    stuck: bool,
    running: bool,
    wsb: Option<PathBuf>,
    resources: Resources,
}

impl ScriptedHost {
    fn new(behaviour: Behaviour) -> Self {
        Self {
            facts: HostFacts {
                edition: Some("Professional".into()),
                sandbox_program: true,
                hypervisor_present: true,
                firmware_virtualization: Some(false),
                running_sandbox_processes: 0,
            },
            behaviour,
            starts: 0,
            stops: 0,
            stuck: false,
            running: false,
            wsb: None,
            resources: Resources::default(),
        }
    }
}

impl SandboxHost for ScriptedHost {
    fn facts(&mut self) -> Result<HostFacts, PreflightError> {
        let mut f = self.facts.clone();
        if self.running {
            f.running_sandbox_processes += 3;
        }
        Ok(f)
    }

    fn start(&mut self, wsb: &Path) -> Result<(), String> {
        self.starts += 1;
        self.wsb = Some(wsb.to_path_buf());
        let out = wsb.parent().unwrap().join("out");
        match &self.behaviour {
            Behaviour::FailStart => return Err("cannot start WindowsSandbox.exe".into()),
            Behaviour::Result(b) => std::fs::write(out.join("result.json"), b).unwrap(),
            Behaviour::Nothing => {}
            Behaviour::Flood(n) => std::fs::write(out.join("junk.bin"), vec![0u8; *n]).unwrap(),
            #[cfg(unix)]
            Behaviour::Symlink(target) => {
                std::os::unix::fs::symlink(target, out.join("result.json")).unwrap();
            }
        }
        self.running = true;
        Ok(())
    }

    fn resources(&mut self, _dir: &Path) -> Resources {
        self.resources
    }

    fn stop_all(&mut self) -> Result<usize, String> {
        self.stops += 1;
        if !self.stuck {
            self.running = false;
        }
        Ok(3)
    }
}

struct Env {
    _dir: tempfile::TempDir,
    root: PathBuf,
    log: AnalysisLog,
    opts: WsbOptions,
    clock: FakeClock,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let recorder = root.join("av-cli.exe");
    std::fs::write(&recorder, b"recorder program").unwrap();
    let log = AnalysisLog::open(&root.join("analysis.jsonl")).unwrap();
    let mut opts = WsbOptions::new(root.join("work"), recorder);
    opts.close_wait = Duration::from_secs(5);
    Env {
        _dir: dir,
        root,
        log,
        opts,
        clock: FakeClock(Cell::new(Duration::ZERO)),
    }
}

fn grant(e: &mut Env, endpoint: &str) {
    e.log
        .append(consent::grant_record(Scope::LocalSandbox, endpoint))
        .unwrap();
}

fn eicar() -> Vec<u8> {
    av_testkit::eicar()
}

fn result_for(sample: &[u8]) -> WsbResult {
    let mut r = WsbResult::empty(&sha256_hex(sample), 60);
    r.started = true;
    r.sample_pid = Some(100);
    r.processes = vec![ProcessRecord {
        pid: 100,
        parent_pid: 10,
        image: r"C:\OpenAV\run\sample.com".into(),
        command_line: r"C:\OpenAV\run\sample.com".into(),
        exit_code: Some(1),
    }];
    r.processes_total = 1;
    r.alerts = vec![AlertRecord {
        rule_id: "B-0003".into(),
        rule_name: "Run key persistence".into(),
        pid: 100,
        image: None,
        in_tree: true,
        score: 30,
        verdict: AlertVerdict::Suspicious,
        attack: vec!["T1547.001".into()],
    }];
    r.alerts_total = 1;
    r
}

fn json(r: &WsbResult) -> Vec<u8> {
    serde_json::to_vec(r).unwrap()
}

fn kinds(log: &AnalysisLog) -> Vec<(RecordKind, Outcome)> {
    log.records().iter().map(|r| (r.kind, r.outcome)).collect()
}

fn last_kind(log: &AnalysisLog) -> (RecordKind, Outcome) {
    *kinds(log).last().unwrap()
}

#[test]
fn success_maps_signals_logs_closes_and_cleans_up() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    let sample = eicar();
    let mut host = ScriptedHost::new(Behaviour::Result(json(&result_for(&sample))));
    let run = run(&mut host, &e.clock, &mut e.log, &sample, "COM", &e.opts).unwrap();
    assert_eq!(run.sha256, sha256_hex(&sample));
    assert!(run.sandbox_closed);
    assert_eq!((host.starts, host.stops), (1, 1));
    let ids: Vec<&str> = run.signals.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["DETONATE-WSB-REPORT", "DETONATE-WSB-B-0003"]);
    assert_eq!(
        kinds(&e.log),
        [
            (RecordKind::ConsentGranted, Outcome::Ok),
            (RecordKind::DetonationSubmission, Outcome::Ok),
            (RecordKind::DetonationReport, Outcome::Ok),
        ]
    );
    let report = e.log.records().last().unwrap();
    assert_eq!(report.endpoint.as_deref(), Some(ENDPOINT_OFFLINE));
    let data = report.data.as_ref().unwrap();
    assert_eq!(data["rules"], serde_json::json!(["B-0003"]));
    assert_eq!(data["attack"], serde_json::json!(["T1547.001"]));
    assert_eq!(data["sandbox_closed"], true);
    assert_eq!(data["result_sha256"], run.result_sha256);
    // The run directory keeps the .wsb file, the job and the result; not the sample or recorder.
    let wsb = std::fs::read_to_string(run.run_dir.join(WSB_FILE)).unwrap();
    assert!(wsb.contains("<Networking>Disable</Networking>"));
    assert!(wsb.contains("<ReadOnly>true</ReadOnly>"));
    assert!(run.run_dir.starts_with(e.root.join("work")));
    assert!(!run.run_dir.join("in/sample.com").exists());
    assert!(!run.run_dir.join("in/av-cli.exe").exists());
    assert!(run.run_dir.join("in/job.json").is_file());
    assert!(run.run_dir.join("out/result.json").is_file());
    let job = std::fs::read_to_string(run.run_dir.join("in/job.json")).unwrap();
    assert!(job.contains("\"sample\":\"sample.com\"") && job.contains("\"launch\":\"direct\""));
    av_remote::log::verify(&std::fs::read(e.log.path()).unwrap()).unwrap();
}

#[test]
fn missing_consent_starts_nothing_and_is_logged() {
    let mut e = env();
    let mut host = ScriptedHost::new(Behaviour::Nothing);
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert!(matches!(
        err,
        WsbError::Consent(ConsentError::Missing {
            scope: Scope::LocalSandbox,
            ..
        })
    ));
    assert_eq!(host.starts, 0);
    assert_eq!(
        kinds(&e.log),
        [(RecordKind::ConsentMissing, Outcome::Refused)]
    );
    assert!(!e.root.join("work").exists());
}

#[test]
fn networking_needs_its_own_consent_and_once_works() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    e.opts.networking = true;
    let sample = eicar();
    let mut host = ScriptedHost::new(Behaviour::Result(json(&result_for(&sample))));
    let err = run(&mut host, &e.clock, &mut e.log, &sample, "exe", &e.opts).unwrap_err();
    assert!(matches!(
        err,
        WsbError::Consent(ConsentError::Missing { .. })
    ));
    assert_eq!(host.starts, 0);
    e.opts.consent_once = true;
    let run = run(&mut host, &e.clock, &mut e.log, &sample, "exe", &e.opts).unwrap();
    let wsb = std::fs::read_to_string(run.run_dir.join(WSB_FILE)).unwrap();
    assert!(wsb.contains("<Networking>Enable</Networking>"));
    let once = e
        .log
        .records()
        .iter()
        .find(|r| r.kind == RecordKind::ConsentOnce)
        .unwrap();
    assert_eq!(once.endpoint.as_deref(), Some(ENDPOINT_NETWORKED));
    assert_eq!(once.scope.as_deref(), Some("local-sandbox"));
}

#[test]
fn preflight_and_file_type_refusals_are_logged() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    let mut host = ScriptedHost::new(Behaviour::Nothing);
    host.facts.running_sandbox_processes = 1;
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert_eq!(err, WsbError::Preflight(PreflightError::AlreadyRunning(1)));
    assert_eq!(
        last_kind(&e.log),
        (RecordKind::DetonationFailure, Outcome::Refused)
    );
    host.facts.running_sandbox_processes = 0;
    host.facts.edition = Some("Core".into());
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert!(matches!(
        err,
        WsbError::Preflight(PreflightError::HomeEdition(_))
    ));
    host.facts.edition = None;
    host.resources.free_disk_mb = Some(100);
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert_eq!(err, WsbError::Preflight(PreflightError::LowDisk(100)));
    host.resources = Resources {
        total_ram_mb: Some(2048),
        ..Resources::default()
    };
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert_eq!(err, WsbError::Preflight(PreflightError::LowMemory(2048)));
    host.resources = Resources::default();
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "dll", &e.opts).unwrap_err();
    assert!(matches!(err, WsbError::Job(_)));
    assert_eq!(
        last_kind(&e.log),
        (RecordKind::DetonationFailure, Outcome::Refused)
    );
    assert_eq!(host.starts, 0);
    assert!(!e.root.join("work").exists());
}

#[test]
fn timeout_is_logged_and_the_sandbox_closed() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    e.opts.timeout = Duration::from_secs(30);
    let mut host = ScriptedHost::new(Behaviour::Nothing);
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert_eq!(err, WsbError::Timeout);
    assert!(e.clock.elapsed() >= Duration::from_secs(30));
    assert!(e.clock.elapsed() < Duration::from_secs(40));
    assert_eq!((host.starts, host.stops), (1, 1));
    assert!(!host.running);
    let rec = e.log.records().last().unwrap();
    assert_eq!(
        (rec.kind, rec.outcome),
        (RecordKind::DetonationFailure, Outcome::Timeout)
    );
    assert_eq!(rec.data.as_ref().unwrap()["sandbox_closed"], true);
}

#[test]
fn start_failure_still_closes() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    let mut host = ScriptedHost::new(Behaviour::FailStart);
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert!(matches!(err, WsbError::Start(_)));
    assert!(host.stops >= 1);
    assert_eq!(
        last_kind(&e.log),
        (RecordKind::DetonationFailure, Outcome::Failed)
    );
}

#[test]
fn flooded_output_folder_stops_the_run() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    e.opts.max_output_bytes = 1024;
    let mut host = ScriptedHost::new(Behaviour::Flood(4096));
    let err = run(&mut host, &e.clock, &mut e.log, &eicar(), "exe", &e.opts).unwrap_err();
    assert!(matches!(err, WsbError::OutputTooLarge(4096, 1)));
    assert!(!host.running);
    assert_eq!(
        last_kind(&e.log),
        (RecordKind::DetonationFailure, Outcome::Failed)
    );
}

#[test]
fn hostile_results_are_rejected() {
    let sample = eicar();
    let mut other = result_for(b"another file");
    other.run_secs = 60;
    let mut big = result_for(&sample);
    big.processes[0].command_line = "x".repeat(1000);
    for (bytes, max, check) in [
        (
            b"{\"v\":1}".to_vec(),
            1 << 20,
            (|e: &WsbError| matches!(e, WsbError::Result(_))) as fn(&WsbError) -> bool,
        ),
        (json(&other), 1 << 20, |e| *e == WsbError::WrongSample),
        (json(&big), 512, |e| matches!(e, WsbError::Result(_))),
    ] {
        let mut e = env();
        grant(&mut e, ENDPOINT_OFFLINE);
        e.opts.max_result_bytes = max;
        let mut host = ScriptedHost::new(Behaviour::Result(bytes));
        let err = run(&mut host, &e.clock, &mut e.log, &sample, "exe", &e.opts).unwrap_err();
        assert!(check(&err), "{err:?}");
        assert!(!host.running);
        assert_eq!(
            last_kind(&e.log),
            (RecordKind::DetonationFailure, Outcome::Failed)
        );
    }
}

#[cfg(unix)]
#[test]
fn a_planted_link_is_not_followed() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    let sample = eicar();
    let target = e.root.join("elsewhere.json");
    std::fs::write(&target, json(&result_for(&sample))).unwrap();
    let mut host = ScriptedHost::new(Behaviour::Symlink(target));
    e.opts.timeout = Duration::from_secs(5);
    let err = run(&mut host, &e.clock, &mut e.log, &sample, "exe", &e.opts).unwrap_err();
    // A link is never a result file: the wait sees no regular file and times out.
    assert_eq!(err, WsbError::Timeout);
    assert!(!host.running);
}

#[test]
fn a_sandbox_that_does_not_close_is_reported() {
    let mut e = env();
    grant(&mut e, ENDPOINT_OFFLINE);
    let sample = eicar();
    let mut host = ScriptedHost::new(Behaviour::Result(json(&result_for(&sample))));
    host.stuck = true;
    let run = run(&mut host, &e.clock, &mut e.log, &sample, "exe", &e.opts).unwrap();
    assert!(!run.sandbox_closed);
    assert!(
        host.stops >= 5,
        "stop retried while waiting: {}",
        host.stops
    );
    assert_eq!(
        e.log.records().last().unwrap().data.as_ref().unwrap()["sandbox_closed"],
        false
    );
}
