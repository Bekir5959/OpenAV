// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The ransomware guard in the service (Phase 9.5 WP A) on Linux: a scripted sensor (the
//! directory poller, attributed to a real child process that encrypts files in a protected
//! temporary directory) feeds the service's guard. Passive: chain-verified records, the process
//! alive. Policy: the process suspended and the files restored byte for byte. A failing sensor
//! is restarted while the guard keeps its state; shutdown removes the canaries.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use av_behavior::{Event, EventKind, EventSource, ProcessKey};
use av_service::Config;
use av_service::config::ResponseMode;
use av_service::guard::{GuardSensor, HubMsg, SensorEnd, SensorFactory};
use av_tlog::{Record, Severity};
use common::{Install, records, wait_until};

const FILES: usize = 30;
const NOTE: &str = "README-AVSIM-RESTORE.txt";
const NOTE_TEXT: &str = "!!! HARMLESS TEST NOTE !!!\n\nAll your files have been encrypted by a \
test script.\nTo get your files back you would need the private key (it was never stored, so \
only a backup can restore them).\nA real attacker would ask for a payment in Bitcoin and a \
contact through the Tor Browser.\nDo not rename the files.\n";

/// The attribution the scripted sensor uses (the test sets it to the child's key).
type Attribution = Arc<Mutex<ProcessKey>>;

/// The directory poller of the development sensor, attributed to the test's child, plus the
/// child's start event; fails its first `fail_first` runs.
struct Scripted {
    docs: PathBuf,
    state: PathBuf,
    attr: Attribution,
    announced: Arc<AtomicBool>,
    runs: Arc<AtomicU32>,
    fail_first: u32,
}

impl GuardSensor for Scripted {
    fn run(
        &mut self,
        sink: &mut dyn FnMut(HubMsg) -> bool,
        stop: &AtomicBool,
    ) -> Result<SensorEnd, String> {
        let run = self.runs.fetch_add(1, Ordering::SeqCst);
        if run < self.fail_first {
            return Err(format!("scripted failure {run}"));
        }
        let mut poller = av_ransom::devsensor::DirPoller::new(
            vec![self.docs.clone()],
            vec![self.state.clone()],
            10_000,
        );
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(100));
            let attr = *self.attr.lock().unwrap();
            if attr != ProcessKey::NONE && !self.announced.swap(true, Ordering::SeqCst) {
                let start = Event {
                    time: attr.start_time,
                    process: attr,
                    thread_id: None,
                    kind: EventKind::ProcessStart {
                        parent: ProcessKey::NONE,
                        image: "/bin/sh".to_owned(),
                        command_line: "sh -c encrypt".to_owned(),
                        command_line_truncated: false,
                        integrity: None,
                        session_id: None,
                        user_sid: None,
                        creator: None,
                    },
                    source: EventSource::Synthetic,
                };
                if !sink(HubMsg::Event(start)) {
                    return Ok(SensorEnd::Stopped);
                }
            }
            let t = av_ransom::guard::filetime_now();
            for ev in poller.poll(attr, t) {
                if !sink(HubMsg::Event(ev)) {
                    return Ok(SensorEnd::Stopped);
                }
            }
            if !sink(HubMsg::Advance(t)) {
                return Ok(SensorEnd::Stopped);
            }
        }
        Ok(SensorEnd::Stopped)
    }
}

struct Case {
    inst: Install,
    docs: PathBuf,
    attr: Attribution,
    runs: Arc<AtomicU32>,
    originals: Vec<(PathBuf, Vec<u8>)>,
}

fn case(response: ResponseMode, canaries: bool, fail_first: u32) -> Case {
    let mut inst = Install::new();
    let docs = inst.tmp.path().join("docs");
    std::fs::create_dir(&docs).unwrap();
    let docs = std::fs::canonicalize(&docs).unwrap();
    let mut originals = Vec::new();
    for i in 0..FILES {
        let p = docs.join(format!("report-{i:03}.docx"));
        let mut body = b"PK\x03\x04".to_vec();
        body.extend(format!("document {i} ").repeat(200).into_bytes());
        std::fs::write(&p, &body).unwrap();
        originals.push((p, body));
    }
    let mut c = Config {
        response,
        ..Config::default()
    };
    c.realtime.enabled = false;
    c.guard.enabled = true;
    c.guard.protect = vec![docs.clone()];
    c.guard.canaries = canaries;
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        c.render().unwrap(),
    )
    .unwrap();
    let attr: Attribution = Arc::new(Mutex::new(ProcessKey::NONE));
    let runs = Arc::new(AtomicU32::new(0));
    let state = inst.data.join("guard");
    let (a, r, d) = (Arc::clone(&attr), Arc::clone(&runs), docs.clone());
    let announced = Arc::new(AtomicBool::new(false));
    inst.guard_sensor = Some(SensorFactory(Arc::new(move |_cfg, _state| {
        Box::new(Scripted {
            docs: d.clone(),
            state: state.clone(),
            attr: Arc::clone(&a),
            announced: Arc::clone(&announced),
            runs: Arc::clone(&r),
            fail_first,
        }) as Box<dyn GuardSensor>
    })));
    Case {
        inst,
        docs,
        attr,
        runs,
        originals,
    }
}

/// Encrypts every document in place (random bytes), renames it and leaves a note, then keeps
/// running (`exec sleep`, same process).
fn encrypt(docs: &Path) -> Child {
    let script = format!(
        "cd '{}' && for f in report-*.docx; do head -c 8192 /dev/urandom > \"$f\" && \
         mv \"$f\" \"$f.avsimlocked\"; sleep 0.05; done; printf '%s' \"$NOTE_TEXT\" > {NOTE}; \
         exec sleep 60",
        docs.display()
    );
    Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .env("NOTE_TEXT", NOTE_TEXT)
        .spawn()
        .unwrap()
}

fn state_of(pid: u32) -> char {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.rsplit(')').next()?.trim_start().chars().next())
        .unwrap_or('?')
}

fn kinds(recs: &[Record], kind: &str) -> Vec<Record> {
    recs.iter().filter(|r| r.kind == kind).cloned().collect()
}

fn guard_started(core: &av_service::ServiceCore) -> bool {
    !kinds(&records(core), "guard.started").is_empty()
}

#[test]
fn passive_guard_records_and_leaves_the_process_alone() {
    let c = case(ResponseMode::Passive, false, 0);
    let core = c.inst.start();
    let running = av_service::host::run(&core);
    wait_until(Duration::from_secs(60), "the guard to start", || {
        guard_started(&core)
    });
    let mut child = encrypt(&c.docs);
    *c.attr.lock().unwrap() = av_ransom::process::key_of(child.id()).unwrap();
    wait_until(Duration::from_secs(60), "the response record", || {
        !kinds(&records(&core), "guard.response").is_empty()
    });
    let recs = records(&core);
    assert!(!kinds(&recs, "guard.indicator").is_empty(), "{recs:?}");
    let response = &kinds(&recs, "guard.response")[0];
    assert_eq!(response.severity, Severity::Alarm);
    assert_eq!(response.fields["taken_stop"], "none", "{response:?}");
    assert_eq!(response.fields["rollback"], "false");
    assert!(!response.fields["incident"].is_empty());
    assert_ne!(state_of(child.id()), 'T', "passive: the process runs on");
    assert!(child.try_wait().unwrap().is_none());
    running.stop();
    // The records form one intact, verified chain (`records` reads through the verifier).
    let recs = records(&core);
    assert!(recs.iter().all(|r| r.kind != "log.tampered"));
    assert!(recs.iter().any(|r| r.kind == "service.stopped"));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn policy_guard_suspends_the_tree_and_restores_the_files() {
    let c = case(ResponseMode::Policy, false, 0);
    let core = c.inst.start();
    let running = av_service::host::run(&core);
    wait_until(Duration::from_secs(60), "the guard to start", || {
        guard_started(&core)
    });
    // Changes within the capture margin of a baseline copy are ambiguous (the copy may hold
    // them already) and are not rolled back; the attack starts after it, as in the guard's own
    // tests.
    std::thread::sleep(Duration::from_secs(1));
    let mut child = encrypt(&c.docs);
    *c.attr.lock().unwrap() = av_ransom::process::key_of(child.id()).unwrap();
    wait_until(Duration::from_secs(90), "the rollback record", || {
        !kinds(&records(&core), "guard.rollback").is_empty()
    });
    assert_eq!(state_of(child.id()), 'T', "the tree was suspended");
    let recs = records(&core);
    let response = &kinds(&recs, "guard.response")[0];
    assert_eq!(response.fields["taken_stop"], "suspend", "{response:?}");
    // The successful suspend is on record before its response (D-456): whoever reads the
    // response finds the action.
    let suspend = recs
        .iter()
        .find(|r| {
            r.kind == "guard.action"
                && r.fields["incident"] == response.fields["incident"]
                && r.fields["target"].starts_with(&format!("{}:", child.id()))
                && r.fields["action"] == "suspend"
                && r.fields["ok"] == "true"
        })
        .unwrap_or_else(|| panic!("no successful suspend on record: {recs:?}"));
    assert!(suspend.seq < response.seq, "{suspend:?}\n{response:?}");
    let rollback = &kinds(&recs, "guard.rollback")[0];
    assert_eq!(rollback.fields["incident"], response.fields["incident"]);
    // Let rollbacks of late changes finish, then compare byte for byte.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let back = c
            .originals
            .iter()
            .all(|(p, data)| std::fs::read(p).is_ok_and(|d| d == *data));
        if back || Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let guard_recs = |core: &av_service::ServiceCore| {
        records(core)
            .into_iter()
            .filter(|r| r.kind.starts_with("guard.") || r.kind.starts_with("behavior."))
            .map(|r| format!("{} {} {:?}", r.kind, r.detail, r.fields))
            .collect::<Vec<_>>()
    };
    for (p, data) in &c.originals {
        assert_eq!(
            std::fs::read(p).ok().as_ref(),
            Some(data),
            "{}: {:#?}",
            p.display(),
            guard_recs(&core)
        );
        let locked = PathBuf::from(format!("{}.avsimlocked", p.display()));
        assert!(!locked.exists(), "{}", locked.display());
    }
    assert!(!c.docs.join(NOTE).exists(), "the note was removed");
    let incidents =
        std::fs::read_to_string(c.inst.data.join("guard").join("incidents.jsonl")).unwrap();
    assert!(incidents.contains(&response.fields["incident"]));
    running.stop();
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Phase 13 WP 4: canaries are planted by default, and the first write to one convicts the
/// writer at once: it is suspended with the canary as its only indicator.
#[test]
fn the_first_canary_write_suspends_the_writer() {
    let c = case(ResponseMode::Policy, Config::default().guard.canaries, 0);
    let core = c.inst.start();
    let running = av_service::host::run(&core);
    wait_until(Duration::from_secs(60), "the guard to start", || {
        guard_started(&core)
    });
    let canary = std::fs::read_dir(&c.docs)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(av_ransom::canary::CANARY_PREFIX)
        })
        .expect("a canary planted by default");
    std::thread::sleep(Duration::from_secs(1));
    // One write to the canary, then the process keeps running.
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg("head -c 4096 /dev/urandom >> \"$1\"; exec sleep 60")
        .arg("sh")
        .arg(&canary)
        .spawn()
        .unwrap();
    *c.attr.lock().unwrap() = av_ransom::process::key_of(child.id()).unwrap();
    wait_until(Duration::from_secs(60), "the response record", || {
        !kinds(&records(&core), "guard.response").is_empty()
    });
    let recs = records(&core);
    let response = &kinds(&recs, "guard.response")[0];
    assert_eq!(response.fields["verdict"], "malicious", "{response:?}");
    assert_eq!(response.fields["taken_stop"], "suspend", "{response:?}");
    let reasons: Vec<&str> = response.fields["reasons"].split(',').collect();
    assert!(
        reasons.contains(&av_ransom::guard::CANARY_WRITER_ID)
            && reasons.contains(&av_ransom::detect::CANARY_ID),
        "{response:?}"
    );
    let indicators: Vec<String> = kinds(&recs, "guard.indicator")
        .iter()
        .map(|r| r.fields["indicator"].clone())
        .collect();
    assert_eq!(indicators, [av_ransom::detect::CANARY_ID], "{indicators:?}");
    wait_until(Duration::from_secs(10), "the writer suspended", || {
        state_of(child.id()) == 'T'
    });
    running.stop();
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_failing_sensor_is_restarted_and_the_guard_keeps_its_state() {
    let c = case(ResponseMode::Passive, true, 2);
    let core = c.inst.start();
    let running = av_service::host::run(&core);
    wait_until(Duration::from_secs(60), "the sensor to run", || {
        c.runs.load(Ordering::SeqCst) >= 3
    });
    let recs = records(&core);
    assert_eq!(kinds(&recs, "guard.sensor_failed").len(), 2, "{recs:?}");
    assert_eq!(
        kinds(&recs, "guard.started").len(),
        1,
        "the guard was not restarted"
    );
    let canary = |docs: &Path| {
        std::fs::read_dir(docs)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("~$openav-canary-")
            })
    };
    assert!(canary(&c.docs), "a canary was planted");
    let status = core.status();
    let guard = status
        .components
        .iter()
        .find(|x| x.name == "guard")
        .unwrap();
    assert_eq!(guard.state, "running");
    running.stop();
    assert!(!canary(&c.docs), "shutdown removed the canaries");
    assert!(
        !c.inst
            .data
            .join("guard")
            .join(av_ransom::canary::CANARY_LIST)
            .exists()
    );
}
