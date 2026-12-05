// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tamper tests of the Phase 9 acceptance ("tamper tests raise alarms", `docs/PHASE9_PLAN.md`
//! §2): every protected item that exists on Linux is tampered with and the alarm must appear in
//! the tamper-evident log (WP G, D-176). The test names follow the rows of the plan's tamper
//! table; the Windows-only rows (pipe squatting, SCM stop and configuration, watchdog) run in
//! the Windows CI acceptance step.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use av_ipc::policy::{AllowedImage, ClientRole, file_sha256};
use av_ipc::{Request, Response};
use av_service::{ServiceCore, host};
use av_tlog::{Record, Severity};
use av_update::ArtefactKind;
use common::{Install, alarms_of, call, records, test_rule, wait_until};

/// Runs a check and asserts that it found `kind` and recorded it as an alarm.
fn check_alarms(core: &ServiceCore, kind: &str) -> Vec<Record> {
    let findings = core.check_integrity();
    assert!(
        findings.iter().any(|f| f.starts_with(&format!("{kind}: "))),
        "{kind} not found: {findings:?}"
    );
    let alarms = alarms_of(core, kind);
    assert!(!alarms.is_empty(), "no {kind} alarm recorded");
    assert!(!core.status().integrity_ok);
    alarms
}

fn field<'a>(r: &'a Record, key: &str) -> Option<&'a str> {
    r.fields.get(key).map(String::as_str)
}

fn active_set_dir(inst: &Install, counter: u64) -> PathBuf {
    inst.data
        .join("definitions")
        .join("sets")
        .join(counter.to_string())
}

fn state_file(inst: &Install) -> PathBuf {
    inst.data.join("definitions").join("state.json")
}

fn flip_last_byte(path: &Path) {
    let mut b = std::fs::read(path).unwrap();
    let last = b.len() - 1;
    b[last] ^= 0x01;
    std::fs::write(path, b).unwrap();
}

#[test]
fn tamper_definitions_modify_delete_add() {
    let inst = Install::new();
    let core = inst.start();
    let rule = test_rule("tamper-definitions-marker");
    core.apply_update(&inst.update("u1", 1, &[(ArtefactKind::Yara, "a.yar", &rule)]))
        .unwrap();
    assert!(core.check_integrity().is_empty());
    let set = active_set_dir(&inst, 1);

    // Modify an artefact.
    std::fs::write(set.join("a.yar"), test_rule("tampered-marker")).unwrap();
    let a = check_alarms(&core, "tamper.definitions");
    assert!(
        a.iter().any(|r| r.detail.contains("a.yar changed")),
        "{a:?}"
    );
    std::fs::write(set.join("a.yar"), &rule).unwrap();
    assert!(core.check_integrity().is_empty(), "restored set verifies");

    // Delete it.
    std::fs::remove_file(set.join("a.yar")).unwrap();
    let a = check_alarms(&core, "tamper.definitions");
    assert!(
        a.iter().any(|r| r.detail.contains("a.yar missing")),
        "{a:?}"
    );
    std::fs::write(set.join("a.yar"), &rule).unwrap();
    assert!(core.check_integrity().is_empty());

    // Add a file the manifest does not name.
    std::fs::write(set.join("planted.yar"), test_rule("planted")).unwrap();
    let a = check_alarms(&core, "tamper.definitions");
    assert!(
        a.iter()
            .any(|r| r.detail.contains("unexpected file planted.yar")),
        "{a:?}"
    );
}

#[test]
fn tamper_ml_model_byte_flip() {
    let inst = Install::new();
    let core = inst.start();
    let models = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models");
    let main = std::fs::read(models.join("openav-static-v1-main.oavm")).unwrap();
    let monotone = std::fs::read(models.join("openav-static-v1-monotone.oavm")).unwrap();
    let thresholds = format!(
        "high_main = {}\nhigh_monotone = {}\nmedium_main = {}\n",
        av_scan::ml::HIGH_MAIN_THRESHOLD,
        av_scan::ml::HIGH_MONOTONE_THRESHOLD,
        av_scan::ml::MEDIUM_MAIN_THRESHOLD
    );
    core.apply_update(&inst.update(
        "ml",
        1,
        &[
            (ArtefactKind::MlMain, "main.oavm", &main),
            (ArtefactKind::MlMonotone, "monotone.oavm", &monotone),
            (
                ArtefactKind::MlThresholds,
                "thresholds.toml",
                thresholds.as_bytes(),
            ),
        ],
    ))
    .unwrap();
    assert!(core.check_integrity().is_empty());
    let model = active_set_dir(&inst, 1).join("main.oavm");
    let mut bytes = std::fs::read(&model).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x40;
    std::fs::write(&model, bytes).unwrap();
    let a = check_alarms(&core, "tamper.definitions");
    assert!(
        a.iter().any(|r| r.detail.contains("main.oavm changed")),
        "{a:?}"
    );
}

/// A rejected update leaves the active set and records `update.rejected` (an alarm when the
/// refusal indicates an attack).
fn assert_rejected(core: &ServiceCore, dir: &Path, alarm: bool, active: Option<u64>) {
    let before = records(core)
        .iter()
        .filter(|r| r.kind == "update.rejected")
        .count();
    let e = core.apply_update(dir).unwrap_err();
    let rejected: Vec<Record> = records(core)
        .into_iter()
        .filter(|r| r.kind == "update.rejected")
        .collect();
    assert_eq!(rejected.len(), before + 1, "{e}");
    let last = rejected.last().unwrap();
    if alarm {
        assert_eq!(last.severity, Severity::Alarm, "{e}");
    } else {
        assert!(last.severity >= Severity::Warning, "{e}");
    }
    assert_eq!(core.status().definitions.active, active, "{e}");
}

#[test]
fn tamper_update_manifest_rejections() {
    let inst = Install::new();
    let core = inst.start();
    let rule = test_rule("manifest-marker");
    let files = [(ArtefactKind::Yara, "a.yar", rule.as_slice())];
    let now = av_service::core::now_unix();

    // Edited after signing (one byte of the signature block).
    let edited = inst.update("edited", 1, &files);
    flip_last_byte(&edited.join("manifest.bin"));
    assert_rejected(&core, &edited, true, None);

    // Unsigned: the body without its signature block.
    let unsigned = inst.update("unsigned", 1, &files);
    let m = av_update::Manifest {
        channel: "stable".into(),
        counter: 1,
        issued_at: now - 60,
        expires_at: now + 86_400,
        next_keyset: None,
        artefacts: vec![
            av_update::release::describe_artefact(
                ArtefactKind::Yara,
                "a.yar",
                &unsigned.join("a.yar"),
            )
            .unwrap(),
        ],
    };
    std::fs::write(unsigned.join("manifest.bin"), m.encode().unwrap()).unwrap();
    assert_rejected(&core, &unsigned, true, None);

    // Signed by a key the installation does not trust.
    let stranger = av_update::release::generate_signing_key().unwrap();
    let wrong = inst.update_with("wrong", 1, now - 60, now + 86_400, &files, &[&stranger]);
    assert_rejected(&core, &wrong, true, None);

    // Expired.
    let expired = inst.update_with(
        "expired",
        1,
        now - 2 * 86_400,
        now - 86_400,
        &files,
        &[&inst.signer],
    );
    assert_rejected(&core, &expired, false, None);

    // Two good releases, then a replay of an older counter with other content.
    core.apply_update(&inst.update("u1", 1, &files)).unwrap();
    let rule2 = test_rule("manifest-marker-2");
    core.apply_update(&inst.update("u2", 2, &[(ArtefactKind::Yara, "a.yar", &rule2)]))
        .unwrap();
    let rule_old = test_rule("manifest-marker-old");
    let replay = inst.update("replay", 1, &[(ArtefactKind::Yara, "a.yar", &rule_old)]);
    assert_rejected(&core, &replay, true, Some(2));

    // Rotation without the new key's cross-signature.
    let next = av_update::release::generate_signing_key().unwrap();
    let dir = inst.tmp.path().join("rotate");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.yar"), &rule2).unwrap();
    let m = av_update::Manifest {
        channel: "stable".into(),
        counter: 3,
        issued_at: now - 30,
        expires_at: now + 86_400,
        next_keyset: Some((2, 1, vec![next.verifying_key().to_bytes()])),
        artefacts: vec![
            av_update::release::describe_artefact(ArtefactKind::Yara, "a.yar", &dir.join("a.yar"))
                .unwrap(),
        ],
    };
    std::fs::write(
        dir.join("manifest.bin"),
        av_update::release::sign_manifest(&m, &[&inst.signer]).unwrap(),
    )
    .unwrap();
    assert_rejected(&core, &dir, true, Some(2));
    assert!(
        core.check_integrity().is_empty(),
        "rejections change nothing"
    );
}

#[test]
fn tamper_update_state_rollback_and_edit() {
    let inst = Install::new();
    let core = inst.start();
    let r1 = test_rule("state-one");
    let r2 = test_rule("state-two");
    core.apply_update(&inst.update("u1", 1, &[(ArtefactKind::Yara, "a.yar", &r1)]))
        .unwrap();
    let old_state = std::fs::read(state_file(&inst)).unwrap();
    core.apply_update(&inst.update("u2", 2, &[(ArtefactKind::Yara, "a.yar", &r2)]))
        .unwrap();
    let new_state = std::fs::read(state_file(&inst)).unwrap();

    // Roll the (validly MAC'd) state back to the first release while running.
    std::fs::write(state_file(&inst), &old_state).unwrap();
    check_alarms(&core, "tamper.update_state");
    std::fs::write(state_file(&inst), &new_state).unwrap();
    assert!(core.check_integrity().is_empty());

    // Edit it.
    flip_last_byte(&state_file(&inst));
    check_alarms(&core, "tamper.update_state");
    std::fs::write(state_file(&inst), &new_state).unwrap();
    assert!(core.check_integrity().is_empty());
    drop(core);

    // Rolled back while the service was down: the logged counter catches it at start.
    std::fs::write(state_file(&inst), &old_state).unwrap();
    let core = inst.start();
    let a = alarms_of(&core, "tamper.update_state");
    assert!(
        a.iter()
            .any(|r| r.detail.contains("below the logged counter")),
        "{a:?}"
    );
}

/// Writes filler records, applies `tamper` to the log directory, checks, and asserts that the
/// new segment starts with `log.tampered` and carries the `tamper.log` alarm.
fn log_case(core: &ServiceCore, name: &str, tamper: impl FnOnce(&Path)) {
    for i in 0..3 {
        core.record(av_tlog::Entry::new(
            Severity::Info,
            "test.filler",
            "test",
            &format!("filler {name} {i}"),
        ));
    }
    tamper(&core.layout().log_dir());
    let findings = core.check_integrity();
    assert!(
        findings.iter().any(|f| f.starts_with("tamper.log: ")),
        "{name}: {findings:?}"
    );
    let recs = records(core);
    assert_eq!(recs[0].kind, "log.tampered", "{name}: {recs:?}");
    let alarm = recs
        .iter()
        .find(|r| r.kind == "tamper.log")
        .unwrap_or_else(|| panic!("{name}: no tamper.log alarm in {recs:?}"));
    assert_eq!(alarm.severity, Severity::Alarm);
    assert!(field(alarm, "sealed_as").is_some(), "{name}: {alarm:?}");
    assert!(!core.status().log.intact);
}

fn log_lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join(av_tlog::LOG_FILE))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

fn write_lines(dir: &Path, lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(dir.join(av_tlog::LOG_FILE), text).unwrap();
}

#[test]
fn tamper_event_log_edit_delete_reorder_truncate_anchor() {
    let inst = Install::new();
    let core = inst.start();
    log_case(&core, "edit", |d| {
        let mut l = log_lines(d);
        let i = l.iter().position(|x| x.contains("filler edit 1")).unwrap();
        l[i] = l[i].replace("filler edit 1", "filler edit X");
        write_lines(d, &l);
    });
    log_case(&core, "delete", |d| {
        let mut l = log_lines(d);
        let i = l
            .iter()
            .position(|x| x.contains("filler delete 1"))
            .unwrap();
        l.remove(i);
        write_lines(d, &l);
    });
    log_case(&core, "reorder", |d| {
        let mut l = log_lines(d);
        let i = l
            .iter()
            .position(|x| x.contains("filler reorder 0"))
            .unwrap();
        l.swap(i, i + 1);
        write_lines(d, &l);
    });
    log_case(&core, "truncate", |d| {
        let mut l = log_lines(d);
        l.pop();
        write_lines(d, &l);
    });
    let anchor = core.layout().log_dir().join(av_tlog::ANCHOR_FILE);
    let saved = std::fs::read(&anchor).unwrap();
    log_case(&core, "anchor", |_| {
        // The anchor of an earlier head (validly MAC'd) put back after more records.
        std::fs::write(&anchor, &saved).unwrap();
    });
    // Removing the current segment while the service runs: on Unix it succeeds and the check
    // must notice it; on Windows the running writer holds the segment without
    // FILE_SHARE_DELETE (`av_fs::SafeDir::open_append`), so deleting or renaming it is refused
    // while the service runs — the removal case for Windows is the stopped service below.
    #[cfg(not(windows))]
    log_case(&core, "remove", |d| {
        std::fs::remove_file(d.join(av_tlog::LOG_FILE)).unwrap();
    });
    #[cfg(windows)]
    {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let log = core.layout().log_dir().join(av_tlog::LOG_FILE);
        let e = std::fs::remove_file(&log).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ERROR_SHARING_VIOLATION), "{e}");
        let e = std::fs::rename(&log, core.layout().log_dir().join("moved.jsonl")).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ERROR_SHARING_VIOLATION), "{e}");
    }
    // Every case left its own sealed segment behind.
    let sealed = std::fs::read_dir(core.layout().log_dir())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".damaged.jsonl")
        })
        .count();
    assert!(sealed >= 5, "{sealed} sealed segments");

    // Removing the log while the service is stopped (every platform): the next start finds the
    // installation key without its log, starts a new segment with `log.tampered` and records
    // the `tamper.log` alarm.
    let log_dir = core.layout().log_dir();
    drop(core);
    std::fs::remove_file(log_dir.join(av_tlog::LOG_FILE)).unwrap();
    let core = inst.start();
    let recs = records(&core);
    assert_eq!(recs[0].kind, "log.tampered", "{recs:?}");
    let alarm = recs
        .iter()
        .find(|r| r.kind == "tamper.log")
        .unwrap_or_else(|| panic!("no tamper.log alarm after removal: {recs:?}"));
    assert_eq!(alarm.severity, Severity::Alarm);
    assert!(!core.status().log.intact);
}

#[test]
fn tamper_configuration() {
    let inst = Install::new();
    let core = inst.start();
    assert!(
        core.protected_items().iter().any(|i| i == "configuration"),
        "{:?}",
        core.protected_items()
    );
    let cfg = core.layout().config_file();
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text = text.replace("response = \"policy\"", "response = \"passive\"");
    std::fs::write(&cfg, text).unwrap();
    let a = check_alarms(&core, "tamper.config");
    assert_eq!(field(&a[0], "item"), Some("configuration"));
    assert_eq!(field(&a[0], "change"), Some("modified"));
    assert_eq!(field(&a[0], "expected").map(str::len), Some(64));
    // Reported once, not again on every check while it stays changed.
    core.check_integrity();
    assert_eq!(alarms_of(&core, "tamper.config").len(), 1);
}

#[test]
fn tamper_binary_modified_and_planted() {
    let inst = Install::new();
    let core = inst.start();
    let items = core.protected_items();
    assert!(items.iter().any(|i| i == "binary av-worker"), "{items:?}");
    assert!(items.iter().any(|i| i == "install directory"), "{items:?}");

    // Replace the worker program in the install directory with a patched copy: a running
    // program cannot be written in place, but it can be renamed away and replaced, which is
    // what an attacker does (on Linux and Windows alike).
    let mut patched = std::fs::read(&inst.worker).unwrap();
    patched.extend_from_slice(b"patched");
    std::fs::rename(&inst.worker, inst.install.join("av-worker.old")).unwrap();
    std::fs::write(&inst.worker, patched).unwrap();
    let a = check_alarms(&core, "tamper.binary");
    assert!(
        a.iter()
            .any(|r| field(r, "item") == Some("binary av-worker")
                && field(r, "change") == Some("modified")),
        "{a:?}"
    );

    // A module planted next to the programs.
    let planted = if cfg!(windows) {
        "version.dll"
    } else {
        "libplanted.so"
    };
    std::fs::write(inst.install.join(planted), b"not really a module").unwrap();
    let a = check_alarms(&core, "tamper.binary");
    assert!(
        a.iter()
            .any(|r| field(r, "change") == Some("appeared") && field(r, "module") == Some(planted)),
        "{a:?}"
    );
}

/// D-231: the installer records the programs' digests under the installation key, so a
/// program replaced **while the service was stopped** is found at the next start (the
/// monitor's own baseline would be the replaced file). An untouched installation starts
/// clean; a removed or forged record is an alarm too.
#[test]
fn tamper_binary_replaced_while_the_service_was_stopped() {
    let inst = Install::new();
    let layout = av_service::Layout::new(&inst.data);
    layout.create().unwrap();
    let recorded = av_service::install::prepare(&layout, &inst.install).unwrap();
    assert_eq!(recorded, ["av-worker"]);

    // Nothing changed: the first start is clean (and the installer's log is continued).
    let core = inst.start();
    assert_eq!(core.check_integrity(), Vec::<String>::new());
    assert!(alarms_of(&core, "tamper.binary").is_empty());
    assert!(alarms_of(&core, "log.tampered").is_empty());
    assert!(records(&core).iter().any(|r| r.kind == "install.programs"));
    drop(core);

    // The service is stopped; the worker program is replaced.
    let mut patched = std::fs::read(&inst.worker).unwrap();
    patched.extend_from_slice(b"patched while stopped");
    std::fs::write(&inst.worker, patched).unwrap();
    let core = inst.start();
    let a = check_alarms(&core, "tamper.binary");
    assert!(
        a.iter()
            .any(|r| field(r, "item") == Some("binary av-worker")
                && field(r, "change") == Some("modified")),
        "{a:?}"
    );
    drop(core);

    // Records brought in line with the replaced file without the key are not believed.
    let record = layout.config_file().with_file_name("av-worker.digest");
    let mut forged = file_sha256(&inst.worker).unwrap().to_vec();
    forged.extend_from_slice(&[0u8; 32]);
    std::fs::write(&record, forged).unwrap();
    let core = inst.start();
    assert!(
        alarms_of(&core, "tamper.binary")
            .iter()
            .any(|r| r.detail.contains("cannot be trusted")),
        "a forged record is an alarm"
    );
    drop(core);
}

#[test]
fn tamper_key_file_replaced() {
    let inst = Install::new();
    let core = inst.start();
    let key = core.layout().key_file();
    std::fs::remove_file(&key).unwrap();
    std::fs::write(&key, [7u8; av_tlog::KEY_LEN]).unwrap();
    let a = check_alarms(&core, "tamper.key");
    assert_eq!(field(&a[0], "change"), Some("modified"));
    drop(core);
    // A restart with the replaced key cannot verify the log: it is sealed and the new segment
    // (under the new key) starts with the alarms.
    let core = inst.start();
    let recs = records(&core);
    assert_eq!(recs[0].kind, "log.tampered");
    assert!(recs.iter().any(|r| r.kind == "tamper.log"), "{recs:?}");
}

#[cfg(unix)]
#[test]
fn tamper_data_directory_exposed() {
    use std::os::unix::fs::PermissionsExt;
    let inst = Install::new();
    let core = inst.start();
    std::fs::set_permissions(&inst.data, std::fs::Permissions::from_mode(0o755)).unwrap();
    let a = check_alarms(&core, "tamper.data_dir");
    assert_eq!(field(&a[0], "change"), Some("exposed"));
}

fn start_running(inst: &Install, opts: av_service::CoreOptions) -> (ServiceCore, host::Running) {
    let core = ServiceCore::start(opts).unwrap();
    let running = host::run(&core);
    // Any answer (also a refusal) means the endpoint is served.
    wait_until(Duration::from_secs(10), "the endpoint", || {
        av_ipc::call(&inst.endpoint, None, &Request::Ping).is_ok()
    });
    (core, running)
}

#[test]
fn tamper_ipc_client_unexpected_image() {
    let inst = Install::new();
    // Only some other program is an allowed client: the test binary is "unexpected".
    let other = inst.install.join("av-cli");
    std::fs::write(&other, b"the real cli").unwrap();
    let mut opts = inst.options();
    opts.clients = Some(vec![AllowedImage {
        role: ClientRole::Cli,
        sha256: file_sha256(&other).unwrap(),
        path: other,
    }]);
    let (core, running) = start_running(&inst, opts);
    match call(&inst.endpoint, &Request::Status) {
        Response::Error { code, .. } => assert_eq!(code, "denied"),
        other => panic!("{other:?}"),
    }
    let a = alarms_of(&core, "tamper.ipc_client");
    assert!(
        a.iter().any(|r| r.detail.contains("is not allowed")),
        "{a:?}"
    );
    assert_eq!(
        field(&a[0], "pid").map(str::to_string),
        Some(std::process::id().to_string())
    );
    running.stop();
}

#[test]
fn tamper_ipc_client_privileged_verb_from_agent() {
    let inst = Install::new();
    let (core, running) = start_running(&inst, inst.options_with_role(ClientRole::Agent));
    for request in [
        Request::CheckIntegrity,
        Request::AuthoriseStop {
            reason: "agent".into(),
        },
        Request::ApplyUpdate { dir: "/tmp".into() },
    ] {
        match call(&inst.endpoint, &request) {
            Response::Error { code, .. } => assert_eq!(code, "denied", "{}", request.verb()),
            other => panic!("{other:?}"),
        }
    }
    let a = alarms_of(&core, "tamper.ipc_client");
    assert_eq!(a.len(), 3, "{a:?}");
    assert!(a.iter().all(|r| r.detail.contains("not allowed for agent")));
    running.stop();
}

#[test]
fn tamper_service_stop_unauthorised() {
    let inst = Install::new();
    let (core, running) = start_running(&inst, inst.options());
    assert!(!core.request_stop(), "an unauthorised stop is refused");
    assert!(!core.is_shutting_down());
    assert_eq!(alarms_of(&core, "tamper.stop_attempt").len(), 1);

    match call(
        &inst.endpoint,
        &Request::AuthoriseStop {
            reason: "maintenance".into(),
        },
    ) {
        Response::Done { .. } => {}
        other => panic!("{other:?}"),
    }
    assert!(core.request_stop(), "an authorised stop is accepted");
    // One authorisation, one stop.
    assert!(!core.request_stop());
    assert_eq!(alarms_of(&core, "tamper.stop_attempt").len(), 2);
    let recs = records(&core);
    assert!(recs.iter().any(|r| r.kind == "service.stop_authorised"));
    assert!(recs.iter().any(|r| r.kind == "service.stopping"));
    running.stop();
}

#[test]
fn the_monitor_loop_finds_tampering_without_a_request() {
    let inst = Install::new();
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        "monitor_interval_secs = 1\n",
    )
    .unwrap();
    let core = inst.start();
    let running = host::run(&core);
    std::fs::write(
        core.layout().config_file(),
        "monitor_interval_secs = 3600\n",
    )
    .unwrap();
    wait_until(
        Duration::from_secs(30),
        "the periodic tamper.config alarm",
        || !alarms_of(&core, "tamper.config").is_empty(),
    );
    running.stop();
}

/// Audit I-1 and M-6 (D-450): a stop is authorised only when the launch protection was lifted,
/// and an authorisation that expires unused arms it again.
#[test]
fn tamper_stop_authorisation_follows_the_launch_protection() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let inst = Install::new();
    let config = inst.options().data_dir.join("config").join("service.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    let old = std::fs::read_to_string(&config).unwrap_or_default();
    std::fs::write(&config, format!("launch_protected = true\n{old}")).unwrap();

    let calls = Arc::new(Mutex::new(Vec::<bool>::new()));
    let fail = Arc::new(AtomicBool::new(true));
    let mut opts = inst.options();
    let (c, f) = (calls.clone(), fail.clone());
    opts.launch_protector = Some(av_service::core::LaunchProtector(Arc::new(move |on| {
        c.lock().unwrap().push(on);
        if f.load(Ordering::SeqCst) {
            Err("access denied".into())
        } else {
            Ok(())
        }
    })));
    opts.stop_authorisation = Some(Duration::from_millis(300));
    let (core, running) = start_running(&inst, opts);
    let seen = || calls.lock().unwrap().clone();
    let authorise = || {
        call(
            &inst.endpoint,
            &Request::AuthoriseStop {
                reason: "maintenance".into(),
            },
        )
    };

    // The lift fails: an error, and no stop is authorised.
    match authorise() {
        Response::Error { code, message } => {
            assert_eq!(code, "failed");
            assert!(message.contains("stop not authorised"), "{message}");
            assert!(message.contains("access denied"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!core.request_stop(), "a failed lift authorises no stop");
    assert_eq!(seen(), [false]);
    assert!(
        !records(&core)
            .iter()
            .any(|r| r.kind == "service.stop_authorised")
    );

    // The lift works and the authorisation is not used: armed again when it expires.
    fail.store(false, Ordering::SeqCst);
    match authorise() {
        Response::Done { message } => {
            assert!(message.contains("launch protection lifted"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while seen() != [false, false, true] && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(seen(), [false, false, true], "re-armed after the expiry");
    assert!(
        !core.request_stop(),
        "the expired authorisation allows no stop"
    );
    assert_eq!(seen(), [false, false, true], "armed once");
    assert!(
        records(&core)
            .iter()
            .any(|r| r.kind == "service.stop_authorisation_expired")
    );

    // A used authorisation is not re-armed behind the stopping service.
    match authorise() {
        Response::Done { .. } => {}
        other => panic!("{other:?}"),
    }
    assert!(core.request_stop(), "an authorised stop is accepted");
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(seen(), [false, false, true, false]);
    running.stop();
}
