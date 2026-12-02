// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The desktop app's service verbs (Phase 12 WP E2/E3, D-307, D-308): findings with the
//! engine's breakdown, the vault, trust, activity and on-demand scan jobs, against a real
//! service core with real workers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::path::Path;
use std::time::Duration;

use av_core::Verdict;
use av_ipc::app::{FoundBy, MovedBy, ScanAction, ScanKind, ScanPhase};
use av_ipc::policy::{ClientIdentity, ClientRole, authorize};
use av_ipc::{PeerInfo, Request, Response};
use av_service::ServiceCore;
use common::{Install, records, wait_until};

fn client(role: ClientRole, admin: bool) -> ClientIdentity {
    ClientIdentity {
        peer: PeerInfo {
            pid: std::process::id(),
            image: std::env::current_exe().unwrap(),
            user: "test".into(),
            admin,
            session: None,
        },
        role,
    }
}

fn agent() -> ClientIdentity {
    client(ClientRole::Agent, false)
}

fn admin_cli() -> ClientIdentity {
    client(ClientRole::Cli, true)
}

/// A service in passive mode (detect and report only).
fn passive(inst: &Install) -> ServiceCore {
    std::fs::create_dir_all(inst.data.join("config")).unwrap();
    std::fs::write(
        inst.data.join("config").join("service.toml"),
        "response = \"passive\"\n",
    )
    .unwrap();
    inst.start()
}

fn ask(core: &ServiceCore, who: &ClientIdentity, r: Request) -> Response {
    authorize(&r, who).unwrap_or_else(|e| panic!("{}: {e}", r.verb()));
    core.handle(r, who)
}

fn findings(core: &ServiceCore) -> Vec<av_ipc::app::FindingSummary> {
    match ask(
        core,
        &agent(),
        Request::Findings {
            before: None,
            max: 50,
        },
    ) {
        Response::Findings { items, .. } => items,
        other => panic!("{other:?}"),
    }
}

fn finding(core: &ServiceCore, id: u64) -> av_ipc::app::FindingRecord {
    match ask(core, &agent(), Request::Finding { id }) {
        Response::Finding(f) => *f,
        other => panic!("{other:?}"),
    }
}

fn sha256_of(p: &Path) -> String {
    av_update::hex(&av_ipc::policy::file_sha256(p).unwrap())
}

#[test]
fn detections_become_findings_with_the_engine_breakdown() {
    let inst = Install::new();
    let core = passive(&inst);
    let dir = tempfile::tempdir().unwrap();
    let eicar = dir.path().join("eicar.com");
    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    let clean = dir.path().join("notes.txt");
    std::fs::write(&clean, b"meeting notes").unwrap();
    core.scan_file(&clean).unwrap();
    assert!(findings(&core).is_empty(), "clean files are never findings");

    core.scan_file(&eicar).unwrap();
    let list = findings(&core);
    assert_eq!(list.len(), 1);
    let s = &list[0];
    assert_eq!(
        (s.verdict, s.found_by, s.complete, s.reviewed, s.in_vault),
        (Verdict::Malicious, FoundBy::Realtime, true, false, false)
    );
    let f = finding(&core, s.id);
    assert_eq!(f.sha256, sha256_of(&eicar));
    assert_eq!(f.size, Some(68));
    assert!(
        f.response_taken.starts_with("alert"),
        "{}",
        f.response_taken
    );
    assert_eq!(f.softened.as_deref(), Some("passive mode"));
    let x = f.explanation.expect("the engine's breakdown");
    assert!(!x.breakdown.decisive.is_empty());
    assert!(x.signals.iter().any(|n| n.id == x.breakdown.decisive[0]));
    assert_eq!(x.score, s.score);

    match ask(&core, &agent(), Request::Activity) {
        Response::Activity {
            hours, unreviewed, ..
        } => {
            let h = hours.last().unwrap();
            assert!(h.scanned >= 2 && h.malicious >= 1, "{h:?}");
            assert_eq!(unreviewed, 1);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        ask(&core, &agent(), Request::ReviewFinding { id: s.id }),
        Response::Done { .. }
    ));
    assert!(finding(&core, s.id).summary.reviewed);
    assert!(matches!(
        ask(&core, &agent(), Request::Finding { id: 999 }),
        Response::Error { .. }
    ));

    // Trust: administrator CLI only; afterwards the same content gets no response.
    assert!(authorize(&Request::TrustFinding { id: s.id }, &agent()).is_err());
    assert!(
        authorize(
            &Request::TrustFinding { id: s.id },
            &client(ClientRole::Cli, false)
        )
        .is_err()
    );
    assert!(matches!(
        ask(&core, &admin_cli(), Request::TrustFinding { id: s.id }),
        Response::Done { .. }
    ));
    core.scan_file(&eicar).unwrap();
    let again = &findings(&core)[0];
    assert_ne!(again.id, s.id);
    assert!(again.trusted && again.reviewed);
    assert_eq!(
        finding(&core, again.id).response_taken,
        "none: trusted by an administrator"
    );
    assert!(records(&core).iter().any(|r| r.kind == "finding.trusted"));
    assert!(records(&core).iter().any(|r| r.kind == "detection.trusted"));
}

#[test]
fn moving_a_finding_to_the_vault_moves_only_the_found_file() {
    let inst = Install::new();
    let core = passive(&inst);
    let dir = tempfile::tempdir().unwrap();
    let eicar = dir.path().join("eicar.com");
    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    core.scan_file(&eicar).unwrap();
    let id = findings(&core)[0].id;

    // The file changed since it was found: refused, left in place.
    let mut changed = av_testkit::eicar();
    changed.push(b'\n');
    std::fs::write(&eicar, &changed).unwrap();
    assert!(matches!(
        ask(&core, &agent(), Request::QuarantineFinding { id }),
        Response::Error { .. }
    ));
    assert!(eicar.exists());

    std::fs::write(&eicar, av_testkit::eicar()).unwrap();
    let vault_id = match ask(&core, &agent(), Request::QuarantineFinding { id }) {
        Response::Done { message } => message,
        other => panic!("{other:?}"),
    };
    assert!(!eicar.exists(), "moved");
    let f = finding(&core, id);
    assert!(f.summary.in_vault && f.summary.reviewed);
    assert_eq!(f.vault_id.as_deref(), Some(vault_id.as_str()));
    assert!(matches!(
        ask(&core, &agent(), Request::QuarantineFinding { id }),
        Response::Error { .. }
    ));
    let items = match ask(&core, &agent(), Request::Vault) {
        Response::Vault { items } => items,
        other => panic!("{other:?}"),
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, vault_id);
    assert_eq!(items[0].moved_by, MovedBy::User);
    assert_eq!(items[0].verdict, "malicious");
    assert!(items[0].original_path.ends_with("eicar.com"));
    assert!(records(&core).iter().any(|r| r.kind == "vault.added"));

    // Restore and delete: administrator CLI only.
    for r in [
        Request::VaultRestore {
            id: vault_id.clone(),
        },
        Request::VaultDelete {
            id: vault_id.clone(),
        },
    ] {
        assert!(authorize(&r, &agent()).is_err());
    }
    assert!(matches!(
        ask(
            &core,
            &admin_cli(),
            Request::VaultRestore {
                id: vault_id.clone()
            }
        ),
        Response::Done { .. }
    ));
    assert_eq!(std::fs::read(&eicar).unwrap(), av_testkit::eicar());
    // Into the vault again, then deleted for good.
    core.scan_file(&eicar).unwrap();
    let second = findings(&core)[0].id;
    let again = match ask(&core, &agent(), Request::QuarantineFinding { id: second }) {
        Response::Done { message } => message,
        other => panic!("{other:?}"),
    };
    assert!(matches!(
        ask(&core, &admin_cli(), Request::VaultDelete { id: again }),
        Response::Done { .. }
    ));
    match ask(&core, &agent(), Request::Vault) {
        Response::Vault { items } => assert!(items.is_empty()),
        other => panic!("{other:?}"),
    }
}

fn scan_state(core: &ServiceCore) -> av_ipc::app::ScanState {
    match ask(core, &agent(), Request::ScanStatus) {
        Response::Scan { state: Some(s) } => *s,
        other => panic!("{other:?}"),
    }
}

#[test]
fn folder_scans_count_list_and_record() {
    let inst = Install::new();
    let core = passive(&inst);
    match ask(&core, &agent(), Request::ScanStatus) {
        Response::Scan { state } => assert!(state.is_none()),
        other => panic!("{other:?}"),
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("eicar.com"), av_testkit::eicar()).unwrap();
    std::fs::write(dir.path().join("a.txt"), b"plain text").unwrap();
    std::fs::write(
        dir.path().join("locked.zip"),
        av_testkit::zip_encrypted(&[("inner.txt", b"secret".as_slice())], "pw"),
    )
    .unwrap();
    // Deeper than the engine's archive depth limit: scanned only in part.
    std::fs::write(
        dir.path().join("deep.zip"),
        av_testkit::nested_zip("inner.txt", b"text", 40),
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("sub").join("b.txt"), b"more text").unwrap();
    // A link to a folder outside is never followed (kept alive for the whole test).
    let _outside = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        std::fs::write(_outside.path().join("x.com"), av_testkit::eicar()).unwrap();
        std::os::unix::fs::symlink(_outside.path(), dir.path().join("link")).unwrap();
    }

    // Bad requests.
    for path in ["relative/dir", "/no/such/folder"] {
        assert!(matches!(
            ask(
                &core,
                &agent(),
                Request::ScanStart {
                    kind: ScanKind::Folder,
                    path: Some(path.into()),
                }
            ),
            Response::Error { .. }
        ));
    }

    let started = ask(
        &core,
        &agent(),
        Request::ScanStart {
            kind: ScanKind::Folder,
            path: Some(dir.path().display().to_string()),
        },
    );
    assert!(matches!(started, Response::Scan { state: Some(_) }));
    wait_until(Duration::from_secs(120), "the scan", || {
        scan_state(&core).phase == ScanPhase::Done
    });
    let s = scan_state(&core);
    assert_eq!(s.total, Some(5), "{s:?}");
    // The engine's own results: EICAR malicious, the encrypted archive suspicious
    // (ARCHIVE-ENCRYPTED), the too-deep archive not scanned completely; never counted clean.
    assert_eq!(
        (s.done, s.clean, s.malicious, s.suspicious, s.not_scanned),
        (5, 2, 1, 1, 1),
        "{s:?}"
    );
    assert_eq!(s.attention.len(), 3, "{s:?}");
    assert!(
        s.attention
            .iter()
            .all(|i| i.status != "clean" && !i.path.ends_with(".txt"))
    );
    let mal = s
        .attention
        .iter()
        .find(|i| i.status == "malicious")
        .unwrap();
    let f = finding(&core, mal.finding.expect("recorded"));
    assert_eq!(f.summary.found_by, FoundBy::Scan);
    assert!(s.attention.iter().any(|i| i.status == "suspicious"
        && i.path.ends_with("locked.zip")
        && i.reason.contains("ARCHIVE-ENCRYPTED")));
    assert!(
        s.attention.iter().any(|i| i.status == "not_scanned"
            && i.path.ends_with("deep.zip")
            && !i.reason.is_empty()),
        "{s:?}"
    );
    match ask(&core, &agent(), Request::Activity) {
        Response::Activity { scans, .. } => {
            assert_eq!(scans[0].id, s.id);
            assert_eq!((scans[0].files, scans[0].malicious), (5, 1));
            assert!(!scans[0].stopped);
        }
        other => panic!("{other:?}"),
    }
    assert!(records(&core).iter().any(|r| r.kind == "scan.finished"));
}

#[test]
fn scans_pause_stop_and_run_one_at_a_time() {
    let inst = Install::new();
    let core = passive(&inst);
    let dir = tempfile::tempdir().unwrap();
    for i in 0..400 {
        std::fs::write(dir.path().join(format!("f{i}.txt")), format!("text {i}")).unwrap();
    }
    let start = || Request::ScanStart {
        kind: ScanKind::Folder,
        path: Some(dir.path().display().to_string()),
    };
    assert!(matches!(
        ask(&core, &agent(), start()),
        Response::Scan { .. }
    ));
    ask(
        &core,
        &agent(),
        Request::ScanControl {
            action: ScanAction::Pause,
        },
    );
    // A second scan is refused while the first one exists.
    assert!(matches!(
        ask(&core, &agent(), start()),
        Response::Error { code, .. } if code == "busy"
    ));
    wait_until(Duration::from_secs(60), "the pause", || {
        let s = scan_state(&core);
        s.phase == ScanPhase::Paused && s.total == Some(400)
    });
    let at = scan_state(&core).done;
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(scan_state(&core).done, at, "paused scans make no progress");
    ask(
        &core,
        &agent(),
        Request::ScanControl {
            action: ScanAction::Resume,
        },
    );
    ask(
        &core,
        &agent(),
        Request::ScanControl {
            action: ScanAction::Stop,
        },
    );
    wait_until(Duration::from_secs(60), "the stop", || {
        matches!(
            scan_state(&core).phase,
            ScanPhase::Stopped | ScanPhase::Done
        )
    });
    let s = scan_state(&core);
    assert!(s.done <= 400);
    match ask(&core, &agent(), Request::Activity) {
        Response::Activity { scans, .. } => {
            assert_eq!(scans[0].stopped, s.phase == ScanPhase::Stopped);
        }
        other => panic!("{other:?}"),
    }
    // Controls without a running scan are refused; the watchdog may not scan.
    assert!(matches!(
        ask(
            &core,
            &agent(),
            Request::ScanControl {
                action: ScanAction::Stop
            }
        ),
        Response::Error { .. }
    ));
    assert!(authorize(&start(), &client(ClientRole::Watchdog, true)).is_err());
}

/// Phase 12 WP E (D-309): the app reads the switches and changes one through the administrator
/// path; the change goes through `set_config` (no tamper alarm, `config.changed` recorded).
#[test]
fn switches_are_read_by_anyone_and_changed_by_an_administrator() {
    use av_ipc::app::Switch;
    let inst = Install::new();
    let core = passive(&inst);
    let read = |core: &ServiceCore| match ask(core, &agent(), Request::Settings) {
        Response::Settings(s) => s,
        other => panic!("{other:?}"),
    };
    let before = read(&core);
    assert!(!before.respond && before.realtime && !before.guard);
    let set = |switch, on| Request::SetSwitch { switch, on };
    assert!(authorize(&set(Switch::Respond, true), &agent()).is_err());
    assert!(authorize(&set(Switch::Respond, true), &client(ClientRole::Cli, false)).is_err());
    match ask(&core, &admin_cli(), set(Switch::Respond, true)) {
        Response::Settings(s) => assert!(s.respond),
        other => panic!("{other:?}"),
    }
    match ask(&core, &admin_cli(), set(Switch::BlockNetwork, true)) {
        Response::Settings(s) => assert!(s.block_network && s.respond),
        other => panic!("{other:?}"),
    }
    let after = read(&core);
    assert!(after.respond && after.block_network && !after.terminate);
    let text = std::fs::read_to_string(inst.data.join("config").join("service.toml")).unwrap();
    assert!(text.contains("response = \"policy\""), "{text}");
    let recs = records(&core);
    assert!(recs.iter().any(|r| r.kind == "config.changed"));
    assert!(!recs.iter().any(|r| r.kind == "tamper.config"));
}

/// Audit B-5 (D-279): two switch changes at the same time both take effect; neither overwrites
/// the other with the configuration it read before the other was written.
#[test]
fn concurrent_switch_changes_are_not_lost() {
    use av_ipc::app::Switch;
    let inst = Install::new();
    let core = passive(&inst);
    for round in 0..5 {
        let on = round % 2 == 0;
        std::thread::scope(|s| {
            for switch in [Switch::Terminate, Switch::BlockNetwork, Switch::Respond] {
                let core = &core;
                s.spawn(move || {
                    assert!(matches!(
                        ask(core, &admin_cli(), Request::SetSwitch { switch, on }),
                        Response::Settings(_)
                    ));
                });
            }
        });
        match ask(&core, &agent(), Request::Settings) {
            Response::Settings(s) => {
                assert_eq!(
                    (s.terminate, s.block_network, s.respond),
                    (on, on, on),
                    "round {round}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}
