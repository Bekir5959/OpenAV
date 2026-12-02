// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The desktop app's machine checks (Phase 12 WP F, D-313..D-316) against a real service core:
//! posture, event log verification, boot records and shadow copies, and who may ask for what.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use av_ipc::checks::{BootState, CheckGroup, CheckState};
use av_ipc::policy::{ClientIdentity, ClientRole, authorize};
use av_ipc::{PeerInfo, Request, Response};
use av_service::ServiceCore;
use common::{Install, records};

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

fn ask(core: &ServiceCore, who: &ClientIdentity, r: Request) -> Response {
    authorize(&r, who).unwrap_or_else(|e| panic!("{}: {e}", r.verb()));
    core.handle(r, who)
}

#[test]
fn posture_covers_network_scripts_and_boot() {
    let inst = Install::new();
    let core = inst.start();
    let watchdog = client(ClientRole::Watchdog, false);
    let Response::Posture { checks } = ask(&core, &watchdog, Request::Posture) else {
        panic!("posture");
    };
    for group in [CheckGroup::Network, CheckGroup::Scripts, CheckGroup::Boot] {
        assert!(
            checks.iter().any(|c| c.group == group),
            "{group:?}: {checks:?}"
        );
    }
    // Every check says why; off Windows nothing is claimed to be fine.
    assert!(checks.iter().all(|c| !c.detail.is_empty()));
    if !cfg!(windows) {
        assert!(
            checks
                .iter()
                .filter(|c| c.group != CheckGroup::Boot)
                .all(|c| c.state == CheckState::Unknown),
            "{checks:?}"
        );
    }
}

#[test]
fn the_log_verifies_on_request_and_only_for_interactive_clients() {
    let inst = Install::new();
    let core = inst.start();
    let agent = client(ClientRole::Agent, false);
    assert!(authorize(&Request::VerifyLog, &client(ClientRole::Watchdog, true)).is_err());
    let Response::LogCheck(c) = ask(&core, &agent, Request::VerifyLog) else {
        panic!("log check");
    };
    assert!(c.intact, "{c:?}");
    assert!(c.problem.is_none());
    assert!(c.last_record >= 1);

    // A record removed behind the writer's back is found, sealed and raised as an alarm.
    let log = core.layout().log_dir().join(av_tlog::LOG_FILE);
    let text = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 2, "{text}");
    lines.remove(1);
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    let Response::LogCheck(c) = ask(&core, &agent, Request::VerifyLog) else {
        panic!("log check");
    };
    assert!(!c.intact);
    assert!(c.problem.is_some());
    assert!(records(&core).iter().any(|r| r.kind == "tamper.log"));
}

#[test]
fn boot_records_are_reported_and_baselines_need_an_administrator() {
    let inst = Install::new();
    let core = inst.start();
    let agent = client(ClientRole::Agent, false);
    assert!(authorize(&Request::BootBaseline, &agent).is_err());
    assert!(authorize(&Request::BootBaseline, &client(ClientRole::Cli, false)).is_err());
    assert!(authorize(&Request::BootBaseline, &client(ClientRole::Agent, true)).is_err());
    assert!(authorize(&Request::BootStatus, &client(ClientRole::Watchdog, true)).is_err());
    let Response::Boot(b) = ask(&core, &agent, Request::BootStatus) else {
        panic!("boot");
    };
    assert_eq!(b.disk, 0);
    if !cfg!(windows) {
        // No physical disk off Windows: said so, never reported as fine.
        assert_eq!(b.state, BootState::Unreadable);
        assert!(b.detail.is_some());
        let r = ask(&core, &client(ClientRole::Cli, true), Request::BootBaseline);
        assert!(
            matches!(r, Response::Error { ref code, .. } if code == "failed"),
            "{r:?}"
        );
        assert!(!records(&core).iter().any(|r| r.kind == "boot.baseline"));
    }
}

#[test]
fn shadow_copies_are_listed_or_the_reason_is_given() {
    let inst = Install::new();
    let core = inst.start();
    match ask(
        &core,
        &client(ClientRole::Agent, false),
        Request::ShadowCopies,
    ) {
        Response::ShadowCopies { items } => {
            // Only Windows has shadow copies to list.
            let windows = cfg!(windows);
            assert!(windows, "{items:?}");
        }
        Response::Error { code, message } => {
            assert_eq!(code, "failed");
            assert!(message.starts_with("shadow copies"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_memory_scan_request_says_why_it_cannot_run() {
    // Default configuration: the guard and its memory feed are off.
    let inst = Install::new();
    let core = inst.start();
    assert!(
        authorize(
            &Request::ScanMemory { pid: 1 },
            &client(ClientRole::Watchdog, true)
        )
        .is_err()
    );
    assert!(Request::ScanMemory { pid: 0 }.validate().is_err());
    let r = ask(
        &core,
        &client(ClientRole::Agent, false),
        Request::ScanMemory {
            pid: std::process::id(),
        },
    );
    match r {
        Response::Error { code, message } => {
            assert_eq!(code, "failed");
            assert!(
                message.contains("off") || message.contains("process"),
                "{message}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_network_monitor_is_a_switch_and_a_component() {
    use av_ipc::app::Switch;
    let inst = Install::new();
    let core = inst.start();
    let loops = av_service::host::run(&core);
    let admin = client(ClientRole::Cli, true);
    assert!(
        authorize(
            &Request::SetSwitch {
                switch: Switch::NetworkMonitor,
                on: true
            },
            &client(ClientRole::Agent, false)
        )
        .is_err()
    );
    let Response::Settings(before) = ask(&core, &admin, Request::Settings) else {
        panic!("settings");
    };
    assert!(!before.network, "off by default");
    let on = Request::SetSwitch {
        switch: Switch::NetworkMonitor,
        on: true,
    };
    let Response::Settings(after) = ask(&core, &admin, on) else {
        panic!("set_switch");
    };
    assert!(after.network);
    let text = std::fs::read_to_string(inst.data.join("config").join("service.toml")).unwrap();
    assert!(text.contains("[network]\nenabled = true"), "{text}");
    // Off Windows the component says why it does not run, never "running".
    common::wait_until(
        std::time::Duration::from_secs(30),
        "the network component",
        || {
            core.status().components.iter().any(|c| {
                c.name == "network"
                    && if cfg!(windows) {
                        c.state != "disabled"
                    } else {
                        c.state == "disabled"
                            && c.reason
                                .as_deref()
                                .is_some_and(|r| r.contains("Windows only"))
                    }
            })
        },
    );
    loops.stop();
}
