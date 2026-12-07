// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows acceptance of the network sub-phase (`docs/NETWORK_PLAN.md`): live ETW connections
//! and DNS queries, NDIS packet capture with JA4 attribution. Needs an elevated administrator
//! and a network adapter with Internet access; run by the dedicated Windows CI step only.
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use av_cli::net::{WatchOptions, WatchProgress, run_watch};
use av_net::intel::IndicatorSet;
use av_testkit::net::{CHROME_EXAMPLE_JA4, chrome_example};
use serde_json::Value;

/// A public host whose TLS endpoint receives one hand-built ClientHello (the JA4 example of
/// the specification). Only the hello is sent; the answer is read and discarded.
const HOST: &str = "example.com";

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let t = Instant::now();
    while !done() {
        assert!(t.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "needs an elevated administrator, ETW, the NDIS capture provider and Internet access; run by the dedicated Windows CI step"]
fn watch_attributes_live_connections_dns_and_ja4_to_this_process() {
    // Resolve first to know the address for the list; the watch then sees a second lookup.
    let addr: SocketAddr = (HOST, 443)
        .to_socket_addrs()
        .unwrap()
        .find(SocketAddr::is_ipv4)
        .expect("an IPv4 address for the test host");
    let IpAddr::V4(v4) = addr.ip() else {
        panic!("filtered to IPv4 above")
    };
    let mut lists = IndicatorSet::new();
    lists
        .load_str(
            "acceptance.txt",
            &format!(
                "cidr {v4}/32 NET-ACC-ADDR 50\n\
                 domain {HOST} NET-ACC-DOM 40\n\
                 ja4 {CHROME_EXAMPLE_JA4} NET-ACC-JA4 20\n"
            ),
        )
        .unwrap();
    let me = std::process::id();
    let stop = AtomicBool::new(false);
    let progress = WatchProgress::default();
    let records: Mutex<Vec<Value>> = Mutex::new(Vec::new());
    let opts = WatchOptions {
        lists,
        for_secs: Some(180),
        events: true,
        attribution_wait: Duration::from_secs(8),
    };
    let mine = |id: &str| -> bool {
        records.lock().unwrap().iter().any(|r| {
            r["record"] == "finding"
                && r["indicator"]["id"] == id
                && r["process"]["pid"].as_u64() == Some(u64::from(me))
        })
    };

    let summary = std::thread::scope(|s| {
        let watch = s.spawn(|| {
            run_watch(
                opts,
                av_cli::behave::platform_sensor,
                Some(av_net::capture::run_capture),
                None,
                &stop,
                &progress,
                &mut |r| {
                    records
                        .lock()
                        .unwrap()
                        .push(serde_json::to_value(r).unwrap())
                },
            )
        });
        wait_for("the ETW sensor", Duration::from_secs(60), || {
            progress.events.load(Ordering::SeqCst) > 0 || watch.is_finished()
        });
        assert!(
            !watch.is_finished(),
            "watch ended early: {:?}",
            watch.join()
        );
        // Let the capture session come up (its first frames are background traffic).
        std::thread::sleep(Duration::from_secs(5));

        // A lookup by this process while the watch runs (DNS-Client ETW).
        let resolved: Vec<SocketAddr> = (HOST, 443).to_socket_addrs().unwrap().collect();
        assert!(!resolved.is_empty());
        let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.write_all(&chrome_example(HOST).records(16_384))
            .unwrap();
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf);
        drop(sock);

        let found = |ids: &[&str]| ids.iter().all(|id| mine(id));
        let t = Instant::now();
        while !found(&["NET-ACC-ADDR", "NET-ACC-DOM", "NET-ACC-JA4"])
            && t.elapsed() < Duration::from_secs(60)
        {
            std::thread::sleep(Duration::from_millis(250));
        }
        stop.store(true, Ordering::SeqCst);
        watch.join().unwrap()
    });
    let summary = summary.unwrap();
    eprintln!("summary: {}", serde_json::to_string(&summary).unwrap());
    let all = records.lock().unwrap();
    for r in all.iter().filter(|r| r["record"] != "dns") {
        eprintln!("{r}");
    }
    // `all` holds the records lock: check through it, not through `mine` (which locks again).
    for id in ["NET-ACC-ADDR", "NET-ACC-DOM", "NET-ACC-JA4"] {
        assert!(
            all.iter().any(|r| r["record"] == "finding"
                && r["indicator"]["id"] == id
                && r["process"]["pid"].as_u64() == Some(u64::from(me))),
            "no {id} finding attributed to pid {me}"
        );
    }
    // The hand-built hello was seen with the expected fingerprint and SNI, attributed to us.
    assert!(all.iter().any(|r| r["record"] == "tls"
        && r["ja4"] == CHROME_EXAMPLE_JA4
        && r["server_name"] == HOST
        && r["process"]["pid"].as_u64() == Some(u64::from(me))));
    // Network evidence alone never convicts.
    assert_eq!(summary.malicious, 0);
    let capture = summary.capture.expect("capture statistics");
    assert!(capture.frames > 0);
}

/// Set in the environment of the child that [`contain_blocks_and_releases_a_process`] starts.
const CHILD_ENV: &str = "OPENAV_NET_CONTAIN_CHILD";

/// Helper, not a check: when started by [`contain_blocks_and_releases_a_process`] (a copy of
/// this test binary, so its image differs from the parent's), it probes the loopback RPC
/// endpoint mapper every 250 ms for 60 s and prints `probe ok` / `probe blocked`. Started any
/// other way it returns at once.
#[test]
#[ignore = "helper child of the containment acceptance; does nothing unless started by it"]
fn contain_child_probe_loop() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], 135));
    let t = Instant::now();
    let mut out = std::io::stdout();
    while t.elapsed() < Duration::from_secs(60) {
        let ok = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok();
        writeln!(out, "probe {}", if ok { "ok" } else { "blocked" }).unwrap();
        out.flush().unwrap();
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// `av-cli net contain --pid` blocks the network access of a running process's image through
/// the WFP dynamic session and releases it when the session ends (D-406).
#[test]
#[ignore = "needs an elevated administrator and changes WFP state for seconds; run by the dedicated Windows CI step"]
fn contain_blocks_and_releases_a_process() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    let dir = tempfile::tempdir().unwrap();
    let child_exe = dir.path().join("openav-contain-child.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &child_exe).unwrap();
    let mut child = Command::new(&child_exe)
        .args([
            "contain_child_probe_loop",
            "--ignored",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if line.starts_with("probe ") && tx.send(line).is_err() {
                break;
            }
        }
    });
    let next_probe = |want: &str, limit: Duration| -> bool {
        let t = Instant::now();
        while t.elapsed() < limit {
            if let Ok(l) = rx.recv_timeout(Duration::from_millis(500))
                && l == format!("probe {want}")
            {
                return true;
            }
        }
        false
    };
    assert!(
        next_probe("ok", Duration::from_secs(30)),
        "the child never connected"
    );

    let contain = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args([
            "net",
            "contain",
            "--pid",
            &child.id().to_string(),
            "--for-secs",
            "8",
            "--format",
            "jsonl",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let blocked = next_probe("blocked", Duration::from_secs(15));
    let out = contain.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    eprintln!(
        "net contain: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let released = next_probe("ok", Duration::from_secs(15));
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    assert_eq!(out.status.code(), Some(0));
    assert!(blocked, "the child was never blocked");
    assert!(
        released,
        "the child was not released after the session ended"
    );
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["outcome"], "contained");
    assert!(
        lines[0]["image"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .ends_with("openav-contain-child.exe")
    );
    assert_eq!(lines.last().unwrap()["outcome"], "released");
}

/// Shared service hosts are refused: their image runs unrelated services.
#[test]
#[ignore = "needs an elevated administrator to read the service host's image; run by the dedicated Windows CI step"]
fn contain_refuses_a_shared_service_host() {
    let out = std::process::Command::new("tasklist")
        .args(["/fi", "imagename eq svchost.exe", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let pid: u32 = text
        .lines()
        .find_map(|l| l.split(',').nth(1)?.trim_matches('"').parse().ok())
        .expect("a svchost.exe process");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args([
            "net",
            "contain",
            "--pid",
            &pid.to_string(),
            "--for-secs",
            "1",
        ])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{err}");
    assert!(
        err.contains("shared service host") || err.contains("protected"),
        "{err}"
    );
    assert!(out.stdout.is_empty(), "nothing was contained");
}

/// `net exposure` determines every check on a real machine, and its SMBv1-server answer agrees
/// with the SMB server configuration Windows reports.
#[test]
#[ignore = "reads the Windows registry and asks PowerShell for the SMB server configuration; run by the dedicated Windows CI step"]
fn exposure_checks_are_determined_and_agree_with_windows() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(["net", "exposure", "--format", "jsonl"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    eprintln!("{text}");
    let checks: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["check"].clone())
        .collect();
    assert_eq!(checks.len(), 4);
    for c in &checks {
        assert_ne!(c["state"], "unknown", "{c}");
    }
    assert_ne!(out.status.code(), Some(3));
    let ps = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-SmbServerConfiguration).EnableSMB1Protocol",
        ])
        .output()
        .unwrap();
    let enabled = String::from_utf8_lossy(&ps.stdout).trim().to_owned();
    eprintln!("EnableSMB1Protocol: {enabled}");
    let ours = checks
        .iter()
        .find(|c| c["id"] == "EXPOSURE-SMB1-SERVER")
        .unwrap()["state"]
        .clone();
    match enabled.as_str() {
        // The setting is off: we must not report an exposure.
        "False" => assert_eq!(ours, "not_exposed"),
        // The setting is on: exposed unless the driver itself is missing or disabled.
        "True" => assert!(ours == "exposed" || ours == "not_exposed"),
        other => panic!("unexpected Get-SmbServerConfiguration answer: {other:?}"),
    }
}
