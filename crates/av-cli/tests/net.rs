// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli net` integration tests (network sub-phase WP C acceptance): captures are generated
//! at run time by `av_testkit::net` (no captured traffic in the repository) and analysed by the
//! real binary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;
use std::process::Command;

use av_testkit::net::{
    CHROME_EXAMPLE_JA4, chrome_example, dns_query, dns_response, ethernet, ipv4, ipv4_tcp, ipv6,
    pcap_classic, pcapng, tcp, tcp_segment, udp_datagram,
};
use serde_json::Value;

const CLIENT: [u8; 4] = [10, 0, 0, 5];
const SERVER: [u8; 4] = [192, 0, 2, 80];
const RESOLVER: [u8; 4] = [198, 51, 100, 53];

fn v6(last: u8) -> [u8; 16] {
    let mut a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    a[15] = last;
    a
}

/// The scenario: a TLS flow to a listed address with the JA4 example hello split over two
/// segments (out of order, plus a retransmission), a VLAN-tagged DNS query and answer, an
/// IPv6 plain-text flow, and an ARP frame.
fn frames() -> Vec<Vec<u8>> {
    let hello = chrome_example("c2.example").records(16_384);
    let (a, b) = hello.split_at(100);
    let isn = 1000u32;
    let eth4 = |p: Vec<u8>| ethernet(0x0800, None, &p);
    vec![
        eth4(ipv4_tcp(CLIENT, SERVER, 49_000, 443, isn, tcp::SYN, &[])),
        eth4(ipv4_tcp(
            SERVER,
            CLIENT,
            443,
            49_000,
            77,
            tcp::SYN | tcp::ACK,
            &[],
        )),
        eth4(ipv4_tcp(
            CLIENT,
            SERVER,
            49_000,
            443,
            isn + 1 + 100,
            tcp::ACK,
            b,
        )),
        eth4(ipv4_tcp(CLIENT, SERVER, 49_000, 443, isn + 1, tcp::ACK, a)),
        eth4(ipv4_tcp(CLIENT, SERVER, 49_000, 443, isn + 1, tcp::ACK, a)),
        ethernet(
            0x0800,
            Some(7),
            &ipv4(
                CLIENT,
                RESOLVER,
                17,
                &udp_datagram(53_000, 53, &dns_query(9, "c2.example")),
            ),
        ),
        ethernet(
            0x0800,
            Some(7),
            &ipv4(
                RESOLVER,
                CLIENT,
                17,
                &udp_datagram(
                    53,
                    53_000,
                    &dns_response(9, "c2.example", "cdn.bad.example", SERVER),
                ),
            ),
        ),
        ethernet(
            0x86dd,
            None,
            &ipv6(
                v6(5),
                v6(0x80),
                6,
                &tcp_segment(50_000, 80, 1, tcp::ACK, b"GET / HTTP/1.1\r\n"),
            ),
        ),
        ethernet(0x0806, None, &[0; 28]),
    ]
}

const LISTS: &str = "\
# test lists (documentation address ranges only)
cidr 192.0.2.0/24 NET-TEST-C2 50
domain c2.example NET-TEST-DOM 40
domain-suffix bad.example NET-TEST-ZONE 30
cidr 2001:db8::/32 NET-TEST-V6 10
";

fn run(args: &[&str]) -> (Option<i32>, Vec<Value>) {
    let out = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(args)
        .output()
        .unwrap();
    let records = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (out.status.code(), records)
}

fn write_lists(dir: &Path) {
    std::fs::write(
        dir.join("test.txt"),
        format!("{LISTS}ja4 {CHROME_EXAMPLE_JA4} NET-TEST-JA4 20\n"),
    )
    .unwrap();
}

fn of_kind<'a>(records: &'a [Value], kind: &str) -> Vec<&'a Value> {
    records.iter().filter(|r| r["record"] == kind).collect()
}

#[test]
fn pcap_and_pcapng_give_the_expected_records_and_findings() {
    let tmp = tempfile::tempdir().unwrap();
    let lists = tmp.path().join("lists");
    std::fs::create_dir(&lists).unwrap();
    write_lists(&lists);
    let frames = frames();
    for (name, bytes) in [
        ("a.pcap", pcap_classic(false, 1, &frames)),
        ("b.pcap", pcap_classic(true, 1, &frames)),
        ("c.pcapng", pcapng(false, 1, &frames)),
        ("d.pcapng", pcapng(true, 1, &frames)),
    ] {
        let file = tmp.path().join(name);
        std::fs::write(&file, bytes).unwrap();
        let (code, records) = run(&[
            "net",
            "pcap",
            "--format",
            "jsonl",
            "--lists",
            lists.to_str().unwrap(),
            file.to_str().unwrap(),
        ]);
        assert_eq!(code, Some(1), "{name}: a finding gives exit code 1");

        let tls = of_kind(&records, "tls");
        assert_eq!(tls.len(), 1, "{name}");
        assert_eq!(tls[0]["client"], "10.0.0.5:49000");
        assert_eq!(tls[0]["server"], "192.0.2.80:443");
        assert_eq!(tls[0]["server_name"], "c2.example");
        assert_eq!(tls[0]["alpn"], serde_json::json!(["h2", "http/1.1"]));
        assert_eq!(tls[0]["ja4"], CHROME_EXAMPLE_JA4);
        assert_eq!(tls[0]["ja3"].as_str().unwrap().len(), 32);

        let dns = of_kind(&records, "dns");
        assert_eq!(dns.len(), 2, "{name}");
        assert_eq!(dns[0]["response"], false);
        assert_eq!(dns[0]["client"], "10.0.0.5:53000");
        assert_eq!(dns[0]["questions"], serde_json::json!(["c2.example"]));
        assert_eq!(dns[1]["response"], true);
        assert_eq!(
            dns[1]["client"], "10.0.0.5:53000",
            "the querier is the client"
        );
        assert_eq!(
            dns[1]["answer_names"],
            serde_json::json!(["c2.example", "cdn.bad.example"])
        );
        assert_eq!(
            dns[1]["answer_addrs"],
            serde_json::json!(["192.0.2.80", "2001:db8::1"])
        );

        let findings = of_kind(&records, "finding");
        let got: Vec<(&str, &str, &str)> = findings
            .iter()
            .map(|f| {
                (
                    f["indicator"]["id"].as_str().unwrap(),
                    f["matched"].as_str().unwrap(),
                    f["value"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("NET-TEST-C2", "connect", "192.0.2.80:443"),
                ("NET-TEST-DOM", "tls_sni", "c2.example"),
                ("NET-TEST-JA4", "ja4", CHROME_EXAMPLE_JA4),
                ("NET-TEST-ZONE", "dns_answer", "cdn.bad.example"),
                ("NET-TEST-V6", "dns_answer", "2001:db8::1"),
            ],
            "{name}"
        );
        for f in &findings {
            assert_eq!(f["signal"]["source"], "network");
            assert!(
                f["process"].is_null(),
                "offline analysis has no attribution"
            );
        }
        // Every indicator at once is still Suspicious (the Network cap), never Malicious.
        let last = findings.last().unwrap();
        assert_eq!(last["decision"]["verdict"], "suspicious");
        assert_eq!(last["decision"]["score"], 60);

        let summary = records.last().unwrap();
        assert_eq!(summary["record"], "summary");
        let s = &summary["summary"];
        assert_eq!(s["indicators"], 5);
        assert_eq!(s["findings"], 5);
        assert_eq!(s["suspicious"], 5);
        assert_eq!(s["malicious"], 0);
        assert_eq!(s["stats"]["flows"]["frames"], 9);
        assert_eq!(s["stats"]["flows"]["tcp_flows"], 2);
        assert_eq!(s["stats"]["flows"]["tls_hellos"], 1);
        assert_eq!(s["stats"]["flows"]["not_tls"], 1);
        assert_eq!(s["stats"]["flows"]["unsupported"], 1);
        assert_eq!(s["stats"]["flows"]["dns_messages"], 2);
        assert!(s.get("read_error").is_none());
    }
}

#[test]
fn facts_only_without_lists_and_truncated_files() {
    let tmp = tempfile::tempdir().unwrap();
    let bytes = pcapng(false, 1, &frames());
    let file = tmp.path().join("x.pcapng");
    std::fs::write(&file, &bytes).unwrap();
    let (code, records) = run(&["net", "pcap", "--format", "jsonl", file.to_str().unwrap()]);
    assert_eq!(code, Some(0));
    assert_eq!(of_kind(&records, "tls").len(), 1);
    assert!(of_kind(&records, "finding").is_empty());

    // Cut inside the last block: the records before it are reported, the analysis is
    // incomplete (exit code 3) and says why.
    std::fs::write(&file, &bytes[..bytes.len() - 6]).unwrap();
    let (code, records) = run(&["net", "pcap", "--format", "jsonl", file.to_str().unwrap()]);
    assert_eq!(code, Some(3));
    assert_eq!(of_kind(&records, "tls").len(), 1);
    let s = &records.last().unwrap()["summary"];
    assert!(s["read_error"].as_str().unwrap().contains("truncated"));

    // Not a capture file at all.
    std::fs::write(&file, b"not a capture").unwrap();
    let (code, _) = run(&["net", "pcap", file.to_str().unwrap()]);
    assert_eq!(code, Some(3));
}

#[test]
fn lists_check_reports_counts_and_errors() {
    let tmp = tempfile::tempdir().unwrap();
    write_lists(tmp.path());
    let out = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(["net", "lists", "check", tmp.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "5 entries (cidr 2, domain 1, domain-suffix 1, ja4 1)"
    );
    std::fs::write(tmp.path().join("z.txt"), "cidr 192.0.2.1/24 NET-X 1\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_av-cli"))
        .args(["net", "lists", "check", tmp.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8(out.stderr).unwrap().contains("z.txt:1:"));
}

/// `net watch` with a scripted ETW sensor and a scripted capture: the captured ClientHello
/// arrives before the ETW connect event that names its process, waits, and is attributed late;
/// ETW connects and DNS queries are matched per process; an inbound flow stays unattributed.
#[test]
fn watch_attributes_captured_hellos_to_the_connecting_process() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use av_behavior::{EtwStats, Event, EventKind, EventSource, ProcessKey, Transport};
    use av_cli::net::{WatchOptions, WatchProgress, run_watch};
    use av_net::capture::{CaptureStats, CapturedFrame};
    use av_net::intel::IndicatorSet;

    let mut lists = IndicatorSet::new();
    lists
        .load_str(
            "t.txt",
            &format!("{LISTS}ja4 {CHROME_EXAMPLE_JA4} NET-TEST-JA4 20\n"),
        )
        .unwrap();
    let pid = 4242u32;
    let key = ProcessKey {
        pid,
        start_time: 99,
    };
    let ev = |kind: EventKind| Event {
        time: 1,
        process: key,
        thread_id: None,
        kind,
        source: EventSource::Synthetic,
    };
    let local: std::net::SocketAddr = "10.0.0.5:49000".parse().unwrap();
    let remote: std::net::SocketAddr = "192.0.2.80:443".parse().unwrap();
    let sensor = move |_cfg: &av_behavior::EtwConfig,
                       sink: &mut dyn FnMut(Event) -> bool,
                       stop: &AtomicBool| {
        // The connect event comes after the captured packets (ETW reorder hold-back).
        std::thread::sleep(Duration::from_millis(400));
        sink(ev(EventKind::NetworkConnect {
            transport: Transport::Tcp,
            local,
            remote,
        }));
        sink(ev(EventKind::DnsQuery {
            name: "C2.Example".into(),
        }));
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(EtwStats::default())
    };
    let capture = |sink: &mut dyn FnMut(CapturedFrame) -> bool, _stop: &AtomicBool| {
        let hello = chrome_example("c2.example").records(16_384);
        let eth = |p: Vec<u8>| CapturedFrame {
            link: 1,
            data: ethernet(0x0800, None, &p),
        };
        sink(eth(ipv4_tcp(
            CLIENT,
            SERVER,
            49_000,
            443,
            10,
            tcp::SYN,
            &[],
        )));
        sink(eth(ipv4_tcp(
            CLIENT,
            SERVER,
            49_000,
            443,
            11,
            tcp::ACK,
            &hello,
        )));
        // An inbound connection to this machine: never attributed.
        sink(eth(ipv4_tcp(RESOLVER, CLIENT, 5555, 22, 1, tcp::SYN, &[])));
        Ok::<CaptureStats, String>(CaptureStats::default())
    };
    let opts = WatchOptions {
        lists,
        for_secs: Some(3),
        events: true,
        attribution_wait: Duration::from_secs(1),
    };
    let stop = AtomicBool::new(false);
    let progress = WatchProgress::default();
    let mut records = Vec::new();
    let summary = run_watch(
        opts,
        sensor,
        Some(capture),
        None,
        &stop,
        &progress,
        &mut |r| records.push(serde_json::to_value(r).unwrap()),
    )
    .unwrap();

    let findings: Vec<(&str, &str, u64)> = records
        .iter()
        .filter(|r| r["record"] == "finding")
        .map(|f| {
            (
                f["indicator"]["id"].as_str().unwrap(),
                f["matched"].as_str().unwrap(),
                f["process"]["pid"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        findings,
        [
            ("NET-TEST-C2", "connect", 4242),
            ("NET-TEST-DOM", "tls_sni", 4242),
            ("NET-TEST-JA4", "ja4", 4242),
        ]
    );
    let tls: Vec<&Value> = records.iter().filter(|r| r["record"] == "tls").collect();
    assert_eq!(tls.len(), 1);
    assert_eq!(tls[0]["process"]["pid"], 4242);
    assert_eq!(tls[0]["process"]["start_time"], 99);
    assert_eq!(summary.findings, 3);
    assert_eq!(summary.malicious, 0);
    assert_eq!(summary.attribution.late, 2, "the SYN and the hello waited");
    assert_eq!(summary.attribution.unattributed, 1, "the inbound flow");
    assert_eq!(progress.frames.load(Ordering::SeqCst), 3);
    assert_eq!(progress.events.load(Ordering::SeqCst), 2);
    assert_eq!(summary.exit_code(), 1);
}

/// A sensor that fails (as on a non-Windows host) ends the run with its error and stops the
/// capture, never hangs.
#[test]
fn watch_reports_a_failing_sensor() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use av_behavior::{EtwError, Event};
    use av_cli::net::{WatchOptions, WatchProgress, run_watch};
    use av_net::capture::{CaptureStats, CapturedFrame};
    use av_net::intel::IndicatorSet;

    let sensor = |_cfg: &av_behavior::EtwConfig,
                  _sink: &mut dyn FnMut(Event) -> bool,
                  _stop: &AtomicBool| Err(EtwError::Unsupported);
    let capture = |_sink: &mut dyn FnMut(CapturedFrame) -> bool, stop: &AtomicBool| {
        while !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok::<CaptureStats, String>(CaptureStats::default())
    };
    let opts = WatchOptions {
        lists: IndicatorSet::new(),
        for_secs: None,
        events: false,
        attribution_wait: Duration::from_secs(1),
    };
    let stop = AtomicBool::new(false);
    let err = run_watch(
        opts,
        sensor,
        Some(capture),
        None,
        &stop,
        &WatchProgress::default(),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(err.starts_with("ETW sensor:"), "{err}");
}

/// `net watch --contain`: the response hook is called once per process whose network decision
/// reaches the containment score, never for weaker evidence, and every call is reported.
#[test]
fn watch_contains_once_per_process_at_the_score() {
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use av_behavior::{EtwStats, Event, EventKind, EventSource, ProcessKey, Transport};
    use av_cli::net::{
        Contain, ContainOutcome, WatchOptions, WatchProgress, WatchRecord, run_watch,
    };
    use av_net::capture::{CaptureStats, CapturedFrame};
    use av_net::intel::IndicatorSet;
    use av_net::monitor::ProcessRef;

    struct Mock(Vec<ProcessRef>);
    impl Contain for Mock {
        fn contain(&mut self, p: ProcessRef) -> (ContainOutcome, Option<PathBuf>, String) {
            self.0.push(p);
            (
                ContainOutcome::Contained,
                Some(PathBuf::from("C:/x/c2.exe")),
                String::new(),
            )
        }
    }

    let mut lists = IndicatorSet::new();
    lists.load_str("t.txt", LISTS).unwrap();
    let ev = |pid: u32, kind: EventKind| Event {
        time: 1,
        process: ProcessKey { pid, start_time: 5 },
        thread_id: None,
        kind,
        source: EventSource::Synthetic,
    };
    let connect = |pid: u32, local: &str, remote: &str| {
        ev(
            pid,
            EventKind::NetworkConnect {
                transport: Transport::Tcp,
                local: local.parse::<SocketAddr>().unwrap(),
                remote: remote.parse::<SocketAddr>().unwrap(),
            },
        )
    };
    let sensor = move |_cfg: &av_behavior::EtwConfig,
                       sink: &mut dyn FnMut(Event) -> bool,
                       _stop: &AtomicBool| {
        // pid 10: the C2 address (score 50) -> contained; then a listed name: no second call.
        sink(connect(10, "10.0.0.5:50000", "192.0.2.1:443"));
        sink(ev(
            10,
            EventKind::DnsQuery {
                name: "c2.example".into(),
            },
        ));
        // pid 11: only the listed name (40) -> below the score, never contained.
        sink(ev(
            11,
            EventKind::DnsQuery {
                name: "c2.example".into(),
            },
        ));
        Ok(EtwStats::default())
    };
    let opts = WatchOptions {
        lists,
        for_secs: Some(5),
        events: false,
        attribution_wait: Duration::from_secs(1),
    };
    let mut mock = Mock(Vec::new());
    let stop = AtomicBool::new(false);
    let mut lines = Vec::new();
    let summary = run_watch(
        opts,
        sensor,
        None::<
            fn(&mut dyn FnMut(CapturedFrame) -> bool, &AtomicBool) -> Result<CaptureStats, String>,
        >,
        Some(&mut mock),
        &stop,
        &WatchProgress::default(),
        &mut |r: WatchRecord<'_>| lines.push(serde_json::to_value(r).unwrap()),
    )
    .unwrap();
    assert!(stop.load(Ordering::SeqCst));
    assert_eq!(
        mock.0,
        [ProcessRef {
            pid: 10,
            start_time: 5
        }]
    );
    let contain: Vec<&Value> = lines
        .iter()
        .filter(|r| r["record"] == "containment")
        .collect();
    assert_eq!(contain.len(), 1);
    assert_eq!(contain[0]["outcome"], "contained");
    assert_eq!(contain[0]["trigger"], "NET-TEST-C2");
    assert_eq!(contain[0]["process"]["pid"], 10);
    assert_eq!(summary.contained, 1);
    assert_eq!(summary.findings, 3);
}

/// `net contain` refuses PID 4 and its own ancestors before touching WFP (all platforms).
#[test]
fn contain_refuses_system_and_own_ancestors() {
    let run = |pid: u32| {
        let out = Command::new(env!("CARGO_BIN_EXE_av-cli"))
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
        (
            out.status.code(),
            String::from_utf8(out.stderr).unwrap(),
            out.stdout.is_empty(),
        )
    };
    let (code, err, quiet) = run(4);
    assert_eq!(code, Some(3));
    assert!(err.contains("protected"), "{err}");
    assert!(quiet, "nothing contained");
    // This test process is av-cli's parent.
    let (code, err, quiet) = run(std::process::id());
    assert_eq!(code, Some(3));
    assert!(err.contains("ancestors"), "{err}");
    assert!(quiet);
}

/// `net exposure` reports four checks; off Windows they are all unknown (exit code 3).
#[cfg(not(windows))]
#[test]
fn exposure_is_unknown_off_windows() {
    let (code, records) = run(&["net", "exposure", "--format", "jsonl"]);
    assert_eq!(code, Some(3));
    assert_eq!(records.len(), 4);
    assert!(records.iter().all(|r| {
        r["record"] == "exposure"
            && r["check"]["state"] == "unknown"
            && r["check"]["detail"]
                .as_str()
                .unwrap()
                .contains("Windows only")
    }));
}
