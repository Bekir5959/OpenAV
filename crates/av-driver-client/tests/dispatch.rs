// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Dispatcher and control tests against the scripted mock driver (no driver is loaded).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use av_driver_client::client::{self, ControlError};
use av_driver_client::mock::{MockPort, STATS_NOT_PICKED_UP};
use av_driver_client::{
    Answer, Dispatcher, DispatcherConfig, Fallback, Incident, Port, PortError, ScanOutcome,
    ScanRequest, ScanService, StartError,
};
use av_driver_proto::fltmgr::{FLT_HEADER_LEN, MessageHeader};
use av_driver_proto::{Control, ExecFlags, ExecRequest, Message, Mode, Stats, Verdict, WidePath};

const LONG: Duration = Duration::from_secs(10);

/// A service whose scan result is chosen by the file name, and that can hold scans until the
/// test releases them.
#[derive(Default)]
struct FakeService {
    hold: Mutex<Option<Receiver<()>>>,
    scanned: Mutex<Vec<u64>>,
    late: Mutex<Vec<(u64, ScanOutcome, Answer)>>,
    stats: Mutex<Vec<Stats>>,
    incidents: Mutex<Vec<Incident>>,
}

impl FakeService {
    fn holding() -> (Arc<Self>, Sender<()>) {
        let (tx, rx) = mpsc::channel();
        let service = Self {
            hold: Mutex::new(Some(rx)),
            ..Self::default()
        };
        (Arc::new(service), tx)
    }
}

impl ScanService for FakeService {
    fn scan(&self, request: &ScanRequest) -> ScanOutcome {
        self.scanned.lock().unwrap().push(request.request_id);
        if let Some(rx) = self.hold.lock().unwrap().as_ref() {
            // Wait for the test to release this scan (bounded so a failing test ends).
            let _ = rx.recv_timeout(LONG);
        }
        let name = request.path_lossy();
        if name.ends_with("evil.exe") {
            ScanOutcome::Malicious
        } else if name.ends_with("odd.exe") {
            ScanOutcome::Suspicious
        } else if name.ends_with("refused.exe") {
            ScanOutcome::Refused
        } else if name.ends_with("broken.exe") {
            ScanOutcome::Failed
        } else {
            ScanOutcome::Clean
        }
    }

    fn late_result(&self, request: &ScanRequest, outcome: ScanOutcome, sent: Answer) {
        self.late
            .lock()
            .unwrap()
            .push((request.request_id, outcome, sent));
    }

    fn stats(&self, stats: &Stats) {
        self.stats.lock().unwrap().push(*stats);
    }

    fn incident(&self, incident: Incident) {
        self.incidents.lock().unwrap().push(incident);
    }
}

fn stats() -> Stats {
    Stats {
        requests: 5,
        allowed_verdicts: 4,
        blocked_verdicts: 0,
        denied: 0,
        no_client: 1,
        timeouts: 1,
        bad_replies: 0,
        busy: 0,
        failures: 0,
        not_sent: 0,
        process_denied: 0,
        frozen_denied: 0,
        registry_denied: 0,
        registry_audited: 0,
        mode: Mode::Audit,
        protected_pids: 1,
        frozen_pids: 0,
    }
}

fn config() -> DispatcherConfig {
    DispatcherConfig {
        poll_interval: Duration::from_millis(20),
        ..DispatcherConfig::default()
    }
}

fn exec(port: &MockPort, request_id: u64, name: &str) -> u64 {
    let path: Vec<u16> = format!("\\Device\\HarddiskVolume2\\{name}")
        .encode_utf16()
        .collect();
    port.push_exec_request(&ExecRequest {
        request_id,
        pid: 1000,
        process_create_time: 1,
        volume_serial: 7,
        file_id: [request_id.to_le_bytes(), [0; 8]]
            .concat()
            .try_into()
            .unwrap(),
        flags: ExecFlags::IMAGE,
        path: WidePath::Units(&path),
    })
    .unwrap()
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() && start.elapsed() < LONG {
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn verdicts_follow_scan_results() {
    let port = Arc::new(MockPort::new());
    let service = Arc::new(FakeService::default());
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), config()).unwrap();
    exec(&port, 1, "good.exe");
    exec(&port, 2, "evil.exe");
    exec(&port, 3, "odd.exe");
    exec(&port, 4, "broken.exe");
    let replies = port.wait_replies(4, LONG);
    assert_eq!(replies.len(), 4);
    assert!(replies.iter().all(|r| r.in_time));
    let by_id: HashMap<u64, Verdict> = replies
        .iter()
        .map(|r| (r.verdict.request_id, r.verdict.verdict))
        .collect();
    assert_eq!(by_id[&1], Verdict::Allow);
    assert_eq!(by_id[&2], Verdict::Block);
    // Suspicious is allowed unless block_suspicious is set.
    assert_eq!(by_id[&3], Verdict::Allow);
    // A failed scan fails open.
    assert_eq!(by_id[&4], Verdict::Allow);

    let m = dispatcher.stop();
    assert_eq!(m.received, 4);
    assert_eq!(m.scan_replies, 3);
    assert_eq!(m.blocks_sent, 1);
    assert_eq!(m.fallback_error, 1);
    assert_eq!(m.fallback_timeout, 0);
    assert!(
        service
            .incidents
            .lock()
            .unwrap()
            .contains(&Incident::Fallback {
                request_id: 4,
                reason: Fallback::Error
            })
    );
    // The mode went to the driver first; replies passed the driver's own decoder.
    assert_eq!(port.controls(), vec![Control::SetMode(Mode::Audit)]);
    assert_eq!(port.bad_replies(), 0);
}

#[test]
fn slow_scan_gets_allow_before_the_driver_timeout_and_a_late_report() {
    let port = Arc::new(MockPort::new());
    port.set_driver_timeout(Duration::from_millis(400));
    let (service, release) = FakeService::holding();
    let cfg = DispatcherConfig {
        reply_deadline: Duration::from_millis(200),
        ..config()
    };
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), cfg).unwrap();
    exec(&port, 9, "evil.exe");
    let replies = port.wait_replies(1, LONG);
    assert_eq!(replies.len(), 1);
    // Answered while the driver still waited (the mock refuses later replies), fail open.
    assert!(replies[0].in_time, "fallback missed the driver's timeout");
    assert_eq!(replies[0].verdict.request_id, 9);
    assert_eq!(replies[0].verdict.verdict, Verdict::Allow);
    // The scan then finishes: reported as a late result, not sent again.
    release.send(()).unwrap();
    wait_until(|| !service.late.lock().unwrap().is_empty());
    let late = service.late.lock().unwrap().clone();
    assert_eq!(
        late,
        vec![(
            9,
            ScanOutcome::Malicious,
            Answer {
                verdict: Verdict::Allow,
                fallback: Some(Fallback::Timeout)
            }
        )]
    );
    let m = dispatcher.stop();
    assert_eq!(port.replies().len(), 1, "a second reply was sent");
    assert_eq!(m.fallback_timeout, 1);
    assert_eq!(m.late_results, 1);
}

#[test]
fn block_suspicious_is_honoured() {
    let port = Arc::new(MockPort::new());
    let service = Arc::new(FakeService::default());
    let cfg = DispatcherConfig {
        block_suspicious: true,
        mode: Mode::Enforce,
        ..config()
    };
    let dispatcher = Dispatcher::start(port.clone(), service, cfg).unwrap();
    exec(&port, 1, "odd.exe");
    let replies = port.wait_replies(1, LONG);
    assert_eq!(replies[0].verdict.verdict, Verdict::Block);
    dispatcher.stop();
    assert_eq!(port.controls(), vec![Control::SetMode(Mode::Enforce)]);
}

#[test]
fn refused_is_blocked_without_block_suspicious() {
    let port = Arc::new(MockPort::new());
    let service = Arc::new(FakeService::default());
    let cfg = DispatcherConfig {
        mode: Mode::Enforce,
        ..config()
    };
    assert!(!cfg.block_suspicious);
    let dispatcher = Dispatcher::start(port.clone(), service, cfg).unwrap();
    exec(&port, 1, "refused.exe");
    exec(&port, 2, "odd.exe");
    let mut replies = port.wait_replies(2, LONG);
    replies.sort_by_key(|r| r.verdict.request_id);
    assert_eq!(replies[0].verdict.verdict, Verdict::Block);
    assert_eq!(replies[1].verdict.verdict, Verdict::Allow);
    dispatcher.stop();
}

#[test]
fn full_queue_answers_at_once_with_allow() {
    let port = Arc::new(MockPort::new());
    let (service, release) = FakeService::holding();
    let cfg = DispatcherConfig {
        workers: 1,
        queue_capacity: 1,
        receivers: 1,
        ..config()
    };
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), cfg).unwrap();
    let start = Instant::now();
    // First: taken by the only worker (held). Wait until it is scanning.
    exec(&port, 1, "a.exe");
    wait_until(|| !service.scanned.lock().unwrap().is_empty());
    // Second fills the queue; third finds it full.
    exec(&port, 2, "b.exe");
    exec(&port, 3, "evil.exe");
    let replies = port.wait_replies(1, LONG);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].verdict.request_id, 3);
    assert_eq!(replies[0].verdict.verdict, Verdict::Allow);
    assert!(replies[0].in_time);
    // Far earlier than the 2 s reply deadline: the overload answer does not wait.
    assert!(replies[0].at.duration_since(start) < Duration::from_millis(1_500));
    release.send(()).unwrap();
    release.send(()).unwrap();
    let replies = port.wait_replies(3, LONG);
    assert_eq!(replies.len(), 3);
    assert!(replies.iter().all(|r| r.in_time));
    let m = dispatcher.stop();
    assert_eq!(m.fallback_overloaded, 1);
    assert_eq!(m.scan_replies, 2);
    assert!(
        service
            .incidents
            .lock()
            .unwrap()
            .contains(&Incident::Fallback {
                request_id: 3,
                reason: Fallback::Overloaded
            })
    );
}

#[test]
fn garbage_is_reported_and_does_not_stop_the_dispatcher() {
    let port = Arc::new(MockPort::new());
    let service = Arc::new(FakeService::default());
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), config()).unwrap();
    port.push_raw(vec![0xff; 40]);
    port.push_raw(vec![1, 2, 3]);
    // A valid service message is not a driver message.
    let msg = Message::Control(Control::QueryStats);
    let mut raw = vec![0u8; FLT_HEADER_LEN + msg.encoded_len()];
    msg.encode(&mut raw[FLT_HEADER_LEN..]).unwrap();
    port.push_raw(raw);
    // A request without a reply buffer.
    let path: Vec<u16> = "x".encode_utf16().collect();
    let request = Message::ExecRequest(ExecRequest {
        request_id: 77,
        pid: 1,
        process_create_time: 0,
        volume_serial: 1,
        file_id: [1; 16],
        flags: ExecFlags::DATA,
        path: WidePath::Units(&path),
    });
    let mut raw = vec![0u8; FLT_HEADER_LEN + request.encoded_len()];
    request.encode(&mut raw[FLT_HEADER_LEN..]).unwrap();
    MessageHeader {
        reply_length: 0,
        message_id: 99,
    }
    .write(&mut raw)
    .unwrap();
    port.push_raw(raw);
    exec(&port, 5, "good.exe");
    let replies = port.wait_replies(1, LONG);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].verdict.request_id, 5);
    let m = dispatcher.stop();
    assert_eq!(m.decode_errors, 4);
    let incidents = service.incidents.lock().unwrap().clone();
    assert!(incidents.contains(&Incident::Unexpected(0x0304)));
    assert!(incidents.contains(&Incident::ReplyBufferMismatch { request_id: 77 }));
    assert_eq!(
        incidents
            .iter()
            .filter(|i| matches!(i, Incident::Undecodable(_)))
            .count(),
        2
    );
}

#[test]
fn stats_arrive_through_the_get_loop_without_a_reply() {
    let port = Arc::new(MockPort::new());
    port.set_stats(stats());
    let service = Arc::new(FakeService::default());
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), config()).unwrap();
    dispatcher.request_stats().unwrap();
    exec(&port, 1, "good.exe");
    port.wait_replies(1, LONG);
    wait_until(|| !service.stats.lock().unwrap().is_empty());
    assert_eq!(service.stats.lock().unwrap().clone(), vec![stats()]);
    dispatcher.protect_pid(4321).unwrap();
    dispatcher.unprotect_pid(4321).unwrap();
    dispatcher.set_mode(Mode::Off).unwrap();
    let m = dispatcher.stop();
    assert_eq!(m.stats_messages, 1);
    // Only the request got a reply.
    assert_eq!(port.replies().len(), 1);
    assert_eq!(
        port.controls(),
        vec![
            Control::SetMode(Mode::Audit),
            Control::QueryStats,
            Control::ProtectPid(4321),
            Control::UnprotectPid(4321),
            Control::SetMode(Mode::Off),
        ]
    );
}

#[test]
fn disconnect_stops_receiving_and_is_reported() {
    let port = Arc::new(MockPort::new());
    let service = Arc::new(FakeService::default());
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), config()).unwrap();
    port.disconnect();
    wait_until(|| !dispatcher.is_receiving());
    assert!(!dispatcher.is_receiving());
    dispatcher.stop();
    let incidents = service.incidents.lock().unwrap().clone();
    assert_eq!(
        incidents
            .iter()
            .filter(|i| **i == Incident::Disconnected)
            .count(),
        config().receivers
    );
}

#[test]
fn stop_answers_running_and_queued_requests_at_once() {
    let port = Arc::new(MockPort::new());
    let (service, release) = FakeService::holding();
    let cfg = DispatcherConfig {
        workers: 1,
        receivers: 1,
        ..config()
    };
    let dispatcher = Dispatcher::start(port.clone(), service.clone(), cfg).unwrap();
    exec(&port, 1, "a.exe");
    wait_until(|| !service.scanned.lock().unwrap().is_empty());
    exec(&port, 2, "b.exe");
    wait_until(|| port.pending_messages() == 0);
    // Release the running scan from another thread while stop() joins the worker.
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        release.send(()).unwrap();
    });
    let m = dispatcher.stop();
    releaser.join().unwrap();
    let replies = port.replies();
    assert_eq!(replies.len(), 2);
    // Both the running scan and the queued one are answered Allow at once; stop() does not
    // keep the driver waiting for a running scan.
    for r in &replies {
        assert!(r.in_time);
        assert_eq!(r.verdict.verdict, Verdict::Allow, "{r:?}");
    }
    assert_eq!(m.fallback_error, 2);
    assert_eq!(m.scan_replies, 0);
    // The running scan finished and was reported late; request 2 was never scanned.
    assert_eq!(m.late_results, 1);
    let late = service.late.lock().unwrap().clone();
    assert_eq!(
        late,
        vec![(
            1,
            ScanOutcome::Clean,
            Answer {
                verdict: Verdict::Allow,
                fallback: Some(Fallback::Error)
            }
        )]
    );
    assert_eq!(service.scanned.lock().unwrap().clone(), vec![1]);
}

#[test]
fn every_request_gets_exactly_one_reply_under_load() {
    let port = Arc::new(MockPort::new());
    let service = Arc::new(FakeService::default());
    let cfg = DispatcherConfig {
        workers: 4,
        receivers: 2,
        queue_capacity: 16,
        ..config()
    };
    let dispatcher = Dispatcher::start(port.clone(), service, cfg).unwrap();
    let mut ids = HashMap::new();
    for request_id in 0..300u64 {
        let name = if request_id % 7 == 0 {
            "evil.exe"
        } else {
            "good.exe"
        };
        ids.insert(exec(&port, request_id, name), request_id);
    }
    port.wait_replies(300, LONG);
    let m = dispatcher.stop();
    let replies = port.replies();
    assert_eq!(replies.len(), 300, "missing or duplicate replies");
    let mut seen = HashMap::new();
    for r in &replies {
        assert!(r.in_time);
        assert_eq!(
            ids[&r.message_id], r.verdict.request_id,
            "reply sent for the wrong message"
        );
        *seen.entry(r.message_id).or_insert(0u32) += 1;
        if r.verdict.verdict == Verdict::Block {
            assert_eq!(r.verdict.request_id % 7, 0);
        }
    }
    assert!(seen.values().all(|&n| n == 1));
    assert_eq!(m.received, 300);
    assert_eq!(
        m.scan_replies + m.fallback_overloaded + m.fallback_timeout + m.fallback_error,
        300
    );
    assert_eq!(port.bad_replies(), 0);
}

#[test]
fn refused_mode_or_bad_settings_prevent_start() {
    let port = Arc::new(MockPort::new());
    port.set_control_handler(Box::new(|_| Err(PortError::AccessDenied)));
    let err = Dispatcher::start(port, Arc::new(FakeService::default()), config()).unwrap_err();
    assert!(matches!(
        err,
        StartError::Mode(ControlError::Port(PortError::AccessDenied))
    ));
    for bad in [
        DispatcherConfig {
            workers: 0,
            ..config()
        },
        DispatcherConfig {
            receivers: 0,
            ..config()
        },
        DispatcherConfig {
            queue_capacity: 0,
            ..config()
        },
        DispatcherConfig {
            reply_deadline: Duration::from_millis(3_000),
            ..config()
        },
        DispatcherConfig {
            reply_deadline: Duration::ZERO,
            ..config()
        },
    ] {
        assert!(matches!(
            Dispatcher::start(
                Arc::new(MockPort::new()),
                Arc::new(FakeService::default()),
                bad
            ),
            Err(StartError::Config(_))
        ));
    }
}

#[test]
fn controls_and_stats_without_a_dispatcher() {
    let port = MockPort::new();
    port.set_stats(stats());
    // A request already waiting is answered Allow while waiting for the statistics.
    exec(&port, 42, "evil.exe");
    let reading = client::read_stats(&port, LONG).unwrap();
    assert_eq!(reading.stats, stats());
    assert_eq!(reading.answered, 1);
    assert_eq!(reading.reply_failures, 0);
    let replies = port.replies();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].verdict.request_id, 42);
    assert_eq!(replies[0].verdict.verdict, Verdict::Allow);

    client::set_mode(&port, Mode::Enforce).unwrap();
    client::protect_pid(&port, 4).unwrap();
    client::unprotect_pid(&port, 4).unwrap();
    // Invalid controls are refused before they reach the port.
    assert!(matches!(
        client::protect_pid(&port, 0),
        Err(ControlError::Invalid(_))
    ));
    assert_eq!(port.bad_controls(), 0);
    // The driver's answers through the call status are passed on.
    port.set_control_handler(Box::new(|c| match c {
        Control::ProtectPid(_) => Err(PortError::ResourcesExhausted),
        _ => Ok(()),
    }));
    assert_eq!(
        client::protect_pid(&port, 5),
        Err(ControlError::Port(PortError::ResourcesExhausted))
    );
    // No statistics configured: read_stats gives up after its wait.
    let silent = MockPort::new();
    assert_eq!(
        client::read_stats(&silent, Duration::from_millis(50)),
        Err(ControlError::NoStats)
    );
    silent.disconnect();
    assert_eq!(
        client::set_mode(&silent, Mode::Audit),
        Err(ControlError::Port(PortError::Disconnected))
    );
    let mut buf = vec![0u8; 64];
    assert_eq!(
        silent.get_message(&mut buf, Duration::ZERO),
        Err(PortError::Disconnected)
    );
}

/// The driver sends the statistics from inside the `QueryStats` call and waits about a second
/// for a `get_message` to pick them up (Windows CI run 63: `av-cli driver status` sent the
/// control message before it read the port and failed with `0x80070079`).
#[test]
fn a_stats_request_nobody_reads_for_fails_like_the_driver() {
    let port = MockPort::new();
    port.set_stats(stats());
    port.set_stats_pickup_timeout(Duration::from_millis(100));
    assert_eq!(STATS_NOT_PICKED_UP, PortError::Os(-2_147_024_775)); // 0x80070079
    assert_eq!(
        client::request_stats(&port),
        Err(ControlError::Port(STATS_NOT_PICKED_UP))
    );
    // The message the driver gave up on is gone: a later reader does not get stale statistics.
    assert_eq!(port.pending_messages(), 0);
    // The same port answers a caller that reads while it asks.
    assert_eq!(client::read_stats(&port, LONG).unwrap().stats, stats());
    assert_eq!(port.controls(), vec![Control::QueryStats; 2]);
}

/// A refused request ends `read_stats` with the driver's answer, long before the wait is over;
/// so does a port that disconnects while it waits.
#[test]
fn read_stats_reports_a_refused_request_and_a_lost_port_at_once() {
    let port = MockPort::new();
    port.set_stats(stats());
    port.set_control_handler(Box::new(|_| Err(PortError::AccessDenied)));
    let started = Instant::now();
    assert_eq!(
        client::read_stats(&port, LONG),
        Err(ControlError::Port(PortError::AccessDenied))
    );
    assert!(started.elapsed() < LONG / 2, "{:?}", started.elapsed());
    assert_eq!(port.pending_messages(), 0);

    let lost = Arc::new(MockPort::new());
    let unload = {
        let lost = lost.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            lost.disconnect();
        })
    };
    let started = Instant::now();
    assert_eq!(
        client::read_stats(lost.as_ref(), LONG),
        Err(ControlError::Port(PortError::Disconnected))
    );
    assert!(started.elapsed() < LONG / 2, "{:?}", started.elapsed());
    unload.join().unwrap();
}
