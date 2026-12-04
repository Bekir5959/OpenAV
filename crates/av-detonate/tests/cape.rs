// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The CAPE client against a loopback mock CAPE server (no real sandbox, no real sample: the
//! EICAR test file from `av_testkit`): consent, hash-first lookup, upload, polling, report, and
//! that every outcome — including every failure — is in the analysis log.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use av_detonate::client::{
    CapeClient, CapeConfig, Clock, ConsentMode, DetonateError, Sample, sha256_hex,
};
use av_detonate::report::ReportError;
use av_remote::consent::{self, ConsentError, Scope};
use av_remote::endpoint::Endpoint;
use av_remote::http::system_transport;
use av_remote::log::{AnalysisLog, Outcome, RecordKind, verify};
use av_remote::secret::Secret;
use av_testkit::mock_http::{MockResponse, MockServer, RecordedRequest};

/// A clock that only advances when the client sleeps.
#[derive(Default)]
struct FakeClock(Cell<Duration>);

impl Clock for FakeClock {
    fn elapsed(&self) -> Duration {
        self.0.get()
    }
    fn sleep(&self, d: Duration) {
        self.0.set(self.0.get() + d);
    }
}

const REPORT: &str = r#"{"malscore": 9.1, "detections": [{"family": "TestFamily"}],
  "signatures": [{"name": "persistence_autorun", "description": "Run key", "severity": 4, "confidence": 90}],
  "ttps": [{"signature": "persistence_autorun", "ttps": ["T1547.001"]}],
  "network": {"domains": [{"domain": "c2.example.net"}]},
  "dropped": [{"sha256": "abababababababababababababababababababababababababababababababab", "size": 3}]}"#;

#[derive(Clone)]
struct Cape {
    /// Answer of the hash search.
    search: String,
    /// Status answers in order (the last one repeats).
    statuses: Vec<&'static str>,
    /// Report answer.
    report: MockResponse,
    /// Status code of the search answer.
    search_status: u16,
}

impl Default for Cape {
    fn default() -> Self {
        Self {
            search: r#"{"data": [], "error": false}"#.into(),
            statuses: vec!["pending", "running", "reported"],
            report: MockResponse::json(200, REPORT),
            search_status: 200,
        }
    }
}

fn start(cape: Cape) -> MockServer {
    let polls = Arc::new(AtomicUsize::new(0));
    let cape = Arc::new(Mutex::new(cape));
    MockServer::start(move |r: &RecordedRequest| {
        let c = cape.lock().unwrap().clone();
        if r.path.starts_with("/apiv2/tasks/search/sha256/") {
            MockResponse::json(c.search_status, c.search)
        } else if r.path == "/apiv2/tasks/create/file/" && r.method == "POST" {
            MockResponse::json(
                200,
                r#"{"data": {"task_ids": [77], "message": "ok"}, "errors": []}"#,
            )
        } else if r.path.starts_with("/apiv2/tasks/status/") {
            let n = polls.fetch_add(1, Ordering::SeqCst);
            let s = c.statuses[n.min(c.statuses.len() - 1)];
            MockResponse::json(200, format!(r#"{{"error": false, "data": "{s}"}}"#))
        } else if r.path.starts_with("/apiv2/tasks/get/report/") {
            c.report
        } else {
            MockResponse::body(404, "not found")
        }
    })
}

struct Setup {
    server: MockServer,
    config: CapeConfig,
    _dir: tempfile::TempDir,
    log: AnalysisLog,
    log_path: std::path::PathBuf,
}

fn setup(cape: Cape) -> Setup {
    let server = start(cape);
    let endpoint = Endpoint::parse(&format!("{}/apiv2", server.url()), false).unwrap();
    let mut config = CapeConfig::new(endpoint, Some(Secret::new("tok-123").unwrap()));
    config.poll_initial = Duration::from_secs(5);
    config.poll_max = Duration::from_secs(20);
    config.deadline = Duration::from_secs(120);
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("analysis.jsonl");
    let log = AnalysisLog::open(&log_path).unwrap();
    Setup {
        server,
        config,
        _dir: dir,
        log,
        log_path,
    }
}

fn grant(s: &mut Setup, scope: Scope) {
    let ep = s.config.endpoint.to_string();
    s.log.append(consent::grant_record(scope, &ep)).unwrap();
}

fn kinds(s: &Setup) -> Vec<(RecordKind, Outcome)> {
    let bytes = std::fs::read(&s.log_path).unwrap();
    verify(&bytes)
        .unwrap()
        .iter()
        .map(|r| (r.kind, r.outcome))
        .collect()
}

const UPLOAD: ConsentMode = ConsentMode {
    once: false,
    once_upload: false,
    allow_upload: true,
};

#[test]
fn without_consent_nothing_is_sent_and_the_refusal_is_logged() {
    let mut s = setup(Cape::default());
    let clock = FakeClock::default();
    let t = system_transport();
    let eicar = av_testkit::eicar();
    let err = CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data: &eicar,
                extension: Some("com"),
            },
            UPLOAD,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DetonateError::Consent(ConsentError::Missing {
            scope: Scope::CapeLookup,
            ..
        })
    ));
    assert!(
        s.server.requests().is_empty(),
        "nothing may leave the machine without consent"
    );
    assert_eq!(kinds(&s), [(RecordKind::ConsentMissing, Outcome::Refused)]);

    // Consent for a different endpoint does not count; a revoked consent does not count.
    s.log
        .append(consent::grant_record(
            Scope::CapeUpload,
            "https://other.example/apiv2",
        ))
        .unwrap();
    grant(&mut s, Scope::CapeUpload);
    let ep = s.config.endpoint.to_string();
    s.log
        .append(consent::revoke_record(Scope::CapeUpload, &ep))
        .unwrap();
    let err = CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data: &eicar,
                extension: None,
            },
            UPLOAD,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        DetonateError::Consent(ConsentError::Missing { .. })
    ));
    assert!(s.server.requests().is_empty());
}

#[test]
fn lookup_miss_uploads_polls_and_logs_the_report() {
    let mut s = setup(Cape::default());
    grant(&mut s, Scope::CapeUpload);
    let clock = FakeClock::default();
    let t = system_transport();
    let eicar = av_testkit::eicar();
    let d = CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data: &eicar,
                extension: Some("COM"),
            },
            UPLOAD,
        )
        .unwrap();
    assert_eq!(d.task_id, 77);
    assert!(!d.reused);
    assert_eq!(d.sha256, sha256_hex(&eicar));
    assert_eq!(d.facts.malscore, Some(9.1));
    assert_eq!(d.facts.families, ["TestFamily"]);
    assert!(
        d.signals
            .iter()
            .any(|s| s.id == "DETONATE-SIG-PERSISTENCE_AUTORUN")
    );

    let reqs = s.server.requests();
    let paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(
        paths[0],
        format!("/apiv2/tasks/search/sha256/{}/", d.sha256)
    );
    assert_eq!(paths[1], "/apiv2/tasks/create/file/");
    assert_eq!(&paths[2..5], ["/apiv2/tasks/status/77/"; 3]);
    assert_eq!(paths[5], "/apiv2/tasks/get/report/77/json/");
    assert!(
        reqs.iter()
            .all(|r| r.header("authorization") == Some("Token tok-123"))
    );
    let upload = &reqs[1];
    let body = String::from_utf8_lossy(&upload.body);
    assert!(
        body.contains("filename=\"sample.com\""),
        "neutral name only"
    );
    assert!(
        upload
            .body
            .windows(eicar.len())
            .any(|w| w == eicar.as_slice())
    );
    assert!(
        upload
            .header("content-type")
            .unwrap()
            .starts_with("multipart/form-data; boundary=openav-")
    );
    // Backoff: 5 s, then 10 s between the three polls.
    assert_eq!(clock.elapsed(), Duration::from_secs(15));

    assert_eq!(
        kinds(&s),
        [
            (RecordKind::ConsentGranted, Outcome::Ok),
            (RecordKind::DetonationLookup, Outcome::Ok),
            (RecordKind::DetonationSubmission, Outcome::Ok),
            (RecordKind::DetonationReport, Outcome::Ok),
        ]
    );
    let records = verify(&std::fs::read(&s.log_path).unwrap()).unwrap();
    let report = &records[3];
    assert_eq!(report.task_id, Some(77));
    assert_eq!(report.sha256.as_deref(), Some(d.sha256.as_str()));
    let data = report.data.as_ref().unwrap();
    assert_eq!(data["malscore"], 9.1);
    assert_eq!(data["report_sha256"], d.report_sha256.as_str());
    assert_eq!(data["signatures"][0], "persistence_autorun");
    let log_text = std::fs::read_to_string(&s.log_path).unwrap();
    assert!(!log_text.contains("tok-123"), "the token is never logged");
}

#[test]
fn an_existing_report_is_reused_without_upload() {
    let mut s = setup(Cape {
        search: r#"{"error": [], "data": [{"id": 12, "status": "reported"}, {"id": 13, "status": "failed_analysis"}]}"#.into(),
        statuses: vec!["reported"],
        ..Cape::default()
    });
    grant(&mut s, Scope::CapeLookup);
    let clock = FakeClock::default();
    let t = system_transport();
    let data = b"harmless test bytes";
    let d = CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data,
                extension: None,
            },
            ConsentMode {
                once: false,
                once_upload: false,
                allow_upload: false,
            },
        )
        .unwrap();
    assert_eq!((d.task_id, d.reused), (12, true));
    assert!(
        s.server.requests().iter().all(|r| r.method == "GET"),
        "nothing uploaded"
    );
    assert_eq!(
        kinds(&s),
        [
            (RecordKind::ConsentGranted, Outcome::Ok),
            (RecordKind::DetonationLookup, Outcome::Ok),
            (RecordKind::DetonationReport, Outcome::Ok),
        ]
    );
}

#[test]
fn lookup_only_miss_and_missing_upload_consent_are_logged() {
    let mut s = setup(Cape::default());
    grant(&mut s, Scope::CapeLookup);
    let clock = FakeClock::default();
    let t = system_transport();
    let data = b"x";
    let c = CapeClient::new(&s.config, &*t, &clock);
    let e = c
        .detonate(
            &mut s.log,
            Sample {
                data,
                extension: None,
            },
            ConsentMode {
                once: false,
                once_upload: false,
                allow_upload: false,
            },
        )
        .unwrap_err();
    assert_eq!(e, DetonateError::NotFound);
    let e = c
        .detonate(
            &mut s.log,
            Sample {
                data,
                extension: None,
            },
            UPLOAD,
        )
        .unwrap_err();
    assert!(matches!(
        e,
        DetonateError::Consent(ConsentError::Missing {
            scope: Scope::CapeUpload,
            ..
        })
    ));
    assert!(s.server.requests().iter().all(|r| r.method == "GET"));
    assert_eq!(
        kinds(&s),
        [
            (RecordKind::ConsentGranted, Outcome::Ok),
            (RecordKind::DetonationLookup, Outcome::Ok),
            (RecordKind::DetonationFailure, Outcome::Failed),
            (RecordKind::DetonationLookup, Outcome::Ok),
            (RecordKind::ConsentMissing, Outcome::Refused),
        ]
    );
}

#[test]
fn consent_once_is_recorded_for_both_scopes() {
    let mut s = setup(Cape::default());
    let clock = FakeClock::default();
    let t = system_transport();
    CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data: b"y",
                extension: None,
            },
            ConsentMode {
                once: true,
                once_upload: true,
                allow_upload: true,
            },
        )
        .unwrap();
    let k = kinds(&s);
    assert_eq!(k[0], (RecordKind::ConsentOnce, Outcome::Ok));
    assert_eq!(k[2], (RecordKind::ConsentOnce, Outcome::Ok));
    assert!(!consent::is_granted(
        s.log.records(),
        Scope::CapeUpload,
        &s.config.endpoint.to_string()
    ));
}

fn failing(cape: Cape) -> (DetonateError, Vec<(RecordKind, Outcome)>, String) {
    let mut s = setup(cape);
    grant(&mut s, Scope::CapeUpload);
    let clock = FakeClock::default();
    let t = system_transport();
    let e = CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data: b"z",
                extension: None,
            },
            UPLOAD,
        )
        .unwrap_err();
    let detail = s
        .log
        .records()
        .last()
        .unwrap()
        .detail
        .clone()
        .unwrap_or_default();
    (e, kinds(&s), detail)
}

#[test]
fn every_failure_is_logged() {
    // The sandbox never finishes: deadline.
    let (e, k, _) = failing(Cape {
        statuses: vec!["running"],
        ..Cape::default()
    });
    assert_eq!(e, DetonateError::Timeout);
    assert_eq!(
        *k.last().unwrap(),
        (RecordKind::DetonationFailure, Outcome::Timeout)
    );

    // The analysis failed in the sandbox.
    let (e, k, d) = failing(Cape {
        statuses: vec!["running", "failed_analysis"],
        ..Cape::default()
    });
    assert_eq!(e, DetonateError::TaskFailed("failed_analysis".into()));
    assert_eq!(
        *k.last().unwrap(),
        (RecordKind::DetonationFailure, Outcome::Failed)
    );
    assert!(d.contains("failed_analysis"));

    // Server error on the lookup.
    let (e, k, _) = failing(Cape {
        search_status: 500,
        ..Cape::default()
    });
    assert!(matches!(e, DetonateError::Status(_, 500)));
    assert_eq!(k.len(), 2);
    assert_eq!(k[1], (RecordKind::DetonationFailure, Outcome::Failed));

    // Malformed, error-object and oversized reports.
    let (e, k, _) = failing(Cape {
        report: MockResponse::json(200, "{\"malscore\": "),
        ..Cape::default()
    });
    assert!(matches!(
        e,
        DetonateError::Report(ReportError::Malformed(_))
    ));
    assert_eq!(
        *k.last().unwrap(),
        (RecordKind::DetonationFailure, Outcome::Failed)
    );
    let (e, _, _) = failing(Cape {
        report: MockResponse::json(
            200,
            r#"{"error": true, "error_value": "Task has a TLP of RED"}"#,
        ),
        ..Cape::default()
    });
    assert!(matches!(
        e,
        DetonateError::Report(ReportError::ServerError(_))
    ));
    let mut s = setup(Cape {
        report: MockResponse::json(200, " ".repeat(2048)),
        ..Cape::default()
    });
    s.config.max_report_bytes = 1024;
    grant(&mut s, Scope::CapeUpload);
    let clock = FakeClock::default();
    let t = system_transport();
    let e = CapeClient::new(&s.config, &*t, &clock)
        .detonate(
            &mut s.log,
            Sample {
                data: b"z",
                extension: None,
            },
            UPLOAD,
        )
        .unwrap_err();
    assert_eq!(e, DetonateError::Report(ReportError::TooLarge));
    assert_eq!(
        *kinds(&s).last().unwrap(),
        (RecordKind::DetonationFailure, Outcome::Failed)
    );
}

#[test]
fn unreachable_sandbox_is_logged() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let endpoint = Endpoint::parse(&format!("http://127.0.0.1:{port}/apiv2"), false).unwrap();
    let config = CapeConfig::new(endpoint.clone(), None);
    let dir = tempfile::tempdir().unwrap();
    let mut log = AnalysisLog::open(&dir.path().join("a.jsonl")).unwrap();
    log.append(consent::grant_record(
        Scope::CapeLookup,
        &endpoint.to_string(),
    ))
    .unwrap();
    let clock = FakeClock::default();
    let t = system_transport();
    let e = CapeClient::new(&config, &*t, &clock)
        .detonate(
            &mut log,
            Sample {
                data: b"q",
                extension: None,
            },
            ConsentMode::default(),
        )
        .unwrap_err();
    assert!(matches!(e, DetonateError::Http(..)), "{e:?}");
    assert_eq!(
        log.records().last().unwrap().kind,
        RecordKind::DetonationFailure
    );
}
