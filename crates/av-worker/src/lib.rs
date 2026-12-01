// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Low-privilege parsing worker (Phase 9 WP D, D-169).
//!
//! The service never parses file content itself: it reads a file through a no-follow handle
//! and sends the **bytes** (never a path) to an `av-worker` process started by `av-sandbox`
//! (AppContainer without capabilities, job object, explicit handle list, mitigations on
//! Windows). The worker builds the full `av-scan` engine from the active definition set
//! ([`engine::build_engine`]) before it reads any untrusted input, reports its definitions
//! fingerprint, and answers each request with a bounded [`report::WorkerReport`]
//! ([`proto`]: binary frames over stdin/stdout). The engine's own helper programs (RAR and
//! emulator workers) are started by the engine as before and inherit the sandbox.
//!
//! Limits of the byte interface (D-169): no OS signature/catalog check in the worker (it has
//! no file handle; embedded Authenticode is still parsed and digest-checked), so real-time
//! reputation is weaker than `av-cli scan`'s; files larger than the engine's `max_file_size`
//! are scanned as a prefix (`Partial`) without the padding check of `Engine::scan_file`.

// Crate parses untrusted input (frames from the service; on the service side, frames from a
// possibly compromised worker): use `get` instead of slice indexing.
#![deny(clippy::indexing_slicing)]

pub mod client;
pub mod engine;
pub mod proto;
pub mod report;

use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};

use av_scan::engine::{Engine, Origin};

use crate::proto::{MAX_BODY, Request, Response};
use crate::report::{MatchReport, WorkerReport};

/// Program name of the worker (`av-worker[.exe]`).
pub const WORKER_NAME: &str = "av-worker";

fn send(output: &mut dyn Write, r: &Response) -> Result<(), String> {
    let body = proto::encode_response(r).map_err(|e| e.to_string())?;
    proto::write_frame(output, &body).map_err(|e| e.to_string())
}

/// Serves one session: `Ready`, then one answer per request until `Shutdown` or end of input.
///
/// # Errors
/// I/O errors on the pipes or a malformed request (after a `Failed` answer).
pub fn serve(engine: &Engine, input: &mut dyn Read, output: &mut dyn Write) -> Result<(), String> {
    send(output, &Response::Ready(engine.definitions_fingerprint()))?;
    loop {
        let body = match proto::read_frame(input, MAX_BODY) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        match proto::decode_request(&body) {
            Ok(Request::Scan { id, name, data }) => {
                let scanned = catch_unwind(AssertUnwindSafe(|| {
                    let mut scanner = engine.scanner();
                    let origin = Origin {
                        path: None,
                        file: None,
                        parent_dir: None,
                    };
                    WorkerReport::from_report(&engine.scan_bytes(
                        &mut scanner,
                        &name,
                        &data,
                        origin,
                    ))
                }));
                let response = match scanned {
                    Ok(report) => Response::Result { id, report },
                    Err(_) => Response::Failed {
                        id,
                        message: "the engine panicked".into(),
                    },
                };
                send(output, &response)?;
            }
            Ok(Request::Match {
                id,
                label: _,
                timeout_ms,
                data,
            }) => {
                // The rules get three quarters of the deadline, so a slow scan is answered as
                // incomplete before the service kills the worker at the deadline itself.
                let budget =
                    std::time::Duration::from_millis(u64::from(timeout_ms).saturating_mul(3) / 4);
                let matched = catch_unwind(AssertUnwindSafe(|| {
                    let (signals, status) = engine.rules().scanner().scan(&data, budget);
                    MatchReport::from_scan(&signals, &status)
                }));
                let response = match matched {
                    Ok(report) => Response::Matched { id, report },
                    Err(_) => Response::Failed {
                        id,
                        message: "the rules panicked".into(),
                    },
                };
                send(output, &response)?;
            }
            Ok(Request::Shutdown) => return Ok(()),
            Err(e) => {
                send(
                    output,
                    &Response::Failed {
                        id: 0,
                        message: e.to_string(),
                    },
                )?;
                return Err(e.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_core::Verdict;

    #[test]
    fn serve_scans_bytes_and_ends_on_shutdown() {
        let engine = engine::build_engine(None, false).unwrap();
        let mut input = Vec::new();
        for (id, data) in [(1u64, av_testkit::eicar()), (2, b"hello".to_vec())] {
            let body = proto::encode_request(&Request::Scan {
                id,
                name: "x".into(),
                data,
            })
            .unwrap();
            proto::write_frame(&mut input, &body).unwrap();
        }
        proto::write_frame(
            &mut input,
            &proto::encode_request(&Request::Shutdown).unwrap(),
        )
        .unwrap();
        let mut output = Vec::new();
        serve(&engine, &mut &input[..], &mut output).unwrap();
        let mut r = &output[..];
        let mut next = || {
            proto::decode_response(&proto::read_frame(&mut r, MAX_BODY).unwrap().unwrap()).unwrap()
        };
        assert_eq!(next(), Response::Ready(engine.definitions_fingerprint()));
        match next() {
            Response::Result { id: 1, report } => {
                assert_eq!(report.verdict, Verdict::Malicious);
                assert!(report.decisive);
                assert!(report.complete);
            }
            other => panic!("{other:?}"),
        }
        match next() {
            Response::Result { id: 2, report } => assert_eq!(report.verdict, Verdict::Clean),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn match_runs_the_rules_alone() {
        let engine = engine::build_engine(None, false).unwrap();
        let mut input = Vec::new();
        for (id, data) in [(1u64, av_testkit::eicar()), (2, b"hello".to_vec())] {
            let body = proto::encode_match(id, "pid 1 region 0x1000", 2000, &data).unwrap();
            proto::write_frame(&mut input, &body).unwrap();
        }
        let mut output = Vec::new();
        serve(&engine, &mut &input[..], &mut output).unwrap();
        let mut r = &output[..];
        let mut next = || {
            proto::decode_response(&proto::read_frame(&mut r, MAX_BODY).unwrap().unwrap()).unwrap()
        };
        let _ready = next();
        match next() {
            Response::Matched { id: 1, report } => {
                assert!(report.complete);
                let (signals, _) = report.to_signals();
                assert!(
                    signals
                        .iter()
                        .any(|s| s.direction == av_core::Direction::Malicious),
                    "{signals:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        match next() {
            Response::Matched { id: 2, report } => {
                assert!(report.complete);
                assert!(report.signals.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn malformed_request_is_answered_and_ends_the_session() {
        let engine = engine::build_engine(None, false).unwrap();
        let mut input = Vec::new();
        proto::write_frame(&mut input, &[9, 9]).unwrap();
        let mut output = Vec::new();
        assert!(serve(&engine, &mut &input[..], &mut output).is_err());
        let mut r = &output[..];
        let _ready = proto::read_frame(&mut r, MAX_BODY).unwrap().unwrap();
        let failed =
            proto::decode_response(&proto::read_frame(&mut r, MAX_BODY).unwrap().unwrap()).unwrap();
        assert!(matches!(failed, Response::Failed { id: 0, .. }));
    }
}
