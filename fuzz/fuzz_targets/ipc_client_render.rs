// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: what the service clients do with a response (Phase 9 WP J, D-178, D-179).
//!
//! The bytes are a response payload from whatever serves the pipe: `av-cli service` decodes it
//! and renders it for every command, the session agent turns alarm records into relay lines.
//! Never a panic; human output never contains a control character (everything the service says
//! is escaped, D-34); every JSON line parses; an error or mismatched response never exits 0.
#![no_main]

use av_agent::{Event, event_json, event_line};
use av_cli::service::{Action, EXIT_ERROR, render};
use av_ipc::Response;
use av_ipc::message::decode_response;
use libfuzzer_sys::fuzz_target;

fn check_lines(lines: &[String], json: bool) {
    for l in lines {
        if json {
            serde_json::from_str::<serde_json::Value>(l).unwrap();
        } else {
            assert!(!l.chars().any(char::is_control), "{l:?}");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(response) = decode_response(data) else {
        return;
    };
    let actions = [
        Action::Status,
        Action::Alarms { since: 0, max: 256 },
        Action::Check,
        Action::AuthoriseStop { reason: "r".into() },
        Action::UpdateApply { dir: "/u".into() },
    ];
    for action in &actions {
        for json in [false, true] {
            let r = render(action, &response, json);
            check_lines(&r.out, json);
            check_lines(&r.err, false);
            if matches!(response, Response::Error { .. } | Response::Pong { .. }) {
                assert_eq!(r.exit, EXIT_ERROR);
            }
        }
    }
    if let Response::Alarms { records, .. } = response {
        for rec in records {
            let e = Event::Record(rec);
            assert!(!event_line(&e).chars().any(char::is_control));
            serde_json::from_str::<serde_json::Value>(&event_json(&e)).unwrap();
        }
    }
});
