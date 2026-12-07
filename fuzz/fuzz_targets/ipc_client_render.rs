// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: what the service clients do with a response (Phase 9 WP J, D-178, D-179).
//!
//! The bytes are a response payload from whatever serves the pipe: `av-cli service` decodes it
//! and renders it for every command, the session agent turns alarm records into relay lines.
//! Never a panic; human output never contains a control character (everything the service says
//! is escaped, D-34); every JSON line parses; an error or mismatched response never exits 0.
//! The tray's model (Phase 12, D-301) turns the same records and statuses into notifications,
//! tooltips, menu lines and the recent-alerts text: no control character except the model's own
//! line breaks, and every text within its shell buffer.
#![no_main]

use av_agent::ui::{self, Model, Notification};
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

fn check_text(s: &str, max: usize) {
    assert!(s.encode_utf16().count() <= max, "{s:?}");
    assert!(s.chars().all(|c| c == '\n' || !c.is_control()), "{s:?}");
}

fn check_note(n: Option<Notification>) {
    if let Some(n) = n {
        check_text(&n.title, ui::TITLE_MAX);
        check_text(&n.body, ui::BODY_MAX);
    }
}

fn check_model(m: &Model, now: std::time::Instant) {
    let tip = m.tooltip();
    check_text(&tip, ui::TIP_MAX);
    assert!(!tip.contains('\n'));
    for item in ui::menu(m, now, true) {
        if let ui::MenuItem::Label(t) | ui::MenuItem::Command(_, t) = item {
            assert!(!t.chars().any(char::is_control), "{t:?}");
        }
    }
    for line in m.recent() {
        check_text(line, ui::LINE_MAX);
        assert!(!line.contains('\n'));
    }
    let text = ui::recent_text(m);
    assert!(text.chars().all(|c| c == '\n' || !c.is_control()));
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
    let now = std::time::Instant::now();
    let mut model = Model::new();
    match response {
        Response::Alarms { records, .. } => {
            for rec in records {
                let e = Event::Record(rec);
                assert!(!event_line(&e).chars().any(char::is_control));
                serde_json::from_str::<serde_json::Value>(&event_json(&e)).unwrap();
                check_note(model.on_event(&e, now));
            }
        }
        Response::Status(s) => check_note(model.on_status(Ok(s), now)),
        Response::Error { message, .. } => {
            check_note(model.on_event(&Event::Refused(message.clone()), now));
            check_note(model.on_event(&Event::UntrustedServer(message), now));
        }
        _ => {}
    }
    check_note(model.tick(now + ui::RATE_WINDOW));
    check_model(&model, now);
});
