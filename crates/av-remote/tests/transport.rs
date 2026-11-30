// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The platform transport (`system_transport`: WinHTTP on Windows, the plain client elsewhere)
//! against a loopback mock server: request shape, limits, timeouts and no redirects.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::time::Duration;

use av_remote::endpoint::Endpoint;
use av_remote::http::HttpTransport;
use av_remote::http::{Header, HttpError, HttpLimits, Request, system_transport};
use av_remote::plain::PlainHttp;
use av_testkit::mock_http::{MockResponse, MockServer};

fn endpoint(server: &MockServer) -> Endpoint {
    Endpoint::parse(&format!("{}/apiv2", server.url()), false).unwrap()
}

fn transports() -> Vec<Box<dyn HttpTransport>> {
    vec![system_transport(), Box::new(PlainHttp)]
}

#[test]
fn get_and_post_reach_the_server_with_headers_and_body() {
    let server =
        MockServer::start(|r| MockResponse::json(200, format!("{{\"path\":\"{}\"}}", r.path)));
    let ep = endpoint(&server);
    for t in transports() {
        let resp = t
            .send(
                &ep,
                &Request::get(
                    ep.request_path("/tasks/status/7/"),
                    vec![Header::secret("Authorization", "Token abc")],
                ),
                &HttpLimits::default(),
            )
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{\"path\":\"/apiv2/tasks/status/7/\"}");
        let post = t
            .send(
                &ep,
                &Request::post(
                    ep.request_path("/x/"),
                    vec![Header::new("Content-Type", "text/plain")],
                    b"hello".to_vec(),
                ),
                &HttpLimits::default(),
            )
            .unwrap();
        assert_eq!(post.status, 200);
    }
    let reqs = server.requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].header("authorization"), Some("Token abc"));
    assert!(reqs[0].header("user-agent").unwrap().starts_with("OpenAV/"));
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].body, b"hello");
    assert_eq!(reqs[1].header("content-type"), Some("text/plain"));
}

#[test]
fn redirects_are_returned_not_followed() {
    let server = MockServer::start(|r| {
        if r.path.ends_with("/start/") {
            let mut resp = MockResponse::body(302, "moved");
            resp.headers
                .push(("Location".into(), "/apiv2/elsewhere/".into()));
            resp
        } else {
            MockResponse::body(200, "followed")
        }
    });
    let ep = endpoint(&server);
    for t in transports() {
        let resp = t
            .send(
                &ep,
                &Request::get(ep.request_path("/start/"), vec![]),
                &HttpLimits::default(),
            )
            .unwrap();
        assert_eq!(resp.status, 302);
    }
    assert!(
        server
            .requests()
            .iter()
            .all(|r| r.path.ends_with("/start/"))
    );
}

#[test]
fn body_limit_and_timeout_are_enforced() {
    let server = MockServer::start(|r| {
        if r.path.ends_with("/slow/") {
            MockResponse::body(200, "late").delayed(Duration::from_secs(3))
        } else {
            MockResponse::body(200, vec![b'a'; 4096])
        }
    });
    let ep = endpoint(&server);
    let small = HttpLimits {
        max_body_bytes: 1024,
        ..HttpLimits::default()
    };
    let quick = HttpLimits {
        timeout: Duration::from_millis(500),
        ..HttpLimits::default()
    };
    for t in transports() {
        let big = t.send(&ep, &Request::get(ep.request_path("/big/"), vec![]), &small);
        assert_eq!(big, Err(HttpError::BodyTooLarge));
        let slow = t.send(
            &ep,
            &Request::get(ep.request_path("/slow/"), vec![]),
            &quick,
        );
        assert_eq!(slow, Err(HttpError::Timeout));
    }
}

#[test]
fn connection_refused_is_an_error() {
    // Bind and drop a listener to get a port that is very likely closed.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let ep = Endpoint::parse(&format!("http://127.0.0.1:{port}"), false).unwrap();
    let limits = HttpLimits {
        connect_timeout: Duration::from_secs(2),
        timeout: Duration::from_secs(5),
        ..HttpLimits::default()
    };
    for t in transports() {
        let r = t.send(&ep, &Request::get("/".into(), vec![]), &limits);
        assert!(
            matches!(
                r,
                Err(HttpError::Connect(_) | HttpError::Backend(_) | HttpError::Timeout)
            ),
            "{r:?}"
        );
    }
}

#[test]
fn malformed_responses_fail_closed_on_the_plain_client() {
    let server = MockServer::start(|_| {
        MockResponse::raw(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
    });
    let ep = endpoint(&server);
    let r = PlainHttp.send(
        &ep,
        &Request::get(ep.request_path("/"), vec![]),
        &HttpLimits::default(),
    );
    assert!(matches!(r, Err(HttpError::Malformed(_))), "{r:?}");
}
