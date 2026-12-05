// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The desktop app's web sources cannot turn a string into markup or code (D-305, T-409):
//! no HTML sinks, no eval-like calls, no inline scripts, handlers or style attributes, no
//! remote addresses; the CSP forbids inline script and remote content; the capability file
//! grants only core permissions; the AV mark exists only in Rust (D-306).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};

fn app_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("av-desktop")
}

fn web_files() -> Vec<(PathBuf, String)> {
    let dir = app_dir().join("web");
    let mut out: Vec<(PathBuf, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (p, text)
        })
        .collect();
    out.sort();
    assert!(out.len() >= 3, "index.html, app.css, app.js");
    out
}

#[test]
fn no_markup_or_code_sinks() {
    let forbidden = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "setTimeout(\"",
        "setTimeout('",
        "setAttribute(\"style\"",
        "setAttribute('style'",
        "srcdoc",
        "javascript:",
        "DOMParser",
        "createContextualFragment",
    ];
    for (path, text) in web_files() {
        for f in forbidden {
            assert!(!text.contains(f), "{} uses {f}", path.display());
        }
    }
}

#[test]
fn no_inline_scripts_handlers_styles_or_remote_content() {
    for (path, text) in web_files() {
        let lower = text.to_ascii_lowercase();
        if path.extension().is_some_and(|e| e == "html") {
            // Only the external module script.
            assert_eq!(lower.matches("<script").count(), 1, "{}", path.display());
            assert!(lower.contains("<script type=\"module\" src=\"app.js\"></script>"));
            assert!(!lower.contains("<style"), "{}", path.display());
            assert!(!lower.contains(" style=\""), "{}", path.display());
            for handler in [" onclick", " onload", " onerror", " onmouseover"] {
                assert!(!lower.contains(handler), "{} {handler}", path.display());
            }
        }
        for line in text.lines() {
            // The one address the app knows is the source link, and it lives in Rust.
            assert!(
                !line.contains("http://") && !line.contains("https://")
                    || line.contains("http://www.w3.org/2000/svg"),
                "{}: remote address in {line:?}",
                path.display()
            );
        }
        assert!(
            !text.contains("M35.84"),
            "{}: the mark lives in Rust only",
            path.display()
        );
    }
}

#[test]
fn the_csp_and_capabilities_are_strict() {
    let conf: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(app_dir().join("tauri.conf.json")).unwrap())
            .unwrap();
    let csp = conf["app"]["security"]["csp"].as_str().unwrap();
    for needed in [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
    ] {
        assert!(csp.contains(needed), "{needed} missing from {csp}");
    }
    for bad in ["unsafe-inline", "unsafe-eval", "http:", "https:", "*"] {
        assert!(
            !csp.replace("http://ipc.localhost", "").contains(bad),
            "{bad} in {csp}"
        );
    }
    assert_eq!(conf["app"]["withGlobalTauri"], true);
    assert_eq!(conf["bundle"]["active"], false);
    let caps: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(app_dir().join("capabilities").join("default.json")).unwrap(),
    )
    .unwrap();
    for p in caps["permissions"].as_array().unwrap() {
        let p = p.as_str().unwrap();
        assert!(p.starts_with("core:"), "only core permissions: {p}");
    }
    assert!(caps.get("remote").is_none(), "no remote URLs");
}
