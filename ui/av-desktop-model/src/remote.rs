// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Remote analysis set up from the app (Phase 12 WP F2, D-322): the user's own CAPE server and
//! LLM endpoint written into the command line's configuration file, and the consent state the
//! command line reports. Nothing here sends anything; `av-cli consent`, `detonate` and
//! `analyze` keep every privacy rule (D-180..D-188).

use serde::{Deserialize, Serialize};

use crate::view::Word;

/// The form the user fills in (no secrets: keys are written to their own files).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteForm {
    /// The sandbox backend: empty (none) or `cape`. Further backends get their own value and
    /// section (D-322).
    #[serde(default)]
    pub sandbox: String,
    /// CAPE `apiv2` base URL.
    pub cape_endpoint: String,
    /// Allow plain `http://` to a CAPE server on the local or an internal network (private
    /// IPv4 addresses only); off by default.
    #[serde(default)]
    pub cape_allow_http: bool,
    /// `anthropic` or `openai-compatible`; empty: no analyst.
    pub llm_provider: String,
    /// LLM API base URL.
    pub llm_endpoint: String,
    /// Model id (required for `openai-compatible`).
    pub llm_model: String,
}

/// Where the configuration's files are (absolute, in the user's own profile).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFiles {
    /// The analysis log.
    pub log: String,
    /// The CAPE token file.
    pub cape_token: String,
    /// The LLM key file.
    pub llm_key: String,
}

/// A private IPv4 address (10/8, 172.16/12, 192.168/16, 169.254/16).
fn private_v4(host: &str) -> bool {
    let parts: Vec<u8> = host.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 || host.split('.').count() != 4 {
        return false;
    }
    match (parts.first(), parts.get(1)) {
        (Some(10), _) => true,
        (Some(172), Some(b)) => (16..=31).contains(b),
        (Some(192), Some(168)) | (Some(169), Some(254)) => true,
        _ => false,
    }
}

fn endpoint_ok(url: &str, lan_http: bool) -> bool {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        // Plain HTTP only to this computer (D-181), or with the explicit opt-in to a private
        // address on the local or an internal network (D-322).
        let host = r.split(['/', ':']).next().unwrap_or_default();
        let local = matches!(host, "127.0.0.1" | "localhost") || r.starts_with("[::1]");
        if !local && !(lan_http && private_v4(host)) {
            return false;
        }
        r
    } else {
        return false;
    };
    !rest.is_empty()
        && url.len() <= 512
        && url
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '\'' | '"' | '\\' | '<' | '>'))
}

fn path_ok(p: &str) -> bool {
    !p.is_empty() && !p.contains(['\'', '\n', '\r']) && p.len() <= 1024
}

/// The configuration file's text for `form`.
///
/// # Errors
/// An endpoint that is not `https://` (or `http://` to this computer), a missing model for an
/// OpenAI-compatible server, an unknown provider, or a path that cannot be written as a TOML
/// literal string.
pub fn config_text(form: &RemoteForm, files: &RemoteFiles) -> Result<String, String> {
    for p in [&files.log, &files.cape_token, &files.llm_key] {
        if !path_ok(p) {
            return Err("the configuration folder's path cannot be used".into());
        }
    }
    let mut t = format!("[log]\npath = '{}'\n", files.log);
    match form.sandbox.as_str() {
        "" => {}
        "cape" => {
            let cape = form.cape_endpoint.trim();
            if !endpoint_ok(cape, form.cape_allow_http) {
                return Err(if form.cape_allow_http {
                    "the sandbox address must start with https://, or http:// to this computer or a private network address".into()
                } else {
                    "the sandbox address must start with https:// (or http:// to this computer; allow unencrypted HTTP for a server on your network)".into()
                });
            }
            t.push_str(&format!(
                "\n[cape]\nendpoint = '{cape}'\ntoken_file = '{}'\n",
                files.cape_token
            ));
            if form.cape_allow_http && cape.starts_with("http://") {
                t.push_str("allow_insecure_http = true\n");
            }
        }
        _ => return Err("unknown sandbox".into()),
    }
    let provider = form.llm_provider.trim();
    if !provider.is_empty() {
        if !matches!(provider, "anthropic" | "openai-compatible") {
            return Err("unknown analyst provider".into());
        }
        let endpoint = form.llm_endpoint.trim();
        if !endpoint_ok(endpoint, false) {
            return Err(
                "the analyst address must start with https:// (or http:// to this computer)".into(),
            );
        }
        let model = form.llm_model.trim();
        if provider == "openai-compatible" && model.is_empty() {
            return Err("an OpenAI-compatible server needs a model name".into());
        }
        if !model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._:/".contains(c))
            || model.len() > 128
        {
            return Err("the model name may contain letters, digits and - . _ : / only".into());
        }
        t.push_str(&format!(
            "\n[llm]\nprovider = '{provider}'\nendpoint = '{endpoint}'\nkey_file = '{}'\n",
            files.llm_key
        ));
        if !model.is_empty() {
            t.push_str(&format!("model = '{model}'\n"));
        }
    }
    Ok(t)
}

/// One consent scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsentRow {
    /// `cape-lookup`, `cape-upload`, `llm`.
    pub scope: String,
    /// What it allows.
    pub title: &'static str,
    /// `Granted`, `Not granted`, `Revoked`, `Not set up`.
    pub word: Word,
    /// The endpoint it applies to.
    pub endpoint: String,
    /// Configured (a consent can be granted or revoked).
    pub configured: bool,
    /// Granted now.
    pub granted: bool,
}

/// The consent rows from `av-cli consent status` (columns: scope, state, endpoint).
#[must_use]
pub fn consent_rows(text: &str) -> Vec<ConsentRow> {
    text.lines()
        .filter_map(|line| {
            let scope = line.get(..12)?.trim();
            let title = match scope {
                "cape-lookup" => "Look up a file's hash in your sandbox",
                "cape-upload" => "Upload a file to your sandbox",
                "llm" => "Send an evidence summary to the AI analyst",
                _ => return None,
            };
            let state = line.get(13..25).unwrap_or_default().trim();
            let endpoint = line.get(25..).unwrap_or_default().trim().to_owned();
            let (text, tone, configured, granted) = match state {
                "granted" => ("Granted", "plain", true, true),
                "revoked" => ("Revoked", "muted", true, false),
                "not granted" => ("Not granted", "muted", true, false),
                _ => ("Not set up", "muted", false, false),
            };
            Some(ConsentRow {
                scope: scope.to_owned(),
                title,
                word: Word { text, tone },
                endpoint: if configured { endpoint } else { String::new() },
                configured,
                granted,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> RemoteFiles {
        RemoteFiles {
            log: "C:\\Users\\u\\AppData\\Local\\OpenAV\\remote\\analysis.log".into(),
            cape_token: "C:\\Users\\u\\AppData\\Local\\OpenAV\\remote\\cape.token".into(),
            llm_key: "C:\\Users\\u\\AppData\\Local\\OpenAV\\remote\\llm.key".into(),
        }
    }

    #[test]
    fn config_text_has_only_what_was_filled_in() {
        let t = config_text(&RemoteForm::default(), &files()).unwrap();
        assert!(t.starts_with(
            "[log]\npath = 'C:\\Users\\u\\AppData\\Local\\OpenAV\\remote\\analysis.log'"
        ));
        assert!(!t.contains("[cape]") && !t.contains("[llm]"));
        let form = RemoteForm {
            sandbox: "cape".into(),
            cape_endpoint: "https://cape.lab.example/apiv2".into(),
            cape_allow_http: false,
            llm_provider: "anthropic".into(),
            llm_endpoint: "https://api.anthropic.com".into(),
            llm_model: String::new(),
        };
        let t = config_text(&form, &files()).unwrap();
        assert!(t.contains("[cape]\nendpoint = 'https://cape.lab.example/apiv2'\ntoken_file = '"));
        assert!(t.contains(
            "[llm]\nprovider = 'anthropic'\nendpoint = 'https://api.anthropic.com'\nkey_file = '"
        ));
        assert!(!t.contains("model ="));
    }

    #[test]
    fn config_text_refuses_unsafe_values() {
        let bad = |f: RemoteForm| config_text(&f, &files()).is_err();
        let cape = |url: &str, lan: bool| RemoteForm {
            sandbox: "cape".into(),
            cape_endpoint: url.into(),
            cape_allow_http: lan,
            ..Default::default()
        };
        assert!(bad(cape("http://cape.lan/apiv2", false)));
        assert!(
            bad(cape("http://cape.lan/apiv2", true)),
            "a name is not a private address"
        );
        assert!(bad(cape("http://192.168.1.20:8000/apiv2", false)));
        assert!(bad(cape("http://8.8.8.8:8000/apiv2", true)));
        assert!(bad(cape("http://172.32.0.1/apiv2", true)));
        assert!(!bad(cape("http://127.0.0.1:8000/apiv2", false)));
        assert!(bad(cape("https://x/'\n[llm]", false)));
        assert!(bad(RemoteForm {
            sandbox: "other".into(),
            ..Default::default()
        }));
        let t = config_text(&cape("http://192.168.1.20:8000/apiv2", true), &files()).unwrap();
        assert!(t.contains("endpoint = 'http://192.168.1.20:8000/apiv2'"));
        assert!(t.contains("allow_insecure_http = true"));
        let t = config_text(&cape("http://10.0.0.5/apiv2", true), &files()).unwrap();
        assert!(t.contains("allow_insecure_http = true"));
        let t = config_text(&cape("https://cape.example/apiv2", true), &files()).unwrap();
        assert!(
            !t.contains("allow_insecure_http"),
            "only written for an http address"
        );
        assert!(bad(RemoteForm {
            llm_provider: "other".into(),
            llm_endpoint: "https://x".into(),
            ..Default::default()
        }));
        assert!(bad(RemoteForm {
            llm_provider: "openai-compatible".into(),
            llm_endpoint: "http://localhost:11434".into(),
            ..Default::default()
        }));
        assert!(!bad(RemoteForm {
            llm_provider: "openai-compatible".into(),
            llm_endpoint: "http://localhost:11434".into(),
            llm_model: "llama3.1:8b".into(),
            ..Default::default()
        }));
        assert!(bad(RemoteForm {
            llm_provider: "anthropic".into(),
            llm_endpoint: "https://api.anthropic.com".into(),
            llm_model: "x' y".into(),
            ..Default::default()
        }));
        let mut f = files();
        f.log = "C:\\it's\\analysis.log".into();
        assert!(config_text(&RemoteForm::default(), &f).is_err());
    }

    #[test]
    fn consent_rows_from_the_status_columns() {
        let text = format!(
            "{:<12} {:<12} {}\n{:<12} {:<12} {}\n{:<12} {:<12} (not configured)\n",
            "cape-lookup",
            "granted",
            "https://cape.lab.example/apiv2",
            "cape-upload",
            "not granted",
            "https://cape.lab.example/apiv2",
            "llm",
            "-"
        );
        let rows = consent_rows(&text);
        assert_eq!(rows.len(), 3);
        assert!(rows[0].granted && rows[0].configured);
        assert_eq!(rows[0].endpoint, "https://cape.lab.example/apiv2");
        assert_eq!(rows[1].word.text, "Not granted");
        assert!(!rows[1].granted && rows[1].configured);
        assert_eq!(
            (rows[2].word.text, rows[2].configured),
            ("Not set up", false)
        );
        assert!(consent_rows("error: invalid configuration").is_empty());
    }
}
