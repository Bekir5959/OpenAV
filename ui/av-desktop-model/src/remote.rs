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
    /// The sandbox backend: empty (none), `cape` or `windows-sandbox` (D-322, D-324).
    #[serde(default)]
    pub sandbox: String,
    /// CAPE `apiv2` base URL.
    pub cape_endpoint: String,
    /// Allow plain `http://` to a CAPE server on the local or an internal network (private
    /// IPv4 addresses only); off by default.
    #[serde(default)]
    pub cape_allow_http: bool,
    /// Windows Sandbox recording time in seconds (10..=600; 0: the command line's default).
    #[serde(default)]
    pub wsb_run_secs: u32,
    /// Windows Sandbox runs get a network adapter (needs its own consent).
    #[serde(default)]
    pub wsb_networking: bool,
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
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    if rest.is_empty()
        || url.len() > 512
        || !url
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '\'' | '"' | '\\' | '<' | '>'))
    {
        return false;
    }
    // The authority: no user information (`localhost@evil`), one host, an optional numeric
    // port (audit M-5, D-328).
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') || authority.is_empty() {
        return false;
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let Some((inside, tail)) = after.split_once(']') else {
            return false;
        };
        (
            format!("[{inside}]"),
            tail.strip_prefix(':')
                .map(str::to_owned)
                .or_else(|| (!tail.is_empty()).then(|| "x".to_owned())),
        )
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p.to_owned())),
            None => (authority.to_owned(), None),
        }
    };
    if port.is_some_and(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    if host.is_empty() {
        return false;
    }
    if https {
        return true;
    }
    // Plain HTTP only to this computer (D-181), or with the explicit opt-in to a private
    // address on the local or an internal network (D-322).
    let local = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    local || (lan_http && private_v4(&host))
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
        // A local Windows Sandbox: the command line's `[detonation]` and `[wsb]` sections
        // (D-324); `cape` stays the default without `[detonation]`.
        "windows-sandbox" => {
            t.push_str("\n[detonation]\nbackend = 'windows-sandbox'\n\n[wsb]\n");
            if form.wsb_run_secs != 0 {
                if !(10..=600).contains(&form.wsb_run_secs) {
                    return Err("the recording time must be 10 to 600 seconds".into());
                }
                t.push_str(&format!("run_secs = {}\n", form.wsb_run_secs));
            }
            t.push_str(&format!("networking = {}\n", form.wsb_networking));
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

#[derive(Debug, Deserialize)]
struct Preflight {
    backend: String,
    ready: bool,
    checks: Vec<PreflightCheckIn>,
}

#[derive(Debug, Deserialize)]
struct PreflightCheckIn {
    id: String,
    state: String,
    detail: String,
}

/// One preflight check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightRow {
    /// What it checks.
    pub title: String,
    /// `Fine`, `Needs attention`, `Blocks`, `Unknown`.
    pub word: Word,
    /// Why.
    pub detail: String,
}

/// The sandbox's readiness, from `av-cli detonate --preflight --format jsonl` (sends nothing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightView {
    /// The backend can run.
    pub ready: bool,
    /// `CAPE` or `Windows Sandbox`.
    pub backend: String,
    /// The checks, blocking ones first.
    pub rows: Vec<PreflightRow>,
}

fn check_title(id: &str) -> String {
    match id {
        "platform" => "Windows".into(),
        "edition" => "Windows edition".into(),
        "feature" => "Windows Sandbox feature".into(),
        "virtualization" => "Virtualization".into(),
        "instance" => "No other sandbox running".into(),
        "memory" => "Memory".into(),
        "disk" => "Disk space".into(),
        "endpoint" => "Server address".into(),
        "transport" => "Connection".into(),
        "token" => "Token".into(),
        other => other.chars().take(64).collect(),
    }
}

/// The preflight view from the tool's JSON line.
///
/// # Errors
/// Output that is not a preflight report.
pub fn preflight(json: &str) -> Result<PreflightView, String> {
    let line = json
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or("the sandbox check gave no report")?;
    let p: Preflight =
        serde_json::from_str(line).map_err(|e| format!("unexpected tool output: {e}"))?;
    let mut rows: Vec<(u8, PreflightRow)> = p
        .checks
        .iter()
        .take(32)
        .map(|c| {
            let (rank, text, tone) = match c.state.as_str() {
                "blocking" => (0, "Blocks", "danger"),
                "attention" => (1, "Needs attention", "warn"),
                "ok" => (3, "Fine", "plain"),
                _ => (2, "Unknown", "muted"),
            };
            (
                rank,
                PreflightRow {
                    title: check_title(&c.id),
                    word: Word { text, tone },
                    detail: c.detail.chars().take(1000).collect(),
                },
            )
        })
        .collect();
    rows.sort_by_key(|(r, _)| *r);
    Ok(PreflightView {
        ready: p.ready,
        backend: match p.backend.as_str() {
            "windows-sandbox" => "Windows Sandbox".into(),
            "cape" => "CAPE".into(),
            other => other.chars().take(64).collect(),
        },
        rows: rows.into_iter().map(|(_, r)| r).collect(),
    })
}

/// The CAPE settings the local CAPE VM set-up wrote (`cape-local.toml`, script
/// `05-api-token.ps1`, D-428).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalCape {
    /// The VM's `apiv2` address.
    pub endpoint: String,
    /// Where the set-up stored the token.
    #[serde(skip)]
    pub token_file: String,
}

/// Reads the `[cape]` endpoint and token file of the local CAPE VM's configuration (TOML literal
/// strings, as the set-up writes them); `None` when there is no complete `[cape]` section.
#[must_use]
pub fn local_cape(text: &str) -> Option<LocalCape> {
    let mut in_cape = false;
    let (mut endpoint, mut token) = (None, None);
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_cape = line == "[cape]";
            continue;
        }
        if !in_cape {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let Some(v) = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) else {
            continue;
        };
        match key.trim() {
            "endpoint" => endpoint = Some(v.to_owned()),
            "token_file" => token = Some(v.to_owned()),
            _ => {}
        }
    }
    let endpoint = endpoint.filter(|e| endpoint_ok(e, true))?;
    Some(LocalCape {
        endpoint,
        token_file: token?,
    })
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
            // Words, not columns: the scope, the state (`not granted` is two words, `-` means
            // not configured), the endpoint (D-323).
            let line = line.trim();
            let (scope, rest) = line.split_once(char::is_whitespace)?;
            let rest = rest.trim_start();
            let (state, endpoint) = if let Some(e) = rest.strip_prefix("not granted") {
                ("not granted", e)
            } else {
                rest.split_once(char::is_whitespace).unwrap_or((rest, ""))
            };
            let endpoint = endpoint.trim();
            let title = match (scope, endpoint) {
                ("cape-lookup", _) => "Look up a file's hash in your sandbox",
                ("cape-upload", _) => "Upload a file to your sandbox",
                ("llm", _) => "Send an evidence summary to the AI analyst",
                ("local-sandbox", e) if e.ends_with(":networked") => {
                    "Run a file in Windows Sandbox with network access"
                }
                ("local-sandbox", _) => "Run a file in Windows Sandbox without network",
                _ => return None,
            };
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
                endpoint: if configured {
                    endpoint.to_owned()
                } else {
                    String::new()
                },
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
            ..Default::default()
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
        // User information and stray colons in the authority (audit M-5).
        assert!(bad(cape("http://localhost:80@evil.example/apiv2", false)));
        assert!(bad(cape("http://127.0.0.1@evil.example/apiv2", false)));
        assert!(bad(cape("https://user@cape.example/apiv2", false)));
        assert!(bad(cape("http://localhost:80:81/apiv2", false)));
        assert!(bad(cape("http://localhost:x/apiv2", false)));
        assert!(bad(cape("http://[::1]x/apiv2", false)));
        assert!(!bad(cape("http://[::1]:8000/apiv2", false)));
        assert!(!bad(cape("http://localhost/apiv2", false)));
        assert!(
            bad(cape("http://[fe80::1]:8000/apiv2", true)),
            "only private IPv4 on the network"
        );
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
    fn the_local_cape_vm_configuration_is_read() {
        let text = "[log]\npath = 'analysis.jsonl'\n\n[detonation]\nbackend = 'cape'\n\n[cape]\nendpoint = 'http://192.168.250.2:8000/apiv2'\n# comment\nallow_insecure_http = true\ntoken_file = 'C:\\Users\\u\\AppData\\Local\\OpenAV\\cape-vm\\cape.token'\n";
        let c = local_cape(text).unwrap();
        assert_eq!(c.endpoint, "http://192.168.250.2:8000/apiv2");
        assert!(c.token_file.ends_with("cape-vm\\cape.token"));
        assert!(
            local_cape("[cape]\nendpoint = 'http://8.8.8.8/apiv2'\ntoken_file = 'x'\n").is_none()
        );
        assert!(local_cape("[cape]\nendpoint = 'http://192.168.250.2:8000/apiv2'\n").is_none());
        assert!(
            local_cape("[llm]\nendpoint = 'http://192.168.250.2:8000/apiv2'\ntoken_file = 'x'\n")
                .is_none()
        );
    }

    #[test]
    fn windows_sandbox_config_and_preflight() {
        let form = RemoteForm {
            sandbox: "windows-sandbox".into(),
            wsb_run_secs: 120,
            wsb_networking: false,
            ..Default::default()
        };
        let t = config_text(&form, &files()).unwrap();
        assert!(t.contains("[detonation]\nbackend = 'windows-sandbox'\n\n[wsb]\nrun_secs = 120\nnetworking = false\n"), "{t}");
        assert!(!t.contains("[cape]"));
        let mut bad = form.clone();
        bad.wsb_run_secs = 5;
        assert!(config_text(&bad, &files()).is_err());
        let mut default_secs = form;
        default_secs.wsb_run_secs = 0;
        assert!(
            !config_text(&default_secs, &files())
                .unwrap()
                .contains("run_secs")
        );

        let v = preflight(r#"{"backend":"windows-sandbox","ready":false,"checks":[{"id":"memory","state":"ok","detail":"16 GiB"},{"id":"edition","state":"blocking","detail":"Windows Home has no Windows Sandbox"},{"id":"instance","state":"attention","detail":"x"}]}"#).unwrap();
        assert!(!v.ready);
        assert_eq!(v.backend, "Windows Sandbox");
        assert_eq!(v.rows[0].title, "Windows edition");
        assert_eq!(v.rows[0].word.text, "Blocks");
        assert_eq!(v.rows[1].word.text, "Needs attention");
        assert_eq!(v.rows[2].word.text, "Fine");
        assert!(preflight("error: no config").is_err());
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
        // The wider scope column of a newer command line, and the local sandbox's two rows.
        let wide = format!(
            "{:<13} {:<12} {}\n{:<13} {:<12} {}\n",
            "local-sandbox",
            "granted",
            "windows-sandbox:offline",
            "local-sandbox",
            "not granted",
            "windows-sandbox:networked"
        );
        let rows = consent_rows(&wide);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].granted && rows[0].title.ends_with("without network"));
        assert_eq!(rows[0].endpoint, "windows-sandbox:offline");
        assert!(!rows[1].granted && rows[1].title.ends_with("with network access"));
    }
}
